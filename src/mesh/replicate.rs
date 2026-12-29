//! The replication exchange: keeps two nodes' rows in step over one link.
//!
//! One [`PeerSession`] per peer link. It is a core with no I/O and no clock:
//! the caller feeds it [`Event`]s and it returns [`Action`]s. The store port
//! is async, so the session is a plain synchronous state machine. Some
//! actions ask the store something (`ReadFeed`, `AskMayReceive`, `Has`,
//! `Get`, `Apply`); the caller runs them and feeds each answer back as an
//! event.
//!
//! The protocol, whole:
//!
//! 1. **Advertise.** Read the store's own feed from a per-session cursor.
//!    For each item ask the store whether THIS peer may receive it. A `Yes`
//!    goes into a `Have`. A `No` is skipped silently: no frame ever reveals a
//!    withheld id. A `Waiting` goes into a small retry set and is asked again
//!    on `StoreChanged` and on a backoff, and is never treated as a `No`.
//! 2. **Want.** On `Have`, ask the store `Has` for each id and `Want` the ones
//!    not held, within a bounded in-flight set. The rest wait in a backlog.
//! 3. **Serve.** On `Want`, `Get` each id and ask `MayReceive` again at send
//!    time (an audience can narrow after the `Have`). `Yes` and found is a
//!    `Row`. Everything else (not found, `No`, `Waiting`, too large) is one
//!    `Miss` that never says why.
//! 4. **Receive.** A `Row` that was not wanted is dropped and counted. A wanted
//!    one goes to the store untouched. `Admitted` and `AlreadyHeld` free the
//!    slot. `Held` frees the slot and books nothing against the peer.
//!    A retryable refusal is wanted again after a backoff, with no cap. A final
//!    refusal is counted and nothing is sent; it is the only thing that ends
//!    an id for the session.
//! 5. **Miss.** Free the slots and want again after the peer's hint, clamped,
//!    and never give up: a `Miss` is "not available now".
//! 6. **Timeout.** A want is late when the peer has sent no wanted row for
//!    `want_timeout_ms` (longer on a shaped link, by the time the rows in
//!    flight take to cross it), counted from the want or from the last wanted
//!    row, whichever is later: a peer still delivering a batch is answering.
//!    A want out for `want_timeout_max_ms` is late whatever else came. A late
//!    want is sent once more, then owed: wanted again with backoff for as
//!    long as the session lives. A wanted statement is never dropped on
//!    timeout, and its row is taken whenever it comes (owed, being checked
//!    against the store, or queued to be wanted again:
//!    `mesh_row_late_accepted`).
//! 7. **Advertise never stalls.** When the retry set of `Waiting` items is
//!    full, the feed keeps moving. The overflowing item is dropped from
//!    memory and only the earliest place to read the feed again from is kept;
//!    on `StoreChanged` and on a slow timer the feed is read again from there.
//!
//! 8. **Re-ask what was withheld.** A `No` is final only until the store's
//!    audience can have changed: an identity, trust, membership, grant or
//!    consent row (serving class 0 or 1) admitted to this node's store, from
//!    any peer or written locally. The session keeps the ids it was told `No`
//!    for in a bounded set (`max_withheld`, class 0 with its reserve; the
//!    oldest is dropped and counted, which marks the set overflowed). When
//!    the feed walk reads a class 0 or 1 item past the highest cursor it has
//!    completed (a fresh row, not a re-read) while the set is not empty (or
//!    has overflowed), one re-ask is owed. Triggers coalesce: at most one pass
//!    begins per gap, and any number of triggers during a pass or inside the
//!    gap make exactly one more pass after it. The gap is
//!    `reask_min_interval_ms`; from the third pass in a row that finds
//!    nothing newly allowed (a burst of changes during a catch-up) it doubles,
//!    up to `reask_max_interval_ms`, and it is the shortest again after a pass
//!    that found a `Yes`, on a new link, and after a quiet time.
//!    A pass asks every withheld id again (`AskMayReceiveMany` with `again`, at
//!    most half of `max_pending_asks` out at a time; the driver asks them a few
//!    at a time, in turns with all else it has to do, so that a slow store keeps
//!    nothing waiting for the pass): `Yes` is advertised, `No` stays withheld and is not
//!    asked again until the next trigger, `Waiting` joins the retry set. A
//!    pass over an overflowed set instead rewinds to the start of the feed
//!    and walks it whole.
//!
//!    Cost of a pass: no feed read and `N` store questions in
//!    at least `ceil(2 N / max_pending_asks)` store calls, `N <= max_withheld`; plus one
//!    `Have` frame per `max_have_batch` ids that turned `Yes`, nothing for the
//!    rest. A re-walk costs one feed read per `feed_page_limit` rows of the
//!    whole feed and one question per row: the price of an overflow, paid at
//!    most once per interval.
//!
//!    What owes a pass (every one is coalesced under the interval above):
//!    a wake from the driver (`Event::StoreChanged`: a row admitted through
//!    any session, or the host's `Node::store_changed`) while rows are
//!    withheld; a fresh class 0 or 1 item read by the feed walk while rows
//!    are withheld; and a `No` that comes back for a question put before the
//!    latest change (every question records the change count when issued), so
//!    a change that came while the withheld set was empty, or after a pass
//!    began, is not lost. The wake carries no class, and a held statement that
//!    concludes is a wake (the row that concluded it was admitted), not
//!    necessarily a new class 0 or 1 feed item: so the wake itself is a
//!    trigger. Cost of that rule: at most `max_withheld` store questions per
//!    `reask_min_interval_ms` per link, and no feed read. A row the host
//!    writes straight to the store without `store_changed` gives no wake; the
//!    walk sees it at the next repeating pass (`readvertise_ms`, doubling to
//!    `readvertise_max_ms`).
//!
//! The session never looks inside statement bytes and never computes an id.
//!
//! # New rows go ahead of a walk (CIRISEdge#1211)
//!
//! The feed is read in the order rows landed, so a message written while a
//! walk is behind (after a restart, on a new link, during a repeating pass)
//! would be offered last, after every row both ends already hold. So while the
//! walk is behind the session keeps a second position (`Ahead`), at the rows
//! that landed lately, and the caller reads there first
//! ([`PeerSession::ahead_due`], `Event::AheadPage`). It changes the order and
//! nothing else:
//!
//! * The walk's cursors, repeats and passes never move for it. A walk passes by
//!   what was offered ahead without asking the store twice, and then only on
//!   its own way up: any rewind, any repeating pass, and any row that was
//!   dropped from a full retry set give that up, and the rows are asked about
//!   again.
//! * It is gone with the link and never kept: on the next link the walk is
//!   still where it was, below those rows.
//! * A caller that never says where new rows landed
//!   ([`PeerSession::landed_since`]) has the walk alone.
//!
//! # The walk keeps to what the peer can take (CIRISEdge#1224)
//!
//! A receiver has room for `max_backlog` offers and drops the rest; what it
//! dropped came again only with a repeating pass, minutes later. So the walk
//! goes at most `walk_lead` offers past what the peer has asked for, while it
//! goes on asking. A `Have` has no answer, but a peer that catches up asks for
//! the rows it was offered, and one that asks for nothing for a short while
//! has dealt with all of them ([`PEER_ASKS_MS`], [`PEER_FIRST_ASK_MS`]).
//! Rows offered ahead of the walk do not wait and find room. While the walk is
//! behind and the peer asks, nothing is repeated: the link is alive.
//!
//! # Contract with the caller
//!
//! * Answers for one statement id arrive in the order the questions were
//!   asked (per kind of question).
//! * After `LinkDown`, answers to actions issued before it are dropped, not
//!   fed. A new link starts clean.
//! * A `Have` frame has no acknowledgement and a link can break with one
//!   undelivered. So the session re-advertises every advertised page again and again, at
//!   a doubling interval (`readvertise_ms` up to `readvertise_max_ms`, for as
//!   long as the session lives), and on `LinkDown` it rewinds the cursor to the oldest
//!   page not yet re-advertised. Re-advertising is cheap: a peer that holds
//!   the row answers nothing.
//! * Call [`PeerSession::accepting`] before handing over a frame. When it is
//!   false, hold the frame back (back-pressure).
//!
//! Specifications witnessed: `Replication.tla` (EveryAdvertisedRowEventuallyArrivesOrIsRefused,
//! NoRowSentOutsideItsAudience, NoRefusalBookedForAWait,
//! EveryWaitingIsRetried) and `RowCarrier.tla` (BytesUnchanged, and the
//! carrier never chooses between two statements).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;

use super::accord::AccordBudget;
use super::frame::{self, Frame, MAX_IDS_PER_FRAME, MAX_STATEMENT_LEN};
use crate::store_port::{
    Cursor, FeedItem, MayReceive, NewRow, ObjectId, PeerRef, PutOutcome, RowId, Statement,
    StatementId,
};

/// Count: an advertised-or-not decision was `No`, so nothing was sent.
pub const TOKEN_ADVERTISE_WITHHELD: &str = "mesh_advertise_withheld";
/// Count: the store said `Waiting`, so the item entered the retry set.
pub const TOKEN_ADVERTISE_WAITING: &str = "mesh_advertise_waiting";
/// Count: the cursor was rewound to re-advertise.
pub const TOKEN_ADVERTISE_REWIND: &str = "mesh_advertise_rewind";
/// A fresh identity or membership row (serving class 0 or 1) reached the
/// feed walk while the session held withheld rows: one re-ask is owed.
pub const TOKEN_ADVERTISE_REASK_TRIGGER: &str = "mesh_advertise_reask_trigger";
/// A re-ask pass began.
pub const TOKEN_ADVERTISE_REASK_PASS: &str = "mesh_advertise_reask_pass";
/// Withheld rows asked again by a re-ask pass.
pub const TOKEN_ADVERTISE_REASK_ASKED: &str = "mesh_advertise_reask_asked";
/// Withheld rows a re-ask pass found the peer may now receive.
pub const TOKEN_ADVERTISE_REASK_YES: &str = "mesh_advertise_reask_yes";
/// A re-ask pass that re-walked the whole feed because the withheld set had
/// overflowed.
pub const TOKEN_ADVERTISE_REASK_REWALK: &str = "mesh_advertise_reask_rewalk";
/// A withheld id dropped from the full withheld set (the set is then marked
/// overflowed and the next re-ask re-walks the feed).
pub const TOKEN_ADVERTISE_WITHHELD_DROPPED: &str = "mesh_advertise_withheld_dropped";
/// Count: a `Row` arrived that this session had not wanted.
pub const TOKEN_ROW_UNSOLICITED: &str = "mesh_row_unsolicited";
/// Count: a `Row` with the same id and the same bytes as one being applied, or
/// a late second copy of a row this session already took (the peer served two
/// Wants for it). Not a fault and not unsolicited.
pub const TOKEN_ROW_DUPLICATE: &str = "mesh_row_duplicate";
/// Count: a row that came after its want had timed out (the statement was
/// owed, being checked against the store, or queued to be wanted again) was
/// taken as the answer it is.
pub const TOKEN_ROW_LATE_ACCEPTED: &str = "mesh_row_late_accepted";
/// Count: a `Row` with the same id and different bytes; both go to the store.
pub const TOKEN_ROW_HEADER_VARIANT: &str = "mesh_row_header_variant";
/// Count: the store admitted a received row.
pub const TOKEN_ROW_ADMITTED: &str = "mesh_row_admitted";
/// Count: the store kept nothing and is waiting for something it does not
/// hold. The statement is owed and is wanted again. Not a refusal.
pub const TOKEN_ROW_WAITING: &str = "mesh_row_waiting";
/// Count: the store kept a received row held. Not a refusal.
pub const TOKEN_ROW_HELD: &str = "mesh_row_held";
/// Count: the store refused a received row. Not asked again until the store
/// changes ([`REFUSED_GAP_MS`]).
pub const TOKEN_ROW_REFUSED: &str = "mesh_row_refused";
/// Count: a refused row asked for again after the store changed.
pub const TOKEN_ROW_REFUSED_REASKED: &str = "mesh_row_refused_reasked";
/// A refused statement is asked for again after a later store change. A
/// refusal can depend on arrival order (a statement whose sibling row has not
/// concluded yet at this store); asked again once that row lands, it is
/// admitted. No number of asks says that the row will not come: a device that
/// joins over a slow line changes its store many times before it does
/// (#1231). So the first ask follows the change at once, the second this long
/// after the refusal, and each later gap doubles, up to
/// [`REFUSED_GAP_MAX_MS`]: a statement the store will never take costs a few
/// asks an hour.
pub const REFUSED_GAP_MS: u64 = 1_000;
/// The longest gap between two asks for a refused statement.
pub const REFUSED_GAP_MAX_MS: u64 = 30 * 60 * 1_000;

/// How long after its last refusal a statement refused `asks + 1` times is
/// asked for again.
fn refused_gap(asks: u8) -> u64 {
    match asks {
        0 => 0,
        n => REFUSED_GAP_MS
            .saturating_mul(1 << u32::from(n - 1).min(20))
            .min(REFUSED_GAP_MAX_MS),
    }
}
/// Count: a retryable refusal; the row will be wanted again.
pub const TOKEN_ROW_RETRY: &str = "mesh_row_retry";
/// Count: a statement reached `max_retries` attempts. It keeps being tried at
/// the capped backoff; this fires once, where the backoff stops doubling.
pub const TOKEN_ROW_SLOW: &str = "mesh_row_slow";
/// Count: a `Miss` arrived.
pub const TOKEN_MISS_RECEIVED: &str = "mesh_miss_received";
/// Count: a late reader's re-want of a row already held was sent.
pub const TOKEN_REWANT_SENT: &str = "mesh_disclosure_rewant";
/// Count: a re-want the session had no room for (the late reader asks again
/// within its own bound).
pub const TOKEN_REWANT_DROPPED: &str = "mesh_disclosure_rewant_dropped";
/// Re-wants remembered for a late answer, and re-wants held for a check.
const LATE_ONCE_MAX: usize = 64;
/// A statement that waited this long for its turn is looked up once more
/// before it is asked for.
const RECHECK_AFTER_MS: u64 = 1_000;
/// Count: a re-want that landed while the store was asked about its id; it
/// goes out when the answer comes.
pub const TOKEN_REWANT_AFTER_CHECK: &str = "mesh_disclosure_rewant_after_check";
/// Count: a re-want's row came after its timeout and was taken.
pub const TOKEN_REWANT_LATE_TAKEN: &str = "mesh_disclosure_rewant_late";
/// Count: a timed-out re-want forgotten because the remembered set was full.
pub const TOKEN_REWANT_LATE_FORGOTTEN: &str = "mesh_disclosure_rewant_late_forgotten";
/// Count: a re-want that was answered `Miss`, or not at all: never owed.
pub const TOKEN_REWANT_MISSED: &str = "mesh_disclosure_rewant_missed";
/// Count: a refusal that is a deletion duty: final, remembered across
/// sessions, never wanted again from any peer.
pub const TOKEN_ROW_PURGE_TOMBSTONED_FINAL: &str = "mesh_row_purge_tombstoned_final";
/// Count: a want skipped because its id is a remembered final refusal.
pub const TOKEN_ROW_PURGE_TOMBSTONED_SKIPPED: &str = "mesh_row_purge_tombstoned_skipped";
/// The identities a narrowed session reads the requested-or-required rule
/// by (CC 5.2).
#[derive(Debug, Clone, Default)]
pub struct ReachSet {
    /// The peer's own identities and this node's: a key-plane row placed for
    /// everyone that names one is required, and the parties any row naming
    /// one of them names are covered too.
    pub people: BTreeSet<Arc<str>>,
    /// The seats, the signers of what the peer is sent, and the parties a
    /// row of `people` names: a key-plane row placed for everyone that names
    /// one is required. Nothing is covered through them in turn but their
    /// own signers.
    pub keys: BTreeSet<Arc<str>>,
}

impl ReachSet {
    /// A set over `people` and `keys`.
    #[must_use]
    pub fn new(people: &[Arc<str>], keys: &[Arc<str>]) -> Self {
        Self {
            people: people.iter().cloned().collect(),
            keys: keys.iter().cloned().collect(),
        }
    }

    /// Whether a row with these facts is required. The rule narrows the key
    /// plane only (key records, occurrences, owner bindings: the directory
    /// that grows with the federation). Every other row is left to its
    /// audience, as before: a row not placed for everyone, a revocation, and
    /// any family off the key plane (the accord, root grants, mesh config,
    /// consent, capacity and the rest). A key-plane row placed for everyone
    /// is required when it names one of `people` or one of `keys`.
    #[must_use]
    pub fn requires(&self, f: &crate::store_port::RowFacts) -> bool {
        if !f.everyone || f.revocation || !f.key_plane() {
            return true;
        }
        f.names.iter().any(|n| self.knows(n))
    }

    /// Whether a row placed for everyone, off the key plane, names none of
    /// the set: the rule does not narrow it, and
    /// [`TOKEN_ADVERTISE_COMMONS_UNNAMED`] counts it.
    #[must_use]
    pub fn unnamed_commons(&self, f: &crate::store_port::RowFacts) -> bool {
        f.everyone && !f.revocation && !f.key_plane() && !f.names.iter().any(|n| self.knows(n))
    }

    /// Whether a row with these facts names one of `people`: the parties it
    /// names are then covered too (once: not through a proof).
    #[must_use]
    pub fn by_people(&self, f: &crate::store_port::RowFacts) -> bool {
        f.names.iter().any(|n| self.people.contains(n))
    }

    fn knows(&self, n: &str) -> bool {
        self.people.contains(n) || self.keys.contains(n)
    }
}

/// Count: a want timed out and was sent once more.
pub const TOKEN_WANT_TIMEOUT_RETRY: &str = "mesh_want_timeout_retry";
/// Count, by the number of feed items: rows placed for everyone that this
/// peer does not require were not advertised to it (CC 5.2: a seat offers a
/// person's node only the rows it requires; seats diff the commons among
/// themselves).
pub const TOKEN_ADVERTISE_NOT_REQUIRED: &str = "mesh_advertise_not_required";
/// Count, by the number of feed items: rows placed for everyone, off the key
/// plane, naming none of this peer's required identities, were advertised to
/// it. The rule narrows the key plane only; this sizes what narrowing the
/// rest of the commons would cut.
pub const TOKEN_ADVERTISE_COMMONS_UNNAMED: &str = "mesh_advertise_commons_unnamed";
/// Count: a signer of a row advertised to this peer joined the rows it
/// requires, so the rows that prove its key are offered too.
pub const TOKEN_ADVERTISE_PROOF_SIGNER: &str = "mesh_advertise_proof_signer";
/// Count: a signer was not added because the session's proof set is full;
/// the peer asks for that person's rows itself (PERSON_ROWS).
pub const TOKEN_ADVERTISE_PROOF_FULL: &str = "mesh_advertise_proof_full";
/// Count, by the number of ids: proof rows (a signer's key plane) put into
/// this peer's `Have`s.
pub const TOKEN_ADVERTISE_PROOF_IDS: &str = "mesh_advertise_proof_ids";
/// Count: a received row placed for everyone that this node neither
/// requires nor asked for was not applied (no verify, no write).
pub const TOKEN_ROW_NOT_REQUIRED: &str = "mesh_row_not_required";

/// Most signers one session adds to a peer's required set as proofs of the
/// rows it is sent. Past it the peer fetches a person's rows itself.
pub const MAX_PROOF_SIGNERS: usize = 4_096;
/// Count: a want timed out twice and is now owed: wanted again with backoff,
/// for as long as the session lives.
pub const TOKEN_WANT_TIMEOUT_OWED: &str = "mesh_want_timeout_owed";
/// Count: a `Have` id was dropped because the backlog bound was hit.
pub const TOKEN_HAVE_DROPPED: &str = "mesh_have_dropped";
/// Count: a `Want` id was answered `Miss` at once because serving was full.
pub const TOKEN_SERVE_OVERFLOW: &str = "mesh_serve_overflow";
/// Count: a held statement was over the frame limit and was answered `Miss`.
pub const TOKEN_SERVE_TOO_LARGE: &str = "mesh_serve_too_large";
/// Count: ids answered with a `Miss` frame.
pub const TOKEN_SERVE_MISS: &str = "mesh_serve_miss";
/// Count: one repeating re-advertisement pass began. Each pass re-reads the
/// feed from its start, so this makes the cost visible.
pub const TOKEN_READVERTISE_PASS: &str = "mesh_readvertise_pass";
/// Count (by amount): the ids a repeating re-advertisement pass sent in
/// `Have` frames, added as they go out.
pub const TOKEN_READVERTISE_IDS: &str = "mesh_readvertise_ids";
/// Count: the store has no per-class feed right now; the session fell back to
/// the single feed and its within-page class order. Once per fallback episode:
/// an episode ends when the next re-advertise pass asks for the per-class feed
/// again.
pub const TOKEN_FEED_CLASS_UNAVAILABLE: &str = "mesh_feed_class_unavailable";
/// Count: an accord window was opened: one per link, by `LinkUp`. A new link
/// reopens it with fresh counts, so the bound on windows is link admission's
/// rate, not the session's.
pub const TOKEN_ACCORD_WINDOW_OPENED: &str = "mesh_accord_window_opened";
/// Count: an accord `Row` arrived in the first frames, before the peer's first
/// `Have`, and was handed to the store's door.
pub const TOKEN_ACCORD_ROW_RECEIVED: &str = "mesh_accord_row_received";
/// Count: an accord `Row` arrived past the accord bounds and was dropped.
pub const TOKEN_ACCORD_ROW_OVER_BOUND: &str = "mesh_accord_row_over_bound";
/// Count: the store kept an accord `Row` (admitted, already held or held).
pub const TOKEN_ACCORD_ROW_APPLIED: &str = "mesh_accord_row_applied";
/// Count: the store did not keep an accord `Row` (waiting or refused); normal
/// replication carries it later if it can.
pub const TOKEN_ACCORD_ROW_NOT_KEPT: &str = "mesh_accord_row_not_kept";
/// Count (by amount): ids advertised to this peer that are class 0, in any
/// phase.
pub const TOKEN_ADVERTISE_IDS_CLASS0: &str = "mesh_advertise_ids_class0";
/// Count (by amount): ids advertised to this peer before the first repeating
/// pass: the first sync.
pub const TOKEN_ADVERTISE_IDS_FIRST_SYNC: &str = "mesh_advertise_ids_first_sync";
/// Count (by amount): ids advertised to this peer after the first pass, outside
/// any pass: new rows as they arrive, and what a new link repeats.
pub const TOKEN_ADVERTISE_IDS_LIVE: &str = "mesh_advertise_ids_live";
/// Count (by amount): ids of rows that landed lately, advertised ahead of a
/// walk of the feed that had not reached them. Counted under
/// `mesh_advertise_ids_live` too.
pub const TOKEN_ADVERTISE_IDS_AHEAD: &str = "mesh_advertise_ids_ahead";

/// Count (by amount): rows of the feed not offered once more because the peer offered
/// them itself on this link, so it holds them (CIRISEdge#1060). The store is not asked
/// about them.
pub const TOKEN_ADVERTISE_PEER_HOLDS: &str = "mesh_advertise_peer_holds";

/// Count: a row this node wrote for a group's keys, offered to a peer ahead of all else.
pub const TOKEN_ADVERTISE_FIRST: &str = "mesh_advertise_first";

/// So much of this node's time the rows of class 2 may take that it has asked a peer
/// for and not judged yet (ms). They are judged in the order they come: what is asked
/// for after them waits as long, also what lets somebody into a call.
const ROWS_AHEAD_MS: u64 = 1_000;
/// And so many rows at least, so that the link does not stand idle.
const ROWS_AHEAD_LEAST: usize = 2;

/// The class a row is offered in. What a group's keys rest on (its key packages,
/// Commits and Welcomes) goes with membership: a call stands or falls with it. The store
/// has it in the last class, with the chat.
fn offer_class(item: &FeedItem) -> u8 {
    let class = clamp_class(item.class);
    if item.family.starts_with("mls:") {
        class.min(1)
    } else {
        class
    }
}

/// Ids remembered per link as held by the peer, by their first 8 bytes. A phone's
/// whole feed; past it the rest is offered as before.
const PEER_HOLDS_MAX: usize = 16_384;

/// What stands for `id` among what the peer holds. The peer names these itself, so
/// one that names what it does not hold is only not offered that.
fn short_id(id: &StatementId) -> u64 {
    id.0.first_chunk().map_or(0, |b| u64::from_be_bytes(*b))
}
/// Count (by amount): ids in `Want` frames received from this peer.
pub const TOKEN_WANT_IDS_RECEIVED: &str = "mesh_want_ids_received";
/// Count (by amount): ids in `Want` frames sent to this peer.
pub const TOKEN_WANT_IDS_SENT: &str = "mesh_want_ids_sent";
/// Count: a row waited for its turn to be asked for, and came from another
/// peer meanwhile.
pub const TOKEN_WANT_NOT_NEEDED: &str = "mesh_want_not_needed";
/// Count: a row served to this peer.
pub const TOKEN_ROW_SERVED: &str = "mesh_row_served";
/// Count (by amount): body bytes of the rows served to this peer.
pub const TOKEN_ROW_SERVED_BYTES: &str = "mesh_row_served_bytes";
/// Count: a wanted row received from this peer.
pub const TOKEN_ROW_RECEIVED: &str = "mesh_row_received";
/// Count (by amount): body bytes of the wanted rows received from this peer.
pub const TOKEN_ROW_RECEIVED_BYTES: &str = "mesh_row_received_bytes";
/// Count: this peer wanted a statement the store does not hold.
pub const TOKEN_SERVE_NOT_FOUND: &str = "mesh_serve_not_found";
/// Count (by amount): ids a repeating pass sent from the YOUNG range: class 0
/// in full, and rows added since the previous pass began.
pub const TOKEN_READVERTISE_IDS_YOUNG: &str = "mesh_readvertise_ids_young";
/// Count (by amount): ids a repeating pass sent from its slice of the old
/// range (classes 1 and 2).
pub const TOKEN_READVERTISE_IDS_SLICE: &str = "mesh_readvertise_ids_slice";
/// Count (by amount): how many passes the last full cycle over the old range
/// took. Fires each time every class's slice has wrapped; a gauge in effect.
pub const TOKEN_READVERTISE_CYCLE_PASSES: &str = "mesh_readvertise_cycle_passes";
/// Count: a statement the store answered `Waiting` for was not held when its
/// retry came, so it was wanted again. In the not-kept mode of the old door
/// this is the one extra want; in the kept mode (the new door) it never fires.
pub const TOKEN_WANT_AFTER_WAIT: &str = "mesh_want_after_wait";
/// Count: a statement the store answered `Waiting` for turned out to be held
/// (the new door keeps it and admits it by itself), so it was not wanted
/// again.
pub const TOKEN_ROW_WAIT_KEPT: &str = "mesh_row_wait_kept";
/// Count (by amount): accord statements the store already held, found by a
/// check that verifies no signature (`id_of`, then `has`). They never reach the
/// store's door and are not charged to the accord budget.
pub const TOKEN_ACCORD_ALREADY_HELD: &str = "mesh_accord_already_held";
/// Count (by amount): accord statements from an unattributed link dropped
/// because the node-wide accord budget for the window was spent.
pub const TOKEN_ACCORD_BUDGET_STATEMENTS: &str = "mesh_accord_budget_statements";
/// Count: an accord frame from an unattributed link dropped because the
/// node-wide budget for buffered accord bytes was spent.
pub const TOKEN_ACCORD_BUDGET_BYTES: &str = "mesh_accord_budget_bytes";
/// Count: a held-check answer arrived for an intake the session no longer holds
/// (its window was cleared first).
pub const TOKEN_ACCORD_INTAKE_ORPHAN: &str = "mesh_accord_intake_orphan";
/// Count: an accord `Object` frame arrived in the first-frames window and was
/// handed to the store's `apply_object`.
pub const TOKEN_ACCORD_OBJECT_RECEIVED: &str = "mesh_accord_object_received";
/// Count: the store admitted an accord object (or already held it).
pub const TOKEN_ACCORD_OBJECT_APPLIED: &str = "mesh_accord_object_applied";
/// Count: the store refused an accord object for good.
pub const TOKEN_ACCORD_OBJECT_REFUSED: &str = "mesh_accord_object_refused";
/// Count: an accord object still answered a wait at the end of the window and
/// was dropped.
pub const TOKEN_ACCORD_OBJECT_DROPPED: &str = "mesh_accord_object_dropped";
/// Count: an accord object past the window's bounds was dropped.
pub const TOKEN_ACCORD_OBJECT_OVER_BOUND: &str = "mesh_accord_object_over_bound";
/// Count: the store answered for an accord object the session no longer
/// holds (the window was cleared first).
pub const TOKEN_ACCORD_OBJECT_ORPHAN_ANSWER: &str = "mesh_accord_object_orphan_answer";
/// Count: an `Object` frame outside the first-frames window was dropped.
pub const TOKEN_ACCORD_OBJECT_OUTSIDE_WINDOW: &str = "mesh_accord_object_outside_window";
/// Count: a `Have` carried a class byte above 2; it was read as 2.
pub const TOKEN_HAVE_CLASS_UNKNOWN: &str = "mesh_have_class_unknown";
/// Count: a frame that is not part of replication reached the session.
pub const TOKEN_FRAME_IGNORED: &str = "mesh_frame_not_replication";

/// Most ids whose row was lately taken that a session remembers, to tell a
/// late second copy from an unsolicited row.
const MAX_RECENT_ROWS: usize = 1_024;

/// Most accord objects (and waiting accord rows) a session buffers in the
/// first-frames window. Their bytes are already inside the accord bound.
const MAX_ACCORD_BUFFERED: usize = 8;

/// Limits and timings of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicateConfig {
    /// Most feed items read per page.
    pub feed_page_limit: usize,
    /// Most ids in one `Have`, `Want` or `Miss` (at most `MAX_IDS_PER_FRAME`).
    pub max_have_batch: usize,
    /// Most statements wanted and unanswered at once.
    pub max_in_flight: usize,
    /// Most ids remembered but not yet wanted (including `Has` checks and
    /// timed re-wants).
    pub max_backlog: usize,
    /// Most `Waiting` items in the advertise retry set.
    pub max_retry_set: usize,
    /// Most `MayReceive` questions outstanding at once.
    pub max_pending_asks: usize,
    /// Most withheld (`No`) ids remembered for a re-ask. Past it the oldest is
    /// dropped and counted, and the set is marked overflowed.
    pub max_withheld: usize,
    /// Shortest time between the starts of two re-ask passes, in milliseconds.
    pub reask_min_interval_ms: u64,
    /// Longest time between the starts of two re-ask passes, in milliseconds.
    /// From the third pass in a row that finds nothing newly allowed (a burst
    /// of store changes during a catch-up) the gap doubles from
    /// `reask_min_interval_ms` up to this. It returns to the shortest when a
    /// pass finds a `Yes`, on a new link, or after a quiet time.
    pub reask_max_interval_ms: u64,
    /// Most ids being served at once.
    pub max_serving: usize,
    /// Most statements owed (the store answered `Waiting`). Past it no new
    /// `Want` is sent until the set drains.
    pub max_owed: usize,
    /// Extra slots class 0 (identity and trust) gets in every bounded set,
    /// so it is never held behind the bounds that hold classes 1 and 2.
    pub class0_reserve: usize,
    /// Most advertised statements whose class is remembered, to serve their
    /// rows lowest class first.
    pub max_known_classes: usize,
    /// Most ids remembered as given up or refused for this session.
    pub max_given_up: usize,
    /// Attempts after which the backoff stops doubling and
    /// `mesh_row_slow` fires once. Nothing is given up.
    pub max_retries: u32,
    /// Shortest wait before a re-want, in milliseconds.
    pub min_retry_ms: u64,
    /// Longest wait before a re-want or a re-ask, in milliseconds.
    pub max_retry_ms: u64,
    /// How long a want waits for its answer, in milliseconds. On a link with
    /// a known rate it is the base: the time the rows in flight take to cross
    /// the link is added to it.
    pub want_timeout_ms: u64,
    /// The most a want waits for its answer on a slow link, in milliseconds.
    pub want_timeout_max_ms: u64,
    /// The size a row in flight is taken to have when the wait on a slow link
    /// is worked out (a `Have` does not name sizes), in bytes.
    pub want_row_bytes: u64,
    /// First wait before asking again about a `Waiting` item, in milliseconds.
    pub waiting_retry_ms: u64,
    /// The `retry_after_ms` this session puts in a `Miss`.
    pub serve_miss_retry_ms: u32,
    /// How long after a fresh page the session re-advertises it, in
    /// milliseconds.
    pub readvertise_ms: u64,
    /// The longest wait between repeated re-advertisements, in milliseconds.
    /// The interval doubles from `readvertise_ms` up to this and restarts
    /// from `readvertise_ms` after `LinkUp`. It never stops.
    pub readvertise_max_ms: u64,
    /// Most old rows (classes 1 and 2 together) a repeating pass re-advertises
    /// besides the young range and class 0, which are always whole. Each
    /// pass takes one slice of the old range, from where the last slice
    /// ended, wrapping at the end.
    ///
    /// With the defaults (4,096 rows, passes 600 s apart at the cap) a row
    /// whose first copies were lost waits at most one full cycle for its next
    /// repeat: about 100,000 / 4,096 = 25 passes, a little over four hours.
    /// The short repeats (30 s after it first goes out, and on a new link)
    /// still apply to every fresh row.
    pub readvertise_slice: usize,
    /// How many statements the walk offers past what the peer has asked for,
    /// while the peer goes on asking. Well below the peer's `max_backlog`:
    /// past that the peer drops the offers, and they come again only with a
    /// repeating pass, minutes later (#1224). What is offered ahead of the
    /// walk does not wait for it and finds room.
    pub walk_lead: usize,
}

/// A page advertised twice on a link is taken to have crossed when the link is
/// still up this long after the second copy. The link layer ends a link that
/// gets no acknowledgement for what it carries, within seconds; so one that
/// was dead when the copy went out is gone by then (CIRISEdge#1214).
pub const REPEAT_PROVEN_MS: u64 = 30_000;

/// How long a peer that was asking asks for nothing before it is taken to have
/// dealt with every offer. On a link of a known rate the time two rows take to
/// cross it is added.
pub const PEER_ASKS_MS: u64 = 5_000;
/// The same for a peer that has asked for none of the last `walk_lead` offers:
/// the time a first ask takes to come back on a slow line.
pub const PEER_FIRST_ASK_MS: u64 = 3_000;

impl Default for ReplicateConfig {
    fn default() -> Self {
        Self {
            feed_page_limit: 64,
            max_have_batch: MAX_IDS_PER_FRAME,
            max_in_flight: 256,
            max_backlog: 4_096,
            max_retry_set: 1_024,
            max_pending_asks: 256,
            max_withheld: 1_024,
            reask_min_interval_ms: 1_000,
            reask_max_interval_ms: 30_000,
            max_serving: 512,
            max_owed: 1_024,
            class0_reserve: 16,
            max_known_classes: 8_192,
            max_given_up: 4_096,
            max_retries: 5,
            min_retry_ms: 200,
            max_retry_ms: 10_000,
            want_timeout_ms: 20_000,
            want_timeout_max_ms: 120_000,
            want_row_bytes: 4_096,
            waiting_retry_ms: 1_000,
            serve_miss_retry_ms: 1_000,
            readvertise_ms: 30_000,
            readvertise_max_ms: 600_000,
            readvertise_slice: 4_096,
            walk_lead: 2_048,
        }
    }
}

/// Something that happened, fed to [`PeerSession::on`].
#[derive(Debug)]
pub enum Event<'a> {
    /// The link to the peer is up.
    LinkUp {
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// A decoded frame from the peer.
    Frame {
        /// The frame.
        frame: &'a Frame,
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// The page [`PeerSession::ahead_due`] asked for.
    AheadPage {
        /// The position it was read from, as `ahead_due` gave it.
        from: Cursor,
        /// The items, in the store's order.
        items: Vec<FeedItem>,
        /// Whether more follow.
        more: bool,
    },
    /// The store cannot read a feed of one class (`Action::ReadFeed` with a
    /// class): the session falls back to the single feed.
    ClassFeedUnavailable,
    /// The link's agreed rate changed: bytes per second when the link is
    /// shaped, `None` when it is not. A want waits for the rows in flight to
    /// cross a slow link.
    LinkRate {
        /// The rate in bytes per second, or `None` for an unshaped link.
        bytes_per_s: Option<u32>,
    },
    /// The lane of some statements changed (a bulk link came up or went
    /// down): the feed is read again from its start, so what this session now
    /// owns is advertised.
    LaneChanged,
    /// The answer to `Action::ReadFeed`.
    FeedPage {
        /// The items read.
        items: Vec<FeedItem>,
        /// Whether the feed has more past these items.
        more: bool,
    },
    /// The answer to `Action::AskMayReceiveMany`: one answer per item, in the
    /// order asked.
    MayReceiveMany {
        /// `(statement, row, answer)` per item asked.
        answers: Vec<(StatementId, RowId, MayReceive)>,
    },
    /// The answer to `Action::AskMayReceive`.
    MayReceive {
        /// The statement asked about.
        statement_id: StatementId,
        /// Its row.
        row_id: RowId,
        /// The store's answer.
        answer: MayReceive,
    },
    /// The answer to `Action::Get`.
    Statement {
        /// The statement asked for.
        statement_id: StatementId,
        /// The statement, if held.
        found: Option<Statement>,
    },
    /// The answer to `Action::Has`.
    Held {
        /// The statement asked about.
        statement_id: StatementId,
        /// Whether the store holds it (held rows included).
        has: bool,
    },
    /// The other answer to `Action::Has`: not held, and the caller would only
    /// drop the row if it came (the limit on strangers' rows, CIRISEdge#1222).
    NotWorthAsking {
        /// The statement asked about.
        statement_id: StatementId,
    },
    /// The answer to `Action::Apply`.
    Applied {
        /// The statement applied.
        statement_id: StatementId,
        /// What the store did.
        outcome: PutOutcome,
    },
    /// The answer to `Action::AccordIdOf`: the ids the store computes for the
    /// bytes (`None`: not a well-formed statement; the door will judge it).
    AccordIdOf {
        /// The token the action carried.
        token: u64,
        /// The statement and row ids the store computes.
        ids: Option<(StatementId, RowId)>,
    },
    /// The answer to `Action::AccordHas`.
    AccordHas {
        /// The token the action carried.
        token: u64,
        /// Whether the store already holds the statement.
        has: bool,
    },
    /// The answer to `Action::ApplyObject`.
    AppliedObject {
        /// The object applied.
        object_id: ObjectId,
        /// What the store did.
        outcome: PutOutcome,
    },
    /// This node wrote a row others wait for (what a group's keys rest on): it is
    /// offered now, and not in the order rows landed.
    OfferFirst(NewRow),
    /// A late reader wants these held statements again: their rows now have
    /// a disclosure set this node may read, and the peer may present it.
    /// Each is asked for once, and never owed.
    WantAgain {
        /// The statements.
        ids: Vec<StatementId>,
    },
    /// The store admitted something new, or an audience changed.
    StoreChanged,
    /// Statement ids the host learned of from somewhere other than this peer's
    /// own `Have` (a PERSON_ROWS answer): they run the path a `Have` runs, so
    /// each is checked, asked for if absent and wanted lowest class first,
    /// under the session's backlog bound.
    Offer {
        /// `(statement id, serving class)`.
        entries: Vec<(StatementId, u8)>,
    },
    /// The link to the peer is down.
    LinkDown,
    /// Identities joined the peer's required set (CC 5.2) after the session
    /// was given it: the rows about each are offered
    /// (`Action::RowsAbout`), and later feed rows naming them pass.
    ReachGrew {
        /// Identities whose rows are required whatever their family.
        people: Vec<Arc<str>>,
        /// Identities whose key-plane rows are required (seats).
        keys: Vec<Arc<str>>,
    },
    /// The answer to `Action::RowsAbout`: rows held about an identity that
    /// the peer may receive (the store's own audience read answered `Yes`),
    /// to go into this peer's `Have`s, and the signers of those rows, which
    /// join the required set in turn.
    Advertise {
        /// `(statement id, serving class)`.
        entries: Vec<(StatementId, u8)>,
        /// The signers of those rows.
        signers: Vec<Arc<str>>,
    },
    /// The answer to `Action::Apply` when the driver did not apply the row:
    /// placed for everyone, neither required by this node nor asked for. Its
    /// slot is freed and nothing is booked against the peer.
    NotRequired {
        /// The statement.
        statement_id: StatementId,
    },
    /// The answer to `Action::Apply` when the limit on strangers' rows put
    /// the row back. Its slot is freed; the peer offers it again on its next
    /// pass, and it is wanted again then.
    PutBack {
        /// The statement.
        statement_id: StatementId,
    },
}

/// Something the caller must do, returned by [`PeerSession::on`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this frame to the peer (control: a `Miss`; first in line).
    Send(Frame),
    /// Send this frame to the peer in its serving class: lower classes go
    /// first, whatever was queued before them.
    SendClassed {
        /// The serving class, 0 first.
        class: u8,
        /// The frame.
        frame: Frame,
    },
    /// Read the store's feed after `cursor`, at most `limit` items, and feed
    /// back `Event::FeedPage`. With a `class`, read only that serving class's
    /// feed (`since_class`); if the store cannot, feed back
    /// `Event::ClassFeedUnavailable`.
    ReadFeed {
        /// The serving class to read, or `None` for the single feed.
        class: Option<u8>,
        /// Where to read from.
        cursor: Option<Cursor>,
        /// The most items to read.
        limit: usize,
    },
    /// Ask the store whether the peer may receive each of these statements, in
    /// ONE store call (a feed page, or a re-advertise slice), and feed back
    /// one `Event::MayReceiveMany` with an answer per item, in order.
    AskMayReceiveMany {
        /// `(statement, row)` per item, in the order the feed gave them.
        items: Vec<(StatementId, RowId)>,
        /// Rows that were withheld, asked about again: nothing waits for the answers, so
        /// they may be asked a few at a time and in between other things, and answered in
        /// as many events.
        again: bool,
    },
    /// Ask the store whether the peer may receive this statement, and feed
    /// back `Event::MayReceive`. Used where a single id is asked.
    AskMayReceive {
        /// The statement.
        statement_id: StatementId,
        /// Its row.
        row_id: RowId,
    },
    /// Ask the store whether it holds this statement, and feed back
    /// `Event::Held`.
    Has {
        /// The statement.
        statement_id: StatementId,
    },
    /// This statement's refusal is a deletion duty and final: remember it
    /// across sessions, so no peer is asked for it again.
    NoteFinal {
        /// The statement.
        statement_id: StatementId,
    },
    /// Fetch this statement, and feed back `Event::Statement`.
    Get {
        /// The statement.
        statement_id: StatementId,
    },
    /// Offer this statement to the store as received from the peer, and feed
    /// back `Event::Applied` (or `Event::NotRequired` when the caller's
    /// required-set rule keeps a wanted row out of the store, or
    /// `Event::PutBack` when the limit on strangers' rows does).
    Apply {
        /// The row id the peer offered.
        row_id: RowId,
        /// The statement id the peer offered.
        statement_id: StatementId,
        /// The bytes, untouched.
        bytes: Arc<[u8]>,
        /// This session wanted the row (from a `Have` or an offer); false for
        /// the accord window's first frames.
        wanted: bool,
    },
    /// Ask the store what ids it computes for these bytes without admitting
    /// them (a hash, no signature check), and feed back `Event::AccordIdOf`.
    AccordIdOf {
        /// Names the statement; echoed in the answer.
        token: u64,
        /// The statement bytes.
        bytes: Arc<[u8]>,
    },
    /// Ask the store whether it already holds this statement (found by
    /// `AccordIdOf`, never the sender's claim), and feed back
    /// `Event::AccordHas`.
    AccordHas {
        /// The token of the `AccordIdOf` this follows.
        token: u64,
        /// The statement.
        statement_id: StatementId,
    },
    /// Offer these statements to the store as ONE object received from the
    /// peer, and feed back `Event::AppliedObject`.
    ApplyObject {
        /// The object's id.
        object_id: ObjectId,
        /// The statements, untouched, in the order received.
        statements: Vec<Arc<[u8]>>,
    },
    /// Telemetry: add `n` to this token's count.
    CountBy {
        /// One of the `TOKEN_*` constants.
        token: &'static str,
        /// The amount.
        n: u64,
    },
    /// Telemetry: count one occurrence of this token.
    Count {
        /// One of the `TOKEN_*` constants.
        token: &'static str,
    },
    /// Feed a `Tick` at or after this time.
    WakeAt {
        /// The time, in milliseconds.
        now_ms: u64,
    },
    /// Read the rows held about `identity` that the peer may receive (the
    /// key plane: its key records, occurrences, owner bindings and their
    /// revocations), and feed back `Event::Advertise`.
    RowsAbout {
        /// The identity reference.
        identity: Arc<str>,
    },
}

fn from_wire(id: &frame::StatementId) -> StatementId {
    StatementId(id.0)
}

fn to_wire(id: StatementId) -> frame::StatementId {
    frame::StatementId(id.0)
}

fn row_to_wire(id: RowId) -> frame::RowId {
    frame::RowId(id.0)
}

fn row_from_wire(id: frame::RowId) -> RowId {
    RowId(id.0)
}

/// A class byte read as 0, 1 or 2.
fn clamp_class(c: u8) -> u8 {
    c.min(frame::MAX_CLASS)
}

/// `base * 2^(attempts - 1)`, at most `max`.
fn backoff(base: u64, attempts: u32, max: u64) -> u64 {
    let shift = attempts.saturating_sub(1).min(20);
    base.saturating_mul(1u64 << shift).min(max)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Advertise,
    /// An item of a page read ahead of the walk.
    Ahead,
    Retry,
    Reask,
}

/// Where a withheld id stands in the current re-ask pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaskState {
    Idle,
    Queued,
    Asking,
}

/// One id the store answered `No` for, kept so it can be asked again.
#[derive(Debug)]
struct Withheld {
    row_id: RowId,
    class: u8,
    seq: u64,
    state: ReaskState,
}

#[derive(Debug)]
struct PageState {
    before: Option<Cursor>,
    last: Cursor,
    unresolved: usize,
    classes: BTreeMap<StatementId, u8>,
    /// The identities each asked item's row makes required on Yes: its
    /// signer, and every party it names when it names one of the people.
    signers: BTreeMap<StatementId, Vec<Arc<str>>>,
    yes: Vec<(StatementId, u8)>,
    more: bool,
    slice: bool,
}

#[derive(Debug)]
struct WaitItem {
    row_id: RowId,
    class: u8,
    due_ms: u64,
    attempts: u32,
    asking: bool,
}

#[derive(Debug)]
struct WantState {
    class: u8,
    sent_at: u64,
    attempts: u32,
    retried: bool,
    applying: Vec<Arc<[u8]>>,
    /// A late reader's re-want of a row already held: asked once, never
    /// owed, never retried by the session (the late-reader task bounds it).
    once: bool,
}

/// A statement refused this session.
#[derive(Debug, Clone, Copy)]
struct GivenUp {
    /// Its feed class, to want it again at the same priority.
    class: u8,
    /// Final: never asked again (a deletion duty).
    last: bool,
    /// When it was refused.
    at_ms: u64,
    /// The store has changed since: what the refusal waited on may be here.
    changed: bool,
}

#[derive(Debug, Clone, Copy)]
struct Owed {
    class: u8,
    due_ms: u64,
    attempts: u32,
    tried_at: u64,
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        // Give back the accord bytes this session still holds in the shared
        // budget.
        self.clear_accord_state();
    }
}

/// An accord row received in the window, kept until it is resolved.
#[derive(Debug)]
struct AccordRow {
    row_id: RowId,
    id: StatementId,
    bytes: Arc<[u8]>,
    inflight: bool,
    /// Bytes reserved from the node-wide accord budget (0 with none).
    reserved: usize,
}

/// An accord object received in the window, kept until it is resolved.
#[derive(Debug)]
struct AccordObj {
    id: ObjectId,
    statements: Vec<Arc<[u8]>>,
    inflight: bool,
    /// Bytes reserved from the node-wide accord budget (0 with none).
    reserved: usize,
}

/// What an accord intake carries.
#[derive(Debug)]
enum IntakeItem {
    Row {
        row_id: RowId,
        id: StatementId,
        bytes: Arc<[u8]>,
    },
    Object {
        id: ObjectId,
        statements: Vec<Arc<[u8]>>,
    },
}

/// An accord row or object whose held check is at the store: before it goes
/// to the door the store is asked, per statement, what its id is and whether
/// it already holds it.
#[derive(Debug)]
struct Intake {
    key: u64,
    item: IntakeItem,
    /// Per statement: `Some(true)` held, `Some(false)` not held, `None` unknown.
    held: Vec<Option<bool>>,
    pending: usize,
    reserved: usize,
    count: usize,
    total: usize,
}

#[derive(Debug)]
struct Batch {
    items: BTreeSet<StatementId>,
    remaining: usize,
    misses: Vec<StatementId>,
}

/// The lane of a statement by its family and its encoded size.
pub type LaneOf = Arc<dyn Fn(&str, usize) -> super::bulk::Lane + Send + Sync>;

/// Which statements a session advertises when a peer has two sessions, one
/// per link (the identity link and the bulk link). `of` names the lane of a
/// statement by its family; this session advertises only its own lane's.
#[derive(Clone)]
pub struct LanePolicy {
    /// The lane this session serves.
    pub lane: super::bulk::Lane,
    /// The lane of a statement of this family and encoded size toward this
    /// peer now.
    pub of: LaneOf,
}

impl std::fmt::Debug for LanePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanePolicy")
            .field("lane", &self.lane)
            .finish_non_exhaustive()
    }
}

/// The second position in the feed, at the rows that landed lately, while the
/// walk is behind them.
#[derive(Debug)]
struct Ahead {
    /// Rows past this and up to `at` were asked about and answered since the
    /// walk last went back: the walk passes them by.
    from: Cursor,
    /// Read up to here.
    at: Cursor,
    /// There is (or may be) something past `at`.
    more: bool,
    /// The last page was full: this position is itself behind, so what lands
    /// next is read first (`landed`), and what is between is left to the walk.
    full: bool,
    /// The earliest place rows that landed since the last page can be.
    landed: Option<Cursor>,
    /// No row of the page in progress was dropped for a full retry set.
    whole: bool,
    page: Option<PageState>,
}

impl Ahead {
    fn at(c: Cursor) -> Self {
        Self {
            from: c,
            at: c,
            more: true,
            full: false,
            landed: None,
            whole: true,
            page: None,
        }
    }

    /// Where the next page is read from.
    fn next(&self) -> Cursor {
        match self.landed {
            Some(l) if self.full && l > self.at => l,
            _ => self.at,
        }
    }
}

/// The replication state for one peer link.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct PeerSession {
    peer: PeerRef,
    lane: Option<LanePolicy>,
    /// The identities whose rows placed for everyone this peer requires
    /// (CC 5.2), with the signers added as proofs. `None`: the whole diff (a
    /// seat link, or a store that cannot name its seats).
    reach: Option<ReachSet>,
    /// Signers added to `reach` as proofs.
    proofs: usize,
    cfg: ReplicateConfig,
    link_up: bool,
    now: u64,
    /// What the peer offered on this link ([`short_id`]): it holds that.
    peer_holds: HashSet<u64>,
    /// What one row took to judge of late, in sixteenths of a millisecond (0: none
    /// yet).
    row_took: u64,
    // advertise side
    cursor: Option<Cursor>,
    high_water: Option<Cursor>,
    unrefreshed: Option<(u64, Option<Cursor>)>,
    /// The oldest page advertised a second time on this link, and when, until
    /// the link has outlived that by [`REPEAT_PROVEN_MS`]. A link can be dead
    /// for a while before either end knows: both copies went into it then, and
    /// the page is owed to the next one.
    unproven: Option<(u64, Option<Cursor>)>,
    /// Where the repeating re-advertisement pass starts: the first page this
    /// session ever advertised. A peer that holds a row never answers a
    /// `Have`, so a lost `Have` cannot be told from an unwanted one.
    readv_from: Option<Cursor>,
    readv_started: bool,
    readv_due: u64,
    readv_interval: u64,
    in_pass: bool,
    /// Ids whose row this session took lately, so a late second copy is a
    /// duplicate, not an unsolicited row. Bounded.
    recent_rows: BTreeSet<StatementId>,
    /// Re-wants that timed out: a late answer to one is still the answer.
    late_once: VecDeque<StatementId>,
    /// Re-wants that landed while the store was asked whether it holds the
    /// id: sent when it answers. Bounded by `LATE_ONCE_MAX`.
    rewant_checked: BTreeSet<StatementId>,
    recent_order: VecDeque<StatementId>,
    /// Repeating passes begun on this session, ever.
    passes_run: u64,
    /// The single-feed pass (a store with no per-class feed): the cursor when
    /// the previous pass began (rows after it are young), the one before, how
    /// many old non-class-0 items this pass has gone by, and where the slice
    /// of the old range starts (counted in old items from the feed's start).
    single_floor: Option<Cursor>,
    single_floor_next: Option<Cursor>,
    single_seen: u64,
    single_slice_ord: u64,
    /// Per class (1 and 2): where the next slice of the old range starts.
    /// A `LinkUp` does not reset it, or a flapping link would never cover the
    /// old history.
    slice_pos: [Option<Cursor>; 3],
    /// Per class: this pass's slice, rows left to take.
    slice_left: [Option<usize>; 3],
    /// Per class: where the old range ends and the young range begins this
    /// pass (the cursor when the previous pass began).
    young_floor: [Option<Cursor>; 3],
    /// Per class: the cursor when the latest pass began (next pass's floor).
    floor_next: [Option<Cursor>; 3],
    slice_turn: u8,
    wrapped: [bool; 3],
    cycle_passes: u64,
    last_cycle_passes: u64,
    #[allow(clippy::option_option)]
    drop_rewind: Option<Option<Cursor>>,
    drop_rewind_at: u64,
    rewind_due: bool,
    rewind_applied_at: Option<u64>,
    feed_more: bool,
    /// Read one feed per serving class, class 0 to its end first.
    per_class: bool,
    cclass: [Option<Cursor>; 3],
    class_more: [bool; 3],
    reading: Option<u8>,
    hw_class: [Option<Cursor>; 3],
    feed_inflight: bool,
    /// The walk has not reached the feed's end since it last went back.
    behind: bool,
    ahead: Option<Ahead>,
    /// Said by the caller for the event it feeds next.
    landed: Option<Cursor>,
    /// True from `LinkUp` until the peer's first `Have`, `Want` or `Miss`:
    /// the window in which its accord `Row` frames are accepted unasked.
    accord_open: bool,
    accord_rows: usize,
    accord_bytes: usize,
    accord_rows_buf: Vec<AccordRow>,
    accord_objs: Vec<AccordObj>,
    accord_intakes: Vec<Intake>,
    accord_key: u64,
    /// Present on a session for an UNATTRIBUTED link: the node-wide budget
    /// that bounds accord intake from strangers. Absent on an attributed link.
    accord_budget: Option<Arc<AccordBudget>>,
    page: Option<PageState>,
    retry: BTreeMap<StatementId, WaitItem>,
    /// Ids the store answered `No` for, bounded by `max_withheld` (class 0
    /// gets its reserve), with the order they were noted in.
    withheld: BTreeMap<StatementId, Withheld>,
    withheld_order: BTreeMap<u64, StatementId>,
    withheld_seq: u64,
    /// An id was dropped from the full set: the next re-ask re-walks the feed.
    withheld_overflow: bool,
    /// A trigger is waiting for its pass.
    reask_wanted: bool,
    /// The link's agreed rate in bytes per second, when it is shaped.
    link_rate: Option<u32>,
    /// A re-ask pass has questions queued or outstanding.
    reask_active: bool,
    reask_last_ms: Option<u64>,
    /// Re-ask passes in a row that found nothing newly allowed. The first two
    /// keep the shortest gap (a change that lands during or just after a pass
    /// is asked about promptly); from the third the gap doubles.
    reask_fruitless: u32,
    /// Whether the pass in progress turned an id to `Yes`.
    reask_found: bool,
    /// When the last re-walk of the whole feed for an overflowed withheld set
    /// began. Re-walks are spaced on the repeating-pass clock, not the
    /// re-ask clock: one reads the whole feed (#1182).
    rewalk_last_ms: Option<u64>,
    /// Re-walks in a row; each doubles the gap before the next, from
    /// `readvertise_ms` up to `readvertise_max_ms`.
    rewalk_runs: u32,
    /// When a wanted row last arrived on this link: a want is late only when
    /// the peer has sent no wanted row for the want timeout.
    last_row_ms: u64,
    /// How many offers the walk is ahead of what the peer asked for, since
    /// when that is `walk_lead`, and when the peer last asked for one of them
    /// or was last answered. About this link alone.
    lead: usize,
    lead_full_ms: Option<u64>,
    peer_asked_ms: Option<u64>,
    asks: BTreeMap<StatementId, VecDeque<(Purpose, u64)>>,
    /// Counts every change that can turn a `No` into a `Yes` (a wake from the
    /// store, a fresh class 0 or 1 feed item). Each ask records it when issued.
    change_gen: u64,
    ask_total: usize,
    out_have: Vec<(StatementId, u8)>,
    out_ahead: Vec<(StatementId, u8)>,
    known_class: BTreeMap<StatementId, u8>,
    known_order: VecDeque<StatementId>,
    // want side
    checking: BTreeMap<StatementId, u8>,
    /// Statements whose turn to be wanted came long after the store was asked
    /// about them: it is asked once more, for another peer may have brought
    /// them. They count as in flight. With their class.
    rechecking: BTreeMap<StatementId, u8>,
    /// Those of them still missing, wanted together once all are answered.
    rechecked: Vec<(StatementId, u8)>,
    /// Owed statements whose retry is waiting for the store's `has`: held
    /// (kept by the store, do nothing) or not (want it again).
    owed_checking: BTreeMap<StatementId, (u8, u32)>,
    /// Each with its attempts and when it was put here.
    backlog: [VecDeque<(StatementId, u32, u64)>; 3],
    backlog_set: BTreeSet<StatementId>,
    owed: BTreeMap<StatementId, Owed>,
    wanted: BTreeMap<StatementId, WantState>,
    /// Statements refused this session: their class, and whether the refusal
    /// is final (a deletion duty) or may be asked again after a store change.
    given_up: BTreeMap<StatementId, GivenUp>,
    /// How many times each refused statement was asked again this session: its
    /// gap grows with it. Bounded with `given_up`; gone once it is admitted.
    reasked: BTreeMap<StatementId, u8>,
    // serve side
    batches: BTreeMap<u64, Batch>,
    next_batch: u64,
    get_q: BTreeMap<StatementId, VecDeque<u64>>,
    serving: usize,
    last_wake: Option<u64>,
}

/// What a node keeps of an ended [`PeerSession`] so the peer's next link
/// resumes where it left off: the cursors and pass positions, a fixed size,
/// and of the id sets only the withheld ids, bounded per entry and per node
/// ([`PeerSession::into_kept`] says where each dropped set is found again).
/// Losing one is losing only the position: the peer's next session starts
/// from the feed's start, as a new peer's does.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // the session's own flags, as kept
pub struct KeptSession {
    peer: PeerRef,
    now: u64,
    cursor: Option<Cursor>,
    high_water: Option<Cursor>,
    unrefreshed: Option<(u64, Option<Cursor>)>,
    readv_from: Option<Cursor>,
    readv_started: bool,
    readv_due: u64,
    readv_interval: u64,
    in_pass: bool,
    passes_run: u64,
    single_floor: Option<Cursor>,
    single_floor_next: Option<Cursor>,
    single_seen: u64,
    single_slice_ord: u64,
    slice_pos: [Option<Cursor>; 3],
    slice_left: [Option<usize>; 3],
    young_floor: [Option<Cursor>; 3],
    floor_next: [Option<Cursor>; 3],
    slice_turn: u8,
    wrapped: [bool; 3],
    cycle_passes: u64,
    last_cycle_passes: u64,
    #[allow(clippy::option_option)]
    drop_rewind: Option<Option<Cursor>>,
    drop_rewind_at: u64,
    rewind_due: bool,
    rewind_applied_at: Option<u64>,
    feed_more: bool,
    per_class: bool,
    cclass: [Option<Cursor>; 3],
    class_more: [bool; 3],
    hw_class: [Option<Cursor>; 3],
    /// The ids the store answered `No` for, with their row and class.
    withheld: Box<[(StatementId, RowId, u8)]>,
    withheld_overflow: bool,
    reask_wanted: bool,
    link_rate: Option<u32>,
    reask_last_ms: Option<u64>,
    reask_fruitless: u32,
    reask_found: bool,
    rewalk_last_ms: Option<u64>,
    rewalk_runs: u32,
    last_row_ms: u64,
    change_gen: u64,
    next_batch: u64,
}

impl KeptSession {
    /// The peer it was kept for.
    #[must_use]
    pub fn peer(&self) -> &PeerRef {
        &self.peer
    }

    /// Bytes this entry holds: its fixed size, the peer's name and the
    /// withheld ids.
    #[must_use]
    pub fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.peer.0.len()
            + self.withheld.len() * std::mem::size_of::<(StatementId, RowId, u8)>()
    }

    /// This entry with `n` withheld ids of its own.
    #[cfg(test)]
    pub(crate) fn withholding(mut self, n: u32) -> Self {
        self.withheld = (0..n)
            .map(|i| {
                let mut id = [0; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                (StatementId(id), RowId(id), 2)
            })
            .collect();
        self
    }

    /// How many withheld ids this entry holds.
    #[must_use]
    pub fn withheld_len(&self) -> usize {
        self.withheld.len()
    }

    /// Give up the withheld ids (no room for them): a re-walk of the feed
    /// finds them again, after a change and when one is due.
    pub fn drop_withheld(&mut self) {
        if !self.withheld.is_empty() {
            self.withheld = Box::default();
            self.withheld_overflow = true;
        }
    }

    /// Whether dropped `No` ids are to be found by re-walking the feed.
    #[must_use]
    pub fn rewalk_owed(&self) -> bool {
        self.withheld_overflow
    }

    /// Where the feed is to be read again from for dropped `Waiting` items
    /// (`None` when no read is owed; `Some(None)` is the feed's start).
    #[must_use]
    #[allow(clippy::option_option)]
    pub fn reread_from(&self) -> Option<Option<Cursor>> {
        self.drop_rewind
    }
}

impl PeerSession {
    /// A session with `peer`, link down, cursor at the start of the feed.
    #[allow(clippy::too_many_lines)] // a line for each field
    pub fn new(peer: PeerRef, cfg: ReplicateConfig) -> Self {
        let mut cfg = cfg;
        cfg.max_have_batch = cfg.max_have_batch.clamp(1, MAX_IDS_PER_FRAME);
        Self {
            peer,
            lane: None,
            reach: None,
            proofs: 0,
            cfg,
            link_up: false,
            now: 0,
            peer_holds: HashSet::new(),
            row_took: 0,
            cursor: None,
            high_water: None,
            unrefreshed: None,
            unproven: None,
            readv_from: None,
            readv_started: false,
            readv_due: 0,
            readv_interval: 0,
            in_pass: false,
            recent_rows: BTreeSet::new(),
            late_once: VecDeque::new(),
            rewant_checked: BTreeSet::new(),
            recent_order: VecDeque::new(),
            passes_run: 0,
            single_floor: None,
            single_floor_next: None,
            single_seen: 0,
            single_slice_ord: 0,
            slice_pos: [None; 3],
            slice_left: [None; 3],
            young_floor: [None; 3],
            floor_next: [None; 3],
            slice_turn: 1,
            wrapped: [false; 3],
            cycle_passes: 0,
            last_cycle_passes: 0,
            drop_rewind: None,
            drop_rewind_at: 0,
            rewind_due: false,
            rewind_applied_at: None,
            feed_more: true,
            per_class: true,
            cclass: [None; 3],
            class_more: [true; 3],
            reading: None,
            hw_class: [None; 3],
            feed_inflight: false,
            behind: true,
            ahead: None,
            landed: None,
            accord_open: false,
            accord_rows: 0,
            accord_bytes: 0,
            accord_rows_buf: Vec::new(),
            accord_objs: Vec::new(),
            accord_intakes: Vec::new(),
            accord_key: 0,
            accord_budget: None,
            page: None,
            retry: BTreeMap::new(),
            withheld: BTreeMap::new(),
            withheld_order: BTreeMap::new(),
            withheld_seq: 0,
            withheld_overflow: false,
            reask_wanted: false,
            link_rate: None,
            reask_active: false,
            reask_last_ms: None,
            reask_fruitless: 0,
            reask_found: false,
            rewalk_last_ms: None,
            rewalk_runs: 0,
            last_row_ms: 0,
            lead: 0,
            lead_full_ms: None,
            peer_asked_ms: None,
            asks: BTreeMap::new(),
            change_gen: 0,
            ask_total: 0,
            out_have: Vec::new(),
            out_ahead: Vec::new(),
            known_class: BTreeMap::new(),
            known_order: VecDeque::new(),
            checking: BTreeMap::new(),
            owed_checking: BTreeMap::new(),
            rechecking: BTreeMap::new(),
            rechecked: Vec::new(),
            backlog: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            backlog_set: BTreeSet::new(),
            owed: BTreeMap::new(),
            wanted: BTreeMap::new(),
            given_up: BTreeMap::new(),
            reasked: BTreeMap::new(),
            batches: BTreeMap::new(),
            next_batch: 0,
            get_q: BTreeMap::new(),
            serving: 0,
            last_wake: None,
        }
    }

    /// What a resume needs of this session, and nothing else: the cursors,
    /// the pass positions and the withheld ids. Every other id set is dropped
    /// here, so a node that keeps one of these per peer that ever connected
    /// holds a small entry per peer, not the megabytes a whole session holds.
    ///
    /// The withheld ids (at most `max_withheld`) are kept because looking for
    /// them again means advertising the whole feed again: on a slow line the
    /// list alone filled a new link for ten seconds, and what people did
    /// meanwhile waited behind it (#1229). Kept, they cost questions to this
    /// node's own store and nothing on the wire.
    ///
    /// What a dropped set held is found again, each by a path the session
    /// already has:
    ///
    /// * Withheld ids given up for want of room ([`KeptSession::drop_withheld`])
    ///   mark the kept session overflowed, as a full set does: a re-walk of
    ///   the feed finds them.
    /// * `Waiting` items (`retry`) mark the feed to be read again from that
    ///   same page, on the slow timer or a store change, as a full retry set
    ///   does.
    /// * What this node wanted and had not taken (`owed`, `backlog`,
    ///   `owed_checking`, `checking`, `wanted`) is advertised again by the
    ///   peer: its session repeats every page it advertised, the whole
    ///   history over a cycle of passes, for as long as it lives (and from the
    ///   feed's start when the peer's own kept session is gone).
    /// * Refusals (`given_up`, `reasked`): a deletion duty is remembered node
    ///   wide (`FinalBook`); any other refusal is asked once more when the peer
    ///   offers it again, as a new session would.
    /// * The rest (`known_class`, `recent_rows`, `late_once`, `rewant_checked`,
    ///   the link's own queues) are about the link that ended: answers to a
    ///   dead link's questions are never fed to the next one.
    ///
    /// A session still marked link-up is taken down first.
    #[must_use]
    #[allow(clippy::too_many_lines)] // every field named, one decision each
    pub fn into_kept(mut self) -> KeptSession {
        if self.link_up {
            let _ = self.on(Event::LinkDown);
        }
        // Every field named: a field added to `PeerSession` without a decision
        // here does not compile. `_` is dropped (with the reason above).
        let Self {
            peer,
            lane: _,
            // The driver reads the required set again on every link.
            reach: _,
            proofs: _,
            cfg: _,
            link_up: _,
            now,
            peer_holds: _,
            row_took: _,
            cursor,
            high_water,
            unrefreshed,
            unproven: _,
            readv_from,
            readv_started,
            readv_due,
            readv_interval,
            in_pass,
            recent_rows: _,
            late_once: _,
            rewant_checked: _,
            recent_order: _,
            passes_run,
            single_floor,
            single_floor_next,
            single_seen,
            single_slice_ord,
            slice_pos,
            slice_left,
            young_floor,
            floor_next,
            slice_turn,
            wrapped,
            cycle_passes,
            last_cycle_passes,
            drop_rewind,
            drop_rewind_at,
            rewind_due,
            rewind_applied_at,
            feed_more,
            per_class,
            cclass,
            class_more,
            reading: _,
            hw_class,
            feed_inflight: _,
            behind: _,
            ahead: _,
            landed: _,
            accord_open: _,
            accord_rows: _,
            accord_bytes: _,
            accord_rows_buf: _,
            accord_objs: _,
            accord_intakes: _,
            accord_key: _,
            accord_budget: _,
            page: _,
            retry,
            withheld,
            withheld_order: _,
            withheld_seq: _,
            withheld_overflow,
            reask_wanted,
            link_rate,
            reask_active: _,
            reask_last_ms,
            reask_fruitless,
            reask_found,
            rewalk_last_ms,
            rewalk_runs,
            last_row_ms,
            lead: _,
            lead_full_ms: _,
            peer_asked_ms: _,
            asks: _,
            change_gen,
            ask_total: _,
            out_have: _,
            out_ahead: _,
            known_class: _,
            known_order: _,
            checking: _,
            owed_checking: _,
            rechecking: _,
            rechecked: _,
            backlog: _,
            backlog_set: _,
            owed: _,
            wanted: _,
            given_up: _,
            reasked: _,
            batches: _,
            next_batch,
            get_q: _,
            serving: _,
            last_wake: _,
        } = &self;
        // Dropped `Waiting` items: the feed is read again from the first page
        // this session advertised (they all came from it or a later one).
        let (drop_rewind, drop_rewind_at) = if retry.is_empty() {
            (*drop_rewind, *drop_rewind_at)
        } else {
            let from = drop_rewind.map_or(*readv_from, |old| old.min(*readv_from));
            (Some(from), drop_rewind.map_or(*now, |_| *drop_rewind_at))
        };
        KeptSession {
            peer: peer.clone(),
            now: *now,
            cursor: *cursor,
            high_water: *high_water,
            unrefreshed: *unrefreshed,
            readv_from: *readv_from,
            readv_started: *readv_started,
            readv_due: *readv_due,
            readv_interval: *readv_interval,
            in_pass: *in_pass,
            passes_run: *passes_run,
            single_floor: *single_floor,
            single_floor_next: *single_floor_next,
            single_seen: *single_seen,
            single_slice_ord: *single_slice_ord,
            slice_pos: *slice_pos,
            slice_left: *slice_left,
            young_floor: *young_floor,
            floor_next: *floor_next,
            slice_turn: *slice_turn,
            wrapped: *wrapped,
            cycle_passes: *cycle_passes,
            last_cycle_passes: *last_cycle_passes,
            drop_rewind,
            drop_rewind_at,
            rewind_due: *rewind_due,
            rewind_applied_at: *rewind_applied_at,
            feed_more: *feed_more,
            per_class: *per_class,
            cclass: *cclass,
            class_more: *class_more,
            hw_class: *hw_class,
            withheld: withheld
                .iter()
                .map(|(id, w)| (*id, w.row_id, w.class))
                .collect(),
            withheld_overflow: *withheld_overflow,
            reask_wanted: *reask_wanted,
            link_rate: *link_rate,
            reask_last_ms: *reask_last_ms,
            reask_fruitless: *reask_fruitless,
            reask_found: *reask_found,
            rewalk_last_ms: *rewalk_last_ms,
            rewalk_runs: *rewalk_runs,
            last_row_ms: *last_row_ms,
            change_gen: *change_gen,
            next_batch: *next_batch,
        }
    }

    /// A session that carries on from `kept`, link down, every id set empty.
    /// `cfg` is the node's current replication config.
    pub fn resume(kept: KeptSession, cfg: ReplicateConfig) -> Self {
        let KeptSession {
            peer,
            now,
            cursor,
            high_water,
            unrefreshed,
            readv_from,
            readv_started,
            readv_due,
            readv_interval,
            in_pass,
            passes_run,
            single_floor,
            single_floor_next,
            single_seen,
            single_slice_ord,
            slice_pos,
            slice_left,
            young_floor,
            floor_next,
            slice_turn,
            wrapped,
            cycle_passes,
            last_cycle_passes,
            drop_rewind,
            drop_rewind_at,
            rewind_due,
            rewind_applied_at,
            feed_more,
            per_class,
            cclass,
            class_more,
            hw_class,
            withheld,
            withheld_overflow,
            reask_wanted,
            link_rate,
            reask_last_ms,
            reask_fruitless,
            reask_found,
            rewalk_last_ms,
            rewalk_runs,
            last_row_ms,
            change_gen,
            next_batch,
        } = kept;
        // `last_wake` starts empty: the new driver has never been told a due
        // time, so the first one is always sent.
        let mut s = Self::new(peer, cfg);
        s.now = now;
        s.cursor = cursor;
        s.high_water = high_water;
        s.unrefreshed = unrefreshed;
        s.readv_from = readv_from;
        s.readv_started = readv_started;
        s.readv_due = readv_due;
        s.readv_interval = readv_interval;
        s.in_pass = in_pass;
        s.passes_run = passes_run;
        s.single_floor = single_floor;
        s.single_floor_next = single_floor_next;
        s.single_seen = single_seen;
        s.single_slice_ord = single_slice_ord;
        s.slice_pos = slice_pos;
        s.slice_left = slice_left;
        s.young_floor = young_floor;
        s.floor_next = floor_next;
        s.slice_turn = slice_turn;
        s.wrapped = wrapped;
        s.cycle_passes = cycle_passes;
        s.last_cycle_passes = last_cycle_passes;
        s.drop_rewind = drop_rewind;
        s.drop_rewind_at = drop_rewind_at;
        s.rewind_due = rewind_due;
        s.rewind_applied_at = rewind_applied_at;
        s.feed_more = feed_more;
        s.per_class = per_class;
        s.cclass = cclass;
        s.class_more = class_more;
        s.hw_class = hw_class;
        // An audience may have changed while no session listened, so the
        // withheld ids are asked about as soon as the link is up, not at the
        // next change.
        s.reask_wanted = reask_wanted || !withheld.is_empty();
        s.withhold_again(withheld);
        s.withheld_overflow = withheld_overflow;
        s.link_rate = link_rate;
        s.reask_last_ms = reask_last_ms;
        s.reask_fruitless = reask_fruitless;
        s.reask_found = reask_found;
        s.rewalk_last_ms = rewalk_last_ms;
        s.rewalk_runs = rewalk_runs;
        s.last_row_ms = last_row_ms;
        s.change_gen = change_gen;
        s.next_batch = next_batch;
        s
    }

    /// Take over the ids an earlier link's session held as withheld.
    fn withhold_again(&mut self, kept: Box<[(StatementId, RowId, u8)]>) {
        for (id, row_id, class) in kept.into_vec() {
            self.withheld_seq += 1;
            self.withheld_order.insert(self.withheld_seq, id);
            self.withheld.insert(
                id,
                Withheld {
                    row_id,
                    class,
                    seq: self.withheld_seq,
                    state: ReaskState::Idle,
                },
            );
        }
    }

    /// How many ids this session's id sets hold, all together. A session just
    /// resumed holds the withheld ids only.
    #[must_use]
    pub fn id_set_len(&self) -> usize {
        self.recent_rows.len()
            + self.late_once.len()
            + self.rewant_checked.len()
            + self.recent_order.len()
            + self.retry.len()
            + self.withheld.len()
            + self.withheld_order.len()
            + self.asks.len()
            + self.out_have.len()
            + self.known_class.len()
            + self.known_order.len()
            + self.checking.len()
            + self.owed_checking.len()
            + self.rechecking.len()
            + self.rechecked.len()
            + self.backlog.iter().map(VecDeque::len).sum::<usize>()
            + self.backlog_set.len()
            + self.owed.len()
            + self.wanted.len()
            + self.given_up.len()
            + self.reasked.len()
            + self.batches.len()
            + self.get_q.len()
            + self.accord_rows_buf.len()
            + self.accord_objs.len()
            + self.accord_intakes.len()
    }

    /// The buffer capacity this session's growable queues hold (the
    /// `VecDeque`s and `Vec`s keep theirs after a `clear`). Zero on a session
    /// just resumed.
    #[must_use]
    pub fn queue_capacity(&self) -> usize {
        self.late_once.capacity()
            + self.recent_order.capacity()
            + self.out_have.capacity()
            + self.known_order.capacity()
            + self.rechecked.capacity()
            + self.backlog.iter().map(VecDeque::capacity).sum::<usize>()
            + self.accord_rows_buf.capacity()
            + self.accord_objs.capacity()
            + self.accord_intakes.capacity()
    }

    /// The peer this session is with.
    pub fn peer(&self) -> &PeerRef {
        &self.peer
    }

    /// How many statements are wanted and unanswered right now.
    pub fn in_flight(&self) -> usize {
        self.wanted.len()
    }

    /// How many passes the latest full cycle over the old range took, or 0
    /// before one has completed.
    pub fn last_cycle_passes(&self) -> u64 {
        self.last_cycle_passes
    }

    /// How many statements are owed: the store answered `Waiting` and kept
    /// nothing, so they are wanted again later.
    pub fn owed(&self) -> usize {
        self.owed.len()
    }

    /// How many `Waiting` items the advertise retry set holds.
    pub fn waiting(&self) -> usize {
        self.retry.len()
    }

    /// Whether the session can take another frame from the peer. When false,
    /// hold the frame back until a later event frees space.
    pub fn accepting(&self) -> bool {
        self.pending_wants() + MAX_IDS_PER_FRAME <= self.cfg.max_backlog
            && self.serving + MAX_IDS_PER_FRAME <= self.cfg.max_serving.max(MAX_IDS_PER_FRAME)
    }

    fn pending_wants(&self) -> usize {
        self.checking.len()
            + self.owed_checking.len()
            + self.backlog.iter().map(VecDeque::len).sum::<usize>()
            + self.owed.len()
    }

    /// Feed one event; get back what to do.
    pub fn on(&mut self, ev: Event<'_>) -> Vec<Action> {
        let mut a = Vec::new();
        match ev {
            Event::LinkUp { now_ms } => self.link_up(now_ms, &mut a),
            Event::LinkDown => self.link_down(&mut a),
            Event::Tick { now_ms } => self.tick(now_ms, &mut a),
            Event::Frame { frame, now_ms } => {
                self.now = self.now.max(now_ms);
                self.on_frame(frame, &mut a);
            }
            Event::FeedPage { items, more } => self.on_feed_page(&items, more, &mut a),
            Event::AheadPage { from, items, more } => {
                self.on_ahead_page(from, &items, more, &mut a);
            }
            Event::ClassFeedUnavailable => self.on_class_feed_unavailable(&mut a),
            Event::LinkRate { bytes_per_s } => self.link_rate = bytes_per_s.filter(|r| *r > 0),
            Event::MayReceive {
                statement_id,
                row_id,
                answer,
            } => self.on_may_receive(statement_id, row_id, &answer, &mut a),
            Event::Statement {
                statement_id,
                found,
            } => self.on_statement(statement_id, found, &mut a),
            Event::Held { statement_id, has } => self.on_held(statement_id, has, &mut a),
            Event::NotWorthAsking { statement_id } => {
                self.on_not_worth_asking(statement_id, &mut a);
            }
            Event::Applied {
                statement_id,
                outcome,
            } => self.on_applied(statement_id, &outcome, &mut a),
            Event::MayReceiveMany { answers } => self.on_may_receive_many(&answers, &mut a),
            Event::AccordIdOf { token, ids } => self.on_accord_idof(token, ids, &mut a),
            Event::AccordHas { token, has } => self.on_accord_has(token, has, &mut a),
            Event::AppliedObject { object_id, outcome } => {
                self.on_applied_object(object_id, &outcome, &mut a);
            }
            Event::OfferFirst(row) => self.on_offer_first(&row, &mut a),
            Event::WantAgain { ids } => self.on_want_again(&ids, &mut a),
            Event::StoreChanged => self.on_store_changed(&mut a),
            Event::LaneChanged => {
                // What was owed a repeat is owed it still.
                let owed = (self.unrefreshed, self.unproven);
                self.rewind(None, &mut a);
                (self.unrefreshed, self.unproven) = owed;
                self.open_ahead();
            }
            Event::ReachGrew { people, keys } => self.on_reach_grew(&people, &keys, &mut a),
            Event::Advertise { entries, signers } => self.on_advertise(&entries, &signers, &mut a),
            Event::NotRequired { statement_id } => {
                count(&mut a, TOKEN_ROW_NOT_REQUIRED);
                self.on_not_applied(statement_id);
            }
            Event::PutBack { statement_id } => self.on_not_applied(statement_id),
            Event::Offer { entries } => {
                let es: Vec<frame::HaveEntry> = entries
                    .iter()
                    .map(|(id, class)| frame::HaveEntry {
                        id: to_wire(*id),
                        class: *class,
                    })
                    .collect();
                self.on_have(&es, &mut a);
            }
        }
        self.finish(&mut a);
        a
    }

    // ------------------------------------------------------- link events

    fn link_up(&mut self, now_ms: u64, a: &mut Vec<Action>) {
        self.now = self.now.max(now_ms);
        self.link_up = true;
        self.peer_holds = HashSet::new();
        // The accord window is PER LINK, not per session: every new link
        // reopens it with fresh counts (64 statements, 256 KiB). What bounds
        // the number of windows is link admission's rate (`mesh::admit`), and
        // each opening is counted.
        self.accord_open = true;
        count(a, TOKEN_ACCORD_WINDOW_OPENED);
        self.accord_rows = 0;
        self.accord_bytes = 0;
        self.clear_accord_state();
        self.readv_interval = self.cfg.readvertise_ms;
        self.readv_due = self.now.saturating_add(self.readv_interval);
        self.reask_fruitless = 0;
        self.last_row_ms = self.now;
        self.set_more_all();
        // Pages advertised on an earlier link and not yet repeated may have
        // died with it (a `Have` has no acknowledgement). Advertise them again
        // on this link, whether or not `LinkDown` was fed for the old one.
        self.owe_the_next_link(a);
        self.lead_done();
        // A page says when the walk has caught up.
        self.behind = true;
        self.ahead = None;
        self.open_ahead();
        self.feed_inflight = false;
        self.reading = None;
        self.page = None;
        for item in self.retry.values_mut() {
            item.due_ms = self.now;
            item.asking = false;
        }
        self.ask_due_retries(a);
    }

    fn link_down(&mut self, a: &mut Vec<Action>) {
        // What a dead link's window still held is released; a new link opens
        // its own window.
        self.clear_accord_state();
        self.link_up = false;
        self.wanted.clear();
        self.checking.clear();
        self.rechecking.clear();
        self.rechecked.clear();
        for (id, (class, attempts)) in std::mem::take(&mut self.owed_checking) {
            self.owed.insert(
                id,
                Owed {
                    class,
                    due_ms: self.now,
                    attempts,
                    tried_at: self.now,
                },
            );
        }
        self.batches.clear();
        self.get_q.clear();
        self.serving = 0;
        self.asks.clear();
        self.ask_total = 0;
        // A re-ask pass cut short by the link starts again on the next one.
        if self.reask_active {
            self.reask_active = false;
            self.reask_wanted = true;
        }
        for w in self.withheld.values_mut() {
            w.state = ReaskState::Idle;
        }
        self.page = None;
        self.ahead = None;
        self.landed = None;
        self.feed_inflight = false;
        self.out_have.clear();
        self.out_ahead.clear();
        self.reading = None;
        for item in self.retry.values_mut() {
            item.asking = false;
        }
        self.owe_the_next_link(a);
    }

    /// What this link may have lost is advertised again on the next: the pages
    /// sent once, and those whose second copy it did not outlive for long.
    /// Offered again is not arrived: the next link may break as this one did,
    /// so they stay owed until one was up long enough to repeat them.
    fn owe_the_next_link(&mut self, a: &mut Vec<Action>) {
        let owed = [self.unrefreshed, self.unproven]
            .into_iter()
            .flatten()
            .map(|(_, before)| before)
            .min();
        self.unproven = None;
        if let Some(before) = owed {
            self.rewind(before, a);
            self.unproven = None;
            self.unrefreshed = Some((self.now, before));
        }
    }

    fn set_more_all(&mut self) {
        self.feed_more = true;
        self.class_more = [true; 3];
    }

    /// Give this session its lane (or none: it owns every statement).
    pub fn set_lane(&mut self, lane: Option<LanePolicy>) {
        self.lane = lane;
    }

    /// Give this session the identities whose rows placed for everyone the
    /// peer requires (CC 5.2: requested, or required, and appropriate), or
    /// `None` for the whole diff (seat to seat). Set before the link comes
    /// up; later growth is `Event::ReachGrew`. A caller that widens a live
    /// session to the whole diff feeds `Event::LaneChanged` after it, so the
    /// feed is read again from its start.
    pub fn set_reach(&mut self, reach: Option<ReachSet>) {
        self.reach = reach;
        self.proofs = 0;
    }

    /// Whether the rule narrows what this session advertises.
    #[must_use]
    pub fn narrowed(&self) -> bool {
        self.reach.is_some()
    }

    /// Whether this peer requires `item`: always without a rule and without
    /// row facts; otherwise as [`ReachSet::requires`] reads it (only a
    /// key-plane row placed for everyone is narrowed, to the rows naming an
    /// identity in the peer's required set).
    fn reaches(&self, item: &FeedItem) -> bool {
        let (Some(reach), Some(f)) = (&self.reach, &item.facts) else {
            return true;
        };
        reach.requires(f)
    }

    /// Whether `item`, offered before (it is not past `high`), was offered by the peer
    /// itself on this link: then it needs no repeating. What was never offered goes out
    /// all the same: it is how the peer learns that this node holds it.
    fn is_held_there(&self, item: &FeedItem, high: Option<Cursor>) -> bool {
        Some(item.cursor) <= high && self.peer_holds.contains(&short_id(&item.statement_id))
    }

    /// Count the rows of one feed page the peer holds.
    fn count_held_there(held: u64, a: &mut Vec<Action>) {
        if held > 0 {
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_PEER_HOLDS,
                n: held,
            });
        }
    }

    /// Count what the rule did with one feed page: the key-plane rows not
    /// advertised, and the rows of other families advertised though they
    /// name none of the peer's identities.
    fn count_reach(&self, owed: &[&FeedItem], not_required: u64, a: &mut Vec<Action>) {
        if not_required > 0 {
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_NOT_REQUIRED,
                n: not_required,
            });
        }
        let Some(reach) = &self.reach else {
            return;
        };
        let unnamed = owed
            .iter()
            .filter(|i| i.facts.as_ref().is_some_and(|f| reach.unnamed_commons(f)))
            .count() as u64;
        if unnamed > 0 {
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_COMMONS_UNNAMED,
                n: unnamed,
            });
        }
    }

    /// The identities a row with these facts makes required once it is sent:
    /// its signer; and, for a row naming one of the people (a consent, a
    /// contact or a trust row of the peer's person), every party it names.
    fn covers_of(&self, f: &crate::store_port::RowFacts) -> Vec<Arc<str>> {
        let Some(reach) = &self.reach else {
            return Vec::new();
        };
        let mut out = vec![Arc::clone(&f.signer)];
        if reach.by_people(f) {
            for n in &f.names {
                if !out.contains(n) {
                    out.push(Arc::clone(n));
                }
            }
        }
        out.retain(|n| !reach.knows(n));
        out
    }

    /// `name` signed a row this peer is sent: it joins the required set, and
    /// the rows that prove its key are offered.
    fn cover(&mut self, name: &Arc<str>, a: &mut Vec<Action>) {
        let Some(reach) = self.reach.as_mut() else {
            return;
        };
        if name.is_empty() || reach.knows(name) {
            return;
        }
        if self.proofs >= MAX_PROOF_SIGNERS {
            count(a, TOKEN_ADVERTISE_PROOF_FULL);
            return;
        }
        self.proofs += 1;
        reach.keys.insert(Arc::clone(name));
        count(a, TOKEN_ADVERTISE_PROOF_SIGNER);
        a.push(Action::RowsAbout {
            identity: Arc::clone(name),
        });
    }

    fn on_reach_grew(&mut self, people: &[Arc<str>], keys: &[Arc<str>], a: &mut Vec<Action>) {
        let Some(reach) = self.reach.as_mut() else {
            return;
        };
        for n in people {
            if !n.is_empty() && reach.people.insert(Arc::clone(n)) {
                a.push(Action::RowsAbout {
                    identity: Arc::clone(n),
                });
            }
        }
        for n in keys {
            if !n.is_empty() && !reach.people.contains(n) && reach.keys.insert(Arc::clone(n)) {
                a.push(Action::RowsAbout {
                    identity: Arc::clone(n),
                });
            }
        }
    }

    fn on_advertise(
        &mut self,
        entries: &[(StatementId, u8)],
        signers: &[Arc<str>],
        a: &mut Vec<Action>,
    ) {
        if !self.link_up {
            return;
        }
        if !entries.is_empty() {
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_PROOF_IDS,
                n: entries.len() as u64,
            });
            self.out_have
                .extend(entries.iter().map(|(id, c)| (*id, clamp_class(*c))));
        }
        for sig in signers {
            self.cover(sig, a);
        }
    }

    /// A wanted row did not go to the store: free its slot.
    fn on_not_applied(&mut self, id: StatementId) {
        let Some(w) = self.wanted.get_mut(&id) else {
            return;
        };
        if !w.applying.is_empty() {
            w.applying.remove(0);
        }
        if w.applying.is_empty() {
            self.wanted.remove(&id);
        }
    }

    /// Whether this session advertises `item`: with no lane, always; with one,
    /// only the statements whose family belongs to its lane.
    fn owns(&self, item: &FeedItem) -> bool {
        self.lane
            .as_ref()
            .is_none_or(|l| (l.of)(&item.family, item.size) == l.lane)
    }

    /// Move the cursors back to `before` so those pages are advertised again.
    fn rewind(&mut self, before: Option<Cursor>, a: &mut Vec<Action>) {
        if before < self.cursor {
            self.cursor = before;
        }
        for c in &mut self.cclass {
            if before < *c {
                *c = before;
            }
        }
        if let Some((_, ub)) = self.unrefreshed.filter(|(_, ub)| before <= *ub) {
            // The second copy goes out now. It counts once the link has
            // outlived it by a while.
            self.unrefreshed = None;
            let oldest = self.unproven.map_or(ub, |(_, b)| b.min(ub));
            self.unproven = Some((self.now, oldest));
        }
        self.set_more_all();
        self.behind = true;
        // Everything below is asked about again: the walk passes nothing by.
        if let Some(x) = &mut self.ahead {
            x.from = x.at;
        }
        count(a, TOKEN_ADVERTISE_REWIND);
    }

    // ------------------------------------------------ ahead of the walk

    /// Said by the caller just before `Event::LinkUp`, `Event::LaneChanged` or
    /// `Event::StoreChanged`: every row that landed since it last fed one of
    /// them is past `at` in the feed (and, for a new link or lane, so is
    /// whatever else is worth offering first). Only the order rests on it: a
    /// row that is not past it is the walk's.
    pub fn landed_since(&mut self, at: Cursor) {
        self.landed = Some(at);
    }

    /// The page to read ahead of the walk, as `StorePort::since` takes it, or
    /// `None`. The caller answers with `Event::AheadPage`.
    #[must_use]
    pub fn ahead_due(&self) -> Option<(Cursor, usize)> {
        let x = self.ahead.as_ref()?;
        // A store with a feed per class is walked class by class, the lowest to
        // its end first; a page of mixed classes must not go before it.
        if !self.link_up || self.per_class || !x.more || x.page.is_some() {
            return None;
        }
        let room = self.cfg.max_pending_asks.saturating_sub(self.ask_total);
        let limit = self.cfg.feed_page_limit.min(room);
        (limit > 0).then(|| (x.next(), limit))
    }

    /// A new link or lane: start at the rows that landed lately, and never
    /// below the walk.
    fn open_ahead(&mut self) {
        let Some(at) = self.landed.take() else {
            return;
        };
        if self.ahead.as_ref().is_some_and(|x| x.page.is_some()) {
            return;
        }
        self.ahead = Some(Ahead::at(self.cursor.map_or(at, |c| c.max(at))));
    }

    /// The store changed: what landed goes ahead of a walk that is behind. A
    /// walk that has caught up reads it next anyway.
    fn note_landed(&mut self) {
        let Some(at) = self.landed.take() else {
            return;
        };
        if !(self.behind && self.link_up) {
            return;
        }
        match &mut self.ahead {
            None => self.ahead = Some(Ahead::at(at)),
            Some(x) => {
                x.more = true;
                x.landed = Some(x.landed.map_or(at, |l| l.min(at)));
            }
        }
    }

    fn on_ahead_page(&mut self, from: Cursor, items: &[FeedItem], more: bool, a: &mut Vec<Action>) {
        let Some(x) = self.ahead.as_mut().filter(|x| x.page.is_none()) else {
            return;
        };
        if from != x.at {
            // It went on from where new rows landed; what it leaves between
            // is the walk's.
            x.from = from;
            x.at = from;
        }
        x.landed = None;
        x.whole = true;
        x.full = more;
        let Some(last) = items.last().map(|i| i.cursor) else {
            x.more = false;
            x.full = false;
            return;
        };
        let high = self.high_water;
        self.note_fresh(items.iter(), high, a);
        let mut not_required = 0u64;
        let owed: Vec<&FeedItem> = items
            .iter()
            .filter(|i| self.owns(i))
            .filter(|i| {
                let r = self.reaches(i);
                not_required += u64::from(!r);
                r
            })
            .collect();
        self.count_reach(&owed, not_required, a);
        let page = self.page_of(&owed, Some(from), last, more, false);
        if owed.is_empty() {
            self.complete_ahead(&page);
            return;
        }
        if let Some(x) = &mut self.ahead {
            x.page = Some(page);
        }
        let items: Vec<(StatementId, RowId)> =
            owed.iter().map(|i| (i.statement_id, i.row_id)).collect();
        self.ask_many(items, Purpose::Ahead, a);
    }

    /// A page read ahead is fully answered: queue its `Have`s and move this
    /// position. The walk's bookkeeping is the walk's: it repeats these rows
    /// from its own pages.
    fn complete_ahead(&mut self, page: &PageState) {
        let Some(x) = &mut self.ahead else {
            return;
        };
        self.out_ahead.extend(page.yes.iter().copied());
        x.at = page.last;
        x.more = page.more || x.landed.is_some();
        if !x.whole {
            x.from = x.at;
        }
    }

    /// What was offered ahead since the walk last went back, for a walk on its
    /// way up the single feed: past the first, up to the second.
    fn offered_ahead(&self) -> Option<(Cursor, Cursor)> {
        if self.in_pass || self.per_class {
            return None;
        }
        self.ahead
            .as_ref()
            .filter(|x| x.from < x.at)
            .map(|x| (x.from, x.at))
    }

    /// A fresh row of class 0 or 1 (identity, trust, membership, grants,
    /// consent) is what can turn a `No` into a `Yes`: past the highest cursor
    /// a walk has completed (`high`), so a re-read of old pages is not one.
    fn note_fresh<'i>(
        &mut self,
        mut items: impl Iterator<Item = &'i FeedItem>,
        high: Option<Cursor>,
        a: &mut Vec<Action>,
    ) {
        if items.any(|i| clamp_class(i.class) <= 1 && high.is_none_or(|h| i.cursor > h)) {
            self.change_gen = self.change_gen.wrapping_add(1);
            if !self.withheld.is_empty() || self.withheld_overflow {
                self.owe_reask(a);
            }
        }
    }

    /// The state of a page whose `owed` items are about to be asked.
    fn page_of(
        &self,
        owed: &[&FeedItem],
        before: Option<Cursor>,
        last: Cursor,
        more: bool,
        slice: bool,
    ) -> PageState {
        PageState {
            before,
            last,
            unresolved: owed.len(),
            classes: owed
                .iter()
                .map(|i| (i.statement_id, offer_class(i)))
                .collect(),
            signers: if self.reach.is_some() {
                owed.iter()
                    .filter_map(|i| {
                        i.facts
                            .as_ref()
                            .map(|f| (i.statement_id, self.covers_of(f)))
                    })
                    .filter(|(_, c)| !c.is_empty())
                    .collect()
            } else {
                BTreeMap::new()
            },
            yes: Vec::new(),
            more,
            slice,
        }
    }

    /// A pass reads class 0 whole, and for classes 1 and 2 the young range
    /// (rows past last pass's floor) whole plus ONE slice of the old range,
    /// alternating the class that gets the slice. `cursors_now` are the class
    /// cursors as the pass begins: they become the next pass's floors.
    fn plan_slices(&mut self, cursors_now: [Option<Cursor>; 3]) {
        self.cycle_passes = self.cycle_passes.saturating_add(1);
        let floors = self.floor_next;
        self.floor_next = cursors_now;
        self.slice_left = [None; 3];
        #[allow(clippy::needless_range_loop)]
        for c in 1..3usize {
            // Young range: from the previous pass's floor to the end. With no
            // floor yet (the first pass) that is the whole feed.
            self.young_floor[c] = floors[c];
            self.cclass[c] = floors[c];
            if floors[c].is_none() {
                // No old range: nothing to slice, nothing left to cover.
                self.wrapped[c] = true;
            }
        }
        if self.cfg.readvertise_slice == 0 {
            return;
        }
        // The class whose turn it is takes the slice, unless its old range is
        // empty; then the other does.
        let first = usize::from(self.slice_turn.clamp(1, 2));
        let other = 3 - first;
        self.slice_turn = u8::try_from(other).unwrap_or(1);
        let pick = [first, other]
            .into_iter()
            .find(|c| self.young_floor[*c].is_some());
        if let Some(c) = pick {
            self.slice_left[c] = Some(self.cfg.readvertise_slice);
            self.cclass[c] = self.slice_pos[c];
        }
    }

    /// One page of a slice was read: spend its budget, and when the slice is
    /// done (or has reached the end of the old range) jump to the young range.
    fn finish_slice_page(
        &mut self,
        c: usize,
        last: Cursor,
        taken: usize,
        more: bool,
        a: &mut Vec<Action>,
    ) {
        let Some(left) = self.slice_left[c] else {
            return;
        };
        let left = left.saturating_sub(taken);
        let reached = !more || self.young_floor[c].is_none_or(|f| last >= f);
        if reached {
            self.slice_pos[c] = None;
            self.wrapped[c] = true;
        } else if left == 0 {
            self.slice_pos[c] = Some(last);
        }
        if reached || left == 0 {
            self.slice_left[c] = None;
            if !reached {
                self.cclass[c] = self.young_floor[c];
                self.class_more[c] = true;
                self.feed_more = true;
            }
            if reached && self.wrapped[1] && self.wrapped[2] {
                self.wrapped = [false; 3];
                self.last_cycle_passes = self.cycle_passes;
                a.push(Action::CountBy {
                    token: TOKEN_READVERTISE_CYCLE_PASSES,
                    n: self.cycle_passes,
                });
                self.cycle_passes = 0;
            }
        } else {
            self.slice_left[c] = Some(left);
        }
    }

    fn tick(&mut self, now_ms: u64, a: &mut Vec<Action>) {
        self.now = self.now.max(now_ms);
        if !self.link_up {
            return;
        }
        // The class cursors as this tick finds them: a pass that begins now
        // makes them the next pass's young floors.
        let cursors_at_tick = self.cclass;
        if self
            .unproven
            .is_some_and(|(at, _)| self.now.saturating_sub(at) >= REPEAT_PROVEN_MS)
        {
            self.unproven = None;
        }
        let single_at_tick = self.cursor;
        // Items dropped from a full retry set are read again on a slow timer.
        if self.drop_rewind.is_some()
            && self.now.saturating_sub(self.drop_rewind_at) >= self.cfg.readvertise_ms
        {
            self.rewind_due = true;
        }
        // A walk that is not through, with a peer that asks for what it is
        // offered, has nothing to repeat yet: the link is alive, and a pass
        // now would begin the walk again.
        let repeats = !(self.behind && self.peer_asks());
        // A fresh page is repeated once soon (`readvertise_ms` after it went
        // out), whatever the pass interval has grown to: its first copy may
        // have gone into a link that was closed a moment later.
        if repeats && self.page.is_none() && !self.feed_inflight {
            if let Some((at, before)) = self.unrefreshed {
                if self.now.saturating_sub(at) >= self.cfg.readvertise_ms {
                    self.rewind(before, a);
                }
            }
        }
        // Re-advertise every advertised page again and again, at a doubling
        // interval capped at `readvertise_max_ms`, for as long as the session
        // lives. The feed is re-read and `may_receive` asked again each time.
        if repeats
            && self.readv_started
            && self.page.is_none()
            && !self.feed_inflight
            && self.now >= self.readv_due
        {
            let from = self.readv_from;
            self.rewind(from, a);
            self.single_floor = self.single_floor_next;
            self.single_floor_next = single_at_tick;
            self.single_seen = 0;
            if self.per_class {
                self.plan_slices(cursors_at_tick);
            }
            // A fallback to the single feed lasts only until a pass begins:
            // the pass asks for the per-class feed again.
            self.per_class = true;
            self.in_pass = true;
            self.passes_run = self.passes_run.saturating_add(1);
            count(a, TOKEN_READVERTISE_PASS);
            self.readv_interval = self.readv_interval.saturating_mul(2).clamp(
                self.cfg.readvertise_ms,
                self.cfg.readvertise_max_ms.max(self.cfg.readvertise_ms),
            );
            self.readv_due = self.now.saturating_add(self.readv_interval);
        }
        self.release_due_owed(a);
        self.ask_refused_due(a);
        // Wants with no answer.
        // A want is late when the peer has sent no wanted row for the timeout
        // (counted from the want, or from the last wanted row if that is
        // later): a peer that is still delivering a batch is answering, however
        // long the batch takes on a slow path. A want that has waited the
        // longest timeout is late whatever else arrived.
        let now = self.now;
        let timeout = self.want_timeout();
        let longest = self.cfg.want_timeout_max_ms.max(timeout);
        let last_row = self.last_row_ms;
        let late: Vec<StatementId> = self
            .wanted
            .iter()
            .filter(|(_, w)| {
                w.applying.is_empty()
                    && (now.saturating_sub(w.sent_at.max(last_row)) > timeout
                        || now.saturating_sub(w.sent_at) > longest)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut again: Vec<(u8, frame::StatementId)> = Vec::new();
        for id in late {
            let Some(w) = self.wanted.get_mut(&id) else {
                continue;
            };
            if w.once {
                self.wanted.remove(&id);
                self.note_late_once(id, a);
                count(a, TOKEN_REWANT_MISSED);
                continue;
            }
            if w.retried {
                let attempts = w.attempts;
                let class = w.class;
                self.wanted.remove(&id);
                let delay = backoff(
                    self.cfg.min_retry_ms,
                    attempts.saturating_add(1),
                    self.cfg.max_retry_ms,
                );
                self.owe(id, class, attempts, delay, a);
                count(a, TOKEN_WANT_TIMEOUT_OWED);
            } else {
                w.retried = true;
                w.sent_at = now;
                again.push((w.class, to_wire(id)));
                count(a, TOKEN_WANT_TIMEOUT_RETRY);
            }
        }
        self.send_wants(&again, a);
        self.ask_due_retries(a);
    }

    /// How long a want waits for its answer now. Unshaped, the base. On a
    /// shaped link the rows in flight cross at the agreed rate, so the base
    /// grows by their time on the wire, up to `want_timeout_max_ms`.
    fn want_timeout(&self) -> u64 {
        let base = self.cfg.want_timeout_ms;
        let Some(rate) = self.link_rate else {
            return base;
        };
        let rows = u64::try_from(self.wanted.len().max(1)).unwrap_or(u64::MAX);
        let bytes = rows.saturating_mul(self.cfg.want_row_bytes);
        let cross = bytes.saturating_mul(1_000) / u64::from(rate.max(1));
        base.saturating_add(cross)
            .min(self.cfg.want_timeout_max_ms.max(base))
    }

    fn queue_for(&mut self, class: u8) -> &mut VecDeque<(StatementId, u32, u64)> {
        let i = usize::from(clamp_class(class));
        &mut self.backlog[i]
    }

    /// The store took `ms` for a row of this peer's.
    pub fn row_took(&mut self, ms: u64) {
        let ms = ms.saturating_mul(16);
        self.row_took = if self.row_took == 0 {
            ms
        } else {
            (self.row_took.saturating_mul(3).saturating_add(ms)) / 4
        };
    }

    /// How many rows of `class` may be asked for and not judged yet.
    fn rows_ahead(&self, class: u8) -> usize {
        let most = self.bound(self.cfg.max_in_flight, class);
        if class < 2 {
            return most;
        }
        let fit = ROWS_AHEAD_MS * 16 / self.row_took.max(1);
        most.min(usize::try_from(fit).unwrap_or(most).max(ROWS_AHEAD_LEAST))
    }

    /// The bound for a bounded set: class 0 gets its own small reserve.
    fn bound(&self, base: usize, class: u8) -> usize {
        if class == 0 {
            base.saturating_add(self.cfg.class0_reserve)
        } else {
            base
        }
    }

    /// Move owed statements whose time has come back to the backlog.
    fn release_due_owed(&mut self, a: &mut Vec<Action>) {
        let due: Vec<StatementId> = self
            .owed
            .iter()
            .filter(|(_, o)| o.due_ms <= self.now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            if let Some(o) = self.owed.remove(&id) {
                // The store may have kept the statement after all (the new
                // door stores a waiting statement as held). Ask before wanting
                // it again, so the old and the new door both stay correct.
                self.owed_checking.insert(id, (o.class, o.attempts));
                a.push(Action::Has { statement_id: id });
            }
        }
    }

    /// One re-ask pass is owed (coalesced).
    fn owe_reask(&mut self, a: &mut Vec<Action>) {
        if !self.reask_wanted {
            self.reask_wanted = true;
            count(a, TOKEN_ADVERTISE_REASK_TRIGGER);
        }
    }

    fn on_store_changed(&mut self, a: &mut Vec<Action>) {
        // Any wake (a row admitted from any peer, or the host's own write) can
        // change an audience, with or without a new class 0 or 1 feed item (a
        // held statement that concludes shows up as a wake, not as a feed
        // class). With rows withheld, a pass is owed; with none, the change is
        // remembered so a `No` still in flight is asked again.
        self.change_gen = self.change_gen.wrapping_add(1);
        if !self.withheld.is_empty() || self.withheld_overflow {
            self.owe_reask(a);
        }
        self.reask_refused(a);
        // What an owed statement waits for may have just arrived. Try it
        // again, but no sooner than `min_retry_ms` after the last try, so a
        // stream of changes cannot make a busy loop.
        let min = self.cfg.min_retry_ms;
        for o in self.owed.values_mut() {
            o.due_ms = o.due_ms.min(o.tried_at.saturating_add(min));
        }
        self.release_due_owed(a);
        if self.drop_rewind.is_some() {
            let spaced = self
                .rewind_applied_at
                .is_none_or(|t| self.now.saturating_sub(t) >= self.cfg.min_retry_ms);
            self.rewind_due |= spaced;
        }
        self.note_landed();
        self.set_more_all();
        for item in self.retry.values_mut() {
            if !item.asking {
                item.due_ms = self.now;
            }
        }
        self.ask_due_retries(a);
    }

    // --------------------------------------------------------- advertise

    fn ask(&mut self, id: StatementId, row_id: RowId, purpose: Purpose, a: &mut Vec<Action>) {
        self.asks
            .entry(id)
            .or_default()
            .push_back((purpose, self.change_gen));
        self.ask_total += 1;
        a.push(Action::AskMayReceive {
            statement_id: id,
            row_id,
        });
    }

    /// Register `items` as asked for `purpose` and emit ONE action for all.
    fn ask_many(
        &mut self,
        items: Vec<(StatementId, RowId)>,
        purpose: Purpose,
        a: &mut Vec<Action>,
    ) {
        for (id, _) in &items {
            self.asks
                .entry(*id)
                .or_default()
                .push_back((purpose, self.change_gen));
            self.ask_total += 1;
        }
        let again = matches!(purpose, Purpose::Reask);
        a.push(Action::AskMayReceiveMany { items, again });
    }

    fn pop_ask(&mut self, id: StatementId) -> Option<(Purpose, u64)> {
        let q = self.asks.get_mut(&id)?;
        let p = q.pop_front();
        if q.is_empty() {
            self.asks.remove(&id);
        }
        if p.is_some() {
            self.ask_total = self.ask_total.saturating_sub(1);
        }
        p
    }

    /// The store is asked about this one row alone, and it is offered as soon as the
    /// answer is yes. A wait is asked again as any other. The pages come to it as well,
    /// for a link that was not there; a peer that has it by then asks for nothing.
    fn on_offer_first(&mut self, row: &NewRow, a: &mut Vec<Action>) {
        let mine = self
            .lane
            .as_ref()
            .is_none_or(|l| (l.of)(&row.family, row.size) == l.lane);
        let full = self.retry.len() >= self.bound(self.cfg.max_retry_set, 0);
        if !self.link_up || !mine || full || self.retry.contains_key(&row.id) {
            return;
        }
        count(a, TOKEN_ADVERTISE_FIRST);
        self.retry.insert(
            row.id,
            WaitItem {
                row_id: row.row,
                class: 1,
                due_ms: self.now,
                attempts: 0,
                asking: false,
            },
        );
        self.ask_due_retries(a);
    }

    fn ask_due_retries(&mut self, a: &mut Vec<Action>) {
        if !self.link_up {
            return;
        }
        let due: Vec<(StatementId, RowId)> = self
            .retry
            .iter()
            .filter(|(_, w)| !w.asking && w.due_ms <= self.now)
            .map(|(id, w)| (*id, w.row_id))
            .collect();
        for (id, row) in due {
            if self.ask_total >= self.cfg.max_pending_asks {
                break;
            }
            if let Some(w) = self.retry.get_mut(&id) {
                w.asking = true;
            }
            self.ask(id, row, Purpose::Retry, a);
        }
    }

    fn pump_feed(&mut self, a: &mut Vec<Action>) {
        if !(self.link_up && !self.feed_inflight && self.page.is_none()) {
            return;
        }
        // Class 0's feed is read to its end before any page of class 1, and
        // class 1 before class 2; `StoreChanged` sets every class to "more", so
        // a new class 0 row is read before the next class 2 page.
        let (class, cursor) = if self.per_class {
            let Some(c) = (0..3u8).find(|c| self.class_more[usize::from(*c)]) else {
                return;
            };
            (Some(c), self.cclass[usize::from(c)])
        } else {
            if !self.feed_more {
                return;
            }
            (None, self.cursor)
        };
        // The accord's rows never wait.
        if class != Some(0) && self.walk_waits() {
            return;
        }
        let ask_room = self.cfg.max_pending_asks.saturating_sub(self.ask_total);
        let mut limit = self.cfg.feed_page_limit.min(ask_room);
        if let Some(left) = class.and_then(|c| self.slice_left[usize::from(c)]) {
            limit = limit.min(left);
        }
        if limit == 0 {
            return;
        }
        self.feed_inflight = true;
        self.reading = class;
        a.push(Action::ReadFeed {
            class,
            cursor,
            limit,
        });
    }

    fn on_class_feed_unavailable(&mut self, a: &mut Vec<Action>) {
        if !self.feed_inflight {
            return;
        }
        self.feed_inflight = false;
        self.reading = None;
        if self.per_class {
            self.per_class = false;
            count(a, TOKEN_FEED_CLASS_UNAVAILABLE);
            // The single feed starts from the least advanced class cursor, so
            // nothing a class feed had not reached is skipped.
            self.cursor = self.cclass.iter().copied().min().flatten();
            self.feed_more = true;
        }
    }

    fn on_feed_page(&mut self, items: &[FeedItem], more: bool, a: &mut Vec<Action>) {
        if !self.feed_inflight {
            return;
        }
        self.feed_inflight = false;
        let Some(last) = items.last().map(|i| i.cursor) else {
            if let Some(c) = self.reading.take() {
                let ci = usize::from(c);
                self.class_more[ci] = false;
                if self.slice_left[ci].take().is_some() {
                    // The slice found nothing left in the old range: wrap, and
                    // go on to the young range.
                    self.slice_pos[ci] = None;
                    self.wrapped[ci] = true;
                    self.cclass[ci] = self.young_floor[ci];
                    self.class_more[ci] = true;
                }
                self.feed_more = self.class_more.iter().any(|m| *m);
            } else {
                self.feed_more = false;
            }
            self.behind = self.feed_more;
            return;
        };
        let offered = self.offered_ahead();
        let passed_by =
            |i: &FeedItem| offered.is_some_and(|(from, at)| i.cursor > from && i.cursor <= at);
        let high = self
            .reading
            .map_or(self.high_water, |c| self.hw_class[usize::from(c)]);
        self.note_fresh(items.iter().filter(|i| !passed_by(i)), high, a);
        // A pass on the single feed READS the whole feed but ASKS about and
        // SENDS only what a pass owes: class 0, the young range, and one slice
        // of the old range.
        let (mut not_required, mut held) = (0u64, 0u64);
        let owed: Vec<&FeedItem> = if self.in_pass && self.reading.is_none() {
            let mut owed = Vec::new();
            for i in items {
                if !(self.owns(i) && self.single_pass_owes(i)) {
                    continue;
                }
                if self.is_held_there(i, high) {
                    held += 1;
                } else if self.reaches(i) {
                    owed.push(i);
                } else {
                    not_required += 1;
                }
            }
            owed
        } else {
            items
                .iter()
                .filter(|i| !passed_by(i) && self.owns(i))
                .filter(|i| {
                    let h = self.is_held_there(i, high);
                    held += u64::from(h);
                    !h
                })
                .filter(|i| {
                    let r = self.reaches(i);
                    not_required += u64::from(!r);
                    r
                })
                .collect()
        };
        self.count_reach(&owed, not_required, a);
        Self::count_held_there(held, a);
        let before = self
            .reading
            .map_or(self.cursor, |c| self.cclass[usize::from(c)]);
        let slice = self
            .reading
            .is_some_and(|c| self.slice_left[usize::from(c)].is_some());
        // A page that ends among the rows offered ahead goes on after them.
        let last = match offered {
            Some((from, at)) if from <= last && last < at => at,
            _ => last,
        };
        let page = self.page_of(&owed, before, last, more, slice);
        if owed.is_empty() {
            self.complete_page(&page, a);
            return;
        }
        self.page = Some(page);
        let items: Vec<(StatementId, RowId)> =
            owed.iter().map(|i| (i.statement_id, i.row_id)).collect();
        self.ask_many(items, Purpose::Advertise, a);
    }

    /// Whether a single-feed pass owes this item: class 0 always; the young
    /// range (past last pass's floor) always; an old item only while it is
    /// inside this pass's slice. With no floor yet (the first pass) or no
    /// slice configured, everything is owed.
    fn single_pass_owes(&mut self, item: &FeedItem) -> bool {
        let Some(floor) = self.single_floor else {
            return true;
        };
        if self.cfg.readvertise_slice == 0 || clamp_class(item.class) == 0 || item.cursor > floor {
            return true;
        }
        let ord = self.single_seen;
        self.single_seen = self.single_seen.saturating_add(1);
        let start = self.single_slice_ord;
        let end = start.saturating_add(self.cfg.readvertise_slice as u64);
        ord >= start && ord < end
    }

    /// The single-feed pass reached the end: the next slice starts where this
    /// one ended, or at the start of the old range if this one reached its end.
    fn finish_single_pass(&mut self) {
        let end = self
            .single_slice_ord
            .saturating_add(self.cfg.readvertise_slice as u64);
        self.single_slice_ord = if end >= self.single_seen { 0 } else { end };
    }

    fn on_may_receive_many(
        &mut self,
        answers: &[(StatementId, RowId, MayReceive)],
        a: &mut Vec<Action>,
    ) {
        // Each item is handled exactly as a single answer is, in order, so
        // class order and every outcome are unchanged.
        for (id, row_id, answer) in answers {
            self.handle_answer(*id, *row_id, answer, a);
        }
        self.ask_due_retries(a);
    }

    fn on_may_receive(
        &mut self,
        id: StatementId,
        row_id: RowId,
        answer: &MayReceive,
        a: &mut Vec<Action>,
    ) {
        self.handle_answer(id, row_id, answer, a);
        self.ask_due_retries(a);
    }

    fn handle_answer(
        &mut self,
        id: StatementId,
        row_id: RowId,
        answer: &MayReceive,
        a: &mut Vec<Action>,
    ) {
        let Some((purpose, issued)) = self.pop_ask(id) else {
            return;
        };
        match purpose {
            Purpose::Advertise => self.advertise_answer(false, id, row_id, answer, a),
            Purpose::Ahead => self.advertise_answer(true, id, row_id, answer, a),
            Purpose::Retry => self.retry_answer(id, answer, a),
            Purpose::Reask => self.reask_answer(id, row_id, answer, a),
        }
        // A `No` for a question put before the latest change may be stale: the
        // store could have answered before the change took effect. It is asked
        // again, whether or not the withheld set was empty when the change came.
        if matches!(answer, MayReceive::No(_)) && issued < self.change_gen {
            self.owe_reask(a);
        }
    }

    /// The page in progress: the walk's, or the one read ahead of it.
    fn page_in_progress(&mut self, ahead: bool) -> &mut Option<PageState> {
        match &mut self.ahead {
            Some(x) if ahead => &mut x.page,
            _ => &mut self.page,
        }
    }

    fn advertise_answer(
        &mut self,
        ahead: bool,
        id: StatementId,
        row_id: RowId,
        answer: &MayReceive,
        a: &mut Vec<Action>,
    ) {
        if ahead && self.ahead.is_none() {
            return;
        }
        let Some(page) = self.page_in_progress(ahead).as_mut() else {
            return;
        };
        let page_before = page.before;
        let class = page.classes.get(&id).copied().unwrap_or(2);
        match answer {
            MayReceive::Yes => {
                page.yes.push((id, class));
                let covers = page.signers.remove(&id);
                self.forget_withheld(id);
                for n in covers.iter().flatten() {
                    self.cover(n, a);
                }
            }
            MayReceive::No(_) => {
                count(a, TOKEN_ADVERTISE_WITHHELD);
                self.note_withheld(id, row_id, class, a);
            }
            MayReceive::Waiting(_) => {
                count(a, TOKEN_ADVERTISE_WAITING);
                let retry_bound = self.bound(self.cfg.max_retry_set, class);
                if self.retry.len() >= retry_bound && !self.retry.contains_key(&id) {
                    // The retry set is full. Keep advancing; remember only the
                    // earliest place to read the feed again from.
                    let from = self
                        .drop_rewind
                        .map_or(page_before, |old| old.min(page_before));
                    if self.drop_rewind.is_none() {
                        self.drop_rewind_at = self.now;
                    }
                    self.drop_rewind = Some(from);
                    if let Some(x) = self.ahead.as_mut().filter(|_| ahead) {
                        x.whole = false;
                    }
                } else {
                    self.retry.entry(id).or_insert(WaitItem {
                        row_id,
                        class,
                        due_ms: self.now.saturating_add(self.cfg.waiting_retry_ms),
                        attempts: 0,
                        asking: false,
                    });
                }
            }
        }
        let slot = self.page_in_progress(ahead);
        if let Some(page) = slot.as_mut() {
            page.unresolved = page.unresolved.saturating_sub(1);
        }
        let Some(page) = slot.take_if(|p| p.unresolved == 0) else {
            return;
        };
        if ahead {
            self.complete_ahead(&page);
        } else {
            self.complete_page(&page, a);
        }
    }

    /// A page of the feed is fully answered: queue its `Have`s, move the
    /// cursor, and arm the repeat bookkeeping.
    fn complete_page(&mut self, page: &PageState, a: &mut Vec<Action>) {
        let yes_n = page.yes.len() as u64;
        self.out_have.extend(page.yes.iter().copied());
        let read_class = self.reading.take();
        if self.in_pass {
            let n = yes_n;
            if n > 0 {
                let token = if page.slice {
                    TOKEN_READVERTISE_IDS_SLICE
                } else {
                    TOKEN_READVERTISE_IDS_YOUNG
                };
                a.push(Action::CountBy { token, n });
            }
        }
        if let Some(c) = read_class {
            self.cclass[usize::from(c)] = Some(page.last);
            self.class_more[usize::from(c)] = page.more;
            self.feed_more = self.class_more.iter().any(|m| *m);
            if page.slice {
                self.finish_slice_page(usize::from(c), page.last, page.classes.len(), page.more, a);
            }
        } else {
            self.cursor = Some(page.last);
            self.feed_more = page.more;
        }
        self.behind = self.feed_more;
        if !self.readv_started {
            self.readv_started = true;
            self.readv_from = page.before;
            self.readv_interval = self.cfg.readvertise_ms;
            self.readv_due = self.now.saturating_add(self.readv_interval);
        }
        let hw = match read_class {
            Some(c) => &mut self.hw_class[usize::from(c)],
            None => &mut self.high_water,
        };
        if hw.is_none_or(|h| page.last > h) {
            *hw = Some(page.last);
            match &mut self.unrefreshed {
                None => self.unrefreshed = Some((self.now, page.before)),
                Some((_, before)) => {
                    if page.before < *before {
                        *before = page.before;
                    }
                }
            }
        }
    }

    /// Remember an id the store answered `No` for. Bounded: when the set is
    /// full the oldest is dropped and counted, and the set is marked
    /// overflowed so the next re-ask re-walks the feed instead.
    fn note_withheld(&mut self, id: StatementId, row_id: RowId, class: u8, a: &mut Vec<Action>) {
        if let Some(w) = self.withheld.get_mut(&id) {
            w.row_id = row_id;
            return;
        }
        let bound = self.bound(self.cfg.max_withheld.max(1), class);
        while self.withheld.len() >= bound {
            let Some((_, old)) = self.withheld_order.pop_first() else {
                break;
            };
            self.withheld.remove(&old);
            self.withheld_overflow = true;
            count(a, TOKEN_ADVERTISE_WITHHELD_DROPPED);
        }
        self.withheld_seq = self.withheld_seq.wrapping_add(1);
        self.withheld_order.insert(self.withheld_seq, id);
        self.withheld.insert(
            id,
            Withheld {
                row_id,
                class,
                seq: self.withheld_seq,
                state: ReaskState::Idle,
            },
        );
    }

    /// Forget a withheld id (it is no longer a `No`). Returns its class.
    fn forget_withheld(&mut self, id: StatementId) -> Option<u8> {
        let w = self.withheld.remove(&id)?;
        self.withheld_order.remove(&w.seq);
        Some(w.class)
    }

    /// Begin a re-ask pass when one is owed, the link is up, and the interval
    /// since the last pass began has passed. With an overflowed withheld set
    /// the pass is a re-walk of the whole feed from its start (only begun
    /// while no page is in flight); otherwise it asks the withheld ids again.
    fn start_reask(&mut self, a: &mut Vec<Action>) {
        if !self.reask_wanted || self.reask_active || !self.link_up {
            return;
        }
        // After a quiet time the gap starts again from the shortest.
        if self.reask_last_ms.is_some_and(|t| {
            self.now.saturating_sub(t) >= self.cfg.reask_max_interval_ms.saturating_mul(2)
        }) {
            self.reask_fruitless = 0;
        }
        let gap = self.reask_gap();
        if self
            .reask_last_ms
            .is_some_and(|t| self.now.saturating_sub(t) < gap)
        {
            return;
        }
        // An overflowed set is re-walked only when a re-walk is due; until
        // then the ids it still holds are asked again as usual, and the
        // overflow waits for its re-walk (#1182).
        let rewalk = self.withheld_overflow && self.rewalk_due();
        if rewalk && (self.page.is_some() || self.feed_inflight) {
            return;
        }
        self.reask_wanted = false;
        self.reask_last_ms = Some(self.now);
        count(a, TOKEN_ADVERTISE_REASK_PASS);
        if rewalk {
            self.withheld_overflow = false;
            self.rewalk_last_ms = Some(self.now);
            self.rewalk_runs = self.rewalk_runs.saturating_add(1);
            count(a, TOKEN_ADVERTISE_REASK_REWALK);
            let from = self.readv_from;
            self.rewind(from, a);
            // A re-walk reads the whole feed: it counts as a pass that found
            // nothing, so a run of them waits longer each time.
            self.reask_fruitless = self.reask_fruitless.saturating_add(1);
            return;
        }
        for w in self.withheld.values_mut() {
            w.state = ReaskState::Queued;
        }
        // The overflow still owes its re-walk: keep it owed, so it begins
        // when due even if no further change comes.
        if self.withheld_overflow {
            self.reask_wanted = true;
        }
        self.reask_found = false;
        self.reask_active = true;
    }

    /// Whether a re-walk of the whole feed may begin now: `readvertise_ms`
    /// after the last one, doubled for each in a row, up to
    /// `readvertise_max_ms`. After a quiet time of twice the top the gap
    /// starts again from the shortest.
    fn rewalk_due(&mut self) -> bool {
        let Some(last) = self.rewalk_last_ms else {
            return true;
        };
        let min = self.cfg.readvertise_ms.max(1);
        let top = self.cfg.readvertise_max_ms.max(min);
        let since = self.now.saturating_sub(last);
        if since >= top.saturating_mul(2) {
            self.rewalk_runs = 0;
            return true;
        }
        let shift = self.rewalk_runs.saturating_sub(1).min(20);
        since >= min.saturating_mul(1u64 << shift).min(top)
    }

    /// The gap the next re-ask pass waits after the last one began:
    /// `reask_min_interval_ms`, doubled for each fruitless pass after the
    /// second, up to `reask_max_interval_ms`.
    fn reask_gap(&self) -> u64 {
        let min = self.cfg.reask_min_interval_ms;
        let top = self.cfg.reask_max_interval_ms.max(min);
        let shift = self.reask_fruitless.saturating_sub(2).min(20);
        min.saturating_mul(1u64 << shift).min(top)
    }

    /// Ask the queued withheld ids, at most half of `max_pending_asks` at a time, and end
    /// the pass when none is queued or asking.
    fn pump_reask(&mut self, a: &mut Vec<Action>) {
        if !self.reask_active || !self.link_up {
            return;
        }
        // No more than half the questions are ever these: a new row is asked about while
        // they are out. What a group's keys or a membership rest on goes before the rest.
        let asking = |w: &&Withheld| w.state == ReaskState::Asking;
        let out = self.withheld.values().filter(asking).count();
        let room = (self.cfg.max_pending_asks / 2)
            .max(1)
            .saturating_sub(out)
            .min(self.cfg.max_pending_asks.saturating_sub(self.ask_total));
        let queued = |first: bool| {
            self.withheld
                .iter()
                .filter(move |(_, w)| w.state == ReaskState::Queued && (w.class < 2) == first)
        };
        let batch: Vec<(StatementId, RowId)> = queued(true)
            .chain(queued(false))
            .take(room)
            .map(|(id, w)| (*id, w.row_id))
            .collect();
        if !batch.is_empty() {
            for (id, _) in &batch {
                if let Some(w) = self.withheld.get_mut(id) {
                    w.state = ReaskState::Asking;
                }
            }
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_REASK_ASKED,
                n: batch.len() as u64,
            });
            self.ask_many(batch, Purpose::Reask, a);
            return;
        }
        if self.withheld.values().all(|w| w.state == ReaskState::Idle) {
            self.reask_active = false;
            // A pass that found nothing newly allowed makes the next one wait
            // longer (a burst of changes during a catch-up); one that found a
            // `Yes` keeps the shortest gap.
            if self.reask_found {
                self.reask_fruitless = 0;
            } else {
                self.reask_fruitless = self.reask_fruitless.saturating_add(1);
            }
        }
    }

    fn drive_reask(&mut self, a: &mut Vec<Action>) {
        // At most two rounds: a pass that ends at once may be followed by the
        // one that was owed behind it; starting clears the owed flag.
        for _ in 0..2 {
            self.start_reask(a);
            self.pump_reask(a);
            if self.reask_active {
                break;
            }
        }
    }

    fn reask_answer(
        &mut self,
        id: StatementId,
        row_id: RowId,
        answer: &MayReceive,
        a: &mut Vec<Action>,
    ) {
        match answer {
            MayReceive::Yes => {
                // The id may have been dropped from a full set while it was
                // out; the answer is still taken.
                let class = self.forget_withheld(id).unwrap_or(2);
                self.out_have.push((id, class));
                self.reask_found = true;
                count(a, TOKEN_ADVERTISE_REASK_YES);
            }
            MayReceive::No(_) => {
                if let Some(w) = self.withheld.get_mut(&id) {
                    w.state = ReaskState::Idle;
                }
            }
            MayReceive::Waiting(_) => {
                // Not a refusal: it joins the retry set. A full set keeps the
                // feed moving and reads the feed again from its start.
                let Some(class) = self.forget_withheld(id) else {
                    return;
                };
                count(a, TOKEN_ADVERTISE_WAITING);
                let bound = self.bound(self.cfg.max_retry_set, class);
                if self.retry.len() >= bound && !self.retry.contains_key(&id) {
                    if self.drop_rewind.is_none() {
                        self.drop_rewind_at = self.now;
                    }
                    self.drop_rewind = Some(None);
                } else {
                    self.retry.entry(id).or_insert(WaitItem {
                        row_id,
                        class,
                        due_ms: self.now.saturating_add(self.cfg.waiting_retry_ms),
                        attempts: 0,
                        asking: false,
                    });
                }
            }
        }
    }

    fn retry_answer(&mut self, id: StatementId, answer: &MayReceive, a: &mut Vec<Action>) {
        match answer {
            MayReceive::Yes => {
                if let Some(w) = self.retry.remove(&id) {
                    self.out_have.push((id, w.class));
                }
            }
            MayReceive::No(_) => {
                if let Some(w) = self.retry.remove(&id) {
                    self.note_withheld(id, w.row_id, w.class, a);
                }
            }
            MayReceive::Waiting(_) => {
                if let Some(w) = self.retry.get_mut(&id) {
                    w.asking = false;
                    w.attempts = w.attempts.saturating_add(1);
                    w.due_ms = self.now.saturating_add(backoff(
                        self.cfg.waiting_retry_ms,
                        w.attempts,
                        self.cfg.max_retry_ms,
                    ));
                }
            }
        }
    }

    /// Remember what class an advertised statement has, so its row is served
    /// in class order. Bounded; the oldest is forgotten first.
    fn note_class(&mut self, id: StatementId, class: u8) {
        if self.known_class.insert(id, class).is_none() {
            self.known_order.push_back(id);
        }
        while self.known_order.len() > self.cfg.max_known_classes.max(1) {
            if let Some(old) = self.known_order.pop_front() {
                self.known_class.remove(&old);
            }
        }
    }

    fn flush_haves(&mut self, a: &mut Vec<Action>) {
        if !self.link_up {
            self.out_have.clear();
            self.out_ahead.clear();
            return;
        }
        let ahead = std::mem::take(&mut self.out_ahead);
        let n = self.send_haves(ahead, a);
        for token in [TOKEN_ADVERTISE_IDS_AHEAD, TOKEN_ADVERTISE_IDS_LIVE] {
            if n > 0 {
                a.push(Action::CountBy { token, n });
            }
        }
        let walked = std::mem::take(&mut self.out_have);
        let n = self.send_haves(walked, a);
        self.lead = self
            .lead
            .saturating_add(usize::try_from(n).unwrap_or(usize::MAX));
        if n == 0 {
            return;
        }
        // A pass counts its ids young / slice as its pages finish.
        let token = if self.in_pass {
            TOKEN_READVERTISE_IDS
        } else if self.passes_run == 0 {
            TOKEN_ADVERTISE_IDS_FIRST_SYNC
        } else {
            TOKEN_ADVERTISE_IDS_LIVE
        };
        a.push(Action::CountBy { token, n });
    }

    /// Advertise these ids, each once, the lowest class first; how many.
    fn send_haves(&mut self, ids: Vec<(StatementId, u8)>, a: &mut Vec<Action>) -> u64 {
        if ids.is_empty() {
            return 0;
        }
        let mut seen = BTreeSet::new();
        let mut entries: Vec<(StatementId, u8)> =
            ids.into_iter().filter(|(id, _)| seen.insert(*id)).collect();
        // Lowest class first; the order within a class is kept.
        entries.sort_by_key(|(_, class)| *class);
        for (id, class) in &entries {
            self.note_class(*id, *class);
        }
        let zeros = entries.iter().filter(|(_, c)| *c == 0).count() as u64;
        if zeros > 0 {
            a.push(Action::CountBy {
                token: TOKEN_ADVERTISE_IDS_CLASS0,
                n: zeros,
            });
        }
        for class in 0..=frame::MAX_CLASS {
            let group: Vec<frame::HaveEntry> = entries
                .iter()
                .filter(|(_, c)| *c == class)
                .map(|(id, c)| frame::HaveEntry {
                    id: to_wire(*id),
                    class: *c,
                })
                .collect();
            for chunk in group.chunks(self.cfg.max_have_batch) {
                a.push(Action::SendClassed {
                    class,
                    frame: Frame::Have {
                        entries: chunk.to_vec(),
                    },
                });
            }
        }
        entries.len() as u64
    }

    // -------------------------------------------------------------- want

    fn known_want(&self, id: &StatementId) -> bool {
        self.wanted.contains_key(id)
            || self.backlog_set.contains(id)
            || self.rechecking.contains_key(id)
            || self.rechecked.iter().any(|(r, _)| r == id)
            || self.owed.contains_key(id)
            || self.checking.contains_key(id)
            || self.owed_checking.contains_key(id)
            || self.given_up.contains_key(id)
    }

    fn on_have(&mut self, entries: &[frame::HaveEntry], a: &mut Vec<Action>) {
        // The ids are checked class 0 first, so the accord's rows are asked
        // about before the bound can run out.
        let mut order: Vec<&frame::HaveEntry> = entries.iter().collect();
        order.sort_by_key(|e| clamp_class(e.class));
        for e in order {
            let id = from_wire(&e.id);
            if self.peer_holds.len() < PEER_HOLDS_MAX {
                self.peer_holds.insert(short_id(&id));
            }
            let class = clamp_class(e.class);
            if e.class > frame::MAX_CLASS {
                count(a, TOKEN_HAVE_CLASS_UNKNOWN);
            }
            if self.known_want(&id) {
                continue;
            }
            if self.pending_wants() >= self.bound(self.cfg.max_backlog, class) {
                count(a, TOKEN_HAVE_DROPPED);
                continue;
            }
            self.checking.insert(id, class);
            a.push(Action::Has { statement_id: id });
        }
    }

    fn note_late_once(&mut self, id: StatementId, a: &mut Vec<Action>) {
        if self.late_once.len() >= LATE_ONCE_MAX {
            // The oldest is forgotten: its late Row, if it comes, is
            // unsolicited, and the late reader's own bound asks again.
            self.late_once.pop_front();
            count(a, TOKEN_REWANT_LATE_FORGOTTEN);
        }
        self.late_once.push_back(id);
    }

    fn on_want_again(&mut self, ids: &[StatementId], a: &mut Vec<Action>) {
        if !self.link_up {
            for _ in ids {
                count(a, TOKEN_REWANT_DROPPED);
            }
            return;
        }
        let mut sent: Vec<(u8, frame::StatementId)> = Vec::new();
        for id in ids {
            if self.checking.contains_key(id) || self.owed_checking.contains_key(id) {
                // The store is being asked about this id (the peer's `Have`
                // named it). Skipping it here lost the re-want whenever the
                // answer was "held": it goes out when the answer comes.
                if self.rewant_checked.len() < LATE_ONCE_MAX {
                    self.rewant_checked.insert(*id);
                    count(a, TOKEN_REWANT_AFTER_CHECK);
                } else {
                    count(a, TOKEN_REWANT_DROPPED);
                }
                continue;
            }
            if self.known_want(id) {
                // A want for it is out or queued: its answer is the answer.
                continue;
            }
            if self.wanted.len() >= self.bound(self.cfg.max_in_flight, 2) {
                count(a, TOKEN_REWANT_DROPPED);
                continue;
            }
            self.wanted.insert(
                *id,
                WantState {
                    class: 2,
                    sent_at: self.now,
                    attempts: 0,
                    retried: true,
                    applying: Vec::new(),
                    once: true,
                },
            );
            count(a, TOKEN_REWANT_SENT);
            sent.push((2, to_wire(*id)));
        }
        self.send_wants(&sent, a);
    }

    fn on_held(&mut self, id: StatementId, has: bool, a: &mut Vec<Action>) {
        let rewant = self.rewant_checked.remove(&id);
        self.on_held_answer(id, has, a);
        // Not held: the answer above wants it the ordinary way.
        if rewant && has {
            self.on_want_again(&[id], a);
        }
    }

    /// The store does not hold it, and the caller would only drop it: nothing
    /// is asked for. The peer names it again on its next pass.
    fn on_not_worth_asking(&mut self, id: StatementId, a: &mut Vec<Action>) {
        self.checking.remove(&id);
        self.owed_checking.remove(&id);
        if self.rechecking.remove(&id).is_some() {
            self.want_rechecked(a);
        }
        if self.rewant_checked.remove(&id) {
            self.on_want_again(&[id], a);
        }
    }

    /// Want what the store still lacks, once it has answered for all of it: in
    /// one frame per class, not one per row.
    fn want_rechecked(&mut self, a: &mut Vec<Action>) {
        if !self.rechecking.is_empty() || self.rechecked.is_empty() {
            return;
        }
        let mut rows = std::mem::take(&mut self.rechecked);
        rows.sort_by_key(|(_, class)| *class);
        let ids: Vec<(u8, frame::StatementId)> = rows
            .iter()
            .map(|(id, class)| (*class, to_wire(*id)))
            .collect();
        for (id, class) in rows {
            self.want_first(id, class, 0);
        }
        self.send_wants(&ids, a);
    }

    fn want_first(&mut self, id: StatementId, class: u8, attempts: u32) {
        self.wanted.insert(
            id,
            WantState {
                class,
                sent_at: self.now,
                attempts,
                retried: false,
                applying: Vec::new(),
                once: false,
            },
        );
    }

    fn on_held_answer(&mut self, id: StatementId, has: bool, a: &mut Vec<Action>) {
        if let Some(class) = self.rechecking.remove(&id) {
            if has {
                count(a, TOKEN_WANT_NOT_NEEDED);
            } else {
                self.rechecked.push((id, class));
            }
            self.want_rechecked(a);
            return;
        }
        if let Some((class, attempts)) = self.owed_checking.remove(&id) {
            if has {
                count(a, TOKEN_ROW_WAIT_KEPT);
            } else if self.backlog_set.insert(id) {
                let now = self.now;
                self.queue_for(class).push_back((id, attempts, now));
                count(a, TOKEN_WANT_AFTER_WAIT);
            }
            return;
        }
        let Some(class) = self.checking.remove(&id) else {
            return;
        };
        if has {
            return;
        }
        if self.backlog_set.insert(id) {
            let now = self.now;
            self.queue_for(class).push_back((id, 0, now));
        }
    }

    fn fill_slots(&mut self, a: &mut Vec<Action>) {
        if !self.link_up {
            return;
        }
        let mut ids: Vec<(u8, frame::StatementId)> = Vec::new();
        // Only owed wants that are DUE now hold back a first want; ones
        // sleeping on a backoff do not (FirstWantsNotStarved).
        let due_owed = self.owed.values().filter(|o| o.due_ms <= self.now).count();
        for class in 0..=frame::MAX_CLASS {
            let i = usize::from(class);
            let mut held_back = Vec::new();
            while self.wanted.len() + self.rechecking.len() + self.rechecked.len()
                < self.rows_ahead(class)
            {
                let Some((id, attempts, since)) = self.backlog[i].pop_front() else {
                    break;
                };
                // A first want waits while the owed set is full; a re-want
                // never does.
                if attempts == 0 && due_owed >= self.bound(self.cfg.max_owed, class) {
                    held_back.push((id, attempts, since));
                    continue;
                }
                self.backlog_set.remove(&id);
                // One that is wanted again was looked up just now.
                if attempts == 0 && self.now.saturating_sub(since) >= RECHECK_AFTER_MS {
                    self.rechecking.insert(id, class);
                    a.push(Action::Has { statement_id: id });
                    continue;
                }
                self.want_first(id, class, attempts);
                ids.push((class, to_wire(id)));
            }
            for item in held_back.into_iter().rev() {
                self.backlog[i].push_front(item);
            }
        }
        self.send_wants(&ids, a);
    }

    /// Send wants, lowest class first, one frame per class run.
    fn send_wants(&self, ids: &[(u8, frame::StatementId)], a: &mut Vec<Action>) {
        if !ids.is_empty() {
            a.push(Action::CountBy {
                token: TOKEN_WANT_IDS_SENT,
                n: ids.len() as u64,
            });
        }
        for class in 0..=frame::MAX_CLASS {
            let group: Vec<frame::StatementId> = ids
                .iter()
                .filter(|(c, _)| *c == class)
                .map(|(_, id)| *id)
                .collect();
            for chunk in group.chunks(self.cfg.max_have_batch) {
                a.push(Action::SendClassed {
                    class,
                    frame: Frame::Want {
                        ids: chunk.to_vec(),
                    },
                });
            }
        }
    }

    /// Owe a statement: want it again after `delay_ms`, with no cap on the
    /// number of tries. At `max_retries` tries the backoff stops doubling and
    /// `mesh_row_slow` fires once.
    fn owe(
        &mut self,
        id: StatementId,
        class: u8,
        attempts: u32,
        delay_ms: u64,
        a: &mut Vec<Action>,
    ) {
        let attempts = attempts.saturating_add(1);
        if attempts == self.cfg.max_retries {
            count(a, TOKEN_ROW_SLOW);
        }
        if self.owed.len() >= self.bound(self.cfg.max_owed, class) && !self.owed.contains_key(&id) {
            // The owed set is full of sleepers. Nothing is dropped: keep the
            // want in flight and try it again in place at the maximum backoff.
            let wait = self.cfg.max_retry_ms;
            self.wanted.insert(
                id,
                WantState {
                    class,
                    sent_at: self
                        .now
                        .saturating_add(wait)
                        .saturating_sub(self.want_timeout()),
                    attempts,
                    retried: false,
                    applying: Vec::new(),
                    once: false,
                },
            );
            return;
        }
        self.owed.insert(
            id,
            Owed {
                class,
                due_ms: self.now.saturating_add(delay_ms),
                attempts,
                tried_at: self.now,
            },
        );
    }

    fn remember_given_up(&mut self, id: StatementId, class: u8, last: bool) {
        if self.given_up.len() < self.cfg.max_given_up || self.given_up.contains_key(&id) {
            let at_ms = self.now;
            self.given_up.insert(
                id,
                GivenUp {
                    class,
                    last,
                    at_ms,
                    changed: false,
                },
            );
        }
    }

    /// The store changed: what a refusal waited on (a sibling row concluding)
    /// may have just landed. Each refused statement is asked for again once
    /// its gap is over ([`REFUSED_GAP_MS`]).
    fn reask_refused(&mut self, a: &mut Vec<Action>) {
        for g in self.given_up.values_mut() {
            g.changed = true;
        }
        self.ask_refused_due(a);
    }

    /// Ask for the refused statements whose gap is over, where the store
    /// changed since.
    fn ask_refused_due(&mut self, a: &mut Vec<Action>) {
        let due: Vec<(StatementId, u8)> = self
            .given_up
            .iter()
            .filter(|(id, g)| {
                let asks = self.reasked.get(*id).copied().unwrap_or(0);
                !g.last && g.changed && self.now.saturating_sub(g.at_ms) >= refused_gap(asks)
            })
            .map(|(id, g)| (*id, g.class))
            .collect();
        for (id, class) in due {
            if self.reasked.len() >= self.cfg.max_given_up && !self.reasked.contains_key(&id) {
                // No room to count its asks: it stays refused.
                continue;
            }
            self.given_up.remove(&id);
            let asks = self.reasked.entry(id).or_insert(0);
            *asks = asks.saturating_add(1);
            count(a, TOKEN_ROW_REFUSED_REASKED);
            self.owe(id, class, 0, self.cfg.min_retry_ms, a);
        }
    }

    fn on_miss(&mut self, ids: &[frame::StatementId], retry_after_ms: u32, a: &mut Vec<Action>) {
        count(a, TOKEN_MISS_RECEIVED);
        let delay = u64::from(retry_after_ms).clamp(self.cfg.min_retry_ms, self.cfg.max_retry_ms);
        for wire in ids {
            let id = from_wire(wire);
            let Some(w) = self.wanted.get(&id) else {
                continue;
            };
            if !w.applying.is_empty() {
                continue;
            }
            if w.once {
                self.wanted.remove(&id);
                count(a, TOKEN_REWANT_MISSED);
                continue;
            }
            let attempts = w.attempts;
            let class = w.class;
            self.wanted.remove(&id);
            let slow = backoff(
                self.cfg.min_retry_ms,
                attempts.saturating_add(1).min(self.cfg.max_retries.max(1)),
                self.cfg.max_retry_ms,
            );
            self.owe(id, class, attempts, delay.max(slow), a);
            count(a, TOKEN_ROW_RETRY);
        }
    }

    /// Remember that this session took the row for `id`, so a late second copy
    /// is recognised. The memory is bounded; the oldest is forgotten first.
    fn note_recent_row(&mut self, id: StatementId) {
        if self.recent_rows.insert(id) {
            self.recent_order.push_back(id);
        }
        while self.recent_order.len() > MAX_RECENT_ROWS {
            if let Some(old) = self.recent_order.pop_front() {
                self.recent_rows.remove(&old);
            }
        }
    }

    fn on_row(
        &mut self,
        row_id: frame::RowId,
        statement_id: frame::StatementId,
        statement: &Arc<[u8]>,
        a: &mut Vec<Action>,
    ) {
        let id = from_wire(&statement_id);
        // A row whose want timed out twice is OWED: asked for again later. If
        // the answer to an earlier ask arrives now (a slow, shaped link takes
        // longer than the want timer), it is the row we wanted: take it as the
        // answer, never count it as unsolicited.
        if !self.wanted.contains_key(&id) {
            // A re-want timed out on a slow link: its row is still the
            // answer when it comes, taken once, never asked for again.
            if let Some(i) = self.late_once.iter().position(|x| *x == id) {
                self.late_once.remove(i);
                count(a, TOKEN_REWANT_LATE_TAKEN);
                self.wanted.insert(
                    id,
                    WantState {
                        class: 2,
                        sent_at: self.now,
                        attempts: 0,
                        retried: true,
                        applying: Vec::new(),
                        once: true,
                    },
                );
            }
        }
        if !self.wanted.contains_key(&id) {
            // The same holds while the store is being asked whether it kept
            // the owed statement, and while it waits in the backlog to be
            // wanted AGAIN (its attempts are counted): this session asked for
            // it. A row for an id only advertised, never wanted, is not taken.
            let late = if let Some(o) = self.owed.remove(&id) {
                Some((o.class, o.attempts))
            } else if let Some(c) = self.owed_checking.remove(&id) {
                Some(c)
            } else {
                self.take_requeued(id)
            };
            if let Some((class, attempts)) = late {
                count(a, TOKEN_ROW_LATE_ACCEPTED);
                self.wanted.insert(
                    id,
                    WantState {
                        class,
                        sent_at: self.now,
                        attempts,
                        retried: true,
                        applying: Vec::new(),
                        once: false,
                    },
                );
            }
        }
        let Some(w) = self.wanted.get_mut(&id) else {
            // A second copy of a row already taken (two Wants were served: the
            // first row was slow and the want timer sent another) is a
            // duplicate, not unsolicited.
            if self.recent_rows.contains(&id) {
                count(a, TOKEN_ROW_DUPLICATE);
                return;
            }
            self.on_accord_row(row_id, id, statement, a);
            return;
        };
        if !w.applying.is_empty() {
            if w.applying.iter().any(|b| **b == **statement) {
                count(a, TOKEN_ROW_DUPLICATE);
                return;
            }
            count(a, TOKEN_ROW_HEADER_VARIANT);
        }
        w.applying.push(Arc::clone(statement));
        self.last_row_ms = self.now;
        self.note_recent_row(id);
        a.push(Action::CountBy {
            token: TOKEN_ROW_RECEIVED,
            n: 1,
        });
        a.push(Action::CountBy {
            token: TOKEN_ROW_RECEIVED_BYTES,
            n: statement.len() as u64,
        });
        a.push(Action::Apply {
            row_id: row_from_wire(row_id),
            statement_id: id,
            bytes: Arc::clone(statement),
            wanted: true,
        });
    }

    /// Take `id` out of the backlog if it waits there to be wanted again (a
    /// want of it timed out before). An id never wanted stays queued.
    fn take_requeued(&mut self, id: StatementId) -> Option<(u8, u32)> {
        if !self.backlog_set.contains(&id) {
            return None;
        }
        for class in 0..=frame::MAX_CLASS {
            let q = &mut self.backlog[usize::from(class)];
            if let Some(i) = q.iter().position(|(x, n, _)| *x == id && *n > 0) {
                let (_, attempts, _) = q.remove(i)?;
                self.backlog_set.remove(&id);
                return Some((class, attempts));
            }
        }
        None
    }

    /// A `Row` nobody asked for. In the first-frames window it is an accord
    /// row: bounded, checked against the store (is it already held?), and only
    /// then handed to the store's door; otherwise it is dropped.
    fn on_accord_row(
        &mut self,
        row_id: frame::RowId,
        id: StatementId,
        statement: &Arc<[u8]>,
        a: &mut Vec<Action>,
    ) {
        if !self.accord_open {
            count(a, TOKEN_ROW_UNSOLICITED);
            return;
        }
        if self.accord_rows >= super::accord::MAX_ACCORD_STATEMENTS
            || self.accord_bytes.saturating_add(statement.len()) > super::accord::MAX_ACCORD_BYTES
        {
            count(a, TOKEN_ACCORD_ROW_OVER_BOUND);
            return;
        }
        let Some(reserved) = self.reserve_accord_bytes(statement.len()) else {
            count(a, TOKEN_ACCORD_BUDGET_BYTES);
            return;
        };
        self.accord_rows += 1;
        self.accord_bytes += statement.len();
        count(a, TOKEN_ACCORD_ROW_RECEIVED);
        self.start_intake(
            IntakeItem::Row {
                row_id: row_from_wire(row_id),
                id,
                bytes: Arc::clone(statement),
            },
            std::slice::from_ref(statement),
            reserved,
            a,
        );
    }

    /// An accord `Object` frame. In the first-frames window it is bounded,
    /// checked against the store, and handed to `apply_object`; otherwise it is
    /// dropped and counted.
    fn on_accord_object(
        &mut self,
        object_id: frame::ObjectId,
        statements: &[Arc<[u8]>],
        a: &mut Vec<Action>,
    ) {
        if !self.accord_open {
            count(a, TOKEN_ACCORD_OBJECT_OUTSIDE_WINDOW);
            return;
        }
        let bytes: usize = statements.iter().map(|b| b.len()).sum();
        if self.accord_rows.saturating_add(statements.len()) > super::accord::MAX_ACCORD_STATEMENTS
            || self.accord_bytes.saturating_add(bytes) > super::accord::MAX_ACCORD_BYTES
            || self.accord_objs.len()
                + self
                    .accord_intakes
                    .iter()
                    .filter(|i| matches!(i.item, IntakeItem::Object { .. }))
                    .count()
                >= MAX_ACCORD_BUFFERED
        {
            count(a, TOKEN_ACCORD_OBJECT_OVER_BOUND);
            return;
        }
        let Some(reserved) = self.reserve_accord_bytes(bytes) else {
            count(a, TOKEN_ACCORD_BUDGET_BYTES);
            return;
        };
        self.accord_rows += statements.len();
        self.accord_bytes += bytes;
        count(a, TOKEN_ACCORD_OBJECT_RECEIVED);
        self.start_intake(
            IntakeItem::Object {
                id: ObjectId(object_id.0),
                statements: statements.to_vec(),
            },
            statements,
            reserved,
            a,
        );
    }

    /// Reserve `n` bytes from the node-wide accord budget, if this session has
    /// one (an unattributed link). `Some(n)` is what to release later; `None`
    /// means the budget is spent.
    fn reserve_accord_bytes(&mut self, n: usize) -> Option<usize> {
        match &self.accord_budget {
            Some(b) => b.try_reserve_bytes(n).then_some(n),
            None => Some(0),
        }
    }

    fn release_reserved(&mut self, n: usize) {
        if n > 0 {
            if let Some(b) = &self.accord_budget {
                b.release_bytes(n);
            }
        }
    }

    /// Give back everything the window holds: intakes, buffered rows and
    /// objects, and the bytes they reserved.
    fn clear_accord_state(&mut self) {
        let mut freed: usize = self.accord_intakes.iter().map(|i| i.reserved).sum();
        freed += self
            .accord_rows_buf
            .iter()
            .map(|r| r.reserved)
            .sum::<usize>();
        freed += self.accord_objs.iter().map(|o| o.reserved).sum::<usize>();
        self.accord_intakes.clear();
        self.accord_rows_buf.clear();
        self.accord_objs.clear();
        self.release_reserved(freed);
    }

    /// Install (or remove) the node-wide accord budget. A session for an
    /// UNATTRIBUTED link gets the budget the runtime shares across all such
    /// sessions; a session for an attributed link gets `None`.
    pub fn set_accord_budget(&mut self, budget: Option<Arc<AccordBudget>>) {
        self.clear_accord_state();
        self.accord_budget = budget;
    }

    /// Ask the store, for each statement, what its id is. Nothing goes to the
    /// door until the answers say it is not held.
    fn start_intake(
        &mut self,
        item: IntakeItem,
        statements: &[Arc<[u8]>],
        reserved: usize,
        a: &mut Vec<Action>,
    ) {
        let key = self.accord_key;
        self.accord_key = self.accord_key.wrapping_add(1);
        let n = statements.len();
        let total: usize = statements.iter().map(|b| b.len()).sum();
        for (i, b) in statements.iter().enumerate() {
            a.push(Action::AccordIdOf {
                token: (key << 8) | (i as u64 & 0xff),
                bytes: Arc::clone(b),
            });
        }
        self.accord_intakes.push(Intake {
            key,
            item,
            held: vec![None; n],
            pending: n,
            reserved,
            count: n,
            total,
        });
    }

    fn intake_pos(&self, token: u64) -> Option<(usize, usize)> {
        let key = token >> 8;
        let idx = (token & 0xff) as usize;
        let pos = self.accord_intakes.iter().position(|i| i.key == key)?;
        (idx < self.accord_intakes[pos].held.len()).then_some((pos, idx))
    }

    fn on_accord_idof(
        &mut self,
        token: u64,
        ids: Option<(StatementId, RowId)>,
        a: &mut Vec<Action>,
    ) {
        let Some((pos, idx)) = self.intake_pos(token) else {
            count(a, TOKEN_ACCORD_INTAKE_ORPHAN);
            return;
        };
        if self.accord_intakes[pos].held[idx].is_some() {
            return;
        }
        match ids {
            Some((statement_id, _)) => a.push(Action::AccordHas {
                token,
                statement_id,
            }),
            // The store cannot name it: not held as far as it knows; the door
            // will judge it.
            None => self.intake_answered(pos, idx, false, a),
        }
    }

    fn on_accord_has(&mut self, token: u64, has: bool, a: &mut Vec<Action>) {
        let Some((pos, idx)) = self.intake_pos(token) else {
            count(a, TOKEN_ACCORD_INTAKE_ORPHAN);
            return;
        };
        if self.accord_intakes[pos].held[idx].is_some() {
            return;
        }
        self.intake_answered(pos, idx, has, a);
    }

    fn intake_answered(&mut self, pos: usize, idx: usize, held: bool, a: &mut Vec<Action>) {
        let it = &mut self.accord_intakes[pos];
        it.held[idx] = Some(held);
        it.pending = it.pending.saturating_sub(1);
        if it.pending == 0 {
            let it = self.accord_intakes.remove(pos);
            self.finish_intake(it, a);
        }
    }

    /// A statement that never reached the door gives back its place in the
    /// window's counts and its reserved bytes.
    fn refund_intake(&mut self, count_n: usize, total: usize, reserved: usize) {
        self.accord_rows = self.accord_rows.saturating_sub(count_n);
        self.accord_bytes = self.accord_bytes.saturating_sub(total);
        self.release_reserved(reserved);
    }

    /// The held check is done. Held: nothing goes to the door, nothing is
    /// charged, and what waits on it is offered again. Not held: charge the
    /// node-wide budget (an unattributed link), then hand it to the door.
    fn finish_intake(&mut self, it: Intake, a: &mut Vec<Action>) {
        let (count_n, total, reserved) = (it.count, it.total, it.reserved);
        if it.held.iter().all(|h| *h == Some(true)) {
            a.push(Action::CountBy {
                token: TOKEN_ACCORD_ALREADY_HELD,
                n: it.count as u64,
            });
            self.refund_intake(count_n, total, reserved);
            // What is held may be what a waiter cites.
            self.reoffer_accord_waiters(a);
            self.sweep_accord_window(a);
            return;
        }
        if !self.charge_door(it.count, a) {
            self.refund_intake(count_n, total, reserved);
            self.sweep_accord_window(a);
            return;
        }
        match it.item {
            IntakeItem::Row { row_id, id, bytes } => {
                self.accord_rows_buf.push(AccordRow {
                    row_id,
                    id,
                    bytes: Arc::clone(&bytes),
                    inflight: true,
                    reserved: it.reserved,
                });
                a.push(Action::Apply {
                    row_id,
                    statement_id: id,
                    bytes,
                    wanted: false,
                });
            }
            IntakeItem::Object { id, statements } => {
                self.accord_objs.push(AccordObj {
                    id,
                    statements: statements.clone(),
                    inflight: true,
                    reserved: it.reserved,
                });
                a.push(Action::ApplyObject {
                    object_id: id,
                    statements,
                });
            }
        }
    }

    /// Charge `n` door calls to the node-wide accord budget, if this session
    /// has one (an unattributed link). EVERY door call counts, re-offers
    /// included. False means the budget is spent; the refusal is counted.
    fn charge_door(&self, n: usize, a: &mut Vec<Action>) -> bool {
        match &self.accord_budget {
            Some(b) => {
                if b.try_charge_statements(self.now, n) {
                    true
                } else {
                    a.push(Action::CountBy {
                        token: TOKEN_ACCORD_BUDGET_STATEMENTS,
                        n: n as u64,
                    });
                    false
                }
            }
            None => true,
        }
    }

    /// Admitting any accord item (a row or an object) re-offers EVERY waiter,
    /// of both kinds: a row may wait on a row (a binding on the key record that
    /// signs it) as well as on an object. A re-offer the budget refuses leaves
    /// the waiter in the buffer; the sweep drops it, counted, once nothing of
    /// the window is at the store.
    fn reoffer_accord_waiters(&mut self, a: &mut Vec<Action>) {
        let objs: Vec<usize> = self
            .accord_objs
            .iter()
            .enumerate()
            .filter(|(_, o)| !o.inflight)
            .map(|(i, _)| i)
            .collect();
        for i in objs {
            let n = self.accord_objs[i].statements.len();
            if !self.charge_door(n, a) {
                continue;
            }
            let o = &mut self.accord_objs[i];
            o.inflight = true;
            a.push(Action::ApplyObject {
                object_id: o.id,
                statements: o.statements.clone(),
            });
        }
        let rows: Vec<usize> = self
            .accord_rows_buf
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.inflight)
            .map(|(i, _)| i)
            .collect();
        for i in rows {
            if !self.charge_door(1, a) {
                continue;
            }
            let r = &mut self.accord_rows_buf[i];
            r.inflight = true;
            a.push(Action::Apply {
                row_id: r.row_id,
                statement_id: r.id,
                bytes: Arc::clone(&r.bytes),
                wanted: false,
            });
        }
    }

    /// True while any accord row or object is at the store, unanswered.
    fn accord_in_flight(&self) -> bool {
        !self.accord_intakes.is_empty()
            || self.accord_rows_buf.iter().any(|r| r.inflight)
            || self.accord_objs.iter().any(|o| o.inflight)
    }

    /// After the window has closed and nothing of it is at the store any more,
    /// whatever still waits has had its final offer: drop it, counted. Until
    /// then a final waiter stays, because the admission of something still in
    /// flight re-offers it.
    fn sweep_accord_window(&mut self, a: &mut Vec<Action>) {
        if self.accord_open || self.accord_in_flight() {
            return;
        }
        let mut freed = 0usize;
        for o in self.accord_objs.drain(..) {
            freed += o.reserved;
            count(a, TOKEN_ACCORD_OBJECT_DROPPED);
        }
        for r in self.accord_rows_buf.drain(..) {
            freed += r.reserved;
            count(a, TOKEN_ACCORD_ROW_NOT_KEPT);
        }
        self.release_reserved(freed);
    }

    fn on_accord_row_applied(&mut self, pos: usize, outcome: &PutOutcome, a: &mut Vec<Action>) {
        let kept = matches!(
            outcome,
            PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. }
        );
        let retryable = matches!(
            outcome,
            PutOutcome::Waiting { .. }
                | PutOutcome::Refused {
                    retryable: true,
                    ..
                }
        );
        if kept {
            let r = self.accord_rows_buf.remove(pos);
            self.release_reserved(r.reserved);
            count(a, TOKEN_ACCORD_ROW_APPLIED);
            // A row that is in may be what a waiting object OR row cites,
            // final waiters included.
            self.reoffer_accord_waiters(a);
        } else if retryable {
            self.accord_rows_buf[pos].inflight = false;
        } else {
            let r = self.accord_rows_buf.remove(pos);
            self.release_reserved(r.reserved);
            count(a, TOKEN_ACCORD_ROW_NOT_KEPT);
        }
        self.sweep_accord_window(a);
    }

    fn on_applied_object(&mut self, id: ObjectId, outcome: &PutOutcome, a: &mut Vec<Action>) {
        let Some(pos) = self.accord_objs.iter().position(|o| o.id == id) else {
            // An answer for an object this session no longer holds (its link
            // went down and the window was cleared). Counted, so a missing
            // `applied` can be told from a store that never answered.
            count(a, TOKEN_ACCORD_OBJECT_ORPHAN_ANSWER);
            return;
        };
        let kept = matches!(
            outcome,
            PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. }
        );
        let retryable = matches!(
            outcome,
            PutOutcome::Waiting { .. }
                | PutOutcome::Refused {
                    retryable: true,
                    ..
                }
        );
        if kept {
            let o = self.accord_objs.remove(pos);
            self.release_reserved(o.reserved);
            count(a, TOKEN_ACCORD_OBJECT_APPLIED);
            // What waited may have been waiting for this object, of either
            // kind, final waiters included.
            self.reoffer_accord_waiters(a);
        } else if retryable {
            self.accord_objs[pos].inflight = false;
        } else {
            let o = self.accord_objs.remove(pos);
            self.release_reserved(o.reserved);
            count(a, TOKEN_ACCORD_OBJECT_REFUSED);
        }
        self.sweep_accord_window(a);
    }

    /// The first-frames window ends (the peer's first `Have`, `Want` or
    /// `Miss`): everything still waiting is offered one last time. A final
    /// waiter is dropped (counted) only when nothing of the window is still at
    /// the store; until then the admission of whatever is in flight re-offers
    /// it.
    fn close_accord_window(&mut self, a: &mut Vec<Action>) {
        if !self.accord_open {
            return;
        }
        self.accord_open = false;
        self.reoffer_accord_waiters(a);
        // If the budget refused every final offer nothing is at the store: what
        // still waits has had its chance.
        self.sweep_accord_window(a);
    }

    fn on_applied(&mut self, id: StatementId, outcome: &PutOutcome, a: &mut Vec<Action>) {
        if let Some(pos) = self.accord_rows_buf.iter().position(|e| e.id == id) {
            if !self.wanted.contains_key(&id) {
                self.on_accord_row_applied(pos, outcome, a);
                return;
            }
        }
        let Some(w) = self.wanted.get_mut(&id) else {
            return;
        };
        if !w.applying.is_empty() {
            w.applying.remove(0);
        }
        let attempts = w.attempts;
        let class = w.class;
        let once = w.once;
        let done = w.applying.is_empty();
        match outcome {
            PutOutcome::Admitted | PutOutcome::AlreadyHeld => {
                self.reasked.remove(&id);
                count(a, TOKEN_ROW_ADMITTED);
            }
            PutOutcome::Held { .. } => {
                self.reasked.remove(&id);
                count(a, TOKEN_ROW_HELD);
            }
            PutOutcome::Waiting { .. } => {
                count(a, TOKEN_ROW_WAITING);
                if !done {
                    return;
                }
                self.wanted.remove(&id);
                if once {
                    return;
                }
                // Not kept and never a refusal: owed for as long as the
                // session lives, with a backoff and no cap.
                let delay = backoff(
                    self.cfg.min_retry_ms,
                    attempts.saturating_add(1).min(self.cfg.max_retries.max(1)),
                    self.cfg.max_retry_ms,
                );
                self.owe(id, class, attempts, delay, a);
                return;
            }
            PutOutcome::Refused { retryable, name } => {
                if !done {
                    return;
                }
                self.wanted.remove(&id);
                if once && *retryable {
                    return;
                }
                if *retryable {
                    let delay = backoff(
                        self.cfg.min_retry_ms,
                        attempts.saturating_add(1).min(self.cfg.max_retries.max(1)),
                        self.cfg.max_retry_ms,
                    );
                    self.owe(id, class, attempts, delay, a);
                    count(a, TOKEN_ROW_RETRY);
                } else {
                    let last = &*name.0 == crate::store_port::PURGE_TOMBSTONED;
                    self.remember_given_up(id, class, last);
                    count(a, TOKEN_ROW_REFUSED);
                    tracing::debug!(
                        refusal = %&*name.0,
                        "a received row was refused; asked again after a store change"
                    );
                    if last {
                        count(a, TOKEN_ROW_PURGE_TOMBSTONED_FINAL);
                        a.push(Action::NoteFinal { statement_id: id });
                    }
                }
                return;
            }
        }
        if done {
            self.wanted.remove(&id);
        }
    }

    // ------------------------------------------------------------- serve

    /// The peer has dealt with every offer of the walk.
    fn lead_done(&mut self) {
        self.lead = 0;
        self.lead_full_ms = None;
        self.peer_asked_ms = None;
    }

    /// Whether the peer may still ask for what it was offered, or for more of
    /// it: an answer is being made, or it asked or was answered a short while
    /// ago, or it has only just been offered all this.
    fn peer_asks(&self) -> bool {
        let two_rows = self.link_rate.map_or(0, |rate| {
            self.cfg.want_row_bytes.saturating_mul(2_000) / u64::from(rate.max(1))
        });
        let within = |at: Option<u64>, ms: u64| {
            at.is_some_and(|at| self.now.saturating_sub(at) < ms.saturating_add(two_rows))
        };
        self.serving > 0
            || within(self.peer_asked_ms, PEER_ASKS_MS)
            || within(self.lead_full_ms, PEER_FIRST_ASK_MS)
    }

    /// Whether the walk waits for the peer: it is `walk_lead` offers ahead of
    /// what the peer asked for, and the peer may still ask. A peer that does
    /// not has dealt with every offer (what it holds it does not ask for), so
    /// the walk goes on, as far again.
    fn walk_waits(&mut self) -> bool {
        if self.lead < self.cfg.walk_lead {
            self.lead_full_ms = None;
            return false;
        }
        self.lead_full_ms.get_or_insert(self.now);
        if self.peer_asks() {
            return true;
        }
        self.lead_done();
        false
    }

    fn on_want(&mut self, ids: &[frame::StatementId], a: &mut Vec<Action>) {
        self.lead = self.lead.saturating_sub(ids.len());
        self.peer_asked_ms = Some(self.now);
        a.push(Action::CountBy {
            token: TOKEN_WANT_IDS_RECEIVED,
            n: ids.len() as u64,
        });
        let b = self.next_batch;
        self.next_batch = self.next_batch.wrapping_add(1);
        let mut batch = Batch {
            items: BTreeSet::new(),
            remaining: 0,
            misses: Vec::new(),
        };
        // Lowest class first, so the accord's rows are looked up before the
        // serving bound can run out. A class the node never advertised is 2.
        let mut order: Vec<StatementId> = ids.iter().map(from_wire).collect();
        order.sort_by_key(|id| self.known_class.get(id).copied().unwrap_or(2));
        for id in order {
            let class = self.known_class.get(&id).copied().unwrap_or(2);
            if self.serving >= self.bound(self.cfg.max_serving, class) || batch.items.contains(&id)
            {
                count(a, TOKEN_SERVE_OVERFLOW);
                batch.misses.push(id);
                continue;
            }
            self.serving += 1;
            batch.remaining += 1;
            batch.items.insert(id);
            self.get_q.entry(id).or_default().push_back(b);
            a.push(Action::Get { statement_id: id });
        }
        self.batches.insert(b, batch);
        self.settle_batch(b, a);
    }

    fn on_statement(&mut self, id: StatementId, found: Option<Statement>, a: &mut Vec<Action>) {
        let Some(q) = self.get_q.get_mut(&id) else {
            return;
        };
        let b = q.pop_front();
        if q.is_empty() {
            self.get_q.remove(&id);
        }
        let Some(b) = b else {
            return;
        };
        match found {
            None => {
                count(a, TOKEN_SERVE_NOT_FOUND);
                self.serve_miss(b, id, a);
            }
            Some(st) if st.bytes.len() > MAX_STATEMENT_LEN => {
                count(a, TOKEN_SERVE_TOO_LARGE);
                self.serve_miss(b, id, a);
            }
            // `get_for_peer` is the gate: the store hands a peer only what
            // it may read, so there is no second question that could
            // disagree with it (a row-less bundle voice has no row to ask
            // about).
            Some(st) => self.serve_row(b, id, st.row_id, st.bytes, a),
        }
    }

    fn serve_miss(&mut self, b: u64, id: StatementId, a: &mut Vec<Action>) {
        if let Some(batch) = self.batches.get_mut(&b) {
            batch.items.remove(&id);
            batch.misses.push(id);
            batch.remaining = batch.remaining.saturating_sub(1);
            self.serving = self.serving.saturating_sub(1);
        }
        self.settle_batch(b, a);
    }

    fn serve_row(
        &mut self,
        b: u64,
        id: StatementId,
        row_id: RowId,
        bytes: Arc<[u8]>,
        a: &mut Vec<Action>,
    ) {
        if let Some(batch) = self.batches.get_mut(&b) {
            batch.items.remove(&id);
            batch.remaining = batch.remaining.saturating_sub(1);
            self.serving = self.serving.saturating_sub(1);
        }
        self.peer_asked_ms = Some(self.now);
        a.push(Action::CountBy {
            token: TOKEN_ROW_SERVED,
            n: 1,
        });
        a.push(Action::CountBy {
            token: TOKEN_ROW_SERVED_BYTES,
            n: bytes.len() as u64,
        });
        a.push(Action::SendClassed {
            class: self.known_class.get(&id).copied().unwrap_or(2),
            frame: Frame::Row {
                row_id: row_to_wire(row_id),
                statement_id: to_wire(id),
                statement: bytes,
            },
        });
        self.settle_batch(b, a);
    }

    /// Send the `Miss` for a batch whose questions are all answered.
    fn settle_batch(&mut self, b: u64, a: &mut Vec<Action>) {
        let done = self.batches.get(&b).is_some_and(|x| x.remaining == 0);
        if !done {
            return;
        }
        let Some(batch) = self.batches.remove(&b) else {
            return;
        };
        if batch.misses.is_empty() {
            return;
        }
        count(a, TOKEN_SERVE_MISS);
        for chunk in batch.misses.chunks(self.cfg.max_have_batch) {
            a.push(Action::Send(Frame::Miss {
                ids: chunk.iter().copied().map(to_wire).collect(),
                retry_after_ms: self.cfg.serve_miss_retry_ms,
            }));
        }
    }

    // ------------------------------------------------------------ frames

    fn on_frame(&mut self, frame: &Frame, a: &mut Vec<Action>) {
        if !self.link_up {
            return;
        }
        match frame {
            Frame::Have { entries } => {
                self.close_accord_window(a);
                self.on_have(entries, a);
            }
            Frame::Want { ids } => {
                self.close_accord_window(a);
                self.on_want(ids, a);
            }
            Frame::Row {
                row_id,
                statement_id,
                statement,
            } => self.on_row(*row_id, *statement_id, statement, a),
            Frame::Object {
                object_id,
                statements,
            } => self.on_accord_object(*object_id, statements, a),
            Frame::Miss {
                ids,
                retry_after_ms,
            } => {
                self.close_accord_window(a);
                self.on_miss(ids, *retry_after_ms, a);
            }
            Frame::Hello { .. }
            | Frame::Request { .. }
            | Frame::Response { .. }
            | Frame::Sealed { .. }
            | Frame::SealedAck { .. }
            | Frame::SealedRecipients { .. }
            | Frame::Blob(_)
            | Frame::Call { .. } => {
                count(a, TOKEN_FRAME_IGNORED);
            }
        }
    }

    // ------------------------------------------------------------ finish

    fn next_wake(&self) -> Option<u64> {
        if !self.link_up {
            return None;
        }
        let mut t: Option<u64> = None;
        let mut note = |x: u64| t = Some(t.map_or(x, |y| y.min(x)));
        for o in self.owed.values() {
            note(o.due_ms);
        }
        for w in self.retry.values().filter(|w| !w.asking) {
            note(w.due_ms);
        }
        let longest = self.cfg.want_timeout_max_ms.max(self.want_timeout());
        for w in self.wanted.values().filter(|w| w.applying.is_empty()) {
            let idle = w
                .sent_at
                .max(self.last_row_ms)
                .saturating_add(self.want_timeout());
            note(
                idle.min(w.sent_at.saturating_add(longest))
                    .saturating_add(1),
            );
        }
        if self.drop_rewind.is_some() {
            note(self.drop_rewind_at.saturating_add(self.cfg.readvertise_ms));
        }
        if self.readv_started {
            note(self.readv_due);
        }
        if self.reask_wanted && !self.reask_active {
            if let Some(last) = self.reask_last_ms {
                let at = last.saturating_add(self.reask_gap());
                if at > self.now {
                    note(at);
                }
            }
        }
        t
    }

    fn apply_drop_rewind(&mut self, a: &mut Vec<Action>) {
        if !(self.rewind_due && self.link_up && self.page.is_none() && !self.feed_inflight) {
            return;
        }
        self.rewind_due = false;
        if let Some(before) = self.drop_rewind.take() {
            self.rewind_applied_at = Some(self.now);
            self.rewind(before, a);
        }
    }

    fn finish(&mut self, a: &mut Vec<Action>) {
        self.apply_drop_rewind(a);
        self.drive_reask(a);
        self.fill_slots(a);
        self.flush_haves(a);
        self.pump_feed(a);
        if !self.feed_more && self.page.is_none() && !self.feed_inflight {
            if self.in_pass && !self.per_class {
                self.finish_single_pass();
            }
            self.in_pass = false;
        }
        if !self.behind && self.ahead.as_ref().is_some_and(|x| !x.more) {
            self.ahead = None;
        }
        let wake = self.next_wake();
        if wake != self.last_wake {
            self.last_wake = wake;
            if let Some(t) = wake {
                a.push(Action::WakeAt { now_ms: t });
            }
        }
    }
}

fn count(a: &mut Vec<Action>, token: &'static str) {
    a.push(Action::Count { token });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
#[path = "replicate_ahead_tests.rs"]
mod ahead_tests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{Audience, RefusalName, StorePort};
    use futures::executor::block_on;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const A: usize = 0;
    const B: usize = 1;

    fn fast() -> ReplicateConfig {
        ReplicateConfig {
            readvertise_ms: 2_000,
            readvertise_max_ms: 8_000,
            want_timeout_ms: 3_000,
            waiting_retry_ms: 500,
            min_retry_ms: 100,
            max_retry_ms: 1_000,
            ..ReplicateConfig::default()
        }
    }

    struct Node {
        store: Arc<MemStore>,
        s: PeerSession,
    }

    /// Two sessions joined through two in-memory stores, with a wire the test
    /// can reorder and drop from.
    struct Net {
        n: [Node; 2],
        wire: Vec<(usize, Frame)>,
        log: Vec<(usize, Frame)>,
        counts: BTreeMap<(usize, &'static str), usize>,
        now: u64,
        sent: usize,
        drop_at: Option<usize>,
        rng: u64,
        shuffle: bool,
        max_in_flight: [usize; 2],
        max_owed: [usize; 2],
        rules: Vec<DropRule>,
    }

    /// Drop the frames of one kind from `from` that name `id`: let `skip`
    /// through, then lose the next `remaining`.
    struct DropRule {
        from: usize,
        want: bool,
        id: StatementId,
        skip: usize,
        remaining: usize,
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn pseudo(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| xorshift(&mut s).to_be_bytes()[0])
            .collect()
    }

    fn peer_a() -> PeerRef {
        PeerRef::new("urn:a")
    }

    fn peer_b() -> PeerRef {
        PeerRef::new("urn:b")
    }

    impl Net {
        fn with(rule: IdRule, cfg_a: ReplicateConfig, cfg_b: ReplicateConfig) -> Self {
            let sa = Arc::new(MemStore::new(rule));
            let sb = Arc::new(MemStore::new(rule));
            Net {
                // Each session names the OTHER node as its peer.
                n: [
                    Node {
                        store: sa,
                        s: PeerSession::new(peer_b(), cfg_a),
                    },
                    Node {
                        store: sb,
                        s: PeerSession::new(peer_a(), cfg_b),
                    },
                ],
                wire: Vec::new(),
                log: Vec::new(),
                counts: BTreeMap::new(),
                now: 0,
                sent: 0,
                drop_at: None,
                rng: 0x9E37_79B9_7F4A_7C15,
                shuffle: false,
                max_in_flight: [0, 0],
                max_owed: [0, 0],
                rules: Vec::new(),
            }
        }

        fn new() -> Self {
            Self::with(IdRule::Sha256, fast(), fast())
        }

        fn feed(&mut self, who: usize, ev: Event<'_>) {
            let acts = self.n[who].s.on(ev);
            self.max_in_flight[who] = self.max_in_flight[who].max(self.n[who].s.in_flight());
            self.max_owed[who] = self.max_owed[who].max(self.n[who].s.owed());
            for act in acts {
                self.exec(who, act);
            }
        }

        fn exec(&mut self, who: usize, act: Action) {
            let store = Arc::clone(&self.n[who].store);
            let peer = self.n[who].s.peer().clone();
            match act {
                Action::Send(f) | Action::SendClassed { frame: f, .. } => {
                    let idx = self.sent;
                    self.sent += 1;
                    self.log.push((who, f.clone()));
                    let mut lost = self.drop_at == Some(idx);
                    for r in &mut self.rules {
                        let kind = match &f {
                            Frame::Want { .. } => r.want,
                            Frame::Have { .. } => !r.want,
                            _ => continue,
                        };
                        if r.from == who && kind && names(&f, r.id) {
                            if r.skip > 0 {
                                r.skip -= 1;
                            } else if r.remaining > 0 {
                                r.remaining -= 1;
                                lost = true;
                            }
                        }
                    }
                    if !lost {
                        self.wire.push((1 - who, f));
                    }
                }
                Action::ReadFeed {
                    class,
                    cursor,
                    limit,
                } => {
                    if let Some(c) = class {
                        match block_on(store.since_class(c, cursor, limit)) {
                            Ok(p) => self.feed(
                                who,
                                Event::FeedPage {
                                    items: p.items,
                                    more: p.more,
                                },
                            ),
                            Err(_) => self.feed(who, Event::ClassFeedUnavailable),
                        }
                        return;
                    }
                    let p = block_on(store.since(cursor, limit)).unwrap();
                    self.feed(
                        who,
                        Event::FeedPage {
                            items: p.items,
                            more: p.more,
                        },
                    );
                }
                Action::AskMayReceiveMany { items, .. } => {
                    let ids: Vec<StatementId> = items.iter().map(|(i, _)| *i).collect();
                    let got = block_on(store.may_receive_many(&peer, &ids)).unwrap();
                    let answers = items
                        .into_iter()
                        .zip(got)
                        .map(|((i, r), ans)| (i, r, ans))
                        .collect();
                    self.feed(who, Event::MayReceiveMany { answers });
                }
                Action::AskMayReceive {
                    statement_id,
                    row_id,
                } => {
                    let answer = block_on(store.may_receive(&peer, &statement_id)).unwrap();
                    self.feed(
                        who,
                        Event::MayReceive {
                            statement_id,
                            row_id,
                            answer,
                        },
                    );
                }
                Action::Has { statement_id } => {
                    let has = block_on(store.has(&statement_id)).unwrap();
                    self.feed(who, Event::Held { statement_id, has });
                }
                Action::Get { statement_id } => {
                    let found = block_on(store.get_for_peer(&peer, &statement_id)).unwrap();
                    self.feed(
                        who,
                        Event::Statement {
                            statement_id,
                            found,
                        },
                    );
                }
                Action::Apply {
                    row_id,
                    statement_id,
                    bytes,
                    ..
                } => {
                    let outcome = block_on(store.apply(&peer, bytes, row_id)).unwrap();
                    self.feed(
                        who,
                        Event::Applied {
                            statement_id,
                            outcome,
                        },
                    );
                    self.feed(who, Event::StoreChanged);
                }
                Action::AccordIdOf { token, bytes } => {
                    let ids = block_on(store.id_of(&bytes)).unwrap();
                    self.feed(who, Event::AccordIdOf { token, ids });
                }
                Action::AccordHas {
                    token,
                    statement_id,
                } => {
                    let has = block_on(store.has(&statement_id)).unwrap();
                    self.feed(who, Event::AccordHas { token, has });
                }
                Action::ApplyObject {
                    object_id,
                    statements,
                } => {
                    let outcome = block_on(store.apply_object(&peer, &statements)).unwrap();
                    self.feed(who, Event::AppliedObject { object_id, outcome });
                    self.feed(who, Event::StoreChanged);
                }
                Action::CountBy { token, n } => {
                    *self.counts.entry((who, token)).or_default() += usize::try_from(n).unwrap();
                }
                Action::Count { token } => {
                    *self.counts.entry((who, token)).or_default() += 1;
                }
                Action::WakeAt { .. } | Action::NoteFinal { .. } => {}
                Action::RowsAbout { .. } => {
                    self.feed(
                        who,
                        Event::Advertise {
                            entries: Vec::new(),
                            signers: Vec::new(),
                        },
                    );
                }
            }
        }

        fn link_up(&mut self) {
            let now_ms = self.now;
            self.feed(A, Event::LinkUp { now_ms });
            self.feed(B, Event::LinkUp { now_ms });
        }

        fn link_down(&mut self) {
            self.wire.clear();
            self.feed(A, Event::LinkDown);
            self.feed(B, Event::LinkDown);
        }

        fn put(&mut self, who: usize, bytes: &[u8]) -> (StatementId, RowId) {
            let ids = self.n[who].store.ids_for(bytes).unwrap();
            block_on(self.n[who].store.put(Arc::from(bytes), None)).unwrap();
            self.feed(who, Event::StoreChanged);
            ids
        }

        fn deliver(&mut self, idx: usize) {
            let (dest, f) = self.wire.remove(idx);
            let bytes = f.encode().unwrap();
            let decoded = Frame::decode(&bytes).unwrap();
            let now_ms = self.now;
            self.feed(
                dest,
                Event::Frame {
                    frame: &decoded,
                    now_ms,
                },
            );
        }

        fn drain(&mut self) {
            while !self.wire.is_empty() {
                let idx = if self.shuffle {
                    usize::try_from(xorshift(&mut self.rng)).unwrap() % self.wire.len()
                } else {
                    0
                };
                self.deliver(idx);
            }
        }

        /// Deliver everything, then tick, until 15 quiet ticks in a row. A
        /// tick is quiet when nothing but a repeated `Have` was sent: those
        /// never stop, by design.
        fn settle(&mut self) {
            let mut quiet = 0;
            for _ in 0..4_000 {
                let mark = self.log.len();
                self.drain();
                self.now += 1_000;
                let now_ms = self.now;
                self.feed(A, Event::Tick { now_ms });
                self.feed(B, Event::Tick { now_ms });
                self.drain();
                let busy = self.log[mark..]
                    .iter()
                    .any(|(_, f)| !matches!(f, Frame::Have { .. }));
                if busy {
                    quiet = 0;
                } else {
                    quiet += 1;
                    if quiet >= 15 {
                        return;
                    }
                }
            }
            panic!("did not settle");
        }

        /// Deliver and tick a fixed number of rounds (for exchanges that never
        /// go quiet).
        fn run_ticks(&mut self, rounds: usize) {
            for _ in 0..rounds {
                self.drain();
                self.now += 1_000;
                let now_ms = self.now;
                self.feed(A, Event::Tick { now_ms });
                self.feed(B, Event::Tick { now_ms });
            }
            self.drain();
        }

        fn ids(&self, who: usize) -> BTreeSet<StatementId> {
            block_on(self.n[who].store.since(None, 100_000))
                .unwrap()
                .items
                .into_iter()
                .map(|i| i.statement_id)
                .collect()
        }

        fn count(&self, who: usize, token: &'static str) -> usize {
            self.counts.get(&(who, token)).copied().unwrap_or(0)
        }

        fn rows_sent(&self, from: usize, id: StatementId) -> usize {
            self.log
                .iter()
                .filter(|(w, f)| {
                    *w == from
                        && matches!(f, Frame::Row { statement_id, .. } if *statement_id == to_wire(id))
                })
                .count()
        }

        fn wants_naming(&self, from: usize, id: StatementId) -> usize {
            self.log
                .iter()
                .filter(|(w, f)| {
                    *w == from && matches!(f, Frame::Want { ids } if ids.contains(&to_wire(id)))
                })
                .count()
        }
    }

    fn names(f: &Frame, id: StatementId) -> bool {
        let w = to_wire(id);
        match f {
            Frame::Have { entries } => entries.iter().any(|e| e.id == w),
            Frame::Want { ids } | Frame::Miss { ids, .. } => ids.contains(&w),
            Frame::Row { statement_id, .. } => *statement_id == w,
            _ => false,
        }
    }

    /// Catches an exchange that moves rows only one way, or drops some.
    /// Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused (Replication.tla).
    #[test]
    fn two_stores_with_disjoint_rows_converge_to_the_union() {
        let mut net = Net::new();
        for i in 0..5u8 {
            net.put(A, &[b'a', i, 1, 2, 3]);
            net.put(B, &[b'b', i, 4, 5, 6]);
        }
        net.link_up();
        net.settle();
        let (ia, ib) = (net.ids(A), net.ids(B));
        assert_eq!(ia.len(), 10);
        assert_eq!(ia, ib);
    }

    /// Catches an exchange that depends on frame order or on any single frame
    /// arriving: every frame in turn is lost, under random delivery order.
    /// Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused, with the wire reordering and losing (EnvToA, EnvToB,
    /// EnvLose, MaxLoss = 1).
    #[test]
    fn convergence_holds_under_random_order_and_with_any_single_frame_dropped() {
        let run = |seed: u64, drop_at: Option<usize>| {
            let mut net = Net::new();
            net.rng = seed;
            net.shuffle = true;
            net.drop_at = drop_at;
            for i in 0..3u8 {
                net.put(A, &[b'a', i, 9]);
                net.put(B, &[b'b', i, 8]);
            }
            net.link_up();
            net.settle();
            (net.ids(A) == net.ids(B) && net.ids(A).len() == 6, net.sent)
        };
        for seed in 1..=8u64 {
            let (ok, total) = run(seed * 0x1234_5679, None);
            assert!(ok, "seed {seed} without a drop");
            assert!(total >= 6, "too few frames to be a test: {total}");
            for k in 0..total {
                let (ok, _) = run(seed * 0x1234_5679, Some(k));
                assert!(ok, "seed {seed}, dropped frame {k} of {total}");
            }
        }
    }

    /// Catches a row or an id leaking to a peer outside its audience, and an
    /// audience that is checked at advertise time only.
    /// Spec: NoRowSentOutsideItsAudience.
    #[test]
    fn a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss() {
        // Never in the audience: no frame names it.
        let mut net = Net::new();
        let (secret, srow) = net.put(A, b"secret row");
        net.n[A].store.set_audience(
            srow,
            Audience::Keys(BTreeSet::from([PeerRef::new("urn:other")])),
        );
        net.put(A, b"public row");
        net.link_up();
        net.settle();
        assert!(net.log.iter().all(|(_, f)| !names(f, secret)));
        assert_eq!(net.ids(B).len(), 1);
        assert!(net.count(A, TOKEN_ADVERTISE_WITHHELD) >= 1);

        // Narrowed after the Have and before the Want is served. B keeps asking
        // (a Miss is never permanent), so run a fixed number of rounds.
        let mut net = Net::new();
        let (id, row) = net.put(A, b"was public");
        net.link_up();
        // A's Have is on the wire. B answers it with a Want.
        assert!(matches!(net.wire[0].1, Frame::Have { .. }));
        net.deliver(0);
        assert!(matches!(net.wire.last().unwrap().1, Frame::Want { .. }));
        net.n[A].store.set_audience(
            row,
            Audience::Keys(BTreeSet::from([PeerRef::new("urn:other")])),
        );
        net.run_ticks(30);
        assert_eq!(net.rows_sent(A, id), 0);
        assert!(net.ids(B).is_empty());
        assert!(net
            .log
            .iter()
            .any(|(w, f)| *w == A && matches!(f, Frame::Miss { .. })));
    }

    /// Catches a receiver that books a Held row as a refusal, asks for it
    /// again forever, or fails to admit it when its dependency arrives.
    /// Spec: NoRefusalBookedForAWait, EveryWaitingIsRetried (RowCarrier: the
    /// store decides).
    #[test]
    fn a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives() {
        let mut net = Net::new();
        let dep_bytes: &[u8] = b"the dependency";
        let x_bytes: &[u8] = b"needs the dependency";
        let dep_row = net.n[A].store.ids_for(dep_bytes).unwrap().1;
        let x_row = net.n[A].store.ids_for(x_bytes).unwrap().1;
        net.n[B].store.hold_until(x_row, dep_row);
        let (x_id, _) = net.put(A, x_bytes);
        let (d_id, _) = net.put(A, dep_bytes);
        net.link_up();
        net.settle();
        assert!(net.ids(B).contains(&x_id));
        assert!(net.ids(B).contains(&d_id));
        assert_eq!(net.n[B].store.counters().held, 1);
        assert_eq!(net.n[B].store.counters().released, 1);
        assert_eq!(net.count(B, TOKEN_ROW_HELD), 1);
        assert_eq!(net.count(B, TOKEN_ROW_REFUSED), 0);
        assert_eq!(
            net.wants_naming(B, x_id),
            1,
            "a held row is not wanted again"
        );
    }

    /// Catches a Waiting that is treated as No, or that is asked again only
    /// on a slow timer. Spec: EveryWaitingIsRetried, NoRefusalBookedForAWait.
    #[test]
    fn a_waiting_answer_is_retried_on_store_changed_and_the_row_is_then_advertised() {
        let mut net = Net::new();
        let dep = b"dep";
        let x = b"x waits on dep";
        let x_row = net.n[A].store.ids_for(x).unwrap().1;
        let dep_row = net.n[A].store.ids_for(dep).unwrap().1;
        net.n[A].store.hold_until(x_row, dep_row);
        net.link_up();
        let (x_id, _) = net.put(A, x);
        assert_eq!(net.n[A].s.waiting(), 1);
        assert!(net.log.iter().all(|(_, f)| !names(f, x_id)));
        // The dependency arrives; nothing ticks. StoreChanged alone must do it.
        net.put(A, dep);
        assert!(net
            .log
            .iter()
            .any(|(w, f)| *w == A && matches!(f, Frame::Have { .. }) && names(f, x_id)));
        assert_eq!(net.n[A].s.waiting(), 0);
        net.settle();
        assert!(net.ids(B).contains(&x_id));
    }

    /// The most refusals of one statement in `ms`, by its gaps.
    fn most_refusals_in(ms: u64) -> usize {
        let mut at = 0;
        let later = (0..u8::MAX).take_while(|n| {
            at += refused_gap(*n);
            at <= ms
        });
        1 + later.count()
    }

    /// Catches a retryable refusal that is given up on at once, and a refused
    /// row asked for without bound. Spec: a retryable refusal is wanted again
    /// until it lands; a refusal is booked by name and asked for again only
    /// after a store change, in growing gaps (a refusal can depend on arrival
    /// order). The rows admitted here are such changes, so the refused row is
    /// asked for again, never more often than its gaps allow, and is still
    /// not held.
    #[test]
    fn a_retryable_refusal_is_retried_and_succeeds_and_a_final_one_is_not_retried() {
        let mut net = Net::new();
        let target: Arc<[u8]> = Arc::from(&b"flaky row"[..]);
        let calls = Arc::new(AtomicUsize::new(0));
        let (t, c) = (Arc::clone(&target), Arc::clone(&calls));
        net.n[B].store.refuse_when(Arc::new(move |bytes: &[u8]| {
            (bytes == &t[..] && c.fetch_add(1, Ordering::SeqCst) < 2)
                .then(|| (RefusalName::new("busy"), true))
        }));
        let (flaky, _) = net.put(A, &target);
        let (bad, bad_row) = net.put(A, b"bad row");
        net.n[B].store.refuse_row(bad_row, "bad_row", false);
        net.link_up();
        net.settle();
        assert!(net.ids(B).contains(&flaky));
        assert_eq!(net.count(B, TOKEN_ROW_RETRY), 2);
        assert!(!net.ids(B).contains(&bad));
        let asks = net.count(B, TOKEN_ROW_REFUSED);
        assert!(asks > 1, "a change is asked about");
        assert!(asks <= most_refusals_in(net.now), "{asks} in {}", net.now);
        assert_eq!(net.count(B, TOKEN_ROW_REFUSED_REASKED), asks - 1);
        assert_eq!(net.wants_naming(B, bad), asks);
        assert_eq!(net.rows_sent(A, bad), asks);
    }

    /// Catches a session that applies a row it never asked for.
    /// Spec: the receiver hands to the door only what it wanted (BytesUnchanged
    /// concerns what is handed over; nothing unrequested is).
    #[test]
    fn an_unsolicited_row_is_not_applied() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        // After the peer's first Have the first-frames (accord) window is shut.
        let have = Frame::Have { entries: vec![] };
        s.on(Event::Frame {
            frame: &have,
            now_ms: 0,
        });
        let f = Frame::Row {
            row_id: frame::RowId([1; 32]),
            statement_id: frame::StatementId([2; 32]),
            statement: Arc::from(&b"x"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &f,
            now_ms: 1,
        });
        assert!(!acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ROW_UNSOLICITED
        }));
    }

    /// Catches a carrier that picks one of two statements of one row.
    /// Spec: RowCarrier, "the carrier never chooses between them".
    #[test]
    fn two_statements_of_one_row_both_arrive_and_both_are_applied() {
        let mut net = Net::with(IdRule::RowPrefix(4), fast(), fast());
        let (s1, r1) = net.put(A, b"ROW1-signed-by-one");
        let (s2, r2) = net.put(A, b"ROW1-signed-by-two");
        assert_eq!(r1, r2);
        assert_ne!(s1, s2);
        net.link_up();
        net.settle();
        assert_eq!(net.n[B].store.statements(&r1).len(), 2);
        assert_eq!(net.n[B].store.counters().applies, 2);
        assert_eq!(net.n[B].store.counters().extra_statements, 1);
    }

    /// Catches any re-framing, re-encoding or truncation of the row's bytes.
    /// Spec: BytesUnchanged (RowCarrier.tla).
    #[test]
    fn bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row() {
        let mut net = Net::new();
        let body = pseudo(64 * 1024, 0xDEAD_BEEF_1234_5678);
        let (_, row) = net.put(A, &body);
        net.link_up();
        net.settle();
        let got = net.n[B].store.statements(&row);
        assert_eq!(got.len(), 1);
        assert_eq!(&got[0][..], &body[..]);
    }

    /// Catches a session that loses its place on a link break, or that sends
    /// a row the receiver already holds after it reconnects.
    /// Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused across LinkDown/LinkUp; rows are sent once.
    #[test]
    fn a_link_down_mid_exchange_then_up_converges_without_resending_held_rows() {
        let mut net = Net::new();
        let mut first = Vec::new();
        for i in 0..3u8 {
            first.push(net.put(A, &[b'a', i, 7]).0);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.ids(B).len(), 3);
        let mut second = Vec::new();
        for i in 3..6u8 {
            second.push(net.put(A, &[b'a', i, 7]).0);
        }
        // A's Have for the new rows is on the wire; the link breaks first.
        assert!(!net.wire.is_empty());
        net.link_down();
        net.link_up();
        net.settle();
        assert_eq!(net.ids(A), net.ids(B));
        assert_eq!(net.ids(B).len(), 6);
        for id in first.into_iter().chain(second) {
            assert_eq!(net.rows_sent(A, id), 1, "{id}");
        }
    }

    /// Catches an in-flight set that grows past its bound, and a bound that
    /// loses rows instead of holding them back.
    /// Spec: every list is bounded; back-pressure never drops an owed row.
    #[test]
    fn with_in_flight_capped_at_two_and_fifty_rows_all_arrive_and_never_more_than_two_fly() {
        let cap = ReplicateConfig {
            max_in_flight: 2,
            ..fast()
        };
        let mut net = Net::with(IdRule::Sha256, fast(), cap);
        for i in 0..50u8 {
            net.put(A, &[b'r', i, 1]);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.ids(B).len(), 50);
        assert!(net.max_in_flight[B] <= 2, "{}", net.max_in_flight[B]);
        assert!(net.max_in_flight[B] >= 1);
    }

    /// Catches an advertiser that stalls behind permanently Waiting items,
    /// or that loses them when the retry set overflows.
    /// Model property: AdvertisingNeverStalls, EveryWaitingIsRetried.
    #[test]
    fn a_retry_set_full_of_waiting_items_never_stalls_advertising_and_loses_nothing() {
        let cfg = ReplicateConfig {
            max_retry_set: 3,
            feed_page_limit: 8,
            ..fast()
        };
        let mut net = Net::with(IdRule::Sha256, cfg, fast());
        let dep = b"late dependency";
        let dep_row = net.n[A].store.ids_for(dep).unwrap().1;
        for i in 0..13u8 {
            let bytes = [b'w', i, 5];
            let row = net.n[A].store.ids_for(&bytes).unwrap().1;
            net.n[A].store.hold_until(row, dep_row);
            net.put(A, &bytes);
        }
        for i in 0..20u8 {
            net.put(A, &[b'o', i, 6]);
        }
        net.link_up();
        net.run_ticks(30);
        assert_eq!(net.ids(B).len(), 20, "the ordinary rows are advertised");
        assert_eq!(net.n[A].s.waiting(), 3);
        net.put(A, dep);
        net.run_ticks(30);
        assert_eq!(
            net.ids(B).len(),
            34,
            "the waiting rows arrive once they can"
        );
        assert_eq!(net.n[A].s.waiting(), 0);
        assert!(net.count(A, TOKEN_ADVERTISE_REWIND) >= 1);
    }

    /// Catches a want that is dropped on timeout: the want, its retry and the
    /// re-advertised Have are all lost, and the row must still arrive.
    /// Model property: NoAdvertisedRowAbandoned, EveryWaitingIsRetried (a
    /// wanted statement is never forgotten); EveryAdvertisedRowEventuallyArrivesOrIsRefused under loss.
    #[test]
    fn a_row_arrives_after_its_want_its_retry_and_its_re_advertised_have_are_lost() {
        let mut net = Net::new();
        let (id, _) = net.put(A, b"lost three times");
        net.rules.push(DropRule {
            from: B,
            want: true,
            id,
            skip: 0,
            remaining: 2,
        });
        net.rules.push(DropRule {
            from: A,
            want: false,
            id,
            skip: 1,
            remaining: 1,
        });
        net.link_up();
        net.settle();
        assert!(net.ids(B).contains(&id));
        assert_eq!(net.count(B, TOKEN_WANT_TIMEOUT_OWED), 1);
        assert_eq!(net.n[B].s.owed(), 0);
    }

    /// Catches a Miss that is given up on: a server that answers Miss six
    /// times and then serves must still deliver the row.
    /// Model property: NoAdvertisedRowAbandoned (a Miss is "not available
    /// now", never permanent).
    #[test]
    fn a_server_that_misses_six_times_and_then_serves_still_delivers_the_row() {
        let mut s = PeerSession::new(peer_a(), fast());
        let mut now = 0u64;
        s.on(Event::LinkUp { now_ms: now });
        let id = StatementId([5; 32]);
        let wid = frame::StatementId([5; 32]);
        let have = Frame::Have {
            entries: vec![frame::HaveEntry { id: wid, class: 2 }],
        };
        s.on(Event::Frame {
            frame: &have,
            now_ms: now,
        });
        s.on(Event::Held {
            statement_id: id,
            has: false,
        });
        let wants_in = |acts: &[Action]| {
            acts.iter()
                .filter(|a| matches!(a, Action::SendClassed { frame: Frame::Want { ids }, .. } if ids.contains(&wid)))
                .count()
        };
        let mut slow = 0;
        for round in 0..6 {
            let miss = Frame::Miss {
                ids: vec![wid],
                retry_after_ms: 100,
            };
            let acts = s.on(Event::Frame {
                frame: &miss,
                now_ms: now,
            });
            slow += acts
                .iter()
                .filter(|a| {
                    **a == Action::Count {
                        token: TOKEN_ROW_SLOW,
                    }
                })
                .count();
            // Tick forward until it is wanted again.
            let mut wanted_again = false;
            for _ in 0..30 {
                now += 500;
                let mut acts = s.on(Event::Tick { now_ms: now });
                // The retry asks the store first; it does not hold the row.
                if acts
                    .iter()
                    .any(|x| matches!(x, Action::Has { statement_id } if *statement_id == id))
                {
                    acts.extend(s.on(Event::Held {
                        statement_id: id,
                        has: false,
                    }));
                }
                if wants_in(&acts) == 1 {
                    wanted_again = true;
                    break;
                }
            }
            assert!(wanted_again, "not wanted again after miss {round}");
        }
        assert_eq!(slow, 1);
        let row = Frame::Row {
            row_id: frame::RowId([9; 32]),
            statement_id: wid,
            statement: Arc::from(&b"served at last"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: now,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        s.on(Event::Applied {
            statement_id: id,
            outcome: PutOutcome::Admitted,
        });
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.owed(), 0);
    }

    /// Catches a row the peer wanted that is counted unsolicited: on a link
    /// whose delivery is slower than the want timer (a shaped link carries a row
    /// as several cells), the want times out twice and is owed, and then the
    /// answer to the first ask arrives. It is the row asked for: taken once, its
    /// want settled, nothing counted unsolicited, and the owed ask forgotten.
    #[test]
    fn a_row_that_answers_a_want_already_owed_is_taken_and_never_unsolicited() {
        let mut s = PeerSession::new(peer_a(), fast());
        let mut now = 0u64;
        s.on(Event::LinkUp { now_ms: now });
        let id = StatementId([6; 32]);
        let wid = frame::StatementId([6; 32]);
        let have = Frame::Have {
            entries: vec![frame::HaveEntry { id: wid, class: 2 }],
        };
        s.on(Event::Frame {
            frame: &have,
            now_ms: now,
        });
        s.on(Event::Held {
            statement_id: id,
            has: false,
        });
        // The want times out, is retried, times out again and is owed.
        let mut owed = false;
        for _ in 0..8 {
            now += 3_001;
            let mut acts = s.on(Event::Tick { now_ms: now });
            if acts
                .iter()
                .any(|x| matches!(x, Action::Has { statement_id } if *statement_id == id))
            {
                acts.extend(s.on(Event::Held {
                    statement_id: id,
                    has: false,
                }));
            }
            if counted(&acts, TOKEN_WANT_TIMEOUT_OWED) > 0 {
                owed = true;
                break;
            }
        }
        assert!(owed, "the want was owed");
        assert!(s.owed() >= 1);
        // The answer to the first ask arrives now.
        let row = Frame::Row {
            row_id: frame::RowId([9; 32]),
            statement_id: wid,
            statement: Arc::from(&b"answer to an owed want"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 0, "{acts:?}");
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        s.on(Event::Applied {
            statement_id: id,
            outcome: PutOutcome::Admitted,
        });
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.owed(), 0, "the owed ask is forgotten");
        // A late second copy is a duplicate, not unsolicited.
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 0, "{acts:?}");
        assert_eq!(counted(&acts, TOKEN_ROW_DUPLICATE), 1, "{acts:?}");
    }

    /// Catches a slow shaped link read as a lost want: a row takes several
    /// seconds to cross the link, and the base timeout would send the want
    /// again and then owe it. With the link's rate known the want waits for
    /// the row; unshaped, the base stands.
    #[test]
    fn a_want_on_a_slow_shaped_link_waits_for_the_row_to_cross() {
        let mut s = PeerSession::new(peer_a(), fast());
        let mut now = 0u64;
        s.on(Event::LinkUp { now_ms: now });
        // 4096 bytes at 1000 bytes per second is about four seconds on the
        // wire; the base is three.
        s.on(Event::LinkRate {
            bytes_per_s: Some(1_000),
        });
        let id = StatementId([7; 32]);
        let wid = frame::StatementId([7; 32]);
        let have = Frame::Have {
            entries: vec![frame::HaveEntry { id: wid, class: 2 }],
        };
        let mut wants = counted(
            &s.on(Event::Frame {
                frame: &have,
                now_ms: now,
            }),
            TOKEN_WANT_IDS_SENT,
        );
        let acts = s.on(Event::Held {
            statement_id: id,
            has: false,
        });
        wants += counted(&acts, TOKEN_WANT_IDS_SENT);
        assert_eq!(wants, 1, "one want goes out");
        let mut retried = 0;
        for _ in 0..3 {
            now += 1_500;
            let acts = s.on(Event::Tick { now_ms: now });
            retried += counted(&acts, TOKEN_WANT_TIMEOUT_RETRY);
            assert_eq!(counted(&acts, TOKEN_WANT_TIMEOUT_OWED), 0);
        }
        assert_eq!(retried, 0, "no second want while the row is crossing");
        // The row arrives, in pieces that took four and a half seconds.
        let row = Frame::Row {
            row_id: frame::RowId([9; 32]),
            statement_id: wid,
            statement: Arc::from(&b"a row that crossed slowly"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 0, "{acts:?}");
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        // The same wait unshaped is a timeout, as it was.
        let mut u = PeerSession::new(peer_a(), fast());
        u.on(Event::LinkUp { now_ms: 0 });
        u.on(Event::Frame {
            frame: &have,
            now_ms: 0,
        });
        u.on(Event::Held {
            statement_id: id,
            has: false,
        });
        let acts = u.on(Event::Tick { now_ms: 3_001 });
        assert_eq!(counted(&acts, TOKEN_WANT_TIMEOUT_RETRY), 1, "{acts:?}");
    }

    /// The wait on a slow link has a ceiling, and a rate that goes away
    /// returns the base.
    #[test]
    fn the_wait_on_a_slow_link_is_bounded_and_an_unshaped_link_keeps_the_base() {
        let cfg = ReplicateConfig {
            want_timeout_ms: 3_000,
            want_timeout_max_ms: 10_000,
            ..fast()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        s.on(Event::LinkUp { now_ms: 0 });
        assert_eq!(s.want_timeout(), 3_000);
        s.on(Event::LinkRate {
            bytes_per_s: Some(1),
        });
        assert_eq!(s.want_timeout(), 10_000, "the ceiling holds");
        s.on(Event::LinkRate { bytes_per_s: None });
        assert_eq!(s.want_timeout(), 3_000, "unshaped is the base again");
    }

    /// Catches a retryable refusal that is given up on after `max_retries`,
    /// and a non-retryable one that is asked for without bound or that ends
    /// other ids. Spec: a retryable refusal is never given up; a refused id is
    /// asked for again only after store changes, in growing gaps.
    #[test]
    fn only_a_final_refusal_ends_an_id_and_a_retryable_one_never_gives_up() {
        let mut net = Net::new();
        let flaky: Arc<[u8]> = Arc::from(&b"refused eight times"[..]);
        let calls = Arc::new(AtomicUsize::new(0));
        let (t, c) = (Arc::clone(&flaky), Arc::clone(&calls));
        net.n[B].store.refuse_when(Arc::new(move |bytes: &[u8]| {
            (bytes == &t[..] && c.fetch_add(1, Ordering::SeqCst) < 8)
                .then(|| (RefusalName::new("busy"), true))
        }));
        let (flaky_id, _) = net.put(A, &flaky);
        let (bad, bad_row) = net.put(A, b"refused for good");
        net.n[B].store.refuse_row(bad_row, "bad_row", false);
        let (ok, _) = net.put(A, b"an ordinary row");
        net.link_up();
        net.run_ticks(60);
        assert!(
            net.ids(B).contains(&flaky_id),
            "a retryable refusal is retried on"
        );
        assert!(net.ids(B).contains(&ok));
        assert!(!net.ids(B).contains(&bad));
        assert_eq!(net.count(B, TOKEN_ROW_SLOW), 1);
        let asks = net.count(B, TOKEN_ROW_REFUSED);
        assert!(asks <= most_refusals_in(net.now), "{asks} in {}", net.now);
        assert_eq!(
            net.wants_naming(B, bad),
            asks,
            "a refused id is asked again only within its bound"
        );
    }

    /// Catches a Miss that carries a reason, or a withheld id that looks
    /// different from an absent one.
    /// Spec: NoRowSentOutsideItsAudience (a stranger learns nothing).
    #[test]
    fn a_miss_for_an_absent_id_and_for_a_withheld_id_are_the_same_frame() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let ids = vec![frame::StatementId([1; 32]), frame::StatementId([2; 32])];
        let f = Frame::Want { ids: ids.clone() };
        s.on(Event::Frame {
            frame: &f,
            now_ms: 1,
        });
        // First id: not held. Second: held, but the store hands this peer
        // nothing for it (`get_for_peer` is the gate): the same `None`.
        s.on(Event::Statement {
            statement_id: StatementId([1; 32]),
            found: None,
        });
        let acts = s.on(Event::Statement {
            statement_id: StatementId([2; 32]),
            found: None,
        });
        let sent: Vec<&Frame> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Send(f) => Some(f),
                _ => None,
            })
            .collect();
        assert_eq!(
            sent,
            vec![&Frame::Miss {
                ids,
                retry_after_ms: fast().serve_miss_retry_ms
            }]
        );
    }

    /// Catches a receiver that books a not-kept wait as a refusal, gives up
    /// on it, or spins on it. The signer's key record arrives AFTER the row
    /// (feed order reversed at the sender): first `Waiting`, then admitted
    /// once the key record replicates.
    /// Spec: NoRefusalBookedForAWait, EveryWaitingIsRetried (Replication.tla).
    #[test]
    fn a_row_whose_key_record_arrives_after_it_waits_then_is_admitted_with_no_refusal() {
        let mut net = Net::new();
        let key: &[u8] = b"key record of the signer";
        let row: &[u8] = b"row signed by that key";
        let key_row = net.n[A].store.ids_for(key).unwrap().1;
        let row_row = net.n[A].store.ids_for(row).unwrap().1;
        net.n[B]
            .store
            .wait_until(row_row, crate::store_port::WaitKind::MissingRow(key_row));
        // The row is put first, so the feed names it first.
        let (row_id, _) = net.put(A, row);
        let (key_id, _) = net.put(A, key);
        net.link_up();
        net.settle();
        assert!(net.ids(B).contains(&row_id));
        assert!(net.ids(B).contains(&key_id));
        assert!(net.n[B].store.counters().waiting >= 1);
        assert!(net.count(B, TOKEN_ROW_WAITING) >= 1);
        assert_eq!(net.count(B, TOKEN_ROW_REFUSED), 0);
        assert_eq!(net.n[B].store.counters().refused, 0);
        assert_eq!(net.count(B, TOKEN_ROW_SLOW), 0);
        assert!(
            net.wants_naming(B, row_id) <= 4,
            "{}",
            net.wants_naming(B, row_id)
        );
        assert_eq!(net.n[B].s.owed(), 0);
    }

    /// Catches a waiting statement that stops other rows, that is retried in
    /// a busy loop, or that grows a set past its bound.
    /// Spec: EveryWaitingIsRetried, with every list bounded.
    #[test]
    fn a_statement_that_waits_forever_stops_nothing_and_grows_no_set_past_its_bound() {
        let cfg = ReplicateConfig {
            max_owed: 4,
            ..fast()
        };
        let mut net = Net::with(IdRule::Sha256, fast(), cfg);
        let never = net.n[A].store.ids_for(b"never arrives").unwrap().1;
        let stuck: &[u8] = b"stuck row";
        let stuck_row = net.n[A].store.ids_for(stuck).unwrap().1;
        net.n[B]
            .store
            .wait_until(stuck_row, crate::store_port::WaitKind::MissingRow(never));
        let (stuck_id, _) = net.put(A, stuck);
        for i in 0..30u8 {
            net.put(A, &[b'o', i, 4]);
        }
        net.link_up();
        net.run_ticks(40);
        assert_eq!(net.ids(B).len(), 30, "the other rows converge");
        assert!(!net.ids(B).contains(&stuck_id));
        assert_eq!(net.n[B].s.owed(), 1);
        assert!(net.max_owed[B] <= 4, "{}", net.max_owed[B]);
        assert_eq!(net.count(B, TOKEN_ROW_REFUSED), 0);
        // 40 seconds of backoff capped at one second: a handful of tries, not
        // one per change.
        let wants = net.wants_naming(B, stuck_id);
        assert!((2..=60).contains(&wants), "{wants}");
        assert!(net.n[B].store.counters().waiting <= 60);
    }

    /// Catches a re-advertisement that stops after one copy: with the first
    /// THREE `Have`s that name a row lost, the row must still arrive, because
    /// a peer that holds a row never answers a `Have` so a lost one cannot be
    /// told from an unwanted one.
    /// Model property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_row_still_arrives_when_the_first_three_haves_naming_it_are_lost() {
        let mut net = Net::new();
        let (id, _) = net.put(A, b"advertised and lost");
        net.rules.push(DropRule {
            from: A,
            want: false,
            id,
            skip: 0,
            remaining: 3,
        });
        net.link_up();
        net.run_ticks(60);
        assert!(net.ids(B).contains(&id));
        let haves = net
            .log
            .iter()
            .filter(|(w, f)| *w == A && matches!(f, Frame::Have { .. }) && names(f, id))
            .count();
        assert!(haves >= 4, "{haves}");
        // The interval is capped, so a long quiet session sends a bounded
        // number of copies: not zero, not one per tick.
        assert!(haves <= 20, "{haves}");
    }

    /// Catches long-sleeping owed wants that starve first wants for new rows.
    /// More statements wait forever than `max_owed` holds; 20 new rows must
    /// still all be wanted and arrive, and nothing is dropped.
    /// Model property: FirstWantsNotStarved.
    #[test]
    fn statements_that_wait_forever_do_not_starve_first_wants_for_new_rows() {
        let cfg = ReplicateConfig {
            max_owed: 3,
            min_retry_ms: 200_000,
            max_retry_ms: 300_000,
            ..fast()
        };
        let mut net = Net::with(IdRule::Sha256, fast(), cfg);
        let never = net.n[A].store.ids_for(b"never arrives").unwrap().1;
        let mut stuck = Vec::new();
        for i in 0..6u8 {
            let bytes = [b's', i, 9];
            let row = net.n[A].store.ids_for(&bytes).unwrap().1;
            net.n[B]
                .store
                .wait_until(row, crate::store_port::WaitKind::MissingRow(never));
            stuck.push(net.put(A, &bytes).0);
        }
        net.link_up();
        net.run_ticks(15);
        for i in 0..20u8 {
            net.put(A, &[b'n', i, 3]);
        }
        net.run_ticks(40);
        assert_eq!(net.ids(B).len(), 20, "all the new rows arrive");
        assert!(net.max_owed[B] <= 3, "{}", net.max_owed[B]);
        // Every stuck statement is still owed or in flight: none was dropped.
        assert_eq!(net.n[B].s.owed() + net.n[B].s.in_flight(), 6);
        for id in stuck {
            assert!(net.wants_naming(B, id) >= 1);
        }
    }

    fn item(n: u8, class: u8) -> FeedItem {
        FeedItem {
            cursor: Cursor {
                admitted_us: i64::from(n),
                statement_id: [n; 32],
            },
            statement_id: StatementId([n; 32]),
            row_id: RowId([n; 32]),
            class,
            family: Arc::from("scores:test"),
            size: 0,
            facts: None,
        }
    }

    fn classed(acts: &[Action]) -> Vec<(u8, Frame)> {
        acts.iter()
            .filter_map(|a| match a {
                Action::SendClassed { class, frame } => Some((*class, frame.clone())),
                _ => None,
            })
            .collect()
    }

    /// Run a fresh session up to the point where a page of `items` is
    /// advertised (every item answered `Yes`), returning its actions.
    fn advertise(cfg: ReplicateConfig, items: &[FeedItem]) -> (PeerSession, Vec<Action>) {
        let mut s = PeerSession::new(peer_a(), cfg);
        s.on(Event::LinkUp { now_ms: 0 });
        let mut out = s.on(Event::FeedPage {
            items: items.to_vec(),
            more: false,
        });
        let mut all = Vec::new();
        for it in items {
            all.extend(s.on(Event::MayReceive {
                statement_id: it.statement_id,
                row_id: it.row_id,
                answer: MayReceive::Yes,
            }));
        }
        out.extend(all);
        (s, out)
    }

    /// Catches Have batches that go out in feed order, so a class 2 batch
    /// leaves before the accord's rows. Property: RequiredBeforeAnyWalk (the
    /// model owes it).
    #[test]
    fn within_a_page_the_have_batches_go_out_lowest_class_first() {
        let (_, acts) = advertise(
            fast(),
            &[item(1, 2), item(2, 1), item(3, 0), item(4, 2), item(5, 0)],
        );
        let haves: Vec<(u8, usize)> = classed(&acts)
            .into_iter()
            .filter_map(|(c, f)| match f {
                Frame::Have { entries } => {
                    assert!(entries.iter().all(|e| e.class == c));
                    Some((c, entries.len()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(haves, vec![(0, 2), (1, 1), (2, 2)]);
    }

    /// Catches pending wants sent in arrival order, and an unknown class byte
    /// that is neither clamped nor counted. Property: RequiredBeforeAnyWalk.
    #[test]
    fn wants_are_checked_and_sent_lowest_class_first_and_an_unknown_class_is_read_as_2() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let entry = |n: u8, class: u8| frame::HaveEntry {
            id: frame::StatementId([n; 32]),
            class,
        };
        let have = Frame::Have {
            entries: vec![entry(1, 2), entry(2, 0), entry(3, 1), entry(4, 9)],
        };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 0,
        });
        let asked: Vec<u8> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Has { statement_id } => Some(statement_id.0[0]),
                _ => None,
            })
            .collect();
        assert_eq!(asked, vec![2, 3, 1, 4], "class 0, 1, then 2 (in order)");
        assert!(acts.contains(&Action::Count {
            token: TOKEN_HAVE_CLASS_UNKNOWN
        }));
        let mut wants = Vec::new();
        for n in [2u8, 3, 1, 4] {
            wants.extend(classed(&s.on(Event::Held {
                statement_id: StatementId([n; 32]),
                has: false,
            })));
        }
        // The slots fill in class order on the next event.
        wants.extend(classed(&s.on(Event::StoreChanged)));
        let order: Vec<u8> = wants.iter().map(|(c, _)| *c).collect();
        assert_eq!(order, vec![0, 1, 2, 2], "{wants:?}");
        let last = wants.last().map(|(c, _)| *c);
        assert_eq!(last, Some(2), "the unknown class 9 was read as class 2");
    }

    /// A device that takes half a second to judge a row comes back to a room with many
    /// messages, and somebody calls. Catches a call whose Commit and Welcome stand behind
    /// two minutes of messages that were asked for before them: they are offered in a class
    /// of their own, and few messages are asked for ahead of time.
    #[test]
    fn what_lets_a_device_into_a_call_does_not_stand_behind_the_messages() {
        let row = |n: u8, family: &str| FeedItem {
            family: Arc::from(family),
            ..item(n, 2)
        };
        let (_, acts) = advertise(fast(), &[row(1, "chat:."), row(2, "mls:welcome")]);
        let offered: Vec<(u8, u8)> = classed(&acts)
            .into_iter()
            .filter_map(|(_, f)| match f {
                Frame::Have { entries } => Some(entries.into_iter().map(|e| (e.id.0[0], e.class))),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(offered, vec![(2, 1), (1, 2)]);

        // How many of 200 messages are asked for at once, and whether what comes after
        // them is asked for all the same.
        let asked = |took: Option<u64>| {
            let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
            s.on(Event::LinkUp { now_ms: 0 });
            if let Some(ms) = took {
                s.row_took(ms);
            }
            let mut offer = |ids: std::ops::Range<u8>, class: u8| {
                let id = |n: u8| frame::StatementId([n; 32]);
                let entries = ids.clone().map(|n| frame::HaveEntry { id: id(n), class });
                let have = Frame::Have {
                    entries: entries.collect(),
                };
                let (frame, now_ms) = (&have, 0);
                let mut acts = s.on(Event::Frame { frame, now_ms });
                for n in ids {
                    acts.extend(s.on(Event::Held {
                        statement_id: StatementId([n; 32]),
                        has: false,
                    }));
                }
                acts.extend(s.on(Event::StoreChanged));
                let wants = classed(&acts).into_iter().map(|(_, f)| match f {
                    Frame::Want { ids } => ids.len(),
                    _ => 0,
                });
                wants.sum::<usize>()
            };
            (offer(1..201, 2), offer(201..203, 1))
        };
        assert_eq!(asked(None), (200, 2), "nothing known yet");
        assert_eq!(asked(Some(2)), (200, 2), "a quick device");
        assert_eq!(asked(Some(50)), (20, 2));
        assert_eq!(asked(Some(500)), (2, 2));
        assert_eq!(asked(Some(20_000)), (2, 2), "never none");
    }

    /// A catch-up: A holds `rows`, B takes `held` of them as its own already,
    /// and `per_step` rows cross the link in 100 ms, everything else at once.
    /// The times at which B's store grew, up to `until`, and the most offers
    /// B had waiting.
    fn catch_up(rows: u16, held: u16, per_step: usize, until: u64) -> (Net, Vec<u64>, usize) {
        let cfg = || ReplicateConfig {
            max_in_flight: 16,
            max_backlog: 1_024,
            walk_lead: 512,
            ..ReplicateConfig::default()
        };
        let mut net = Net::with(IdRule::Sha256, cfg(), cfg());
        for i in 0..rows {
            let row = [&b"row"[..], &i.to_be_bytes()].concat();
            net.put(A, &row);
            if i < held {
                net.put(B, &row);
            }
        }
        net.link_up();
        let (mut grew, mut most) = (Vec::new(), 0);
        let mut has = net.ids(B).len();
        while net.now < until {
            let mut left = per_step;
            let mut idx = 0;
            while idx < net.wire.len() {
                if matches!(net.wire[idx].1, Frame::Row { .. }) {
                    if left == 0 {
                        idx += 1;
                        continue;
                    }
                    left -= 1;
                }
                net.deliver(idx);
                most = most.max(net.n[B].s.pending_wants());
            }
            net.now += 100;
            let now_ms = net.now;
            net.feed(A, Event::Tick { now_ms });
            net.feed(B, Event::Tick { now_ms });
            let now_has = net.ids(B).len();
            if now_has > has {
                has = now_has;
                grew.push(net.now);
            }
        }
        (net, grew, most)
    }

    /// Catches #1224: a second device that joins a person with a long history.
    /// It was offered everything at once, dropped what it had no room for, and
    /// got that minutes later, with the fourth and the fifth repeating pass;
    /// for five and for seven minutes nothing came.
    #[test]
    fn a_long_catch_up_drops_no_offer_and_never_pauses() {
        let (net, grew, _) = catch_up(4_000, 0, 5, 120_000);
        assert_eq!(net.count(B, TOKEN_HAVE_DROPPED), 0);
        assert_eq!(net.ids(B).len(), 4_000);
        let widest = grew.windows(2).map(|w| w[1] - w[0]).max().unwrap();
        assert!(widest <= 1_000, "nothing came for {widest} ms");
        // 4,000 rows at 50 a second.
        assert!(*grew.last().unwrap() <= 85_000, "{:?}", grew.last());
    }

    /// Catches a new row that finds the peer full: the walk leaves room.
    #[test]
    fn a_peer_that_catches_up_always_has_room_for_a_new_offer() {
        let (_, _, most) = catch_up(4_000, 0, 5, 60_000);
        assert!(most <= 512 + 64 + 16, "{most} offers waiting of 1,024");
    }

    /// Catches a walk that waits for a peer which has nothing to ask: it holds
    /// all but the first rows, and the walk past the others goes on.
    #[test]
    fn a_walk_past_rows_the_peer_holds_waits_a_known_time_and_no_more() {
        // Eight times 512 offers, seven waits.
        let through = 7 * PEER_FIRST_ASK_MS + 1_000;
        let (net, _, _) = catch_up(4_000, 3_990, 5, through + 1_000);
        assert_eq!(net.ids(B).len(), 4_000, "the last ten are offered last");
        let (net, _, _) = catch_up(4_000, 4_000, 5, through);
        assert!(!net.n[A].s.behind, "the walk is through");
        assert_eq!(net.count(A, TOKEN_READVERTISE_PASS), 0);
    }

    /// Catches a class 0 row held behind bounds full of class 2 work: the
    /// backlog, the in-flight set and the owed set are all full, and a class 0
    /// row is still asked about, wanted and applied.
    /// Property: RequiredBeforeAnyWalk.
    #[test]
    fn with_every_bound_full_of_class_2_work_a_class_0_row_is_still_wanted_and_applied() {
        let cfg = ReplicateConfig {
            max_in_flight: 2,
            max_backlog: 4,
            max_owed: 1,
            class0_reserve: 2,
            ..fast()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        s.on(Event::LinkUp { now_ms: 0 });
        let entry = |n: u8, class: u8| frame::HaveEntry {
            id: frame::StatementId([n; 32]),
            class,
        };
        let have = Frame::Have {
            entries: (1..=8).map(|n| entry(n, 2)).collect(),
        };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 0,
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_HAVE_DROPPED
        }));
        for n in 1..=8u8 {
            s.on(Event::Held {
                statement_id: StatementId([n; 32]),
                has: false,
            });
        }
        assert_eq!(s.in_flight(), 2, "class 2 is at its in-flight bound");
        // Now the class 0 row.
        let zero = Frame::Have {
            entries: vec![entry(100, 0)],
        };
        let acts = s.on(Event::Frame {
            frame: &zero,
            now_ms: 1,
        });
        assert!(acts.contains(&Action::Has {
            statement_id: StatementId([100; 32])
        }));
        let acts = s.on(Event::Held {
            statement_id: StatementId([100; 32]),
            has: false,
        });
        assert!(
            classed(&acts)
                .iter()
                .any(|(c, f)| *c == 0 && matches!(f, Frame::Want { ids } if ids.len() == 1)),
            "{acts:?}"
        );
        assert_eq!(s.in_flight(), 3);
        let row = Frame::Row {
            row_id: frame::RowId([100; 32]),
            statement_id: frame::StatementId([100; 32]),
            statement: Arc::from(&b"accord row"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: 2,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
    }

    /// Catches an advertise retry set that drops a class 0 Waiting item
    /// because class 2 items fill it. Property: RequiredBeforeAnyWalk.
    #[test]
    fn a_waiting_class_0_item_keeps_its_retry_slot_when_class_2_items_fill_the_set() {
        let cfg = ReplicateConfig {
            max_retry_set: 1,
            class0_reserve: 1,
            ..fast()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        s.on(Event::LinkUp { now_ms: 0 });
        let items = vec![item(1, 2), item(2, 2), item(3, 0)];
        s.on(Event::FeedPage {
            items: items.clone(),
            more: false,
        });
        for it in &items {
            s.on(Event::MayReceive {
                statement_id: it.statement_id,
                row_id: it.row_id,
                answer: MayReceive::Waiting(crate::store_port::WaitKind::Other(Arc::from("w"))),
            });
        }
        assert_eq!(s.waiting(), 2, "one class 2 item and the class 0 item");
        // The class 0 item becomes Yes: it is advertised in class 0.
        let acts = s.on(Event::StoreChanged);
        let acts2 = s.on(Event::MayReceive {
            statement_id: StatementId([3; 32]),
            row_id: RowId([3; 32]),
            answer: MayReceive::Yes,
        });
        let sent: Vec<(u8, Frame)> = classed(&acts).into_iter().chain(classed(&acts2)).collect();
        assert!(
            sent.iter().any(|(c, f)| *c == 0
                && matches!(f, Frame::Have { entries } if entries.iter().any(|e| e.id.0 == [3; 32] && e.class == 0))),
            "{sent:?}"
        );
    }

    /// Catches a serving bound that makes a class 0 row wait behind class 2
    /// rows: the wants are looked up lowest class first, and class 0 has its
    /// own reserve. Property: RequiredBeforeAnyWalk.
    #[test]
    fn a_want_is_served_lowest_class_first_and_a_row_goes_out_in_its_class() {
        let cfg = ReplicateConfig {
            max_serving: 1,
            class0_reserve: 1,
            ..fast()
        };
        let (mut s, _) = advertise(cfg, &[item(1, 2), item(2, 2), item(3, 0)]);
        let want = Frame::Want {
            ids: vec![
                frame::StatementId([1; 32]),
                frame::StatementId([2; 32]),
                frame::StatementId([3; 32]),
            ],
        };
        let acts = s.on(Event::Frame {
            frame: &want,
            now_ms: 1,
        });
        let gets: Vec<u8> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Get { statement_id } => Some(statement_id.0[0]),
                _ => None,
            })
            .collect();
        assert_eq!(
            gets,
            vec![3],
            "class 0 first; the bound of 1 holds class 2 back"
        );
        assert!(acts.contains(&Action::Count {
            token: TOKEN_SERVE_OVERFLOW
        }));
        let st = |n: u8| Statement {
            statement_id: StatementId([n; 32]),
            row_id: RowId([n; 32]),
            bytes: Arc::from(&b"x"[..]),
        };
        let acts = s.on(Event::Statement {
            statement_id: StatementId([3; 32]),
            found: Some(st(3)),
        });
        let rows = classed(&acts);
        assert!(
            matches!(rows.as_slice(), [(0, Frame::Row { .. })]),
            "{rows:?}"
        );
    }

    /// Catches a repeating re-advertisement whose cost is invisible: each
    /// pass is counted and so are the ids it sends, so an operator sees what
    /// a long session spends. The ids go out in each pass as long as the peer
    /// has not offered them itself, and after that in none. Model property:
    /// NoAdvertisedRowAbandoned.
    #[test]
    fn each_re_advertisement_pass_and_the_ids_it_sends_are_counted() {
        for silent in [true, false] {
            let mut net = Net::new();
            for i in 0..3u8 {
                let (id, _) = net.put(A, &[b'p', i, 1]);
                if silent {
                    net.rules.push(DropRule {
                        from: B,
                        want: false,
                        id,
                        skip: 0,
                        remaining: usize::MAX,
                    });
                }
            }
            net.link_up();
            net.run_ticks(60);
            let passes = net.count(A, TOKEN_READVERTISE_PASS);
            assert!(passes >= 3, "{passes}");
            let sent = if silent { 3 * passes } else { 0 };
            assert_eq!(net.count(A, TOKEN_READVERTISE_IDS), sent, "{silent}");
        }
    }

    /// Catches a call's Commit that waits for the page before it: the pages are read in the
    /// order rows landed, and on a slow device one takes seconds. The store is asked about it
    /// alone, it is offered in the class of membership at the first yes, a wait is asked
    /// again, and a session of another lane leaves it to that one.
    #[test]
    fn a_row_others_wait_for_is_offered_before_the_page_is_decided() {
        let new = |n: u8, size| NewRow {
            id: StatementId([n; 32]),
            row: RowId([n; 32]),
            family: Arc::from("mls:commit"),
            size,
        };
        let asked = |acts: &[Action]| {
            let ask = |a: &Action| match a {
                Action::AskMayReceive { statement_id, .. } => Some(statement_id.0[0]),
                _ => None,
            };
            acts.iter().filter_map(ask).collect::<Vec<_>>()
        };
        let answer = |n: u8, answer| Event::MayReceive {
            statement_id: StatementId([n; 32]),
            row_id: RowId([n; 32]),
            answer,
        };
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        // A page of messages is being decided.
        s.on(Event::FeedPage {
            items: vec![item(1, 2), item(2, 2)],
            more: false,
        });
        assert_eq!(asked(&s.on(Event::OfferFirst(new(9, 100)))), vec![9]);
        assert!(asked(&s.on(Event::OfferFirst(new(9, 100)))).is_empty());
        let wait = MayReceive::Waiting(crate::store_port::WaitKind::Other(Arc::from("test")));
        assert!(classed(&s.on(answer(9, wait))).is_empty());
        let later = s.on(Event::Tick { now_ms: 60_000 });
        assert_eq!(asked(&later), vec![9], "asked again: {later:?}");
        let acts = s.on(answer(9, MayReceive::Yes));
        assert_eq!(first_have_ids(&acts), vec![9], "{acts:?}");
        assert_eq!(classed(&acts)[0].0, 1, "with membership");

        // The large ones go over the other link, whose session has them.
        let mut s = PeerSession::new(peer_a(), fast());
        s.lane = Some(LanePolicy {
            lane: super::super::bulk::Lane::Identity,
            of: Arc::new(|_, size| match size {
                0..=1_000 => super::super::bulk::Lane::Identity,
                _ => super::super::bulk::Lane::Bulk,
            }),
        });
        s.on(Event::LinkUp { now_ms: 0 });
        assert!(asked(&s.on(Event::OfferFirst(new(8, 5_000)))).is_empty());
        assert_eq!(asked(&s.on(Event::OfferFirst(new(9, 100)))), vec![9]);
    }

    /// Two who hold the same rows, and one more each. Catches a repeating offer of what the
    /// peer has offered itself: on a phone that is nearly everything, for each peer and new
    /// link, and the store is asked about each row again. And a row that is not offered
    /// though the peer never said that it holds it (NoAdvertisedRowAbandoned).
    #[test]
    fn what_the_peer_offered_itself_is_not_offered_to_it_again() {
        let mut net = Net::new();
        let mut both = BTreeSet::new();
        for i in 0..20u8 {
            both.insert(net.put(A, &[b'p', i, 1]).0);
            net.put(B, &[b'p', i, 1]);
        }
        let own = [net.put(A, b"alice's").0, net.put(B, b"bob's").0];
        net.link_up();
        net.run_ticks(60);
        assert!(net.ids(A).contains(&own[1]) && net.ids(B).contains(&own[0]));
        for who in [A, B] {
            assert!(net.count(who, TOKEN_READVERTISE_PASS) >= 3);
            let said: Vec<StatementId> = have_log(&net, who)
                .into_iter()
                .flatten()
                .map(|(id, _)| id)
                .collect();
            for id in &both {
                let n = said.iter().filter(|i| *i == id).count();
                assert_eq!(n, 1, "once, so that the other knows it: {who}");
            }
            assert!(net.count(who, TOKEN_ADVERTISE_PEER_HOLDS) >= 20 * 3);
        }
    }

    fn have_log(net: &Net, from: usize) -> Vec<Vec<(StatementId, u8)>> {
        net.log
            .iter()
            .filter(|(w, _)| *w == from)
            .filter_map(|(_, f)| match f {
                Frame::Have { entries } => Some(
                    entries
                        .iter()
                        .map(|e| (from_wire(&e.id), e.class))
                        .collect(),
                ),
                _ => None,
            })
            .collect()
    }

    /// Catches a first sync that advertises a halt only when the cursor
    /// reaches it: a class 0 row admitted behind 5,000 class 2 rows is the
    /// FIRST id advertised on a new link.
    /// Property: RequiredBeforeAnyWalk (the model owes the walk bound).
    #[test]
    fn a_class_0_row_behind_5000_class_2_rows_is_the_first_id_advertised() {
        let mut net = Net::new();
        for i in 0..5_000u16 {
            let b = i.to_be_bytes();
            net.put(A, &[b'k', b[0], b[1], 7]);
        }
        let zero: &[u8] = b"a halt, admitted last";
        let zr = net.n[A].store.ids_for(zero).unwrap().1;
        net.n[A].store.set_class_of_row(zr, 0);
        let (zs, _) = net.put(A, zero);
        net.link_up();
        let haves = have_log(&net, A);
        assert_eq!(haves[0], vec![(zs, 0)], "the first Have is the class 0 row");
        assert!(haves.len() > 10, "the class 2 rows follow");
        assert!(haves[1..].iter().all(|h| h.iter().all(|(_, c)| *c == 2)));
    }

    /// Catches a StoreChanged that waits for the class 2 feed: with class 2
    /// pages still unread, a newly admitted class 0 row is read before the
    /// next class 2 page. Property: RequiredBeforeAnyWalk.
    #[test]
    fn on_store_changed_a_new_class_0_row_is_read_before_the_next_class_2_page() {
        let mut s = PeerSession::new(peer_a(), fast());
        let mut acts = s.on(Event::LinkUp { now_ms: 0 });
        let read_class = |acts: &[Action]| {
            acts.iter().find_map(|a| match a {
                Action::ReadFeed { class, .. } => Some(*class),
                _ => None,
            })
        };
        assert_eq!(read_class(&acts), Some(Some(0)));
        for want in [0u8, 1] {
            assert_eq!(read_class(&acts), Some(Some(want)));
            acts = s.on(Event::FeedPage {
                items: vec![],
                more: false,
            });
        }
        assert_eq!(read_class(&acts), Some(Some(2)));
        let items: Vec<FeedItem> = (1..=4).map(|n| item(n, 2)).collect();
        s.on(Event::FeedPage {
            items: items.clone(),
            more: true,
        });
        // A class 0 row is admitted while the class 2 page is being answered.
        s.on(Event::StoreChanged);
        let mut last = Vec::new();
        for it in &items {
            last = s.on(Event::MayReceive {
                statement_id: it.statement_id,
                row_id: it.row_id,
                answer: MayReceive::Yes,
            });
        }
        assert_eq!(
            read_class(&last),
            Some(Some(0)),
            "class 0 is read before the next class 2 page: {last:?}"
        );
    }

    /// Catches a session that breaks on a store with no per-class feed: it
    /// falls back to the single feed and its within-page order, counts the
    /// fallback once, and still converges. Property: RequiredBeforeAnyWalk.
    #[test]
    fn a_store_without_a_class_feed_falls_back_asks_once_per_pass_and_still_converges() {
        let mut net = Net::new();
        net.n[A].store.disable_class_feed();
        net.n[B].store.disable_class_feed();
        let zero: &[u8] = b"an accord row";
        let zr = net.n[A].store.ids_for(zero).unwrap().1;
        net.n[A].store.set_class_of_row(zr, 0);
        for i in 0..6u8 {
            net.put(A, &[b'f', i, 1]);
            net.put(B, &[b'g', i, 2]);
        }
        let (zs, _) = net.put(A, zero);
        net.link_up();
        net.settle();
        assert_eq!(net.ids(A), net.ids(B));
        assert_eq!(net.ids(B).len(), 13);
        // One fallback to start with, then one per re-advertise pass: a pass
        // asks again and is told again.
        for who in [A, B] {
            assert_eq!(
                net.count(who, TOKEN_FEED_CLASS_UNAVAILABLE),
                1 + net.count(who, TOKEN_READVERTISE_PASS)
            );
        }
        // The within-page order holds: the class 0 batch leaves first.
        let first = have_log(&net, A).remove(0);
        assert_eq!(first, vec![(zs, 0)]);
    }

    /// Catches a fallback that lasts the whole session: a store whose class
    /// feed fails once and then recovers gets the per-class feed back when the
    /// next re-advertise pass begins, and with it class-first order.
    /// Property: RequiredBeforeAnyWalk.
    #[test]
    fn a_fallback_to_the_single_feed_ends_when_the_next_pass_asks_for_the_class_feed_again() {
        let mut s = PeerSession::new(peer_a(), fast());
        let acts = s.on(Event::LinkUp { now_ms: 0 });
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::ReadFeed { class: Some(0), .. })));
        // The store has no class feed yet.
        let acts = s.on(Event::ClassFeedUnavailable);
        assert!(acts.contains(&Action::Count {
            token: TOKEN_FEED_CLASS_UNAVAILABLE
        }));
        assert!(
            acts.iter()
                .any(|a| matches!(a, Action::ReadFeed { class: None, .. })),
            "the single feed takes over: {acts:?}"
        );
        // One page is advertised on the single feed, starting the pass clock.
        let items = vec![item(1, 2), item(2, 0)];
        s.on(Event::FeedPage {
            items: items.clone(),
            more: false,
        });
        for it in &items {
            s.on(Event::MayReceive {
                statement_id: it.statement_id,
                row_id: it.row_id,
                answer: MayReceive::Yes,
            });
        }
        // Before the pass, nothing asks for a class feed.
        let acts = s.on(Event::Tick { now_ms: 1_000 });
        assert!(!acts
            .iter()
            .any(|a| matches!(a, Action::ReadFeed { class: Some(_), .. })));
        // The pass begins: class 0 is read again (the store has recovered).
        let acts = s.on(Event::Tick { now_ms: 2_000 });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_READVERTISE_PASS
        }));
        assert!(
            acts.iter()
                .any(|a| matches!(a, Action::ReadFeed { class: Some(0), .. })),
            "{acts:?}"
        );
        // And a second failure is a second episode, counted again.
        let acts = s.on(Event::ClassFeedUnavailable);
        assert!(acts.contains(&Action::Count {
            token: TOKEN_FEED_CLASS_UNAVAILABLE
        }));
    }

    /// Play a store with the given feed items against the session: answer
    /// every read and every ask (all `Yes`), and return every action seen.
    fn play(s: &mut PeerSession, items: &[FeedItem], first: Vec<Action>) -> Vec<Action> {
        play_opts(s, items, first, true)
    }

    /// Like [`play`]; with `class_feed` false the store has no per-class feed.
    fn play_opts(
        s: &mut PeerSession,
        items: &[FeedItem],
        first: Vec<Action>,
        class_feed: bool,
    ) -> Vec<Action> {
        let mut seen = Vec::new();
        let mut queue: VecDeque<Action> = first.into();
        while let Some(act) = queue.pop_front() {
            match &act {
                Action::ReadFeed {
                    class,
                    cursor,
                    limit,
                } => {
                    if class.is_some() && !class_feed {
                        queue.extend(s.on(Event::ClassFeedUnavailable));
                        seen.push(act);
                        continue;
                    }
                    let mut it = items
                        .iter()
                        .filter(|i| class.is_none_or(|c| i.class == c))
                        .filter(|i| cursor.is_none_or(|c| i.cursor > c))
                        .cloned();
                    let page: Vec<FeedItem> = it.by_ref().take(*limit).collect();
                    let more = it.next().is_some();
                    queue.extend(s.on(Event::FeedPage { items: page, more }));
                }
                Action::AskMayReceive {
                    statement_id,
                    row_id,
                } => queue.extend(s.on(Event::MayReceive {
                    statement_id: *statement_id,
                    row_id: *row_id,
                    answer: MayReceive::Yes,
                })),
                Action::AskMayReceiveMany { items, .. } => queue.extend(
                    s.on(Event::MayReceiveMany {
                        answers: items
                            .iter()
                            .map(|(i, r)| (*i, *r, MayReceive::Yes))
                            .collect(),
                    }),
                ),
                _ => {}
            }
            seen.push(act);
        }
        seen
    }

    fn first_have_ids(acts: &[Action]) -> Vec<u8> {
        classed(acts)
            .into_iter()
            .find_map(|(_, f)| match f {
                Frame::Have { entries } => Some(entries.iter().map(|e| e.id.0[0]).collect()),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Catches a cursor that stays past a page whose `Have` died with its
    /// link: a Have is sent, the link goes down before any answer, a new link
    /// comes up, and its first Have names those rows.
    /// Property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_have_lost_with_its_link_is_sent_again_on_the_next_link() {
        let items = vec![item(1, 2), item(2, 2)];
        let mut s = PeerSession::new(peer_a(), fast());
        let first = s.on(Event::LinkUp { now_ms: 0 });
        let acts = play(&mut s, &items, first);
        assert_eq!(first_have_ids(&acts), vec![1, 2]);
        // No Want, no Has: the link dies, a new one comes up.
        s.on(Event::LinkDown);
        let up = s.on(Event::LinkUp { now_ms: 100 });
        let acts = play(&mut s, &items, up);
        assert_eq!(first_have_ids(&acts), vec![1, 2], "{acts:?}");
    }

    /// Catches a session that is moved to a new link without being told the
    /// old one went down (a duplicate-link tie-break closed it): the new
    /// link's `LinkUp` alone re-advertises the pages not yet repeated.
    /// Property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_new_link_re_advertises_even_when_no_link_down_was_fed() {
        let items = vec![item(1, 2), item(2, 2)];
        let mut s = PeerSession::new(peer_a(), fast());
        let first = s.on(Event::LinkUp { now_ms: 0 });
        play(&mut s, &items, first);
        let up = s.on(Event::LinkUp { now_ms: 50 });
        let acts = play(&mut s, &items, up);
        assert_eq!(first_have_ids(&acts), vec![1, 2], "{acts:?}");
    }

    /// Catches a fresh page that waits for the long pass interval: with no
    /// link event at all, it is repeated `readvertise_ms` after it went out,
    /// even when the pass interval has grown to its cap.
    /// Property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_fresh_page_is_repeated_soon_even_when_the_pass_interval_has_grown() {
        let mut s = PeerSession::new(peer_a(), fast());
        let first = s.on(Event::LinkUp { now_ms: 0 });
        play(&mut s, &[item(1, 2)], first);
        // Let the passes run until the interval is at its cap (8 s here).
        let mut now = 0;
        for _ in 0..12 {
            now += 8_000;
            let acts = s.on(Event::Tick { now_ms: now });
            play(&mut s, &[item(1, 2)], acts);
        }
        // A new row is admitted and advertised.
        let items = vec![item(1, 2), item(2, 2)];
        let acts = s.on(Event::StoreChanged);
        let acts = play(&mut s, &items, acts);
        assert!(first_have_ids(&acts).contains(&2));
        // Nothing else happens, no link event. After readvertise_ms (2 s) the
        // fresh page is repeated, far sooner than the 8 s pass interval.
        let acts = s.on(Event::Tick {
            now_ms: now + 2_000,
        });
        let acts = play(&mut s, &items, acts);
        assert!(first_have_ids(&acts).contains(&2), "{acts:?}");
    }

    /// Catches accord rows that are dropped as unsolicited in the first-frames
    /// window, or accepted after it, or accepted without bound. Property:
    /// the accord set rides the first frames and is applied at the store's
    /// door only (CIRISEdge#1039).
    #[test]
    fn accord_rows_are_applied_before_the_first_have_and_unsolicited_rows_after_it_are_not() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let row = |n: u8| Frame::Row {
            row_id: frame::RowId([n; 32]),
            statement_id: frame::StatementId([n; 32]),
            statement: Arc::from(vec![n; 4]),
        };
        let f = row(1);
        let acts = offer(&mut s, &f, 1);
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::Apply { statement_id, .. } if statement_id.0[0] == 1)));
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_ROW_RECEIVED
        }));
        let acts = s.on(Event::Applied {
            statement_id: StatementId([1; 32]),
            outcome: PutOutcome::Admitted,
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_ROW_APPLIED
        }));
        // The peer's first Have closes the window.
        let have = Frame::Have { entries: vec![] };
        s.on(Event::Frame {
            frame: &have,
            now_ms: 2,
        });
        let f = row(2);
        let acts = offer(&mut s, &f, 3);
        assert!(!acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ROW_UNSOLICITED
        }));
    }

    /// Catches an accord window with no bound: past 64 rows they are dropped
    /// and counted, and a refused one is counted as not kept.
    #[test]
    fn accord_rows_past_the_bound_are_dropped_and_counted() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let mut applied = 0;
        let mut over = 0;
        for n in 0..70u8 {
            let f = Frame::Row {
                row_id: frame::RowId([n; 32]),
                statement_id: frame::StatementId([n; 32]),
                statement: Arc::from(vec![n; 4]),
            };
            let acts = offer(&mut s, &f, 1);
            applied += acts
                .iter()
                .filter(|a| matches!(a, Action::Apply { .. }))
                .count();
            over += acts
                .iter()
                .filter(|a| {
                    **a == Action::Count {
                        token: TOKEN_ACCORD_ROW_OVER_BOUND,
                    }
                })
                .count();
        }
        assert_eq!((applied, over), (64, 6));
        let acts = s.on(Event::Applied {
            statement_id: StatementId([3; 32]),
            outcome: PutOutcome::Refused {
                name: crate::store_port::RefusalName::new("bad"),
                retryable: false,
            },
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_ROW_NOT_KEPT
        }));
    }

    fn item32(n: u32, class: u8) -> FeedItem {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        FeedItem {
            cursor: Cursor {
                admitted_us: i64::from(n),
                statement_id: id,
            },
            statement_id: StatementId(id),
            row_id: RowId(id),
            class,
            family: Arc::from("scores:test"),
            size: 0,
            facts: None,
        }
    }

    fn slice_cfg(slice: usize) -> ReplicateConfig {
        ReplicateConfig {
            readvertise_ms: 2_000,
            readvertise_max_ms: 2_000,
            readvertise_slice: slice,
            // What a pass sends, read in one tick: nobody is there to ask.
            walk_lead: usize::MAX,
            ..fast()
        }
    }

    /// The ids (as numbers) and classes a pass advertised.
    fn pass_ids(s: &mut PeerSession, items: &[FeedItem], now: u64) -> Vec<(u32, u8)> {
        let acts = s.on(Event::Tick { now_ms: now });
        let acts = play(s, items, acts);
        classed(&acts)
            .into_iter()
            .filter_map(|(_, f)| match f {
                Frame::Have { entries } => Some(entries),
                _ => None,
            })
            .flatten()
            .map(|e| {
                (
                    u32::from_be_bytes([e.id.0[0], e.id.0[1], e.id.0[2], e.id.0[3]]),
                    e.class,
                )
            })
            .collect()
    }

    /// Start a session on `items` and run its first pass (which is whole: the
    /// old range is empty). Returns the session and the time of the last tick.
    fn started(items: &[FeedItem], slice: usize) -> (PeerSession, u64) {
        let mut s = PeerSession::new(peer_a(), slice_cfg(slice));
        let first = s.on(Event::LinkUp { now_ms: 0 });
        play(&mut s, items, first);
        let whole = pass_ids(&mut s, items, 2_000);
        assert_eq!(whole.len(), items.len(), "the first pass is whole");
        (s, 2_000)
    }

    /// Catches an old row that is never repeated: every row is re-advertised
    /// within one full cycle of passes, each pass sends at most the slice,
    /// and the cycle length is reported. Property: NoAdvertisedRowAbandoned.
    #[test]
    fn every_old_row_is_re_advertised_within_one_full_cycle_and_a_pass_sends_at_most_a_slice() {
        let items: Vec<FeedItem> = (1..=20).map(|n| item32(n, 2)).collect();
        let (mut s, mut now) = started(&items, 4);
        let mut seen = BTreeSet::new();
        for _ in 0..5 {
            now += 2_000;
            let ids = pass_ids(&mut s, &items, now);
            assert!(ids.len() <= 4, "{ids:?}");
            seen.extend(ids.into_iter().map(|(n, _)| n));
        }
        assert_eq!(seen, (1..=20).collect::<BTreeSet<u32>>());
        // 20 rows in slices of 4: the cycle takes 5 slice passes.
        let cycle = s.last_cycle_passes();
        assert!((5..=7).contains(&cycle), "{cycle}");
    }

    /// Catches class 0 being sliced: it is re-advertised whole in every pass.
    /// Property: NoAdvertisedRowAbandoned, RequiredBeforeAnyWalk.
    #[test]
    fn class_0_is_re_advertised_in_full_in_every_pass() {
        let mut items: Vec<FeedItem> = (1..=3).map(|n| item32(n, 0)).collect();
        items.extend((10..=40).map(|n| item32(n, 2)));
        let (mut s, mut now) = started(&items, 4);
        for _ in 0..6 {
            now += 2_000;
            let ids = pass_ids(&mut s, &items, now);
            let zeros: Vec<u32> = ids
                .iter()
                .filter(|(_, c)| *c == 0)
                .map(|(n, _)| *n)
                .collect();
            assert_eq!(zeros, vec![1, 2, 3], "{ids:?}");
            assert!(ids.len() <= 3 + 4);
        }
    }

    /// Catches a slice position reset by a new link: a link that flaps every
    /// pass must still cover the whole history. Property:
    /// NoAdvertisedRowAbandoned.
    #[test]
    fn a_link_that_flaps_every_pass_still_covers_the_whole_history() {
        let items: Vec<FeedItem> = (1..=20).map(|n| item32(n, 2)).collect();
        let (mut s, mut now) = started(&items, 4);
        let mut seen = BTreeSet::new();
        for _ in 0..5 {
            s.on(Event::LinkDown);
            now += 100;
            let up = s.on(Event::LinkUp { now_ms: now });
            play(&mut s, &items, up);
            now += 2_000;
            seen.extend(pass_ids(&mut s, &items, now).into_iter().map(|(n, _)| n));
        }
        assert_eq!(seen, (1..=20).collect::<BTreeSet<u32>>());
    }

    /// Catches a pass that costs O(feed): with 20,000 rows and nothing new, a
    /// pass sends at most one slice plus class 0.
    #[test]
    fn with_20000_rows_and_nothing_new_a_pass_sends_at_most_a_slice_plus_class_0() {
        let mut items: Vec<FeedItem> = (1..=5).map(|n| item32(n, 0)).collect();
        items.extend((100..20_100).map(|n| item32(n, 2)));
        let (mut s, mut now) = started(&items, 4_096);
        for _ in 0..3 {
            now += 2_000;
            let ids = pass_ids(&mut s, &items, now);
            assert!(ids.len() <= 4_096 + 5, "{}", ids.len());
            assert!(ids.len() >= 5);
        }
    }

    /// Catches rows added since the last pass waiting for the slice: the young
    /// range is repeated whole.
    #[test]
    fn rows_added_since_the_last_pass_are_repeated_whole() {
        let mut items: Vec<FeedItem> = (1..=20).map(|n| item32(n, 2)).collect();
        let (mut s, mut now) = started(&items, 4);
        now += 2_000;
        pass_ids(&mut s, &items, now);
        items.extend((21..=30).map(|n| item32(n, 2)));
        let acts = s.on(Event::StoreChanged);
        play(&mut s, &items, acts);
        now += 2_000;
        let ids: BTreeSet<u32> = pass_ids(&mut s, &items, now)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!((21..=30).all(|n| ids.contains(&n)), "{ids:?}");
        assert!(ids.len() <= 10 + 4, "{ids:?}");
    }

    /// Replication must be right on both sides of the store's switch: the old
    /// door does NOT keep a waiting statement (it must be wanted again after
    /// its dependency lands), the new door KEEPS it as held and admits it by
    /// itself. A route row ordered before its key record ends up held in both
    /// modes, with at most one extra Want in the not-kept mode and none in the
    /// kept mode. Property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_waiting_route_row_ends_up_held_in_both_modes_with_at_most_one_extra_want() {
        for kept in [false, true] {
            let mut net = Net::new();
            net.n[B].store.set_waiting_kept(kept);
            let key: &[u8] = b"key record of the signer";
            let route: &[u8] = b"route row signed by that key";
            let key_row = net.n[A].store.ids_for(key).unwrap().1;
            let route_row = net.n[A].store.ids_for(route).unwrap().1;
            net.n[B]
                .store
                .wait_until(route_row, crate::store_port::WaitKind::MissingRow(key_row));
            let (route_id, _) = net.put(A, route);
            let (key_id, _) = net.put(A, key);
            net.link_up();
            net.run_ticks(30);
            assert!(net.ids(B).contains(&key_id), "kept={kept}");
            assert!(net.ids(B).contains(&route_id), "kept={kept}");
            let held = block_on(net.n[B].store.get(&route_id)).unwrap().is_some();
            assert!(held, "kept={kept}");
            let wants = net.wants_naming(B, route_id);
            let after = net.count(B, TOKEN_WANT_AFTER_WAIT);
            if kept {
                assert_eq!(wants, 1, "the new door keeps it: no extra want");
                assert_eq!(after, 0);
                assert!(net.count(B, TOKEN_ROW_WAIT_KEPT) >= 1);
            } else {
                assert!((1..=2).contains(&wants), "{wants}");
                assert_eq!(after, wants - 1);
            }
            assert_eq!(net.count(B, TOKEN_ROW_REFUSED), 0);
            assert_eq!(net.n[B].s.owed(), 0, "kept={kept}");
        }
    }

    /// Feed an accord frame and answer the store's held check as a store that
    /// cannot name the statement (`None`): the item is not held and goes to the
    /// door. Returns every action seen.
    fn offer(s: &mut PeerSession, f: &Frame, now_ms: u64) -> Vec<Action> {
        let mut all = s.on(Event::Frame { frame: f, now_ms });
        let mut i = 0;
        while i < all.len() {
            if let Action::AccordIdOf { token, .. } = all[i] {
                let more = s.on(Event::AccordIdOf { token, ids: None });
                all.extend(more);
            }
            i += 1;
        }
        all
    }

    fn object_frame(n: u8, parts: &[&[u8]]) -> Frame {
        Frame::Object {
            object_id: frame::ObjectId([n; 32]),
            statements: parts.iter().map(|b| Arc::from(*b)).collect(),
        }
    }

    /// An object waits (a cited row is not held yet), the cited row arrives
    /// and is admitted, the object is offered again and admitted. At the
    /// window's end a still-waiting object is dropped and counted.
    /// Property: AccordReachesAStranger.
    #[test]
    fn an_object_that_waits_is_offered_again_after_a_row_is_admitted_and_dropped_at_the_end() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let f = object_frame(7, &[b"one", b"two"]);
        let acts = offer(&mut s, &f, 1);
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::ApplyObject { statements, .. } if statements.len() == 2)));
        let oid = ObjectId([7; 32]);
        let wait = PutOutcome::Waiting {
            on: crate::store_port::WaitKind::MissingRow(RowId([1; 32])),
        };
        s.on(Event::AppliedObject {
            object_id: oid,
            outcome: wait.clone(),
        });
        // A later accord row is admitted: the object is offered again.
        let row = Frame::Row {
            row_id: frame::RowId([1; 32]),
            statement_id: frame::StatementId([1; 32]),
            statement: Arc::from(&b"cited"[..]),
        };
        offer(&mut s, &row, 2);
        let acts = s.on(Event::Applied {
            statement_id: StatementId([1; 32]),
            outcome: PutOutcome::Admitted,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        // It still waits; the window ends: one last offer, then dropped.
        s.on(Event::AppliedObject {
            object_id: oid,
            outcome: wait.clone(),
        });
        let have = Frame::Have { entries: vec![] };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 3,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        let acts = s.on(Event::AppliedObject {
            object_id: oid,
            outcome: wait,
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_OBJECT_DROPPED
        }));
        // Nothing is left to offer.
        let acts = s.on(Event::StoreChanged);
        assert!(!acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
    }

    /// A row that answered a wait in the window is offered once more after an
    /// object is admitted; a terminal refusal of an object is counted and it
    /// is dropped; an Object after the window is dropped and counted.
    /// Property: AccordReachesAStranger.
    #[test]
    fn a_waiting_row_is_offered_after_an_object_a_refused_object_is_dropped_and_a_late_one_too() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let row = Frame::Row {
            row_id: frame::RowId([1; 32]),
            statement_id: frame::StatementId([1; 32]),
            statement: Arc::from(&b"needs the bundle"[..]),
        };
        offer(&mut s, &row, 1);
        s.on(Event::Applied {
            statement_id: StatementId([1; 32]),
            outcome: PutOutcome::Waiting {
                on: crate::store_port::WaitKind::MissingRow(RowId([9; 32])),
            },
        });
        let f = object_frame(7, &[b"bundle"]);
        offer(&mut s, &f, 2);
        let acts = s.on(Event::AppliedObject {
            object_id: ObjectId([7; 32]),
            outcome: PutOutcome::Admitted,
        });
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::Apply { statement_id, .. } if statement_id.0[0] == 1)));
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_OBJECT_APPLIED
        }));
        // A terminal refusal.
        let g = object_frame(8, &[b"bad bundle"]);
        offer(&mut s, &g, 3);
        let acts = s.on(Event::AppliedObject {
            object_id: ObjectId([8; 32]),
            outcome: PutOutcome::Refused {
                name: crate::store_port::RefusalName::new("bad"),
                retryable: false,
            },
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_OBJECT_REFUSED
        }));
        // After the window.
        let have = Frame::Have { entries: vec![] };
        s.on(Event::Frame {
            frame: &have,
            now_ms: 4,
        });
        let late = object_frame(9, &[b"late"]);
        let acts = offer(&mut s, &late, 5);
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_OBJECT_OUTSIDE_WINDOW
        }));
        assert!(!acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
    }

    /// Catches a single-feed fallback pass that costs O(feed) in asks and ids:
    /// it still READS the whole feed, but asks about and sends only class 0,
    /// the young range and one slice, and every row is covered in a cycle.
    /// Property: NoAdvertisedRowAbandoned.
    #[test]
    fn a_single_feed_pass_reads_it_all_but_asks_and_sends_only_class_0_young_and_a_slice() {
        let mut items: Vec<FeedItem> = (1..=3).map(|n| item32(n, 0)).collect();
        items.extend((100..120).map(|n| item32(n, 2)));
        let mut s = PeerSession::new(peer_a(), slice_cfg(4));
        let first = s.on(Event::LinkUp { now_ms: 0 });
        let first = play_opts(&mut s, &items, first, false);
        // The first advertisement falls back to the single feed.
        assert!(first.iter().any(
            |a| matches!(a, Action::Count { token } if *token == TOKEN_FEED_CLASS_UNAVAILABLE)
        ));
        let mut now = 2_000;
        let acts = s.on(Event::Tick { now_ms: now });
        let acts = play_opts(&mut s, &items, acts, false);
        let asked = acts
            .iter()
            .map(|a| match a {
                Action::AskMayReceive { .. } => 1,
                Action::AskMayReceiveMany { items, .. } => items.len(),
                _ => 0,
            })
            .sum::<usize>();
        assert_eq!(asked, items.len(), "the first pass is whole");
        let mut seen = BTreeSet::new();
        for _ in 0..6 {
            now += 2_000;
            let acts = s.on(Event::Tick { now_ms: now });
            let acts = play_opts(&mut s, &items, acts, false);
            let asked = acts
                .iter()
                .map(|a| match a {
                    Action::AskMayReceive { .. } => 1,
                    Action::AskMayReceiveMany { items, .. } => items.len(),
                    _ => 0,
                })
                .sum::<usize>();
            let reads = acts
                .iter()
                .filter(|a| matches!(a, Action::ReadFeed { class: None, .. }))
                .count();
            assert!(reads >= 1, "the single feed is read");
            assert!(asked <= 4 + 3, "{asked}");
            let ids: BTreeSet<u32> = classed(&acts)
                .into_iter()
                .filter_map(|(_, f)| match f {
                    Frame::Have { entries } => Some(entries),
                    _ => None,
                })
                .flatten()
                .map(|e| u32::from_be_bytes([e.id.0[0], e.id.0[1], e.id.0[2], e.id.0[3]]))
                .collect();
            assert!(
                (1..=3).all(|n| ids.contains(&n)),
                "class 0 every pass: {ids:?}"
            );
            seen.extend(ids);
        }
        assert!((100..120).all(|n| seen.contains(&n)), "{seen:?}");
    }

    /// The interleaving at the window's close: the object waits on a row that
    /// is still at the store when the peer's first Have arrives. The object's
    /// final offer answers Waiting, and it must NOT be dropped yet: the row's
    /// admission re-offers it and it ends held. Property:
    /// AccordReachesAStranger.
    #[test]
    fn an_object_waiting_on_a_row_still_at_the_store_when_the_window_closes_ends_held() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let oid = ObjectId([7; 32]);
        let wait = PutOutcome::Waiting {
            on: crate::store_port::WaitKind::MissingRow(RowId([1; 32])),
        };
        // The object is offered and waits.
        let f = object_frame(7, &[b"bundle"]);
        offer(&mut s, &f, 1);
        s.on(Event::AppliedObject {
            object_id: oid,
            outcome: wait.clone(),
        });
        // The cited row is sent to the store and has not answered yet.
        let row = Frame::Row {
            row_id: frame::RowId([1; 32]),
            statement_id: frame::StatementId([1; 32]),
            statement: Arc::from(&b"cited"[..]),
        };
        offer(&mut s, &row, 2);
        // The window closes: the object's final offer goes out.
        let have = Frame::Have { entries: vec![] };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 3,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        // The final offer answers Waiting while the row is still in flight.
        let acts = s.on(Event::AppliedObject {
            object_id: oid,
            outcome: wait,
        });
        assert!(
            !acts.contains(&Action::Count {
                token: TOKEN_ACCORD_OBJECT_DROPPED
            }),
            "dropped while a row was still at the store: {acts:?}"
        );
        // The row is admitted: the final waiter is offered again.
        let acts = s.on(Event::Applied {
            statement_id: StatementId([1; 32]),
            outcome: PutOutcome::Admitted,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        let acts = s.on(Event::AppliedObject {
            object_id: oid,
            outcome: PutOutcome::Admitted,
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ACCORD_OBJECT_APPLIED
        }));
    }

    /// One window per link: a new link reopens it with fresh counts and the
    /// opening is counted. Property: AccordReachesAStranger.
    #[test]
    fn every_new_link_opens_its_own_accord_window_with_fresh_counts() {
        let mut s = PeerSession::new(peer_a(), fast());
        let opened = |acts: &[Action]| {
            acts.contains(&Action::Count {
                token: TOKEN_ACCORD_WINDOW_OPENED,
            })
        };
        assert!(opened(&s.on(Event::LinkUp { now_ms: 0 })));
        for n in 0..64u8 {
            let f = Frame::Row {
                row_id: frame::RowId([n; 32]),
                statement_id: frame::StatementId([n; 32]),
                statement: Arc::from(vec![n; 4]),
            };
            offer(&mut s, &f, 1);
        }
        s.on(Event::LinkDown);
        assert!(opened(&s.on(Event::LinkUp { now_ms: 2 })));
        let f = Frame::Row {
            row_id: frame::RowId([200; 32]),
            statement_id: frame::StatementId([200; 32]),
            statement: Arc::from(&b"new link"[..]),
        };
        let acts = offer(&mut s, &f, 3);
        assert!(
            acts.iter().any(|a| matches!(a, Action::Apply { .. })),
            "fresh counts"
        );
    }

    fn budget(statements: u32, bytes: usize) -> Arc<crate::mesh::accord::AccordBudget> {
        Arc::new(crate::mesh::accord::AccordBudget::new(
            crate::mesh::accord::AccordBudgetConfig {
                statements_per_window: statements,
                window_ms: 10_000,
                max_buffered_bytes: bytes,
            },
        ))
    }

    fn accord_row(n: u32, len: usize) -> Frame {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        Frame::Row {
            row_id: frame::RowId(id),
            statement_id: frame::StatementId(id),
            statement: Arc::from(vec![(n & 0xff) as u8; len]),
        }
    }

    fn doors(acts: &[Action]) -> usize {
        acts.iter()
            .map(|a| match a {
                Action::Apply { .. } => 1,
                Action::ApplyObject { statements, .. } => statements.len(),
                _ => 0,
            })
            .sum()
    }

    fn counted(acts: &[Action], token: &'static str) -> u64 {
        acts.iter()
            .map(|a| match a {
                Action::CountBy { token: t, n } if *t == token => *n,
                Action::Count { token: t } if *t == token => 1,
                _ => 0,
            })
            .sum()
    }

    /// 600 unattributed sessions each offer 64 not-held statements in one
    /// window: the door sees at most the node-wide budget, and honest
    /// attributed intake in the same window is unaffected.
    /// Property: AccordIntakeBounded.
    #[test]
    fn six_hundred_unattributed_sessions_reach_the_door_only_up_to_the_node_wide_budget() {
        let b = budget(128, 1 << 30);
        let mut at_door = 0usize;
        let mut dropped = 0u64;
        let mut keep = Vec::new();
        for k in 0..600u32 {
            let mut s = PeerSession::new(PeerRef::new(&format!("urn:stranger:{k}")), fast());
            s.set_accord_budget(Some(Arc::clone(&b)));
            s.on(Event::LinkUp { now_ms: 0 });
            for n in 0..64u32 {
                let acts = offer(&mut s, &accord_row(k * 100 + n, 100), 1);
                at_door += doors(&acts);
                dropped += counted(&acts, TOKEN_ACCORD_BUDGET_STATEMENTS);
            }
            keep.push(s);
        }
        assert_eq!(
            at_door, 128,
            "at most A statements reach the door per window"
        );
        assert_eq!(dropped, 600 * 64 - 128);
        assert_eq!(b.statements_in_window(1), 128);
        // Honest intake on attributed links (no budget) in the same window.
        for k in 0..5u32 {
            let mut s = PeerSession::new(PeerRef::new(&format!("urn:honest:{k}")), fast());
            s.on(Event::LinkUp { now_ms: 0 });
            let mut n_door = 0;
            for n in 0..64u32 {
                n_door += doors(&offer(&mut s, &accord_row(100_000 + k * 100 + n, 100), 1));
            }
            assert_eq!(n_door, 64, "an attributed link is not charged");
        }
        // The next window opens the budget again.
        let mut s = PeerSession::new(PeerRef::new("urn:stranger:late"), fast());
        s.set_accord_budget(Some(Arc::clone(&b)));
        s.on(Event::LinkUp { now_ms: 20_000 });
        assert_eq!(doors(&offer(&mut s, &accord_row(900_000, 100), 20_000)), 1);
    }

    /// An accord statement the store already holds never reaches the door, is
    /// not charged to the budget, and gives its place in the window back.
    /// Property: AccordIntakeBounded.
    #[test]
    fn a_statement_the_store_already_holds_never_reaches_the_door_and_is_not_charged() {
        let b = budget(128, 1 << 30);
        let mut s = PeerSession::new(PeerRef::new("urn:stranger"), fast());
        s.set_accord_budget(Some(Arc::clone(&b)));
        s.on(Event::LinkUp { now_ms: 0 });
        let mut held_count = 0u64;
        // 64 rows the store holds: fill the window's count, then give it back.
        for n in 0..64u32 {
            let f = accord_row(n, 100);
            let mut all = s.on(Event::Frame {
                frame: &f,
                now_ms: 1,
            });
            let mut i = 0;
            while i < all.len() {
                match all[i].clone() {
                    Action::AccordIdOf { token, .. } => {
                        let nb = u8::try_from(n).unwrap();
                        let sid = StatementId([nb; 32]);
                        let more = s.on(Event::AccordIdOf {
                            token,
                            ids: Some((sid, RowId([nb; 32]))),
                        });
                        all.extend(more);
                    }
                    Action::AccordHas { token, .. } => {
                        let more = s.on(Event::AccordHas { token, has: true });
                        all.extend(more);
                    }
                    _ => {}
                }
                i += 1;
            }
            assert_eq!(doors(&all), 0, "a held statement never reaches the door");
            held_count += counted(&all, TOKEN_ACCORD_ALREADY_HELD);
        }
        assert_eq!(held_count, 64);
        assert_eq!(
            b.statements_in_window(1),
            0,
            "held statements are not charged"
        );
        assert_eq!(b.bytes_in_use(), 0, "and their bytes are given back");
        // The window's counts were given back: a new, not-held row is taken.
        let acts = offer(&mut s, &accord_row(1_000, 100), 2);
        assert_eq!(doors(&acts), 1);
    }

    /// Buffered accord bytes across unattributed sessions never exceed the
    /// node-wide bound, the frame is dropped and counted, the link is not
    /// closed, and a dropped session gives its bytes back.
    /// Property: AccordIntakeBounded.
    #[test]
    fn buffered_accord_bytes_across_sessions_never_exceed_the_node_wide_bound() {
        let bound = 4 * 1024 * 1024;
        let b = budget(1_000_000, bound);
        let mut sessions = Vec::new();
        let mut refused = 0u64;
        for k in 0..30u32 {
            let mut s = PeerSession::new(PeerRef::new(&format!("urn:stranger:{k}")), fast());
            s.set_accord_budget(Some(Arc::clone(&b)));
            s.on(Event::LinkUp { now_ms: 0 });
            // One object of 200 KiB; the store never answers, so it stays
            // buffered.
            let kb = u8::try_from(k).unwrap();
            let f = Frame::Object {
                object_id: frame::ObjectId([kb; 32]),
                statements: vec![Arc::from(vec![kb; 200 * 1024])],
            };
            let acts = s.on(Event::Frame {
                frame: &f,
                now_ms: 1,
            });
            refused += counted(&acts, TOKEN_ACCORD_BUDGET_BYTES);
            assert!(b.bytes_in_use() <= bound, "{}", b.bytes_in_use());
            sessions.push(s);
        }
        // 20 x 200 KiB fit in 4 MiB; the other 10 are dropped and counted.
        assert_eq!(refused, 10);
        assert_eq!(b.bytes_in_use(), 20 * 200 * 1024);
        drop(sessions);
        assert_eq!(
            b.bytes_in_use(),
            0,
            "a dropped session gives its bytes back"
        );
    }

    /// A window's close or a dead link gives the reserved bytes back too.
    /// Property: AccordIntakeBounded.
    #[test]
    fn a_link_that_goes_down_gives_its_accord_bytes_back() {
        let b = budget(1_000, 1 << 20);
        let mut s = PeerSession::new(peer_a(), fast());
        s.set_accord_budget(Some(Arc::clone(&b)));
        s.on(Event::LinkUp { now_ms: 0 });
        let acts = s.on(Event::Frame {
            frame: &accord_row(1, 1000),
            now_ms: 1,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::AccordIdOf { .. })));
        assert_eq!(b.bytes_in_use(), 1000);
        s.on(Event::LinkDown);
        assert_eq!(b.bytes_in_use(), 0);
    }

    /// A row waits on another ROW in the same window: a binding signed by a key
    /// whose record is in the same set, answered out of order by the store. The
    /// admission of the record re-offers the binding and it ends held.
    /// Property: AccordReachesAStranger.
    #[test]
    fn a_row_waiting_on_a_row_is_offered_again_when_that_row_is_admitted() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let record = accord_row(1, 20);
        let binding = accord_row(2, 20);
        offer(&mut s, &record, 1);
        offer(&mut s, &binding, 1);
        let wait = PutOutcome::Waiting {
            on: crate::store_port::WaitKind::MissingKey("signer".into()),
        };
        let id = |n: u32| {
            let mut v = [0u8; 32];
            v[..4].copy_from_slice(&n.to_be_bytes());
            StatementId(v)
        };
        // The signed row's answer arrives first, as a wait.
        s.on(Event::Applied {
            statement_id: id(2),
            outcome: wait,
        });
        // Then the record is admitted: the binding is offered again.
        let acts = s.on(Event::Applied {
            statement_id: id(1),
            outcome: PutOutcome::Admitted,
        });
        assert!(
            acts.iter()
                .any(|a| matches!(a, Action::Apply { statement_id, .. } if *statement_id == id(2))),
            "{acts:?}"
        );
        let acts = s.on(Event::Applied {
            statement_id: id(2),
            outcome: PutOutcome::Admitted,
        });
        assert_eq!(counted(&acts, TOKEN_ACCORD_ROW_APPLIED), 1);
    }

    /// Every door call from an unattributed link is charged, re-offers
    /// included. A re-offer the budget refuses leaves the waiter in the
    /// buffer; once the window closed and nothing is at the store it is
    /// dropped, counted. Property: AccordIntakeBounded.
    #[test]
    fn a_re_offer_is_charged_and_one_the_budget_refuses_waits_for_the_sweep() {
        let b = budget(2, 1 << 20);
        let mut s = PeerSession::new(peer_a(), fast());
        s.set_accord_budget(Some(Arc::clone(&b)));
        s.on(Event::LinkUp { now_ms: 0 });
        // Two first offers: an object (charge 1) and a row (charge 1).
        let obj = object_frame(7, &[b"bundle"]);
        offer(&mut s, &obj, 1);
        offer(&mut s, &accord_row(1, 20), 1);
        assert_eq!(b.statements_in_window(1), 2);
        s.on(Event::AppliedObject {
            object_id: ObjectId([7; 32]),
            outcome: PutOutcome::Waiting {
                on: crate::store_port::WaitKind::MissingRow(RowId([9; 32])),
            },
        });
        // The row is admitted: the re-offer of the object needs a third door
        // call, and the budget says no. The object stays buffered.
        let mut id1 = [0u8; 32];
        id1[..4].copy_from_slice(&1u32.to_be_bytes());
        let acts = s.on(Event::Applied {
            statement_id: StatementId(id1),
            outcome: PutOutcome::Admitted,
        });
        assert!(!acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        assert_eq!(counted(&acts, TOKEN_ACCORD_BUDGET_STATEMENTS), 1);
        assert_eq!(
            b.statements_in_window(1),
            2,
            "a refused call is not charged"
        );
        // The window closes: the final offer is refused too, nothing is at the
        // store, so the waiter is dropped and counted.
        let have = Frame::Have { entries: vec![] };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 2,
        });
        assert_eq!(counted(&acts, TOKEN_ACCORD_OBJECT_DROPPED), 1);
        assert_eq!(b.bytes_in_use(), 0);
    }

    /// A fresh session for `peer` over a store holding `items`: advertise
    /// them, then serve the peer's `Want` for the first `n`, every statement
    /// 100 bytes. Returns every action seen.
    fn serve_to(peer: &str, items: &[FeedItem], n: usize) -> Vec<Action> {
        let mut s = PeerSession::new(PeerRef::new(peer), fast());
        let first = s.on(Event::LinkUp { now_ms: 0 });
        let mut seen = play(&mut s, items, first);
        let want = Frame::Want {
            ids: items
                .iter()
                .take(n)
                .map(|i| frame::StatementId(i.statement_id.0))
                .collect(),
        };
        let mut queue: VecDeque<Action> = s
            .on(Event::Frame {
                frame: &want,
                now_ms: 1,
            })
            .into();
        while let Some(act) = queue.pop_front() {
            match &act {
                Action::Get { statement_id } => {
                    let it = items
                        .iter()
                        .find(|i| i.statement_id == *statement_id)
                        .unwrap();
                    queue.extend(s.on(Event::Statement {
                        statement_id: *statement_id,
                        found: Some(Statement {
                            statement_id: *statement_id,
                            row_id: it.row_id,
                            bytes: Arc::from(vec![7u8; 100]),
                        }),
                    }));
                }
                Action::AskMayReceive {
                    statement_id,
                    row_id,
                } => queue.extend(s.on(Event::MayReceive {
                    statement_id: *statement_id,
                    row_id: *row_id,
                    answer: MayReceive::Yes,
                })),
                Action::AskMayReceiveMany { items, .. } => queue.extend(
                    s.on(Event::MayReceiveMany {
                        answers: items
                            .iter()
                            .map(|(i, r)| (*i, *r, MayReceive::Yes))
                            .collect(),
                    }),
                ),
                _ => {}
            }
            seen.push(act);
        }
        seen
    }

    /// Two peers of one node: one takes 10 rows and the other 2. Each link's
    /// counts and bytes differ accordingly, and the node total (the sum over
    /// links, which the host's own counters also hold, never evicted) is 12.
    /// Property: PerLinkCountsSumToTheNode (no spec; a measurement property).
    #[test]
    fn two_peers_taking_10_and_2_rows_have_their_own_counts_and_the_node_total_is_12() {
        let items: Vec<FeedItem> = (1..=12).map(|n| item32(n, 2)).collect();
        let x = serve_to("urn:peer:x", &items, 10);
        let y = serve_to("urn:peer:y", &items, 2);
        assert_eq!(counted(&x, TOKEN_ROW_SERVED), 10);
        assert_eq!(counted(&x, TOKEN_ROW_SERVED_BYTES), 1_000);
        assert_eq!(counted(&x, TOKEN_WANT_IDS_RECEIVED), 10);
        assert_eq!(counted(&y, TOKEN_ROW_SERVED), 2);
        assert_eq!(counted(&y, TOKEN_ROW_SERVED_BYTES), 200);
        assert_eq!(counted(&y, TOKEN_WANT_IDS_RECEIVED), 2);
        // Both were advertised all 12 rows (first sync), none of them class 0.
        for acts in [&x, &y] {
            assert_eq!(counted(acts, TOKEN_ADVERTISE_IDS_FIRST_SYNC), 12);
            assert_eq!(counted(acts, TOKEN_ADVERTISE_IDS_CLASS0), 0);
        }
        let node_rows = counted(&x, TOKEN_ROW_SERVED) + counted(&y, TOKEN_ROW_SERVED);
        let node_bytes = counted(&x, TOKEN_ROW_SERVED_BYTES) + counted(&y, TOKEN_ROW_SERVED_BYTES);
        assert_eq!((node_rows, node_bytes), (12, 1_200));
    }

    /// What a peer wanted and the store does not hold is counted, never told
    /// to the peer as a reason; what the store hands over for this peer is
    /// sent with no second question (`get_for_peer` is the gate).
    #[test]
    fn a_wanted_statement_the_store_does_not_hold_is_counted_and_a_given_one_is_sent_unasked() {
        let items: Vec<FeedItem> = (1..=2).map(|n| item32(n, 2)).collect();
        let mut s = PeerSession::new(peer_a(), fast());
        let first = s.on(Event::LinkUp { now_ms: 0 });
        play(&mut s, &items, first);
        let want = Frame::Want {
            ids: items
                .iter()
                .map(|i| frame::StatementId(i.statement_id.0))
                .collect(),
        };
        let mut seen = s.on(Event::Frame {
            frame: &want,
            now_ms: 1,
        });
        seen.extend(s.on(Event::Statement {
            statement_id: items[0].statement_id,
            found: None,
        }));
        seen.extend(s.on(Event::Statement {
            statement_id: items[1].statement_id,
            found: Some(Statement {
                statement_id: items[1].statement_id,
                row_id: items[1].row_id,
                bytes: Arc::from(&b"x"[..]),
            }),
        }));
        assert_eq!(counted(&seen, TOKEN_SERVE_NOT_FOUND), 1);
        assert_eq!(counted(&seen, TOKEN_ROW_SERVED), 1);
        assert!(
            !seen
                .iter()
                .any(|x| matches!(x, Action::AskMayReceive { .. })),
            "no second gate"
        );
    }

    /// On a slow link the peer re-advertises an id (a pass, or the fresh-page
    /// repeat) before its row lands. A Have for an id with an OUTSTANDING Want
    /// sends no second Want, and if two rows do arrive (the session's own timer
    /// re-wanted a slow row) the second is a duplicate, not unsolicited.
    /// Property: NoAdvertisedRowAbandoned (a re-advertise causes no extra Want).
    #[test]
    fn a_re_advertised_id_with_a_want_outstanding_sends_no_second_want_and_a_late_copy_is_a_duplicate(
    ) {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let id = StatementId([5; 32]);
        let wid = frame::StatementId([5; 32]);
        let have = Frame::Have {
            entries: vec![frame::HaveEntry { id: wid, class: 2 }],
        };
        let wants = |acts: &[Action]| {
            acts.iter()
                .filter(|a| matches!(a, Action::SendClassed { frame: Frame::Want { ids }, .. } if ids.contains(&wid)))
                .count()
        };
        let mut acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 1,
        });
        acts.extend(s.on(Event::Held {
            statement_id: id,
            has: false,
        }));
        assert_eq!(wants(&acts), 1, "the first Have is wanted");
        // The row is slow. The peer re-advertises the same id twice.
        for t in [2u64, 3] {
            let acts = s.on(Event::Frame {
                frame: &have,
                now_ms: t,
            });
            assert_eq!(wants(&acts), 0, "no second Want for an id in flight");
            assert!(
                !acts.iter().any(|a| matches!(a, Action::Has { .. })),
                "and no new store check: it is already known"
            );
        }
        // The row lands and is taken.
        let row = Frame::Row {
            row_id: frame::RowId([6; 32]),
            statement_id: wid,
            statement: Arc::from(&b"slow row"[..]),
        };
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: 4,
        });
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        s.on(Event::Applied {
            statement_id: id,
            outcome: PutOutcome::Admitted,
        });
        // A late second copy (two Wants were served) is a duplicate, not
        // unsolicited and not applied.
        let acts = s.on(Event::Frame {
            frame: &row,
            now_ms: 5,
        });
        assert!(acts.contains(&Action::Count {
            token: TOKEN_ROW_DUPLICATE
        }));
        assert!(!acts.contains(&Action::Count {
            token: TOKEN_ROW_UNSOLICITED
        }));
        assert!(!acts.iter().any(|a| matches!(a, Action::Apply { .. })));
    }

    /// With the store's newer door a bundle that arrives before its cited rows
    /// is KEPT (answered Held) and completes by itself. That is applied, like a
    /// Held row: counted once, never offered again, and not dropped at the
    /// window's end. Property: AccordReachesAStranger.
    #[test]
    fn an_object_answered_held_is_counted_applied_once_and_never_offered_again() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let f = object_frame(7, &[b"bundle"]);
        offer(&mut s, &f, 1);
        let held = PutOutcome::Held {
            waiting_on: crate::store_port::WaitKind::MissingRow(RowId([9; 32])),
        };
        let acts = s.on(Event::AppliedObject {
            object_id: ObjectId([7; 32]),
            outcome: held,
        });
        assert_eq!(counted(&acts, TOKEN_ACCORD_OBJECT_APPLIED), 1);
        // A row is admitted later: the object is not offered again.
        offer(&mut s, &accord_row(1, 20), 2);
        let mut id1 = [0u8; 32];
        id1[..4].copy_from_slice(&1u32.to_be_bytes());
        let acts = s.on(Event::Applied {
            statement_id: StatementId(id1),
            outcome: PutOutcome::Admitted,
        });
        assert!(!acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        // The window ends: no final offer and no drop.
        let have = Frame::Have { entries: vec![] };
        let acts = s.on(Event::Frame {
            frame: &have,
            now_ms: 3,
        });
        assert!(!acts.iter().any(|a| matches!(a, Action::ApplyObject { .. })));
        assert_eq!(counted(&acts, TOKEN_ACCORD_OBJECT_DROPPED), 0);
        // A stray second answer is orphaned, not a second applied.
        let acts = s.on(Event::AppliedObject {
            object_id: ObjectId([7; 32]),
            outcome: PutOutcome::Admitted,
        });
        assert_eq!(counted(&acts, TOKEN_ACCORD_OBJECT_APPLIED), 0);
        assert_eq!(counted(&acts, TOKEN_ACCORD_OBJECT_ORPHAN_ANSWER), 1);
    }

    /// A page of N feed items makes exactly ONE `may_receive_many` call, and
    /// its answers give the same outcomes as N single asks: class 0 is
    /// advertised first, a wait is kept for retry, a No is skipped silently.
    /// Property: RequiredBeforeAnyWalk.
    #[test]
    fn a_page_of_items_is_one_store_call_with_the_outcomes_of_single_asks() {
        let mut net = Net::new();
        let zero: &[u8] = b"accord row";
        let zr = net.n[A].store.ids_for(zero).unwrap().1;
        net.n[A].store.set_class_of_row(zr, 0);
        let wait_row = net.n[A].store.ids_for(b"waits").unwrap().1;
        net.n[A].store.hold_until(wait_row, RowId([9; 32]));
        let no_row = net.n[A].store.ids_for(b"private").unwrap().1;
        net.n[A].store.set_audience(
            no_row,
            Audience::Keys(BTreeSet::from([PeerRef::new("urn:other")])),
        );
        for i in 0..20u8 {
            net.put(A, &[b'r', i, 1]);
        }
        let (waiting_id, _) = net.put(A, b"waits");
        net.put(A, b"private");
        let (zs, _) = net.put(A, zero);
        let before = net.n[A].store.may_receive_many_calls();
        net.link_up();
        // 23 items fit one page (limit 64) per class feed: one call per class
        // page read, never one per item.
        let calls = net.n[A].store.may_receive_many_calls() - before;
        assert!(calls <= 3, "{calls} calls for 23 items");
        let first = have_log(&net, A).remove(0);
        assert_eq!(first, vec![(zs, 0)], "class 0 first");
        assert_eq!(net.n[A].s.waiting(), 1, "the wait is kept, not a No");
        assert!(net.log.iter().all(|(_, f)| !names(f, waiting_id)));
        assert!(net.count(A, TOKEN_ADVERTISE_WITHHELD) >= 1);
    }

    /// The default body of `may_receive_many` is the loop of single asks.
    #[test]
    fn the_default_may_receive_many_equals_the_loop_of_single_asks() {
        let m = crate::store_port::mem::MemStore::new(IdRule::Sha256);
        let mut ids = Vec::new();
        for i in 0..5u8 {
            let b = [b'd', i];
            ids.push(m.ids_for(&b).unwrap().0);
            block_on(m.put(Arc::from(&b[..]), None)).unwrap();
        }
        ids.push(StatementId([9; 32]));
        let peer = PeerRef::new("urn:p");
        let many = block_on(m.may_receive_many(&peer, &ids)).unwrap();
        let mut single = Vec::new();
        for id in &ids {
            single.push(block_on(m.may_receive(&peer, id)).unwrap());
        }
        assert_eq!(many, single);
    }
    // ------------------------------------------------ re-ask of withheld rows

    /// A scripted store: a feed of items and a set of ids it answers `No` for.
    struct Script {
        items: Vec<FeedItem>,
        no: BTreeSet<StatementId>,
    }

    impl Script {
        fn answer(&self, id: StatementId) -> MayReceive {
            if self.no.contains(&id) {
                MayReceive::No(RefusalName::new("not-in-audience"))
            } else {
                MayReceive::Yes
            }
        }

        /// Answer every read, ask and get until the session is quiet.
        fn run(&self, s: &mut PeerSession, first: Vec<Action>) -> Vec<Action> {
            self.run_hold(s, first, &mut Vec::new(), false)
        }

        /// Like `run`; with `keep` the batched asks are not answered but
        /// pushed to `held`, for the test to answer in the order it chooses.
        fn run_hold(
            &self,
            s: &mut PeerSession,
            first: Vec<Action>,
            held: &mut Vec<Vec<(StatementId, RowId)>>,
            keep: bool,
        ) -> Vec<Action> {
            let mut seen = Vec::new();
            let mut queue: VecDeque<Action> = first.into();
            while let Some(act) = queue.pop_front() {
                match &act {
                    Action::ReadFeed {
                        class,
                        cursor,
                        limit,
                    } => {
                        let mut it = self
                            .items
                            .iter()
                            .filter(|i| class.is_none_or(|c| i.class == c))
                            .filter(|i| cursor.is_none_or(|c| i.cursor > c))
                            .cloned();
                        let page: Vec<FeedItem> = it.by_ref().take(*limit).collect();
                        let more = it.next().is_some();
                        queue.extend(s.on(Event::FeedPage { items: page, more }));
                    }
                    Action::AskMayReceive {
                        statement_id,
                        row_id,
                    } => queue.extend(s.on(Event::MayReceive {
                        statement_id: *statement_id,
                        row_id: *row_id,
                        answer: self.answer(*statement_id),
                    })),
                    Action::AskMayReceiveMany { items, .. } if keep => held.push(items.clone()),
                    Action::AskMayReceiveMany { items, .. } => queue.extend(
                        s.on(Event::MayReceiveMany {
                            answers: items
                                .iter()
                                .map(|(i, r)| (*i, *r, self.answer(*i)))
                                .collect(),
                        }),
                    ),
                    Action::Get { statement_id } => {
                        let row = self
                            .items
                            .iter()
                            .find(|i| i.statement_id == *statement_id)
                            .map(|i| i.row_id);
                        queue.extend(s.on(Event::Statement {
                            statement_id: *statement_id,
                            found: row.map(|row_id| Statement {
                                statement_id: *statement_id,
                                row_id,
                                bytes: Arc::from(&b"x"[..]),
                            }),
                        }));
                    }
                    _ => {}
                }
                seen.push(act);
            }
            seen
        }

        fn up(&self, s: &mut PeerSession, now_ms: u64) -> Vec<Action> {
            let first = s.on(Event::LinkUp { now_ms });
            self.run(s, first)
        }

        fn tick(&self, s: &mut PeerSession, now_ms: u64) -> Vec<Action> {
            let first = s.on(Event::Tick { now_ms });
            self.run(s, first)
        }

        fn changed(&self, s: &mut PeerSession) -> Vec<Action> {
            let first = s.on(Event::StoreChanged);
            self.run(s, first)
        }
    }

    fn tally(acts: &[Action], token: &'static str) -> u64 {
        acts.iter()
            .map(|a| match a {
                Action::Count { token: t } if *t == token => 1,
                Action::CountBy { token: t, n } if *t == token => *n,
                _ => 0,
            })
            .sum()
    }

    fn have_ids(acts: &[Action]) -> BTreeSet<StatementId> {
        classed(acts)
            .into_iter()
            .filter_map(|(_, f)| match f {
                Frame::Have { entries } => Some(entries),
                _ => None,
            })
            .flatten()
            .map(|e| StatementId(e.id.0))
            .collect()
    }

    fn sid(n: u8) -> StatementId {
        StatementId([n; 32])
    }

    /// Catches a `No` that is final for the whole session: a room's row is
    /// withheld, a membership row (class 1) is admitted, the row is asked
    /// again, and once the store says `Yes` it is advertised and served.
    /// With the answer still `No` nothing is sent and exactly one pass ran.
    #[test]
    fn a_withheld_row_is_asked_again_when_a_class_1_row_lands_then_advertised_and_served() {
        let mut st = Script {
            items: vec![item(1, 2)],
            no: BTreeSet::from([sid(1)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let acts = st.up(&mut s, 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_WITHHELD), 1);
        assert!(have_ids(&acts).is_empty());
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0);

        // A class 1 row lands, the answer is still No.
        st.items.push(item(2, 1));
        s.on(Event::Tick { now_ms: 2_000 });
        let acts = st.changed(&mut s);
        // The wake owes a pass and the fresh row owes another; the second
        // waits out the interval.
        assert!(tally(&acts, TOKEN_ADVERTISE_REASK_TRIGGER) >= 1);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "one pass");
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_ASKED), 1);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_YES), 0);
        assert_eq!(
            have_ids(&acts),
            BTreeSet::from([sid(2)]),
            "only the new row"
        );

        // The pass owed behind it runs once the interval has passed; still No.
        let acts = st.tick(&mut s, 3_000);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_YES), 0);
        assert!(have_ids(&acts).is_empty());

        // The audience widens: another class 1 row lands, the answer is Yes.
        st.no.clear();
        st.items.push(item(3, 1));
        let acts = st.tick(&mut s, 4_000);
        assert_eq!(
            tally(&acts, TOKEN_ADVERTISE_REASK_PASS),
            0,
            "no trigger yet"
        );
        let acts = st.changed(&mut s);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_YES), 1);
        assert!(have_ids(&acts).contains(&sid(1)), "the row is advertised");

        // The peer wants it: it is served.
        let want = Frame::Want {
            ids: vec![frame::StatementId([1; 32])],
        };
        let first = s.on(Event::Frame {
            frame: &want,
            now_ms: 4_100,
        });
        let acts = st.run(&mut s, first);
        assert!(
            classed(&acts)
                .iter()
                .any(|(c, f)| *c == 2 && matches!(f, Frame::Row { .. })),
            "{acts:?}"
        );
    }

    /// Catches a re-read of old pages (the repeating pass) being taken for a
    /// fresh class 1 row, which would re-ask on a timer instead of on a change.
    #[test]
    fn a_repeating_pass_re_reading_class_1_rows_is_not_a_trigger() {
        let st = Script {
            items: vec![item(1, 2), item(2, 1)],
            no: BTreeSet::from([sid(1)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let acts = st.up(&mut s, 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_WITHHELD), 1);
        let first_triggers = tally(&acts, TOKEN_ADVERTISE_REASK_TRIGGER);
        // The first walk read the class 1 row before the class 2 one: the
        // withheld set was empty then, so nothing was owed.
        assert_eq!(first_triggers, 0);
        let acts = st.tick(&mut s, 31_000);
        assert_eq!(tally(&acts, TOKEN_READVERTISE_PASS), 1);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_TRIGGER), 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0);
    }

    /// Catches triggers that are not rate-bounded: five in quick succession
    /// make one pass now and exactly one more once the interval has passed.
    #[test]
    fn five_quick_triggers_make_one_pass_and_at_most_one_more() {
        let mut st = Script {
            items: vec![item(1, 2)],
            no: BTreeSet::from([sid(1)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        st.up(&mut s, 0);
        let mut passes = 0;
        for n in 0..5u8 {
            st.items.push(item(10 + n, 1));
            st.tick(&mut s, 2_000 + u64::from(n));
            let acts = st.changed(&mut s);
            passes += tally(&acts, TOKEN_ADVERTISE_REASK_PASS);
        }
        assert_eq!(passes, 1, "one pass for the burst");
        let acts = st.tick(&mut s, 2_000 + 1_000);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "one more");
        let acts = st.tick(&mut s, 9_000);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0, "and no more");
    }

    /// Catches a trigger that arrives while a pass has questions outstanding
    /// being lost or run at once: it is one more pass after the first ends.
    #[test]
    fn a_trigger_during_a_pass_schedules_exactly_one_more_after_it() {
        let mut st = Script {
            items: vec![item(1, 2)],
            no: BTreeSet::from([sid(1)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        st.up(&mut s, 0);
        st.items.push(item(2, 1));
        s.on(Event::Tick { now_ms: 2_000 });
        // Feed the trigger's pages by hand and hold the re-ask answer back.
        let mut acts = s.on(Event::StoreChanged);
        let mut held: Option<Vec<(StatementId, RowId)>> = None;
        let mut queue: VecDeque<Action> = acts.drain(..).collect();
        let mut passes = 0;
        while let Some(act) = queue.pop_front() {
            passes += tally(std::slice::from_ref(&act), TOKEN_ADVERTISE_REASK_PASS);
            match &act {
                Action::ReadFeed {
                    class,
                    cursor,
                    limit,
                } => {
                    let mut it = st
                        .items
                        .iter()
                        .filter(|i| class.is_none_or(|c| i.class == c))
                        .filter(|i| cursor.is_none_or(|c| i.cursor > c))
                        .cloned();
                    let page: Vec<FeedItem> = it.by_ref().take(*limit).collect();
                    let more = it.next().is_some();
                    queue.extend(s.on(Event::FeedPage { items: page, more }));
                }
                Action::AskMayReceiveMany { items, .. } => {
                    if items.iter().any(|(i, _)| *i == sid(1)) {
                        held = Some(items.clone());
                    } else {
                        queue.extend(
                            s.on(Event::MayReceiveMany {
                                answers: items
                                    .iter()
                                    .map(|(i, r)| (*i, *r, MayReceive::Yes))
                                    .collect(),
                            }),
                        );
                    }
                }
                _ => {}
            }
        }
        assert_eq!(passes, 1);
        let held = held.expect("the pass asked");
        // A second trigger while the first pass is out, and a third.
        for n in 0..2u8 {
            st.items.push(item(20 + n, 1));
            let first = s.on(Event::StoreChanged);
            let acts = st.run(&mut s, first);
            assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0, "pass is out");
        }
        // The answer comes (still No); time has passed: exactly one more.
        s.on(Event::Tick { now_ms: 3_500 });
        let acts = s.on(Event::MayReceiveMany {
            answers: held.iter().map(|(i, r)| (*i, *r, st.answer(*i))).collect(),
        });
        let acts = st.run(&mut s, acts);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "{acts:?}");
        let acts = st.tick(&mut s, 9_000);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0);
    }

    /// The session after `s` on the next link to the same peer.
    fn next_link(s: PeerSession) -> PeerSession {
        PeerSession::resume(s.into_kept(), ReplicateConfig::default())
    }

    /// Three rows the peer may not have, on a link replaced six times, 20 s
    /// apart, with a change of the store on each.
    fn withheld_over_six_links() -> (Script, PeerSession, u64) {
        let items: Vec<FeedItem> = (1..=3).map(|n| item32(n, 2)).collect();
        let mut st = Script {
            no: items.iter().map(|i| i.statement_id).collect(),
            items,
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let mut now = 0;
        for link in 0..6u32 {
            st.up(&mut s, now);
            st.items.push(item32(100 + link, 1));
            st.changed(&mut s);
            for sec in 1..=20 {
                st.tick(&mut s, now + sec * 1_000);
            }
            now += 20_000;
            if link < 5 {
                s = next_link(s);
            }
        }
        (st, s, now)
    }

    /// Catches #1229: the ids of rows withheld from a peer go with its link,
    /// and the re-read that finds them again waited like one for an
    /// overflowed set, up to ten minutes after a few links. A peer that comes
    /// into a room then is offered the room's rows within seconds.
    #[test]
    fn rows_withheld_are_offered_soon_after_the_link_was_replaced_a_few_times() {
        let (mut st, mut s, now) = withheld_over_six_links();
        st.no.clear();
        let mut have = have_ids(&st.changed(&mut s));
        for sec in 1..=3 {
            have.extend(have_ids(&st.tick(&mut s, now + sec * 1_000)));
        }
        for n in 1..=3 {
            assert!(have.contains(&item32(n, 2).statement_id), "row {n} waits");
        }
    }

    /// Catches a change that no session saw: the peer comes into the room
    /// after one link ended and before the next is up, and nothing changes
    /// afterwards.
    #[test]
    fn rows_withheld_are_offered_when_the_change_came_between_two_links() {
        let (mut st, s, now) = withheld_over_six_links();
        let mut s = next_link(s);
        st.no.clear();
        let mut have = have_ids(&st.up(&mut s, now));
        for sec in 1..=3 {
            have.extend(have_ids(&st.tick(&mut s, now + sec * 1_000)));
        }
        for n in 1..=3 {
            assert!(have.contains(&item32(n, 2).statement_id), "row {n} waits");
        }
    }

    /// Catches a new link that is filled with ids the peer has long had: with
    /// a few rows withheld, every link began with the whole feed's ids again.
    /// On a slow line that took ten seconds, and a message written meanwhile
    /// waited behind it. The rows withheld are asked about at this node's own
    /// store; the peer hears of none.
    #[test]
    fn a_new_link_costs_the_peer_nothing_for_the_rows_withheld_from_it() {
        let (st, mut s, mut now) = withheld_over_six_links();
        // The last rows are offered a second time (a `Have` has no answer).
        for sec in 1..=120 {
            st.tick(&mut s, now + sec * 1_000);
        }
        now += 120_000;
        for link in 0..4 {
            s = next_link(s);
            let mut acts = st.up(&mut s, now);
            for sec in 1..=5 {
                acts.extend(st.tick(&mut s, now + sec * 1_000));
            }
            now += 5_000;
            assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_REWALK), 0, "link {link}");
            assert_eq!(have_ids(&acts), BTreeSet::new(), "link {link}");
        }
    }

    fn overflow_case(count: u32, cap: usize) {
        let mut st = Script {
            items: (1..=count).map(|n| item32(n, 2)).collect(),
            no: (1..=count).map(|n| item32(n, 2).statement_id).collect(),
        };
        let cfg = ReplicateConfig {
            max_withheld: cap,
            ..ReplicateConfig::default()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        let acts = st.up(&mut s, 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_WITHHELD), u64::from(count));
        assert!(have_ids(&acts).is_empty());
        let over = count as usize > cap;
        assert_eq!(
            tally(&acts, TOKEN_ADVERTISE_WITHHELD_DROPPED),
            if over {
                u64::from(count) - cap as u64
            } else {
                0
            }
        );
        st.no.clear();
        st.items.push(item32(count + 1, 1));
        s.on(Event::Tick { now_ms: 2_000 });
        let acts = st.changed(&mut s);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1);
        assert_eq!(
            tally(&acts, TOKEN_ADVERTISE_REASK_REWALK),
            u64::from(over),
            "a re-walk exactly when the set overflowed"
        );
        let have = have_ids(&acts);
        for n in 1..=count {
            assert!(have.contains(&item32(n, 2).statement_id), "row {n} lost");
        }
    }

    /// Catches rows lost when more were withheld than the set holds: every
    /// one is still asked again after a trigger (by re-walking the feed).
    #[test]
    fn more_withheld_rows_than_the_bound_are_all_asked_again_after_a_trigger() {
        overflow_case(10, 4);
    }

    /// The same at the default bound, with a count past it.
    #[test]
    fn fifteen_hundred_withheld_rows_all_come_back_after_a_trigger() {
        overflow_case(1_500, ReplicateConfig::default().max_withheld);
    }

    /// Catches #1182: with an overflowed withheld set and fresh class 1 rows
    /// arriving every second, each re-ask was a whole-feed re-walk on the
    /// re-ask clock (one per 30 s at its top). Re-walks are now spaced on the
    /// repeating-pass clock, doubling, so twelve minutes see a handful.
    #[test]
    fn an_overflowed_set_under_a_stream_of_fresh_rows_is_re_walked_a_handful_of_times() {
        let count = 1_500u32;
        let mut st = Script {
            items: (1..=count).map(|n| item32(n, 2)).collect(),
            no: (1..=count).map(|n| item32(n, 2).statement_id).collect(),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let acts = st.up(&mut s, 0);
        assert!(tally(&acts, TOKEN_ADVERTISE_WITHHELD_DROPPED) > 0);
        let mut rewalks = 0u64;
        let mut fresh = count;
        for sec in 1..=720u64 {
            fresh += 1;
            st.items.push(item32(fresh, 1));
            let acts = st.tick(&mut s, sec * 1_000);
            rewalks += tally(&acts, TOKEN_ADVERTISE_REASK_REWALK);
            let acts = st.changed(&mut s);
            rewalks += tally(&acts, TOKEN_ADVERTISE_REASK_REWALK);
            let acts = st.tick(&mut s, sec * 1_000 + 500);
            rewalks += tally(&acts, TOKEN_ADVERTISE_REASK_REWALK);
        }
        // 30 s, then 60, 120, 240 and 480 s apart (the top is 600 s).
        assert!((1..=6).contains(&rewalks), "re-walks in 12 min: {rewalks}");
        // A row that turns Yes is still found: by the next re-walk.
        st.no.clear();
        let mut found = false;
        for sec in 721..=2_000u64 {
            fresh += 1;
            st.items.push(item32(fresh, 1));
            let mut acts = st.tick(&mut s, sec * 1_000);
            acts.extend(st.changed(&mut s));
            acts.extend(st.tick(&mut s, sec * 1_000 + 500));
            if have_ids(&acts).contains(&item32(1, 2).statement_id) {
                found = true;
                break;
            }
        }
        assert!(found, "the first withheld row came back once allowed");
    }

    /// And within the bound no re-walk is made: the set alone answers.
    #[test]
    fn within_the_bound_a_pass_asks_the_set_and_does_not_re_walk() {
        overflow_case(10, 64);
    }

    fn answers(
        items: &[(StatementId, RowId)],
        a: &MayReceive,
    ) -> Vec<(StatementId, RowId, MayReceive)> {
        items.iter().map(|(i, r)| (*i, *r, a.clone())).collect()
    }

    fn no() -> MayReceive {
        MayReceive::No(RefusalName::new("not-in-audience"))
    }

    /// Catches a change that comes while the withheld set is empty and a
    /// question is out: the `No` that comes back was answered before the
    /// change, and nothing would ask it again.
    #[test]
    fn a_no_for_a_question_put_before_a_wake_is_asked_again_though_the_set_was_empty() {
        let st = Script {
            items: vec![item(1, 2)],
            no: BTreeSet::new(),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let mut held = Vec::new();
        let first = s.on(Event::LinkUp { now_ms: 0 });
        st.run_hold(&mut s, first, &mut held, true);
        assert_eq!(held.len(), 1, "the advertise question is out");
        // The audience changes: a wake with nothing withheld yet.
        let first = s.on(Event::StoreChanged);
        let acts = st.run_hold(&mut s, first, &mut held, true);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0);
        // The old answer comes back: No (it was given before the change).
        let first = s.on(Event::MayReceiveMany {
            answers: answers(&held[0], &no()),
        });
        let acts = st.run(&mut s, first);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "{acts:?}");
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_YES), 1);
        assert!(have_ids(&acts).contains(&sid(1)));
    }

    /// Catches a change consumed by a pass that was already running: a page
    /// asked before the change returns its `No` after the pass began, and the
    /// pass cannot have covered it. One more pass follows, after the interval.
    #[test]
    fn a_no_returning_after_a_pass_began_for_a_question_put_before_the_change_is_asked_again() {
        let st = Script {
            items: vec![item(1, 2), item(2, 2)],
            no: BTreeSet::new(),
        };
        let cfg = ReplicateConfig {
            feed_page_limit: 1,
            ..ReplicateConfig::default()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        let mut held = Vec::new();
        let first = s.on(Event::LinkUp { now_ms: 0 });
        st.run_hold(&mut s, first, &mut held, true);
        let first = s.on(Event::MayReceiveMany {
            answers: answers(&held[0], &no()),
        });
        st.run_hold(&mut s, first, &mut held, true);
        assert_eq!(held.len(), 2, "page two's question is out");
        // The change: a pass over the one withheld id begins.
        let first = s.on(Event::StoreChanged);
        let acts = st.run_hold(&mut s, first, &mut held, true);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1);
        assert_eq!(held.len(), 3);
        let first = s.on(Event::MayReceiveMany {
            answers: answers(&held[2], &MayReceive::Yes),
        });
        let acts = st.run(&mut s, first);
        assert!(have_ids(&acts).contains(&sid(1)));
        // Page two's old answer: No. Inside the interval nothing runs yet.
        let first = s.on(Event::MayReceiveMany {
            answers: answers(&held[1], &no()),
        });
        let acts = st.run(&mut s, first);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 0);
        let acts = st.tick(&mut s, 1_000);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "{acts:?}");
        assert!(have_ids(&acts).contains(&sid(2)));
    }

    /// Catches an audience that changes with no new class 0 or 1 feed item
    /// (a held statement concluding): the wake alone owes the pass.
    #[test]
    fn a_wake_with_rows_withheld_and_no_new_feed_item_asks_them_again() {
        let mut st = Script {
            items: vec![item(1, 2)],
            no: BTreeSet::from([sid(1)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let acts = st.up(&mut s, 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_WITHHELD), 1);
        st.no.clear();
        let acts = st.changed(&mut s);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_REASK_PASS), 1, "{acts:?}");
        assert!(have_ids(&acts).contains(&sid(1)));
    }

    // ---- a slow path: late rows and a peer still delivering ----

    fn have_of(ids: &[StatementId]) -> Frame {
        Frame::Have {
            entries: ids
                .iter()
                .map(|i| frame::HaveEntry {
                    id: to_wire(*i),
                    class: 2,
                })
                .collect(),
        }
    }

    fn row_of(id: StatementId) -> Frame {
        Frame::Row {
            row_id: frame::RowId([9; 32]),
            statement_id: to_wire(id),
            statement: Arc::from(&b"late"[..]),
        }
    }

    /// Have `ids`, the store holds none: they are wanted.
    fn want_all(s: &mut PeerSession, ids: &[StatementId], now: u64) {
        s.on(Event::Frame {
            frame: &have_of(ids),
            now_ms: now,
        });
        for id in ids {
            s.on(Event::Held {
                statement_id: *id,
                has: false,
            });
        }
    }

    /// Tick until the store is asked whether it kept `id` (its want timed out
    /// twice, it was owed, and its time came). The answer is NOT given.
    fn until_checked(s: &mut PeerSession, id: StatementId, now: &mut u64) {
        for _ in 0..40 {
            *now += 1_001;
            let acts = s.on(Event::Tick { now_ms: *now });
            if acts
                .iter()
                .any(|x| matches!(x, Action::Has { statement_id } if *statement_id == id))
            {
                return;
            }
        }
        panic!("the owed statement was never checked");
    }

    /// Catches the loop a slow path made (two NATed nodes syncing through a
    /// seat counted hundreds of `mesh_row_unsolicited`): a row that arrives
    /// while the store is being asked about its owed statement, or while the
    /// statement waits in the backlog to be wanted again, was dropped as
    /// unsolicited and wanted once more. It is the row asked for: taken,
    /// counted late, and not wanted again. A row only advertised and never
    /// wanted is still unsolicited.
    #[test]
    fn a_row_that_comes_while_its_statement_is_checked_or_queued_again_is_taken() {
        // While the store is asked.
        let mut s = PeerSession::new(peer_a(), fast());
        let mut now = 0u64;
        s.on(Event::LinkUp { now_ms: now });
        let x = StatementId([6; 32]);
        want_all(&mut s, &[x], now);
        until_checked(&mut s, x, &mut now);
        let acts = s.on(Event::Frame {
            frame: &row_of(x),
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 0, "{acts:?}");
        assert_eq!(counted(&acts, TOKEN_ROW_LATE_ACCEPTED), 1, "{acts:?}");
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        // The store's late answer does not want it again.
        let acts = s.on(Event::Held {
            statement_id: x,
            has: false,
        });
        assert!(wants_in(&acts).is_empty(), "{acts:?}");
        s.on(Event::Applied {
            statement_id: x,
            outcome: PutOutcome::Admitted,
        });
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.owed(), 0);

        // While it waits in the backlog to be wanted again (one slot, taken).
        let mut s = PeerSession::new(
            peer_a(),
            ReplicateConfig {
                max_in_flight: 1,
                ..fast()
            },
        );
        let mut now = 0u64;
        s.on(Event::LinkUp { now_ms: now });
        let (x, y, z) = (
            StatementId([6; 32]),
            StatementId([7; 32]),
            StatementId([8; 32]),
        );
        want_all(&mut s, &[x], now);
        until_checked(&mut s, x, &mut now);
        // Another want takes the slot before the store answers about x.
        want_all(&mut s, &[y], now);
        let acts = s.on(Event::Held {
            statement_id: x,
            has: false,
        });
        assert!(wants_in(&acts).is_empty(), "x waits for a slot: {acts:?}");
        // z is advertised and queued, never wanted.
        want_all(&mut s, &[z], now);
        let acts = s.on(Event::Frame {
            frame: &row_of(x),
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 0, "{acts:?}");
        assert_eq!(counted(&acts, TOKEN_ROW_LATE_ACCEPTED), 1, "{acts:?}");
        assert!(acts.iter().any(|a| matches!(a, Action::Apply { .. })));
        let acts = s.on(Event::Frame {
            frame: &row_of(z),
            now_ms: now,
        });
        assert_eq!(counted(&acts, TOKEN_ROW_UNSOLICITED), 1, "{acts:?}");
        assert_eq!(counted(&acts, TOKEN_ROW_LATE_ACCEPTED), 0, "{acts:?}");
        assert!(!acts.iter().any(|a| matches!(a, Action::Apply { .. })));
    }

    /// Catches a batch on a slow path read as lost: with many wants out and
    /// the peer delivering them one after another, each want's own clock ran
    /// out and it was asked for a second time (the peer then serves it twice).
    /// A want is late only when no wanted row has come for the timeout; and a
    /// want that has waited the longest timeout is late whatever else came.
    #[test]
    fn a_want_is_not_late_while_the_peer_keeps_delivering() {
        let cfg = ReplicateConfig {
            want_timeout_max_ms: 9_000,
            ..fast()
        };
        let mut s = PeerSession::new(peer_a(), cfg);
        s.on(Event::LinkUp { now_ms: 0 });
        let ids: Vec<StatementId> = (1..=6).map(|n| StatementId([n; 32])).collect();
        want_all(&mut s, &ids, 0);
        assert_eq!(s.in_flight(), 6);
        // A row every 2 s: each want outlives the 3 s base, none is late.
        let mut now = 0u64;
        let mut retried = 0;
        for id in &ids[..4] {
            now += 2_000;
            let mut acts = s.on(Event::Tick { now_ms: now });
            acts.extend(s.on(Event::Frame {
                frame: &row_of(*id),
                now_ms: now,
            }));
            acts.extend(s.on(Event::Applied {
                statement_id: *id,
                outcome: PutOutcome::Admitted,
            }));
            retried += counted(&acts, TOKEN_WANT_TIMEOUT_RETRY);
            assert!(wants_in(&acts).is_empty(), "asked again at {now}: {acts:?}");
        }
        assert_eq!(retried, 0);
        assert_eq!(now, 8_000);
        // The longest timeout (9 s) is past for the two still out, though a
        // row came a moment ago: each is asked for once more.
        now = 9_100;
        let acts = s.on(Event::Tick { now_ms: now });
        assert_eq!(counted(&acts, TOKEN_WANT_TIMEOUT_RETRY), 2, "{acts:?}");
        // And a peer gone silent is late after the base timeout.
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        want_all(&mut s, &ids[..2], 0);
        s.on(Event::Frame {
            frame: &row_of(ids[0]),
            now_ms: 2_000,
        });
        let acts = s.on(Event::Tick { now_ms: 4_000 });
        assert_eq!(counted(&acts, TOKEN_WANT_TIMEOUT_RETRY), 0, "{acts:?}");
        let acts = s.on(Event::Tick { now_ms: 5_100 });
        assert_eq!(counted(&acts, TOKEN_WANT_TIMEOUT_RETRY), 1, "{acts:?}");
    }

    /// Catches a re-ask pass run for every store change of a catch-up (a
    /// syncing node ran one about twice a second): while passes find nothing
    /// newly allowed the gap between them doubles, up to
    /// `reask_max_interval_ms`. A withheld row whose audience opens is still
    /// advertised, within that longest gap, and the gap is then the shortest.
    #[test]
    fn a_burst_of_changes_with_nothing_newly_allowed_runs_ever_fewer_re_ask_passes() {
        let mut st = Script {
            items: vec![item(1, 2), item(2, 2)],
            no: BTreeSet::from([sid(1), sid(2)]),
        };
        let mut s = PeerSession::new(peer_a(), ReplicateConfig::default());
        let acts = st.up(&mut s, 0);
        assert_eq!(tally(&acts, TOKEN_ADVERTISE_WITHHELD), 2);
        // A store change every 100 ms for a minute; the answers stay `No`.
        let mut now = 0u64;
        let mut passes = 0;
        while now < 60_000 {
            now += 100;
            let mut acts = st.tick(&mut s, now);
            acts.extend(st.changed(&mut s));
            passes += tally(&acts, TOKEN_ADVERTISE_REASK_PASS);
        }
        // Gaps of 1, 1, 1, 2, 4, 8, 16 and 30 s: eight passes, not sixty.
        assert!((6..=9).contains(&passes), "passes in a minute: {passes}");
        // One audience opens: it is advertised within the longest gap.
        st.no.remove(&sid(1));
        let end = now + 30_200;
        let mut advertised = false;
        while now < end && !advertised {
            now += 100;
            let mut acts = st.tick(&mut s, now);
            acts.extend(st.changed(&mut s));
            advertised = have_ids(&acts).contains(&sid(1));
        }
        assert!(advertised, "the opened row was never advertised");
        // A pass that found a `Yes` puts the gap back to the shortest: the
        // other row, opened now, goes out within about a second.
        st.no.clear();
        let end = now + 1_300;
        let mut advertised = false;
        while now < end && !advertised {
            now += 100;
            let mut acts = st.tick(&mut s, now);
            acts.extend(st.changed(&mut s));
            advertised = have_ids(&acts).contains(&sid(2));
        }
        assert!(advertised, "after a Yes the gap is the shortest again");
    }

    // ---- a late reader's re-want ----

    fn wants_in(acts: &[Action]) -> Vec<StatementId> {
        classed(acts)
            .into_iter()
            .filter_map(|(_, f)| match f {
                Frame::Want { ids } => Some(ids.iter().map(from_wire).collect::<Vec<_>>()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn session_up() -> PeerSession {
        let mut s = PeerSession::new(crate::store_port::PeerRef::new("urn:p"), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        s
    }

    /// Would catch a re-want that is not sent, or sent for an id already
    /// wanted: a held statement is asked for once, and a second ask for the
    /// same id while it is out sends nothing.
    #[test]
    fn a_re_want_asks_for_each_held_statement_once() {
        let mut s = session_up();
        let id = StatementId([7; 32]);
        let a = s.on(Event::WantAgain { ids: vec![id] });
        assert_eq!(wants_in(&a), vec![id]);
        assert_eq!(counted(&a, TOKEN_REWANT_SENT), 1);
        assert_eq!(s.in_flight(), 1);
        let again = s.on(Event::WantAgain { ids: vec![id] });
        assert!(wants_in(&again).is_empty(), "already out");
    }

    /// Would catch a re-want lost to a check in flight (the late reader's
    /// live witness lost its tries this way): the peer's `Have` names the id,
    /// the store is asked whether it holds it, and the re-want lands before
    /// the answer. Once the answer (held) comes, the `Want` goes out; and a
    /// not-held answer wants it the ordinary way, once.
    #[test]
    fn a_re_want_that_lands_while_its_id_is_checked_is_sent_after_the_check() {
        for held in [true, false] {
            let mut s = session_up();
            let id = StatementId([7; 32]);
            let have = Frame::Have {
                entries: vec![frame::HaveEntry {
                    id: to_wire(id),
                    class: 2,
                }],
            };
            s.on(Event::Frame {
                frame: &have,
                now_ms: 0,
            });
            let a = s.on(Event::WantAgain { ids: vec![id] });
            assert!(wants_in(&a).is_empty(), "not before the check");
            let b = s.on(Event::Held {
                statement_id: id,
                has: held,
            });
            let mut wants = wants_in(&b);
            let mut t = 0;
            while wants.is_empty() && t < 10_000 {
                t += 100;
                wants = wants_in(&s.on(Event::Tick { now_ms: t }));
            }
            assert_eq!(wants, vec![id], "held: {held}");
        }
    }

    /// Would catch a re-want that is owed: a `Miss`, or no answer, ends it
    /// there. The late reader's own bound is the only retry.
    #[test]
    fn a_re_want_that_is_missed_or_unanswered_is_never_owed() {
        let mut s = session_up();
        let (missed, silent) = (StatementId([1; 32]), StatementId([2; 32]));
        s.on(Event::WantAgain {
            ids: vec![missed, silent],
        });
        let miss = Frame::Miss {
            ids: vec![to_wire(missed)],
            retry_after_ms: 100,
        };
        let a = s.on(Event::Frame {
            frame: &miss,
            now_ms: 10,
        });
        assert_eq!(counted(&a, TOKEN_REWANT_MISSED), 1);
        assert_eq!(s.in_flight(), 1);
        assert_eq!(s.owed(), 0);
        // The other gets no answer at all, well past two want timeouts.
        let mut missed_total = 0u64;
        for t in [4_000, 8_000, 12_000, 16_000] {
            let a = s.on(Event::Tick { now_ms: t });
            missed_total += counted(&a, TOKEN_REWANT_MISSED);
            assert!(wants_in(&a).is_empty(), "never sent again at {t}");
        }
        assert_eq!(missed_total, 1);
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.owed(), 0);
    }

    /// The ordinary want has the same slow-link case and is already safe: a
    /// want that timed out twice is owed (kept, asked for later), and its row
    /// landing then is the answer, applied, never unsolicited.
    #[test]
    fn an_ordinary_want_answered_after_two_timeouts_is_still_taken() {
        let mut s = session_up();
        let id = StatementId([6; 32]);
        let have = Frame::Have {
            entries: vec![frame::HaveEntry {
                id: to_wire(id),
                class: 2,
            }],
        };
        s.on(Event::Frame {
            frame: &have,
            now_ms: 1,
        });
        s.on(Event::Held {
            statement_id: id,
            has: false,
        });
        let mut t = 2;
        while s.owed() == 0 && t < 200_000 {
            t += 1_000;
            s.on(Event::Tick { now_ms: t });
        }
        assert_eq!(s.owed(), 1, "timed out twice: owed");
        let row = Frame::Row {
            row_id: row_to_wire(RowId([4; 32])),
            statement_id: to_wire(id),
            statement: Arc::from(&b"slow"[..]),
        };
        let a = s.on(Event::Frame {
            frame: &row,
            now_ms: t + 1,
        });
        assert_eq!(counted(&a, TOKEN_ROW_UNSOLICITED), 0);
        assert!(a.iter().any(|x| matches!(x, Action::Apply { .. })));
    }

    /// The remembered set of timed-out re-wants is bounded: the 65th forgets
    /// the oldest and says so by name; that one's late row is unsolicited.
    #[test]
    fn the_late_re_want_set_is_bounded_and_the_overflow_is_counted() {
        let mut s = session_up();
        let ids: Vec<StatementId> = (0..=64u8)
            .map(|n| {
                let mut b = [0u8; 32];
                b[0] = n;
                b[1] = 1;
                StatementId(b)
            })
            .collect();
        let mut forgotten = 0;
        let mut t = 0;
        for id in &ids {
            s.on(Event::WantAgain { ids: vec![*id] });
            while s.in_flight() > 0 {
                t += 1_000;
                let acts = s.on(Event::Tick { now_ms: t });
                forgotten += counted(&acts, TOKEN_REWANT_LATE_FORGOTTEN);
            }
        }
        assert_eq!(forgotten, 1, "the 65th pushed the oldest out");
        let row = |id: StatementId| Frame::Row {
            row_id: row_to_wire(RowId([4; 32])),
            statement_id: to_wire(id),
            statement: Arc::from(&b"late"[..]),
        };
        let a = s.on(Event::Frame {
            frame: &row(ids[0]),
            now_ms: t + 1,
        });
        assert!(
            !a.iter().any(|x| matches!(x, Action::Apply { .. })),
            "forgotten: not taken"
        );
        let a = s.on(Event::Frame {
            frame: &row(ids[64]),
            now_ms: t + 2,
        });
        assert_eq!(counted(&a, TOKEN_REWANT_LATE_TAKEN), 1);
    }

    /// Would catch a re-want on a dead link: nothing is sent.
    #[test]
    fn a_re_want_answered_after_its_timeout_is_still_taken() {
        let mut s = session_up();
        let id = StatementId([5; 32]);
        s.on(Event::WantAgain { ids: vec![id] });
        let mut t = 0;
        while s.in_flight() > 0 {
            t += 1_000;
            s.on(Event::Tick { now_ms: t });
        }
        let row = Frame::Row {
            row_id: row_to_wire(RowId([4; 32])),
            statement_id: to_wire(id),
            statement: Arc::from(&b"late"[..]),
        };
        let a = s.on(Event::Frame {
            frame: &row,
            now_ms: t + 1,
        });
        assert_eq!(
            counted(&a, TOKEN_ROW_UNSOLICITED),
            0,
            "late, not unsolicited"
        );
        assert!(a.iter().any(|x| matches!(x, Action::Apply { .. })));
    }

    #[test]
    fn a_re_want_with_no_link_sends_nothing() {
        let mut s = PeerSession::new(crate::store_port::PeerRef::new("urn:p"), fast());
        let a = s.on(Event::WantAgain {
            ids: vec![StatementId([3; 32])],
        });
        assert!(wants_in(&a).is_empty());
        assert_eq!(s.in_flight(), 0);
    }

    /// The peer offers `id`, the store does not hold it, the row comes, and
    /// the store refuses it with `name`, not retryable.
    fn refused_once(s: &mut PeerSession, id: StatementId, name: &str, t: u64) -> Vec<Action> {
        let have = Frame::Have {
            entries: vec![frame::HaveEntry {
                id: to_wire(id),
                class: 2,
            }],
        };
        s.on(Event::Frame {
            frame: &have,
            now_ms: t,
        });
        s.on(Event::Held {
            statement_id: id,
            has: false,
        });
        s.on(Event::Tick { now_ms: t + 1 });
        let sent = Frame::Row {
            row_id: row_to_wire(RowId([8; 32])),
            statement_id: to_wire(id),
            statement: Arc::from(&b"bytes"[..]),
        };
        s.on(Event::Frame {
            frame: &sent,
            now_ms: t + 2,
        });
        s.on(Event::Applied {
            statement_id: id,
            outcome: PutOutcome::Refused {
                name: RefusalName::new(name),
                retryable: false,
            },
        })
    }

    /// The wants a session sends after a store change: up to the first, or
    /// none within 2 s (past every retry backoff). The store answers each "do you
    /// hold it?" with no, as for a refused statement.
    fn wants_after_change(s: &mut PeerSession, mut t: u64) -> (Vec<StatementId>, u64) {
        fn answer(s: &mut PeerSession, acts: Vec<Action>, wants: &mut Vec<StatementId>) {
            wants.extend(wants_in(&acts));
            for x in acts {
                if let Action::Has { statement_id } = x {
                    let more = s.on(Event::Held {
                        statement_id,
                        has: false,
                    });
                    answer(s, more, wants);
                }
            }
        }
        let mut wants = Vec::new();
        let acts = s.on(Event::StoreChanged);
        answer(s, acts, &mut wants);
        // Up to the first want, well inside the want timeout (the row is then
        // delivered by the caller); with none, past every retry backoff.
        for _ in 0..20 {
            if !wants.is_empty() {
                break;
            }
            t += 100;
            let acts = s.on(Event::Tick { now_ms: t });
            answer(s, acts, &mut wants);
        }
        (wants, t)
    }

    /// The times at which a refused statement is asked for again while the
    /// store changes every `every` ms, up to `until`; from `lands` on the
    /// store takes it.
    fn asked_while_the_store_changes(every: u64, until: u64, lands: u64) -> (Vec<u64>, bool) {
        let mut s = session_up();
        let id = StatementId([4; 32]);
        refused_once(&mut s, id, "author_not_concluded", 10);
        let (mut asked, mut taken) = (Vec::new(), false);
        let mut t = 100;
        while t <= until && !taken {
            let mut acts = s.on(Event::Tick { now_ms: t });
            if t % every == 0 {
                acts.extend(s.on(Event::StoreChanged));
            }
            let mut queue: VecDeque<Action> = acts.into();
            while let Some(act) = queue.pop_front() {
                if let Action::Has { statement_id } = act {
                    queue.extend(s.on(Event::Held {
                        statement_id,
                        has: false,
                    }));
                    continue;
                }
                if !wants_in(std::slice::from_ref(&act)).contains(&id) {
                    continue;
                }
                asked.push(t);
                let sent = Frame::Row {
                    row_id: row_to_wire(RowId([8; 32])),
                    statement_id: to_wire(id),
                    statement: Arc::from(&b"bytes"[..]),
                };
                queue.extend(s.on(Event::Frame {
                    frame: &sent,
                    now_ms: t,
                }));
                taken = t >= lands;
                let outcome = if taken {
                    PutOutcome::Admitted
                } else {
                    PutOutcome::Refused {
                        name: RefusalName::new("author_not_concluded"),
                        retryable: false,
                    }
                };
                queue.extend(s.on(Event::Applied {
                    statement_id: id,
                    outcome,
                }));
            }
            t += 100;
        }
        (asked, taken)
    }

    /// Catches #1231: a device joining over a slow line. Its store changes
    /// every 300 ms, and the row that lets the refused one be taken lands
    /// after 12 s. Three asks were gone in two seconds and the row was given
    /// up for the life of the link. It is taken now, within a gap.
    #[test]
    fn a_row_refused_until_a_later_one_lands_is_taken_however_often_the_store_changes() {
        let (asked, taken) = asked_while_the_store_changes(300, 60_000, 12_000);
        assert!(taken, "given up after {asked:?}");
        assert!(*asked.last().unwrap() < 24_000, "{asked:?}");
    }

    /// Catches the price of that without a bound: a statement the store will
    /// never take, in a store that never rests, is asked for less and less.
    #[test]
    fn a_row_never_taken_is_asked_for_a_few_times_an_hour_at_most() {
        let day = 24 * 3_600_000;
        let (asked, _) = asked_while_the_store_changes(1_000, day, u64::MAX);
        let first_hour = asked.iter().filter(|t| **t < 3_600_000).count();
        assert!((10..=14).contains(&first_hour), "{first_hour}");
        assert!(asked.len() < 14 + 2 * 24, "in a day: {}", asked.len());
        for w in asked.windows(2).skip(1) {
            assert!(w[1] - w[0] >= REFUSED_GAP_MS, "{asked:?}");
        }
    }

    /// Would catch a refusal that depends only on arrival order left as a
    /// half-row for the life of the link (the store refuses a statement whose
    /// sibling row has not concluded yet, and the peer is never asked again
    /// while the link stays up). A refused statement is asked for again after
    /// a later store change, and only after a change: with no change it is
    /// not asked again. A deletion duty (`purge_tombstoned`) is never asked
    /// again.
    #[test]
    fn a_refused_statement_is_asked_again_after_a_store_change_and_only_then() {
        let mut s = session_up();
        let id = StatementId([4; 32]);
        let a = refused_once(&mut s, id, "author_not_concluded", 10);
        assert_eq!(counted(&a, TOKEN_ROW_REFUSED), 1);
        let mut t = 20;
        let mut quiet = Vec::new();
        for _ in 0..40 {
            t += 100;
            quiet.extend(wants_in(&s.on(Event::Tick { now_ms: t })));
        }
        assert!(quiet.is_empty(), "no change, no ask: {quiet:?}");
        for round in 1..=3 {
            // Past the gap, so that the ask answers this change.
            t += refused_gap(4);
            s.on(Event::Tick { now_ms: t });
            let (w, t2) = wants_after_change(&mut s, t);
            assert_eq!(w, vec![id], "asked again after change {round}");
            t = t2;
            let sent = Frame::Row {
                row_id: row_to_wire(RowId([8; 32])),
                statement_id: to_wire(id),
                statement: Arc::from(&b"bytes"[..]),
            };
            s.on(Event::Frame {
                frame: &sent,
                now_ms: t,
            });
            let a = s.on(Event::Applied {
                statement_id: id,
                outcome: PutOutcome::Refused {
                    name: RefusalName::new("author_not_concluded"),
                    retryable: false,
                },
            });
            assert_eq!(counted(&a, TOKEN_ROW_REFUSED), 1);
        }
        t += refused_gap(6);
        let quiet = wants_in(&s.on(Event::Tick { now_ms: t }));
        assert!(quiet.is_empty(), "no change, no ask: {quiet:?}");
        // A deletion duty is final at once.
        let mut s = session_up();
        let gone = StatementId([5; 32]);
        refused_once(&mut s, gone, crate::store_port::PURGE_TOMBSTONED, 10);
        let (w, _) = wants_after_change(&mut s, 20);
        assert!(w.is_empty(), "a deletion duty is not asked again: {w:?}");
    }

    /// Would catch a deletion duty that is retried: a row refused as
    /// `purge_tombstoned` is final, counted, and handed up to be remembered
    /// across sessions; another refusal is final but not that.
    #[test]
    fn a_purge_tombstoned_refusal_is_final_and_asks_to_be_remembered() {
        for (name, tombstoned) in [("purge_tombstoned", true), ("bad", false)] {
            let mut s = session_up();
            let id = StatementId([9; 32]);
            let row = RowId([8; 32]);
            let have = Frame::Have {
                entries: vec![frame::HaveEntry {
                    id: to_wire(id),
                    class: 2,
                }],
            };
            s.on(Event::Frame {
                frame: &have,
                now_ms: 1,
            });
            s.on(Event::Held {
                statement_id: id,
                has: false,
            });
            let want = s.on(Event::Tick { now_ms: 2 });
            let _ = want;
            let sent = Frame::Row {
                row_id: row_to_wire(row),
                statement_id: to_wire(id),
                statement: Arc::from(&b"bytes"[..]),
            };
            s.on(Event::Frame {
                frame: &sent,
                now_ms: 3,
            });
            let a = s.on(Event::Applied {
                statement_id: id,
                outcome: PutOutcome::Refused {
                    name: RefusalName::new(name),
                    retryable: false,
                },
            });
            let noted = a
                .iter()
                .any(|x| matches!(x, Action::NoteFinal { statement_id } if *statement_id == id));
            assert_eq!(noted, tombstoned, "{name}");
            assert_eq!(
                counted(&a, TOKEN_ROW_PURGE_TOMBSTONED_FINAL),
                u64::from(tombstoned),
                "{name}"
            );
            assert_eq!(counted(&a, TOKEN_ROW_REFUSED), 1, "{name}");
        }
    }

    /// Would catch an offered id that does not run the path a `Have` runs: ids
    /// the host learned of are checked, wanted lowest class first, and a
    /// repeated or already-wanted id is not wanted twice.
    #[test]
    fn an_offer_runs_the_path_a_have_runs_and_wants_each_id_once() {
        let mut s = PeerSession::new(peer_a(), fast());
        s.on(Event::LinkUp { now_ms: 0 });
        let acts = s.on(Event::Offer {
            entries: vec![
                (StatementId([2; 32]), 2),
                (StatementId([1; 32]), 0),
                (StatementId([2; 32]), 2),
            ],
        });
        let asked: Vec<u8> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Has { statement_id } => Some(statement_id.0[0]),
                _ => None,
            })
            .collect();
        assert_eq!(
            asked,
            vec![1, 2],
            "class 0 first, the repeat not asked twice"
        );
        let acts = s.on(Event::Held {
            statement_id: StatementId([1; 32]),
            has: false,
        });
        assert!(
            classed(&acts)
                .iter()
                .any(|(c, f)| *c == 0 && matches!(f, Frame::Want { ids } if ids.len() == 1)),
            "{acts:?}"
        );
        // An id offered again while it is wanted is not asked about again.
        let acts = s.on(Event::Offer {
            entries: vec![(StatementId([1; 32]), 0)],
        });
        assert!(!acts.iter().any(|a| matches!(a, Action::Has { .. })));
        // An id the store holds is not wanted.
        let acts = s.on(Event::Held {
            statement_id: StatementId([2; 32]),
            has: true,
        });
        assert!(classed(&acts).is_empty());
    }

    // ------------------------------------------------- kept sessions (#1117)

    impl Net {
        /// End `who`'s session as a node does: keep only what a resume needs,
        /// and run the next link on a session resumed from it.
        fn keep_and_resume(&mut self, who: usize) -> KeptSession {
            let cfg = self.n[who].s.cfg.clone();
            let peer = self.n[who].s.peer().clone();
            let s = std::mem::replace(&mut self.n[who].s, PeerSession::new(peer, cfg.clone()));
            let kept = s.into_kept();
            self.n[who].s = PeerSession::resume(kept.clone(), cfg);
            // The withheld ids and their order, and nothing else.
            assert_eq!(self.n[who].s.id_set_len(), 2 * kept.withheld_len());
            assert_eq!(self.n[who].s.queue_capacity(), 0);
            kept
        }

        /// End `who`'s session and lose it, as an eviction does: the next link
        /// runs on a new session.
        fn evict(&mut self, who: usize) {
            let cfg = self.n[who].s.cfg.clone();
            let peer = self.n[who].s.peer().clone();
            self.n[who].s = PeerSession::new(peer, cfg);
        }
    }

    /// Catches a kept session that holds id sets or their buffers: one that
    /// ended mid-exchange with every set filled (withheld, waiting, wanted,
    /// classes, recent rows) is kept as cursors and the withheld ids, and
    /// marks what the dropped sets owe (a re-read for the `Waiting` ones).
    #[test]
    fn a_session_that_ends_is_kept_compact_with_its_id_sets_empty_and_freed() {
        let mut net = Net::new();
        let secret = b"secret row";
        let srow = net.n[A].store.ids_for(secret).unwrap().1;
        net.n[A].store.set_audience(
            srow,
            Audience::Keys(BTreeSet::from([PeerRef::new("urn:other")])),
        );
        net.put(A, secret);
        let (x, dep) = (b"x waits on dep", b"dep");
        let x_row = net.n[A].store.ids_for(x).unwrap().1;
        let dep_row = net.n[A].store.ids_for(dep).unwrap().1;
        net.n[A].store.hold_until(x_row, dep_row);
        net.put(A, x);
        for i in 0..400u16 {
            let [hi, lo] = i.to_be_bytes();
            net.put(A, &[b'k', hi, lo]);
        }
        net.link_up();
        // Part of the exchange: rows are wanted and in flight on both sides.
        for _ in 0..6 {
            if net.wire.is_empty() {
                break;
            }
            net.deliver(0);
        }
        net.settle();
        // The link outlives the repeat: what crossed is not owed again.
        net.run_ticks(31);
        assert!(net.n[A].s.id_set_len() > 400, "{}", net.n[A].s.id_set_len());
        assert!(net.n[A].s.queue_capacity() > 0);
        assert!(net.n[B].s.id_set_len() > 0);
        assert_eq!(net.n[A].s.waiting(), 1);
        assert!(!net.n[A].s.withheld.is_empty());
        let cursor = net.n[A].s.cursor;
        let cclass = net.n[A].s.cclass;
        let passes = net.n[A].s.passes_run;
        net.link_down();
        let kept = net.keep_and_resume(A);
        net.keep_and_resume(B);
        assert_eq!(kept.withheld_len(), net.n[A].s.withheld.len());
        assert!(kept.withheld_len() > 0);
        assert!(!kept.rewalk_owed(), "the No ids are kept: nothing to find");
        assert_eq!(
            kept.reread_from(),
            Some(net.n[A].s.readv_from),
            "the dropped Waiting item owes a re-read from the first page"
        );
        let resumed = &net.n[A].s;
        assert_eq!(resumed.cursor, cursor);
        assert_eq!(resumed.cclass, cclass);
        assert_eq!(resumed.passes_run, passes);
        assert!(kept.bytes() < 2_048, "{}", kept.bytes());
    }

    /// Catches a resumed session that starts over (re-advertising the whole
    /// feed as a first sync) or that fails to converge: it carries on from its
    /// cursors, rows already held are never sent again, and new rows arrive.
    #[test]
    fn a_resumed_session_continues_from_its_cursors_and_converges() {
        let mut net = Net::new();
        let mut first = Vec::new();
        for i in 0..40u8 {
            first.push(net.put(A, &[b'f', i]).0);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.ids(B).len(), 40);
        let first_sync = net.count(A, TOKEN_ADVERTISE_IDS_FIRST_SYNC);
        net.link_down();
        let kept = net.keep_and_resume(A);
        net.keep_and_resume(B);
        assert!(!kept.rewalk_owed());
        assert_eq!(kept.reread_from(), None);
        let mut second = Vec::new();
        for i in 0..40u8 {
            second.push(net.put(A, &[b's', i]).0);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.ids(A), net.ids(B));
        assert_eq!(net.ids(B).len(), 80);
        for id in first.iter().chain(&second) {
            assert_eq!(net.rows_sent(A, *id), 1, "{id}");
        }
        assert_eq!(
            net.count(A, TOKEN_ADVERTISE_IDS_FIRST_SYNC),
            first_sync,
            "a resumed session is not a first sync"
        );
    }

    /// Catches a message that waits half a minute after a server between two
    /// people restarted (#1214). It was advertised into a link that was dead
    /// already, and so was the repeat that was due just then; the next link
    /// took it for repeated and offered nothing until its own first pass.
    #[test]
    fn a_row_whose_both_copies_went_into_a_dead_link_is_offered_on_the_next_at_once() {
        let mut net = Net::new();
        for i in 0..10u8 {
            net.put(A, &[b'h', i]);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.ids(B).len(), 10);
        // The server between them is gone, and nobody knows. The link layer
        // finds out ten seconds after the repeat.
        let (id, _) = net.put(A, b"written after the restart");
        net.wire.clear();
        let rewinds = net.count(A, TOKEN_ADVERTISE_REWIND);
        let mut left = 10;
        while left > 0 {
            net.now += 1_000;
            let now_ms = net.now;
            net.feed(A, Event::Tick { now_ms });
            net.feed(B, Event::Tick { now_ms });
            net.wire.clear();
            if net.count(A, TOKEN_ADVERTISE_REWIND) > rewinds {
                left -= 1;
            }
        }
        net.link_down();
        net.keep_and_resume(A);
        net.keep_and_resume(B);
        net.link_up();
        net.drain();
        assert!(net.ids(B).contains(&id), "it waits for the next pass");
    }

    /// Catches the price of that: a link that outlived the repeat is not
    /// doubted, also where the peer is quiet, and the next one does not begin
    /// with what crossed long ago.
    #[test]
    fn what_was_repeated_on_a_link_that_stayed_up_is_not_owed_to_the_next() {
        let mut net = Net::new();
        for i in 0..10u8 {
            net.put(A, &[b'h', i]);
        }
        net.link_up();
        net.settle();
        net.run_ticks(60);
        assert_eq!(net.n[A].s.unproven, None);
        net.link_down();
        let kept = net.keep_and_resume(A);
        assert_eq!(kept.unrefreshed, None);
    }

    /// Catches a dropped set whose ids are never found again: a link that
    /// breaks mid-exchange, again and again, with frames lost and reordered,
    /// each time keeping only the cursors, still delivers every row; the row
    /// withheld at the break flows once its audience widens, and the row
    /// waiting at the break flows once its dependency lands.
    #[test]
    fn rows_withheld_waiting_and_wanted_at_a_break_all_arrive_after_a_compact_resume() {
        let mut net = Net::new();
        net.shuffle = true;
        let secret = b"secret then shared";
        let srow = net.n[A].store.ids_for(secret).unwrap().1;
        net.n[A].store.set_audience(
            srow,
            Audience::Keys(BTreeSet::from([PeerRef::new("urn:other")])),
        );
        let (sid, _) = net.put(A, secret);
        let (x, dep) = (b"x waits on dep".as_slice(), b"dep".as_slice());
        let x_row = net.n[A].store.ids_for(x).unwrap().1;
        let dep_row = net.n[A].store.ids_for(dep).unwrap().1;
        net.n[A].store.hold_until(x_row, dep_row);
        let (xid, _) = net.put(A, x);
        for i in 0..120u8 {
            net.put(A, &[b'w', i]);
        }
        for round in 0..6 {
            net.link_up();
            for _ in 0..(3 + round) {
                if net.wire.is_empty() {
                    break;
                }
                let idx = round % net.wire.len();
                net.deliver(idx);
            }
            net.link_down();
            net.keep_and_resume(A);
            net.keep_and_resume(B);
        }
        net.link_up();
        net.settle();
        assert!(!net.ids(B).contains(&sid));
        assert!(!net.ids(B).contains(&xid));
        assert_eq!(net.ids(B).len(), 120);
        // The audience widens and the dependency lands, both after the
        // sessions were kept compact and resumed.
        net.link_down();
        net.keep_and_resume(A);
        net.keep_and_resume(B);
        net.link_up();
        net.drain();
        // No tick: the store change alone must reach both, through the marks
        // the kept session carries (the `No` ids themselves, a re-read for
        // the `Waiting`), not through the slow repeating pass.
        let mark = net.log.len();
        net.n[A].store.set_audience(srow, Audience::Everyone);
        net.put(A, dep);
        net.drain();
        for id in [sid, xid] {
            assert!(
                net.log[mark..]
                    .iter()
                    .any(|(w, f)| *w == A && matches!(f, Frame::Have { .. }) && names(f, id)),
                "{id} advertised on the change"
            );
        }
        assert_eq!(net.count(A, TOKEN_ADVERTISE_REASK_REWALK), 0);
        net.settle();
        assert_eq!(net.ids(A), net.ids(B));
        assert!(net.ids(B).contains(&sid));
        assert!(net.ids(B).contains(&xid));
    }

    /// Catches a `Waiting` item lost with the dropped retry set: the kept
    /// session marks the feed to be read again, so the store change that
    /// frees the item advertises it at once, with no tick.
    #[test]
    fn a_row_waiting_at_the_break_is_advertised_on_the_change_after_a_compact_resume() {
        let mut net = Net::new();
        let (x, dep) = (b"x waits on dep".as_slice(), b"dep".as_slice());
        let x_row = net.n[A].store.ids_for(x).unwrap().1;
        let dep_row = net.n[A].store.ids_for(dep).unwrap().1;
        net.n[A].store.hold_until(x_row, dep_row);
        let (xid, _) = net.put(A, x);
        for i in 0..20u8 {
            net.put(A, &[b'q', i]);
        }
        net.link_up();
        net.settle();
        assert_eq!(net.n[A].s.waiting(), 1);
        net.link_down();
        let kept = net.keep_and_resume(A);
        net.keep_and_resume(B);
        assert!(!kept.rewalk_owed());
        assert!(kept.reread_from().is_some());
        net.link_up();
        net.drain();
        let mark = net.log.len();
        net.put(A, dep);
        net.drain();
        assert!(
            net.log[mark..]
                .iter()
                .any(|(w, f)| *w == A && matches!(f, Frame::Have { .. }) && names(f, xid)),
            "the waiting row is advertised on the change"
        );
        net.settle();
        assert_eq!(net.ids(A), net.ids(B));
    }

    /// Catches a peer that, its kept session evicted, cannot sync again: a
    /// new session starts from the feed's start, and everything converges
    /// with no held row sent again, whichever side lost its position.
    #[test]
    fn an_evicted_peer_reconnects_and_syncs_from_the_start() {
        for evicted in [A, B] {
            let mut net = Net::new();
            let mut first = Vec::new();
            for i in 0..30u8 {
                first.push(net.put(A, &[b'e', i]).0);
            }
            net.link_up();
            net.settle();
            net.link_down();
            net.evict(evicted);
            net.keep_and_resume(1 - evicted);
            for i in 0..30u8 {
                net.put(A, &[b'n', i]);
            }
            net.put(B, b"from b");
            net.link_up();
            net.settle();
            assert_eq!(net.ids(A), net.ids(B), "evicted {evicted}");
            assert_eq!(net.ids(B).len(), 61);
            for id in &first {
                assert_eq!(net.rows_sent(A, *id), 1, "{id}");
            }
        }
    }

    /// Catches kept state that grows with the feed or with the peers seen:
    /// one node with a large feed, many peers that each sync it whole and
    /// leave. Each live session holds thousands of ids; each kept one is the
    /// same few hundred bytes, and the kept map stays at its cap.
    #[test]
    fn churn_of_peers_that_sync_and_leave_keeps_kept_memory_bounded() {
        use crate::mesh::kept::{KeptSessions, KeptSessionsConfig};
        let rows = 600u16;
        let cap = 8;
        let mut kept_map = KeptSessions::new(KeptSessionsConfig {
            max: cap,
            idle_ms: u64::MAX,
        });
        let base = Arc::new(MemStore::new(IdRule::Sha256));
        for i in 0..rows {
            let [hi, lo] = i.to_be_bytes();
            block_on(base.put(Arc::from(&[b'c', hi, lo][..]), None)).unwrap();
        }
        let mut sizes = BTreeSet::new();
        for p in 0..20usize {
            let mut net = Net::new();
            net.n[A].store = Arc::clone(&base);
            let me = PeerRef::new(&format!("urn:churn:{p}"));
            net.n[A].s = PeerSession::new(me, fast());
            net.link_up();
            net.settle();
            assert_eq!(net.ids(B).len(), usize::from(rows));
            let live = net.n[A].s.id_set_len();
            assert!(live >= usize::from(rows), "{live}");
            net.link_down();
            let cfg = net.n[A].s.cfg.clone();
            let s = std::mem::replace(
                &mut net.n[A].s,
                PeerSession::new(PeerRef::new("urn:gone"), cfg),
            );
            let k = s.into_kept();
            sizes.insert(k.bytes());
            kept_map.keep(k, p as u64);
            assert!(kept_map.len() <= cap);
        }
        let per = *sizes.iter().max().unwrap();
        assert!(per < 2_048, "{per}");
        assert!(kept_map.bytes() <= cap * per);
        assert_eq!(kept_map.evicted(), 20 - cap as u64);
    }
}
