//! The pull core: every pull on the node.
//!
//! Pure: `now_ms` passed in, no I/O, every table bounded, randomness from a
//! seeded xorshift. A thin driver runs the outputs against the store, the hub
//! and the pacer and feeds the answers back. The receive path (a piece, a
//! miss) never waits for the store: the bytes that came are handed on as an
//! action ([`PullOut::Store`]), a run at a time, and the store's answer
//! comes back later ([`PullIn::Stored`]).
//!
//! # The rule (design B.8)
//!
//! **Only this node's own store ends a pull.** The pull ends in exactly two
//! places: the store's plan answer `No`, and the store's final refusal of an
//! adopt (`Refused { retryable: false }`). No frame from any peer can end a
//! pull. A `CBMS` carries no reason, so there is no word to forge; a holder
//! that misses everything is demoted for the pull, and a pull with no holder
//! PARKS on `NoHolder`. The old code ended a pull everywhere on one holder's
//! unauthenticated "withdrawn" reply, so any holder could stop a member from
//! ever receiving a file it was entitled to
//! (`only_the_stores_answer_ends_a_pull`, property `OnlyOwnStoreEndsPull`,
//! wrong variant `holdergone`).
//!
//! # Waits are never refusals
//!
//! A store `Waiting`, a store `Defer`, no holder, a held adopt and a queue for
//! a slot are all PARKS. There is no "fetch failed" end and no bounded retry
//! ladder that gives up (`WaitNeverRefusal`, wrong variant `ladder`).
//!
//! # Verification
//!
//! The store checks each blob against its id, once: the bytes go to it in
//! order as they arrive ([`PullOut::Begin`], [`PullOut::Store`],
//! [`PullOut::Finish`]), in runs of [`PullConfig::store_run`], and this core
//! hashes nothing and holds no blob. Each
//! want writes into a receiver of its own, so the bytes of two holders are
//! never joined and the store's `Mismatch` names its sender: that holder is
//! struck and demoted (`dishonest_strike_limit`). A second want for the same
//! blob goes on until the store has kept it, so a holder that sends other
//! bytes first costs nobody else's want. Only a chunked file's manifest is
//! gathered here and handed over whole ([`PullOut::Adopt`]): the store takes
//! it with its head.
//!
//! # Silence is not a strike
//!
//! A timeout is silence: a live tag with no piece for `piece_silence_ms` is
//! re-wanted from the bytes held, then again after `silence_windows` windows
//! without a piece, and after twice as long each time up to
//! `park_backoff_max_ms` (a want can be lost more than once, and a holder
//! that answers other wants is not retired), and a holder with no answer to any
//! live tag for `silence_windows` windows since its oldest unanswered want is
//! retired for the pull (`PullProgressesWhileAnyHonestHolderAnswers`, wrong
//! variant `timerstrike`: every timeout a strike).
//!
//! # A quiet want whose stream is open is not asked again at its holder
//!
//! A holder that reads streams answers a want on one, and a repeat of a live
//! want makes it start over: it asks its store again, reads the bytes again
//! and opens a new stream at the offset asked. Whatever the first stream had
//! on its way still arrives, and then arrives again. On a stream that is
//! open nothing is lost: what the holder wrote comes, or the stream ends and
//! says so. So a want that is quiet while its holder's stream for it is open
//! here ([`PullIn::InStream`]) is not asked again at that holder. It still
//! moves to another holder with room, as any quiet want does, and after
//! `stream_quiet_waits` such waits it is asked again all the same: a stream
//! held open with nothing on it does not hold a want for good.
//!
//! # A want held at the receive gate moves (CIRISEdge#1153)
//!
//! A want goes out only when this node holds the holder's receipt for that
//! blob; until then the wire holds it and tells the book ([`PullIn::Held`]).
//! The holder was sent nothing, so it is neither silent nor struck. The want
//! goes to another holder at once, and stays only when nobody else can be
//! asked: its receipt's arrival then finds one to send.
//!
//! This is decided per blob. The store lists who holds a file by the receipt
//! for its manifest, so a node that has only begun to pull the file is listed
//! too: two devices of one person list each other while neither has a chunk.
//!
//! The holder question is asked again when the store's mark moves and when a
//! manifest is kept (no receipt can be read as the file's before it). The
//! answer after a change lets every listed holder be asked again for what it
//! lacked.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use super::wire::{BlobFrame, BlobWantEntry, MAX_BLOB_ENTRIES, MAX_BLOB_LEN};
use super::{LinkFacts, RoomRef};
use crate::mesh::frame::RowId as WireRowId;
use crate::store_port::{
    AdoptItem, AdoptOutcome, BlobId, ChunkEntry, Holders, PeerRef, PlanHead, PlanStep, RefusalName,
    RowId, WaitKind, MAX_ADOPT_ITEMS, MAX_HAS_BLOBS,
};

/// A pull started when it was already pulling: it joined.
pub const PULL_JOINED: &str = "blob_pull_joined";
/// A pull refused because `max_parked` are held.
pub const PULL_BUSY: &str = "blob_pull_busy";
/// A piece or miss for a tag the book does not hold (cancelled, retired).
pub const PULL_STALE: &str = "blob_pull_stale";
/// A piece that repeated bytes already held.
pub const PULL_DUPLICATE_PIECE: &str = "blob_pull_duplicate_piece";
/// A piece past the bytes held: a piece was shed. The tag is re-wanted.
pub const PULL_GAP: &str = "blob_pull_gap";
/// A piece whose total is not the plan's length: the holder is demoted.
pub const PULL_BAD_TOTAL: &str = "blob_pull_bad_total";
/// The store said the bytes are not the blob: the sender is struck, and
/// demoted at `dishonest_strike_limit`.
pub const PULL_STORE_MISMATCH: &str = "blob_pull_store_mismatch";
/// A holder demoted after `miss_limit` distinct blobs missed.
pub const PULL_MISS_DEMOTED: &str = "blob_pull_miss_demoted";
/// A holder retired for silence.
pub const PULL_SILENT_RETIRED: &str = "blob_pull_silent_retired";
/// A live tag re-wanted after silence.
pub const PULL_REWANT_SILENCE: &str = "blob_pull_rewant_silence";
/// A want was quiet while its holder's stream for it was open here: it was
/// not asked again at that holder.
pub const PULL_QUIET_IN_STREAM: &str = "blob_pull_quiet_in_stream";
/// A duplicate want sent in the endgame.
pub const PULL_ENDGAME_DUP: &str = "blob_pull_endgame_dup";
/// A holder not tracked because `max_holders` are.
pub const PULL_HOLDERS_FULL: &str = "blob_pull_holders_full";
/// A plan answer the store gave that the book cannot use (bad chunk list).
pub const PULL_PLAN_UNUSABLE: &str = "blob_pull_plan_unusable";
/// A chunk the plan lists that no frame can carry (over the blob limit).
pub const PULL_CHUNK_OVER_WIRE: &str = "blob_pull_chunk_over_wire_limit";
/// A new want waited: the pieces still owed on the live wants fill the
/// window (`PullConfig::pieces_in_flight`).
pub const PULL_WINDOW_FULL: &str = "blob_pull_window_full";
/// A piece dropped because its bytes are already held for its want (a
/// re-sent range): the waste of re-wanting from the first hole to the end.
pub const PULL_RESENT_DROPPED: &str = "blob_pull_resent_piece_dropped";
/// A want's stream ended with a hole: asked again from the first hole.
pub const PULL_HOLE_REWANT: &str = "blob_pull_hole_rewant";
/// A silent want was also asked of another holder.
pub const PULL_SILENCE_SPILL: &str = "blob_pull_silence_spill";
/// A running pull asked for its holders again after the store's mark moved.
pub const PULL_HOLDERS_REASKED: &str = "blob_pull_holders_reasked";
/// A want held for the holder's receipt was taken back: another holder can be
/// asked for the chunk.
pub const PULL_HELD_MOVED: &str = "blob_pull_held_want_moved";
/// A holder retired for the pull: no receipt of its came by the deadline.
pub const PULL_RECEIPT_RETIRED: &str = "blob_pull_receipt_retired";
/// The name a pull ends by when its plan lists a chunk over the blob limit.
pub const PULL_END_CHUNK_OVER_WIRE: &str = "chunk_over_wire_limit";
/// An adopt outcome for a batch the book does not hold.
pub const PULL_STALE_BATCH: &str = "blob_pull_stale_batch";
/// The store's answer for a blob written to it that the book no longer waits
/// for (kept from another holder meanwhile, or its pull is gone).
pub const PULL_STALE_VERDICT: &str = "blob_pull_stale_verdict";
/// An adopt outcome that deferred or asked for a later retry.
pub const PULL_ADOPT_RETRY: &str = "blob_pull_adopt_retry";
/// An active pull got nothing for 30 s, told once per that time. What it waits
/// on is counted beside it, each kind once ([`PullStuck::tokens`]).
pub const PULL_STUCK: &str = "blob_pull_stuck";
/// It waits on a question the store has not answered.
pub const PULL_STUCK_STORE: &str = "blob_pull_stuck_store";
/// No holder it may ask is linked.
pub const PULL_STUCK_NO_HOLDER: &str = "blob_pull_stuck_no_holder";
/// A chunk is asked for and its holder sends nothing.
pub const PULL_STUCK_ASKED: &str = "blob_pull_stuck_asked";
/// A chunk's want is held for its holder's receipt.
pub const PULL_STUCK_HELD: &str = "blob_pull_stuck_held";
/// A chunk is asked of nobody.
pub const PULL_STUCK_UNASKED: &str = "blob_pull_stuck_unasked";
/// A chunk has arrived and is not stored.
pub const PULL_STUCK_UNSTORED: &str = "blob_pull_stuck_unstored";

/// How long an active pull may get nothing before it is told of.
const STUCK_MS: u64 = 30_000;
/// Counter: a pull that got nothing for `STUCK_MS` gave its fetching slot to
/// one that waits.
pub const PULL_SLOT_GIVEN_UP: &str = "blob_pull_slot_given_up";

/// The pull core's limits and delays.
#[derive(Debug, Clone)]
pub struct PullConfig {
    /// Pulls fetching at once, node-wide.
    pub max_pulls: usize,
    /// Slots beside those that only a pull the host asked for takes, so that a
    /// file somebody opens never waits behind files nobody asked for.
    pub host_pulls: usize,
    /// Pulls parked on a wait or queued for a slot (row ids only).
    pub max_parked: usize,
    /// K: chunks in flight per pull.
    pub chunks_in_flight: usize,
    /// Bytes wanted, assembling and adopting per pull.
    pub bytes_in_flight: u64,
    /// The window: the most pieces still owed on the live wants, node-wide,
    /// before a new want goes out. It is for pieces that come as frames of
    /// their own (a holder that writes no streams): such a piece is shed when
    /// the wire's inbox is full. A want's pieces are its remaining bytes
    /// over its link's `piece_max`, so the window is in bytes per link. The
    /// wire sets it under its inbox (three quarters), so what is wanted fits
    /// what the receiver can queue. One want is always allowed: on a
    /// small-piece link one chunk (512 KiB at 300 bytes is about 1,750
    /// pieces) is larger than the window, and there the window alone cannot
    /// stop a shed; the pieces kept past a hole and the re-want from the
    /// first hole at the stream's end carry it (each round keeps more). So
    /// such a holder is asked for one chunk at a time, by every pull of the
    /// node together.
    ///
    /// A holder whose pieces come on a stream is outside the window: a stream
    /// waits for room in the inbox and the link layer holds its sender back,
    /// so nothing is shed and every chunk the other limits allow is asked for
    /// at once. Which it is, the holder's last piece shows; a chunked file's
    /// manifest comes before its chunks and shows it for them.
    pub pieces_in_flight: usize,
    /// Wants out per holder per pull.
    pub per_holder: u32,
    /// Live tags per link, all pulls together.
    pub per_link_wants: usize,
    /// Pending plus in flight at or under this: endgame.
    pub endgame_threshold: usize,
    /// Hash mismatches that demote a holder.
    pub dishonest_strike_limit: u32,
    /// Distinct blobs missed that demote a holder for the pull.
    pub miss_limit: u32,
    /// No piece on a live tag this long: re-want. Still none: again, ever more
    /// rarely.
    pub piece_silence_ms: u64,
    /// A holder is retired after this many windows of silence.
    pub silence_windows: u32,
    /// A want whose holder's stream is open here is not asked again at that
    /// holder for this many quiet waits; after them it is.
    pub stream_quiet_waits: u32,
    /// EWMA weight of the newest round-trip sample.
    pub ewma_alpha: f64,
    /// Chunks per adopt batch.
    pub adopt_batch: usize,
    /// The least bytes handed to the store at once while a blob arrives. A
    /// piece on a link without streams is a few hundred bytes, and each
    /// hand-on is a message to the receiver's task and a call of the store.
    /// A shorter run goes with a blob's first and last bytes, and when the
    /// last hand-on was [`STORE_RUN_WAIT_MS`] ago.
    pub store_run: u32,
    /// Holders per pull.
    pub max_holders: usize,
    /// Chunk entries per plan page.
    pub plan_page: u32,
    /// First wait before a parked pull asks again without a mark.
    pub park_backoff_min_ms: u64,
    /// The longest a parked pull waits without a mark change.
    pub park_backoff_max_ms: u64,
    /// The least time between two asks of a running pull's holder question,
    /// however often the store's mark moves.
    pub holder_reask_min_ms: u64,
    /// The longest a pull parked on its holder question waits between asks.
    pub holder_rescan_max_ms: u64,
}

impl Default for PullConfig {
    fn default() -> Self {
        Self {
            max_pulls: 4,
            host_pulls: 2,
            max_parked: 4096,
            chunks_in_flight: 8,
            bytes_in_flight: 8 * 1024 * 1024,
            pieces_in_flight: 768,
            per_holder: 8,
            per_link_wants: 32,
            endgame_threshold: 2,
            dishonest_strike_limit: 1,
            miss_limit: 3,
            piece_silence_ms: 10_000,
            silence_windows: 3,
            stream_quiet_waits: 2,
            ewma_alpha: 0.3,
            adopt_batch: 16,
            store_run: 16 * 1024,
            max_holders: 64,
            plan_page: 1024,
            park_backoff_min_ms: 5_000,
            park_backoff_max_ms: 300_000,
            holder_reask_min_ms: 2_000,
            holder_rescan_max_ms: 10_000,
        }
    }
}

/// The longest bytes that came in order wait for a run to fill
/// ([`PullConfig::store_run`]) before they are handed to the store, in
/// milliseconds: a slow sender's bytes still reach the receiver often enough
/// that it is not taken for idle.
pub const STORE_RUN_WAIT_MS: u64 = 1_000;

/// Who asked for the pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The host called `pull`.
    Host,
    /// The store listed the row as owed.
    Owed,
}

/// What the book is told.
#[derive(Debug)]
pub enum PullIn<'a> {
    /// Start (or join) the pull of this row's bytes.
    Start {
        /// The row.
        row: RowId,
        /// The room, for the hub's carrier choice.
        room: Option<RoomRef>,
        /// Who asked.
        origin: Origin,
    },
    /// The store's answer to [`PullOut::AskPlan`].
    Plan {
        /// The row.
        row: RowId,
        /// The answer.
        step: PlanStep,
    },
    /// The store's answer to [`PullOut::AskChunks`].
    Chunks {
        /// The row.
        row: RowId,
        /// The first seq asked for.
        from_seq: u32,
        /// The entries.
        entries: Vec<ChunkEntry>,
    },
    /// The store's answer to [`PullOut::AskHolders`].
    Holders {
        /// The row.
        row: RowId,
        /// The answer.
        answer: Holders,
    },
    /// The store's answer to [`PullOut::AskHas`]: after a restart, skip what is held.
    Has {
        /// The row.
        row: RowId,
        /// Each id asked and whether it is held.
        held: Vec<(BlobId, bool)>,
    },
    /// A link to a peer came up (with facts) or went down (`None`).
    Link {
        /// The peer.
        peer: PeerRef,
        /// Its link's facts.
        up: Option<LinkFacts>,
    },
    /// A `CBPC` arrived.
    Piece {
        /// The peer it came from.
        from: PeerRef,
        /// The want's tag.
        tag: u32,
        /// Where the piece starts.
        offset: u32,
        /// The blob's whole stored length.
        total: u32,
        /// The bytes.
        bytes: &'a [u8],
        /// It came on a stream of the link, which waits for room here, and
        /// not as a frame of its own, which is shed when there is none.
        stream: bool,
    },
    /// A `CBMS` arrived. It carries no reason and ends nothing.
    Miss {
        /// The peer it came from.
        from: PeerRef,
        /// The tags not available.
        tags: &'a [u32],
        /// The server's hint (unused: the book never asks that holder for
        /// that blob again in this pull).
        retry_after_ms: u32,
    },
    /// The store's answer to [`PullOut::Adopt`].
    Adopted {
        /// The batch.
        batch: u32,
        /// One outcome per item, in order.
        outcomes: Vec<AdoptOutcome>,
    },
    /// The store's answer for a blob written to it ([`PullOut::Begin`]): one
    /// for each receiver, at its begin (the store decided before every byte
    /// was in) or after its [`PullOut::Finish`].
    Stored {
        /// The receiver.
        recv: u32,
        /// The answer.
        outcome: AdoptOutcome,
    },
    /// The reader wants these chunk positions first.
    Prioritize {
        /// The row.
        row: RowId,
        /// The chunk positions.
        seqs: Range<u32>,
    },
    /// The port's change mark moved.
    StoreChanged,
    /// Time passed.
    Tick,
    /// The wants whose holder has a stream for them open to this node now,
    /// each as `(holder, tag)`. It replaces what was said before.
    InStream {
        /// The wants.
        open: &'a [(PeerRef, u32)],
    },
    /// The wants `tags` to `peer` for `row` are held back at the receive gate,
    /// or being asked about there: that is not silence. Their clocks restart,
    /// so a holder is not retired for a want it was never sent.
    Touch {
        /// The holder the wants are for.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The wants not sent.
        tags: &'a [u32],
    },
    /// The wire holds the wants `tags` to `peer` for `row` back: this node
    /// holds no receipt of the peer for their blobs, so nothing was sent.
    Held {
        /// The holder the wants are for.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The wants held.
        tags: &'a [u32],
    },
    /// The wants `tags` to `peer` for `row` passed the receive gate and went.
    GateOpen {
        /// The holder.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The wants sent.
        tags: &'a [u32],
    },
    /// The last [`PullIn::Holders`] answer lists these nodes by the receipts
    /// held, not as linked peers the row's audience allows.
    Receipted {
        /// The row.
        row: RowId,
        /// The nodes listed.
        peers: &'a [PeerRef],
    },
    /// No receipt of `peer` came for `row` by the wire's deadline: the holder
    /// is retired for this pull. The wire sends this only while another holder
    /// is left ([`PullBook::other_holder_left`]).
    ReceiptLate {
        /// The holder.
        peer: PeerRef,
        /// The row.
        row: RowId,
    },
    /// The wire shed a piece of the live want `tag` from `from` (its inbox
    /// was full). `reached_end`: a shed piece was the stream's last, so the
    /// holder has sent everything and the hole can be asked for now.
    Shed {
        /// The holder.
        from: PeerRef,
        /// The want's tag.
        tag: u32,
        /// A shed piece ended at the blob's total.
        reached_end: bool,
    },
    /// The host cancelled the pull.
    Cancel {
        /// The row.
        row: RowId,
    },
}

/// Why a pull is parked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParkCause {
    /// The store says a key, a grant or a row is not held yet.
    Waiting(WaitKind),
    /// No holder can be asked now.
    NoHolder,
    /// The store says not now.
    Deferred {
        /// The store's hint.
        retry_after_ms: u32,
    },
    /// Waiting for a fetching slot.
    Queued,
}

/// What a pull tells its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullEvent {
    /// The plan is known.
    Planned {
        /// How many chunks.
        chunks: u32,
        /// The plaintext length.
        plain_len: u64,
    },
    /// The pull waits. Not a failure.
    Parked(ParkCause),
    /// The pull is moving again.
    Resumed,
    /// Chunks held so far.
    Progress {
        /// Chunks held.
        chunks_held: u32,
        /// Chunks in the file.
        chunks: u32,
        /// Stored bytes held.
        bytes_held: u64,
        /// The plaintext length.
        plain_len: u64,
    },
    /// Every chunk is held.
    Complete {
        /// The address of the root blob.
        root: BlobId,
    },
    /// The pull ended: the node's own store said so.
    Ended(RefusalName),
}

/// What the book asks for.
#[derive(Debug)]
pub enum PullOut {
    /// Ask the store `blob_plan(row)`.
    AskPlan(RowId),
    /// Ask the store `plan_chunks(row, from_seq, limit)`.
    AskChunks {
        /// The row.
        row: RowId,
        /// The first seq.
        from_seq: u32,
        /// The page size.
        limit: u32,
    },
    /// Ask the store `holders_of(row)`.
    AskHolders(RowId),
    /// Ask the store `has_blobs(ids)` (at most 1,024).
    AskHas {
        /// The row.
        row: RowId,
        /// The ids.
        ids: Vec<BlobId>,
    },
    /// Open a link to this holder (the hub chooses identity or scoped).
    WantLink {
        /// The holder.
        peer: PeerRef,
        /// The room, if any.
        room: Option<RoomRef>,
    },
    /// Send a blob frame as `Class::Control`.
    Send {
        /// The peer.
        to: PeerRef,
        /// The frame (`CBWT` or `CBCN`).
        frame: BlobFrame,
    },
    /// Hand a chunked file's manifest, gathered whole, to the store.
    Adopt {
        /// The batch, echoed in [`PullIn::Adopted`].
        batch: u32,
        /// The row.
        row: RowId,
        /// The items, at most 16.
        items: Vec<AdoptItem>,
    },
    /// Begin to receive a blob at the store (the receive gate, then
    /// `receive_begin`). Every [`PullOut::Store`] with this `recv` follows,
    /// in order. The store's answer, whenever it decides, is one
    /// [`PullIn::Stored`].
    Begin {
        /// The receiver, echoed in [`PullIn::Stored`].
        recv: u32,
        /// The row.
        row: RowId,
        /// The blob.
        id: BlobId,
        /// Its whole stored length, as the sender states it.
        total: u32,
        /// Who sends it.
        from: PeerRef,
    },
    /// The next bytes of that blob, in order (`receive_write`).
    Store {
        /// The receiver.
        recv: u32,
        /// The bytes.
        bytes: Arc<[u8]>,
    },
    /// Every byte was handed on: check and keep (`receive_finish`).
    Finish {
        /// The receiver.
        recv: u32,
    },
    /// Give that blob up (`receive_abort`): its want is gone. No answer is
    /// expected.
    Abort {
        /// The receiver.
        recv: u32,
    },
    /// Tell the host.
    Event {
        /// The row.
        row: RowId,
        /// The event.
        ev: PullEvent,
    },
    /// A pull was refused because `max_parked` are held.
    Busy(RowId),
    /// Call again with a `Tick` at this time.
    WakeAt(u64),
    /// Count this token.
    Count(&'static str),
    /// An active pull that gets nothing, for the log.
    Stuck(PullStuck),
}

/// What an active pull that got nothing for 30 s waits on: counts and states
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullStuck {
    /// The row.
    pub row: RowId,
    /// How long nothing came.
    pub quiet_ms: u64,
    /// It still fetches its manifest, the list of its chunks.
    pub fetching_list: bool,
    /// Store questions that are out.
    pub store_asks: usize,
    /// Chunks stored.
    pub stored: u32,
    /// Chunks that arrived and are not stored.
    pub unstored: usize,
    /// Chunks asked for and not answered.
    pub asked: usize,
    /// Chunks whose only wants are held for a receipt.
    pub held: usize,
    /// Chunks asked of nobody.
    pub unasked: usize,
    /// Holders known.
    pub holders: usize,
    /// Of them, linked.
    pub linked: usize,
    /// Of them, listed by the store for a receipt.
    pub receipted: usize,
    /// Of them, retired for this pull.
    pub retired: usize,
    /// Of them, linked and not retired.
    pub usable: usize,
}

impl PullStuck {
    /// The kinds of wait it is in, as counters.
    #[must_use]
    pub fn tokens(&self) -> Vec<&'static str> {
        [
            (self.store_asks > 0, PULL_STUCK_STORE),
            (self.usable == 0, PULL_STUCK_NO_HOLDER),
            (self.asked > 0, PULL_STUCK_ASKED),
            (self.held > 0, PULL_STUCK_HELD),
            (self.unasked > 0, PULL_STUCK_UNASKED),
            (self.unstored > 0, PULL_STUCK_UNSTORED),
        ]
        .into_iter()
        .filter_map(|(is, token)| is.then_some(token))
        .collect()
    }
}

/// Where a pull is, for the driver and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullState {
    /// Waiting for a fetching slot.
    Queued,
    /// Fetching.
    Active,
    /// Waiting on something. Not a failure.
    Parked(ParkCause),
}

// ------------------------------------------------------------- internals

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Unchecked,
    Open,
    /// Every byte of a want went to the store, whose answer is out
    /// (`Chunk::storing` of them). Other wants for the blob go on.
    Storing,
    /// A manifest, gathered whole, for the next adopt.
    Verified,
    Adopting(u32),
    Retry,
}

struct Chunk {
    id: BlobId,
    stored_len: Option<u32>,
    /// The plaintext the chunk holds, as the plan lists it (a private room's
    /// chunk is sealed: shorter than its stored bytes). Progress counts it.
    plain_len: Option<u32>,
    stage: Stage,
    wants: Vec<(PeerRef, u32)>,
    /// A manifest's bytes, gathered whole, and who sent them.
    bytes: Option<Arc<[u8]>>,
    from: Option<PeerRef>,
    /// Receivers finished whose answer is out.
    storing: u32,
    retry_until: u64,
    attempts: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParkAsk {
    Plan,
    Holders,
    Completion,
}

struct Park {
    cause: ParkCause,
    ask: ParkAsk,
    retry_at: u64,
    backoff: u64,
}

enum PState {
    Queued,
    Active,
    Parked(Park),
}

#[allow(clippy::struct_excessive_bools)] // independent facts of one holder
struct Holder {
    hard: bool,
    soft: bool,
    strikes: u32,
    missed: BTreeSet<BlobId>,
    ewma: Option<f64>,
    in_flight: u32,
    pending_since: Option<u64>,
    listed: bool,
    /// The store listed it by a receipt it holds.
    receipted: bool,
    /// The blobs the receive gate held a want to it for: asked for one of them
    /// only when nobody else can be.
    lacking: BTreeSet<BlobId>,
}

impl Holder {
    fn demoted(&self) -> bool {
        self.hard || self.soft
    }
}

#[allow(clippy::struct_excessive_bools)]
struct Pull {
    room: Option<RoomRef>,
    origin: Origin,
    state: PState,
    head: Option<PlanHead>,
    announced: bool,
    manifest: bool,
    chunks: BTreeMap<u32, Chunk>,
    next_plan_seq: u32,
    awaiting_plan: bool,
    awaiting_chunks: bool,
    awaiting_holders: bool,
    /// The store's mark moved, or a link came up, since the holder question
    /// was last asked: its answer may be older than that.
    holders_due: bool,
    /// The question that is out was asked because of such a change.
    holders_fresh: bool,
    holders_asked_ms: u64,
    awaiting_has: usize,
    held_chunks: u32,
    held_bytes: u64,
    completion_wait: Option<WaitKind>,
    holders: BTreeMap<PeerRef, Holder>,
    holders_known: bool,
    prio: Vec<Range<u32>>,
    batch_out: Option<u32>,
    parked_announced: bool,
    /// Slots it gave up with nothing to show for them since something last
    /// came: who has none goes first.
    given_up: u32,
    /// When something last came for it, or it was last told of as stuck.
    moved_ms: u64,
    /// When something last came for it.
    came_ms: u64,
}

struct LinkEntry {
    facts: LinkFacts,
    live: usize,
    next_tag: u32,
    /// The last piece of this holder came on a stream. Its pieces wait for
    /// room at this node and are never shed, so its wants are outside the
    /// window ([`PullConfig::pieces_in_flight`]).
    streams: bool,
}

#[allow(clippy::struct_excessive_bools)] // independent facts of one want
struct TagState {
    row: RowId,
    seq: u32,
    id: BlobId,
    /// The bytes that came in order, from the blob's start.
    got: u32,
    /// Of them, those not handed to the store: less than a run
    /// ([`PullConfig::store_run`]) between two pieces, but all of a
    /// manifest's, which is gathered whole.
    buf: Vec<u8>,
    /// When bytes were last handed to the store.
    handed_ms: u64,
    /// The store's receiver this want writes into, from its first bytes on.
    recv: Option<u32>,
    total: Option<u32>,
    sent_ms: u64,
    last_ms: u64,
    /// Times it was asked for again for silence since it last was sent or
    /// brought a piece.
    rewants: u32,
    first_piece: bool,
    /// The wire holds this want at the receive gate: it was never sent.
    held: bool,
    /// Pieces kept past a hole, by offset, until the hole fills. Bounded by
    /// the blob's total (each offset once, inside it).
    ahead: BTreeMap<u32, Vec<u8>>,
    /// The bytes in `ahead`.
    ahead_bytes: u32,
    /// The holder's stream for this want reached its end (its last piece
    /// arrived, or was shed): a hole can be asked for without restarting a
    /// stream still flowing.
    ended: bool,
}

/// A holder that can be asked for a chunk.
struct Eligible {
    peer: PeerRef,
    /// Least first: not listed by its receipt, some blob's want held back for
    /// it, its path rank.
    order: (bool, bool, u8),
    ewma: Option<f64>,
    room: bool,
    /// The gate held this chunk's want to it back.
    gated: bool,
}

/// A blob being written to the store for one want.
struct Recv {
    row: RowId,
    seq: u32,
    from: PeerRef,
    /// The live want that writes it; `None` once every byte was handed on.
    tag: Option<u32>,
}

/// The pull core. See the module docs.
pub struct PullBook {
    cfg: PullConfig,
    rng: u64,
    now: u64,
    pulls: BTreeMap<RowId, Pull>,
    queue: VecDeque<RowId>,
    links: HashMap<PeerRef, LinkEntry>,
    tags: HashMap<(PeerRef, u32), TagState>,
    /// The wants whose holder has a stream for them open here, as the wire
    /// last said.
    in_stream: HashSet<(PeerRef, u32)>,
    batches: HashMap<u32, (RowId, Vec<u32>)>,
    next_batch: u32,
    /// The receivers open at the store, one for each want that brought a
    /// byte, and those finished whose answer is out.
    recvs: HashMap<u32, Recv>,
    next_recv: u32,
    /// Receivers whose want went before its last byte: given up at the end
    /// of the call.
    dropped: Vec<u32>,
}

fn wire_row(row: &RowId) -> WireRowId {
    WireRowId(row.0)
}

impl PullBook {
    /// A book with these limits and this seed for tie-breaks.
    #[must_use]
    pub fn new(cfg: PullConfig, seed: u64) -> Self {
        Self {
            cfg,
            rng: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
            now: 0,
            pulls: BTreeMap::new(),
            queue: VecDeque::new(),
            links: HashMap::new(),
            tags: HashMap::new(),
            in_stream: HashSet::new(),
            batches: HashMap::new(),
            next_batch: 0,
            recvs: HashMap::new(),
            next_recv: 0,
            dropped: Vec::new(),
        }
    }

    /// Receivers open at the store or waiting for its answer.
    #[must_use]
    pub fn receivers(&self) -> usize {
        self.recvs.len()
    }

    /// The bytes of blobs on their way that the book holds: pieces past a
    /// hole, a manifest being gathered or waiting for the store, and of a
    /// blob the store receives less than a run
    /// ([`PullConfig::store_run`]).
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        let tags: usize = self
            .tags
            .values()
            .map(|t| t.buf.len() + t.ahead_bytes as usize)
            .sum();
        let gathered: usize = self
            .pulls
            .values()
            .flat_map(|p| p.chunks.values())
            .map(|c| c.bytes.as_ref().map_or(0, |b| b.len()))
            .sum();
        tags + gathered
    }

    /// Where `row`'s pull is, if it is pulling.
    #[must_use]
    pub fn state_of(&self, row: &RowId) -> Option<PullState> {
        self.pulls.get(row).map(|p| match &p.state {
            PState::Queued => PullState::Queued,
            PState::Active => PullState::Active,
            PState::Parked(k) => PullState::Parked(k.cause.clone()),
        })
    }

    /// Pulls tracked (fetching, parked and queued).
    #[must_use]
    pub fn pull_count(&self) -> usize {
        self.pulls.len()
    }

    /// Live wants across the node.
    #[must_use]
    pub fn live_tags(&self) -> usize {
        self.tags.len()
    }

    /// Live wants to one peer.
    #[must_use]
    pub fn live_tags_to(&self, peer: &PeerRef) -> usize {
        self.links.get(peer).map_or(0, |l| l.live)
    }

    /// Chunks of `row` held so far.
    #[must_use]
    pub fn chunks_held(&self, row: &RowId) -> u32 {
        self.pulls.get(row).map_or(0, |p| p.held_chunks)
    }

    /// Chunk table entries held in memory for `row`.
    #[must_use]
    pub fn table_len(&self, row: &RowId) -> usize {
        self.pulls.get(row).map_or(0, |p| p.chunks.len())
    }

    /// Holders tracked for `row`.
    #[must_use]
    pub fn holders_len(&self, row: &RowId) -> usize {
        self.pulls.get(row).map_or(0, |p| p.holders.len())
    }

    /// Whether `peer` is demoted for `row`.
    #[must_use]
    pub fn demoted(&self, row: &RowId, peer: &PeerRef) -> bool {
        self.pulls
            .get(row)
            .and_then(|p| p.holders.get(peer))
            .is_some_and(Holder::demoted)
    }

    /// The pulls the store's owed list started and the host has not asked for
    /// since, in row order.
    #[must_use]
    pub fn owed(&self) -> Vec<RowId> {
        self.pulls
            .iter()
            .filter(|(_, p)| p.origin == Origin::Owed)
            .map(|(r, _)| *r)
            .collect()
    }

    /// Whether the want `tag` to `peer` is still live: for `row` and `id`.
    #[must_use]
    pub fn want_live(&self, peer: &PeerRef, tag: u32, row: &RowId, id: &BlobId) -> bool {
        self.tags
            .get(&(peer.clone(), tag))
            .is_some_and(|t| t.row == *row && t.id == *id)
    }

    /// Whether `row`'s pull has a holder besides `peer` to go on with or to
    /// wait for: not demoted, and linked or known by its receipt.
    #[must_use]
    pub fn other_holder_left(&self, row: &RowId, peer: &PeerRef) -> bool {
        self.pulls.get(row).is_some_and(|p| {
            p.holders.iter().any(|(q, h)| {
                q != peer && !h.demoted() && (h.receipted || self.links.contains_key(q))
            })
        })
    }

    /// When the book next needs a `Tick`.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<u64> {
        let mut at: Option<u64> = None;
        let mut note = |t: u64| at = Some(at.map_or(t, |a| a.min(t)));
        let silence = self.cfg.piece_silence_ms;
        for (row, p) in &self.pulls {
            if let PState::Parked(k) = &p.state {
                note(k.retry_at);
            }
            if matches!(p.state, PState::Active) {
                note(p.moved_ms + STUCK_MS);
                if self.slot_wanted(p) {
                    note(p.came_ms + STUCK_MS);
                }
            }
            if let Some(t) = self.holders_due_at(row, p) {
                note(t);
            }
            for c in p.chunks.values() {
                if c.stage == Stage::Retry {
                    note(c.retry_until);
                }
            }
            for h in p.holders.values() {
                if h.in_flight > 0 {
                    if let Some(t) = h.pending_since {
                        note(t + u64::from(self.cfg.silence_windows) * silence);
                    }
                }
            }
        }
        for t in self.tags.values() {
            note(t.sent_ms.max(t.last_ms) + self.quiet_limit(t));
        }
        at
    }

    /// Something came for the pull of `row`.
    fn came(&mut self, row: &RowId) {
        let now = self.now;
        if let Some(p) = self.pulls.get_mut(row) {
            (p.moved_ms, p.came_ms) = (now, now);
            p.given_up = 0;
        }
    }

    /// Tell of each active pull that got nothing for `STUCK_MS`, once per
    /// that time.
    fn tell_stuck(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        let due: Vec<RowId> = self
            .pulls
            .iter()
            .filter(|(_, p)| {
                matches!(p.state, PState::Active) && now.saturating_sub(p.moved_ms) >= STUCK_MS
            })
            .map(|(r, _)| *r)
            .collect();
        for row in due {
            let Some(p) = self.pulls.get_mut(&row) else {
                continue;
            };
            p.moved_ms = now;
            let s = self.stuck(&row, &self.pulls[&row]);
            out.push(PullOut::Count(PULL_STUCK));
            out.extend(s.tokens().into_iter().map(PullOut::Count));
            out.push(PullOut::Stuck(s));
        }
    }

    fn stuck(&self, row: &RowId, p: &Pull) -> PullStuck {
        let mut s = PullStuck {
            row: *row,
            quiet_ms: self.now.saturating_sub(p.came_ms),
            fetching_list: p.manifest,
            store_asks: usize::from(p.awaiting_plan)
                + usize::from(p.awaiting_chunks)
                + usize::from(p.awaiting_holders)
                + p.awaiting_has
                + usize::from(p.batch_out.is_some()),
            stored: p.held_chunks,
            unstored: 0,
            asked: 0,
            held: 0,
            unasked: 0,
            holders: p.holders.len(),
            linked: 0,
            receipted: 0,
            retired: 0,
            usable: 0,
        };
        for c in p.chunks.values() {
            let sent = |(q, tag): &(PeerRef, u32)| {
                self.tags.get(&(q.clone(), *tag)).is_some_and(|t| !t.held)
            };
            *match c.stage {
                Stage::Storing | Stage::Verified | Stage::Adopting(_) | Stage::Retry => {
                    &mut s.unstored
                }
                Stage::Open if c.wants.iter().any(sent) => &mut s.asked,
                Stage::Open if !c.wants.is_empty() => &mut s.held,
                Stage::Open | Stage::Unchecked => &mut s.unasked,
            } += 1;
        }
        for (q, h) in &p.holders {
            let linked = self.links.contains_key(q);
            s.linked += usize::from(linked);
            s.receipted += usize::from(h.receipted);
            s.retired += usize::from(h.demoted());
            s.usable += usize::from(linked && !h.demoted());
        }
        s
    }

    /// How long the want `t` may be quiet before it is asked for again. A want
    /// asked again once and still quiet may have been lost a second time:
    /// its holder answered others, so it is not retired, and nothing else
    /// would ever ask (CIRISEdge#1153). Each wait is twice the one before, up
    /// to the longest a parked pull waits: a holder slow to decide gets the
    /// time, and one that never answers costs little.
    fn quiet_limit(&self, t: &TagState) -> u64 {
        let silence = self.cfg.piece_silence_ms;
        let Some(doublings) = t.rewants.checked_sub(1) else {
            return silence;
        };
        let first = u64::from(self.cfg.silence_windows) * silence;
        first
            .saturating_mul(2u64.saturating_pow(doublings))
            .min(self.cfg.park_backoff_max_ms.max(first))
    }

    fn rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    /// Feed one input; outputs are appended to `out`.
    pub fn handle(&mut self, now_ms: u64, input: PullIn<'_>, out: &mut Vec<PullOut>) {
        self.now = self.now.max(now_ms);
        match input {
            PullIn::Start { row, room, origin } => self.start(row, room, origin, out),
            PullIn::Plan { row, step } => self.plan(row, step, out),
            PullIn::Chunks {
                row,
                from_seq,
                entries,
            } => self.chunk_page(row, from_seq, &entries, out),
            PullIn::Holders { row, answer } => self.holders(row, answer, out),
            PullIn::Has { row, held } => self.has(row, &held, out),
            PullIn::Link { peer, up } => self.link(&peer, up, out),
            PullIn::Piece {
                from,
                tag,
                offset,
                total,
                bytes,
                stream,
            } => {
                self.came_how(&from, tag, stream);
                self.piece(&from, tag, offset, total, bytes, out);
            }
            PullIn::Miss { from, tags, .. } => self.miss(&from, tags, out),
            PullIn::Adopted { batch, outcomes } => self.adopted(batch, outcomes, out),
            PullIn::Stored { recv, outcome } => self.stored(recv, outcome, out),
            PullIn::Prioritize { row, seqs } => {
                if let Some(p) = self.pulls.get_mut(&row) {
                    p.prio.push(seqs);
                    let n = p.prio.len();
                    if n > 8 {
                        p.prio.drain(..n - 8);
                    }
                }
            }
            PullIn::StoreChanged => self.store_changed(out),
            PullIn::Tick => {
                // First: what the timers ask now is no wait yet.
                self.tell_stuck(out);
                self.timers(out);
                self.give_up_slots(out);
            }
            PullIn::InStream { open } => {
                self.in_stream = open.iter().cloned().collect();
            }
            PullIn::Touch { peer, row, tags } => self.touch(&peer, &row, tags),
            PullIn::Held { peer, row, tags } => self.held(&peer, &row, tags),
            PullIn::GateOpen { peer, row, tags } => self.gate_open(&peer, &row, tags),
            PullIn::Receipted { row, peers } => self.receipted(&row, peers),
            PullIn::ReceiptLate { peer, row } => {
                out.push(PullOut::Count(PULL_RECEIPT_RETIRED));
                self.demote_soft(&row, &peer, out);
            }
            PullIn::Cancel { row } => self.cancel(&row, out),
            PullIn::Shed {
                from,
                tag,
                reached_end,
            } => self.shed(&from, tag, reached_end, out),
        }
        self.settle(out);
        // After every byte handed on in this call: a want that went takes its
        // receiver with it.
        for recv in self.dropped.drain(..) {
            out.push(PullOut::Abort { recv });
        }
        if let Some(at) = self.poll_timeout() {
            out.push(PullOut::WakeAt(at));
        }
    }

    // ---- slots and parking

    fn active_count(&self) -> usize {
        self.pulls
            .values()
            .filter(|p| matches!(p.state, PState::Active))
            .count()
    }

    /// Whether a pull of this origin may take a slot now.
    fn has_slot(&self, origin: Origin) -> bool {
        let extra = match origin {
            Origin::Host => self.cfg.host_pulls,
            Origin::Owed => 0,
        };
        self.active_count() < self.cfg.max_pulls + extra
    }

    /// The waiting pull that goes next, whether or not a slot is free: its
    /// place in the queue. What the host asked for first, then who gave up the
    /// fewest slots, then who waited longest.
    fn first_waiting(&self) -> Option<(usize, &Pull)> {
        self.queue
            .iter()
            .enumerate()
            .filter_map(|(i, r)| self.pulls.get(r).map(|p| (i, p)))
            .filter(|(_, p)| matches!(p.state, PState::Queued))
            .min_by_key(|(i, p)| (p.origin != Origin::Host, p.given_up, *i))
    }

    /// Take the waiting pull that goes next out of the queue, if it has a slot.
    fn next_queued(&mut self) -> Option<RowId> {
        let (at, origin) = self.first_waiting().map(|(i, p)| (i, p.origin))?;
        if !self.has_slot(origin) {
            return None;
        }
        self.queue.remove(at)
    }

    /// Whether the running pull `p` is to leave its slot once it got nothing for
    /// `STUCK_MS`: a pull waits that could take it and has not been given more
    /// turns for nothing than this one, plus one. Files that are all stuck
    /// take turns, each slot changing hands at most once per `STUCK_MS`,
    /// and a file that waited longer for nothing is never starved by one
    /// that just came.
    fn slot_wanted(&self, p: &Pull) -> bool {
        if !matches!(p.state, PState::Active) || p.batch_out.is_some() {
            return false;
        }
        self.first_waiting().is_some_and(|(_, w)| {
            let host = w.origin == Origin::Host;
            (host || self.active_count() <= self.cfg.max_pulls)
                && (host && p.origin != Origin::Host || w.given_up <= p.given_up.saturating_add(1))
        })
    }

    /// Give the slots of pulls that got nothing for `STUCK_MS` to pulls that
    /// wait, the quietest first. What such a pull has out is cancelled, and the
    /// holder asked for a chunk is not asked for that chunk again before the
    /// others were: it goes on from the chunks it has at its next turn. A
    /// holder that answers now and then is never retired, so without this a few
    /// files nobody delivers would stop every other (CIRISEdge#1153).
    fn give_up_slots(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        let mut quiet: Vec<(u64, RowId)> = self
            .pulls
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.came_ms) >= STUCK_MS && self.slot_wanted(p))
            .map(|(r, p)| (p.came_ms, *r))
            .collect();
        quiet.sort_unstable();
        for (_, row) in quiet {
            if self.pulls.get(&row).is_some_and(|p| self.slot_wanted(p)) {
                self.give_up_slot(&row, out);
                if let Some(next) = self.next_queued() {
                    self.activate(&next, out);
                }
                self.queue.push_back(row);
            }
        }
    }

    fn give_up_slot(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let keys: Vec<(PeerRef, u32)> = self
            .tags
            .iter()
            .filter(|(_, t)| t.row == *row)
            .map(|(k, _)| k.clone())
            .collect();
        let mut cancels: BTreeMap<PeerRef, Vec<u32>> = BTreeMap::new();
        for (peer, tag) in keys {
            let Some(t) = self.release_tag(&peer, tag).filter(|t| !t.held) else {
                continue;
            };
            if let Some(h) = self
                .pulls
                .get_mut(row)
                .and_then(|p| p.holders.get_mut(&peer))
            {
                h.missed.insert(t.id);
            }
            cancels.entry(peer).or_default().push(tag);
        }
        Self::flush_cancels(cancels, out);
        if let Some(p) = self.pulls.get_mut(row) {
            p.state = PState::Queued;
            p.given_up = p.given_up.saturating_add(1);
            p.parked_announced = true;
        }
        out.push(PullOut::Count(PULL_SLOT_GIVEN_UP));
        Self::event(*row, PullEvent::Parked(ParkCause::Queued), out);
    }

    fn event(row: RowId, ev: PullEvent, out: &mut Vec<PullOut>) {
        out.push(PullOut::Event { row, ev });
    }

    fn start(&mut self, row: RowId, room: Option<RoomRef>, origin: Origin, out: &mut Vec<PullOut>) {
        if let Some(p) = self.pulls.get_mut(&row) {
            if origin == Origin::Host {
                p.origin = origin;
            }
            out.push(PullOut::Count(PULL_JOINED));
            return;
        }
        let waiting = self
            .pulls
            .values()
            .filter(|p| !matches!(p.state, PState::Active))
            .count();
        if self.pulls.len() >= self.cfg.max_pulls + self.cfg.max_parked
            || waiting >= self.cfg.max_parked && self.active_count() >= self.cfg.max_pulls
        {
            out.push(PullOut::Count(PULL_BUSY));
            out.push(PullOut::Busy(row));
            return;
        }
        self.pulls.insert(
            row,
            Pull {
                room,
                origin,
                state: PState::Queued,
                head: None,
                announced: false,
                manifest: false,
                chunks: BTreeMap::new(),
                next_plan_seq: 0,
                awaiting_plan: false,
                awaiting_chunks: false,
                awaiting_holders: false,
                holders_due: false,
                holders_fresh: false,
                holders_asked_ms: 0,
                awaiting_has: 0,
                held_chunks: 0,
                held_bytes: 0,
                completion_wait: None,
                holders: BTreeMap::new(),
                holders_known: false,
                prio: Vec::new(),
                batch_out: None,
                parked_announced: false,
                given_up: 0,
                moved_ms: self.now,
                came_ms: self.now,
            },
        );
        if self.has_slot(origin) {
            self.activate(&row, out);
        } else {
            self.queue.push_back(row);
            Self::event(row, PullEvent::Parked(ParkCause::Queued), out);
            if let Some(p) = self.pulls.get_mut(&row) {
                p.parked_announced = true;
            }
        }
    }

    /// Take a fetching slot: ask the plan and the holders.
    fn activate(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        p.state = PState::Active;
        (p.moved_ms, p.came_ms) = (self.now, self.now);
        if p.parked_announced {
            p.parked_announced = false;
            Self::event(*row, PullEvent::Resumed, out);
        }
        if p.head.is_none() && !p.awaiting_plan {
            p.awaiting_plan = true;
            out.push(PullOut::AskPlan(*row));
        }
        if !p.holders_known && !p.awaiting_holders {
            self.ask_holders(row, out);
        }
    }

    /// Ask who holds `row`. With the question out already, its answer may be
    /// older than what made this ask: that is noted as a mark's move is.
    fn ask_holders(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let now = self.now;
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if p.awaiting_holders {
            p.holders_due = true;
            return;
        }
        p.awaiting_holders = true;
        p.holders_fresh = std::mem::take(&mut p.holders_due);
        p.holders_asked_ms = now;
        out.push(PullOut::AskHolders(*row));
    }

    /// Park `row` on a wait. Never a failure.
    fn park(
        &mut self,
        row: &RowId,
        cause: ParkCause,
        ask: ParkAsk,
        hint: Option<u64>,
        out: &mut Vec<PullOut>,
    ) {
        let now = self.now;
        let min = self.cfg.park_backoff_min_ms;
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        let (backoff, retry_at) = match (&p.state, hint) {
            (_, Some(h)) => (min, now + h),
            (PState::Parked(k), None) if k.ask == ask && k.cause == cause => {
                (k.backoff, k.retry_at)
            }
            _ => (min, now + min),
        };
        let changed = !matches!(&p.state, PState::Parked(k) if k.cause == cause);
        p.state = PState::Parked(Park {
            cause: cause.clone(),
            ask,
            retry_at,
            backoff,
        });
        if changed {
            p.parked_announced = true;
            Self::event(*row, PullEvent::Parked(cause), out);
        }
    }

    /// A parked pull has what it waited for: take a slot, or queue for one.
    fn resume(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if !matches!(p.state, PState::Parked(_)) {
            return;
        }
        let origin = p.origin;
        if self.has_slot(origin) {
            if let Some(p) = self.pulls.get_mut(row) {
                p.state = PState::Active;
                (p.moved_ms, p.came_ms) = (self.now, self.now);
                if p.parked_announced {
                    p.parked_announced = false;
                    Self::event(*row, PullEvent::Resumed, out);
                }
            }
        } else if let Some(p) = self.pulls.get_mut(row) {
            p.state = PState::Queued;
            self.queue.push_back(*row);
            Self::event(*row, PullEvent::Parked(ParkCause::Queued), out);
        }
    }

    fn cancel(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        self.remove_pull(row, true, out);
    }

    /// Drop a pull, cancelling its live wants when `notify`.
    fn remove_pull(&mut self, row: &RowId, notify: bool, out: &mut Vec<PullOut>) {
        let keys: Vec<(PeerRef, u32)> = self
            .tags
            .iter()
            .filter(|(_, t)| t.row == *row)
            .map(|(k, _)| k.clone())
            .collect();
        let mut cancels: BTreeMap<PeerRef, Vec<u32>> = BTreeMap::new();
        for (peer, tag) in keys {
            if self.release_tag(&peer, tag).is_some_and(|t| !t.held) {
                cancels.entry(peer).or_default().push(tag);
            }
        }
        if notify {
            Self::flush_cancels(cancels, out);
        }
        self.batches.retain(|_, (r, _)| r != row);
        // Answers still out for it are of no interest (the live receivers
        // went with their wants).
        self.recvs.retain(|_, r| r.row != *row);
        self.queue.retain(|r| r != row);
        self.pulls.remove(row);
    }

    fn flush_cancels(cancels: BTreeMap<PeerRef, Vec<u32>>, out: &mut Vec<PullOut>) {
        for (to, mut tags) in cancels {
            tags.sort_unstable();
            for part in tags.chunks(MAX_BLOB_ENTRIES) {
                out.push(PullOut::Send {
                    to: to.clone(),
                    frame: BlobFrame::Cancel {
                        tags: part.to_vec(),
                    },
                });
            }
        }
    }

    /// The one place a live tag is released: tag table, link count, holder
    /// count, the chunk's want list, and the receiver it wrote into, which is
    /// given up.
    fn release_tag(&mut self, peer: &PeerRef, tag: u32) -> Option<TagState> {
        let t = self.tags.remove(&(peer.clone(), tag))?;
        if let Some(recv) = t.recv {
            if self.recvs.remove(&recv).is_some() {
                self.dropped.push(recv);
            }
        }
        if let Some(l) = self.links.get_mut(peer) {
            l.live = l.live.saturating_sub(1);
        }
        if let Some(p) = self.pulls.get_mut(&t.row) {
            if let Some(h) = p.holders.get_mut(peer) {
                h.in_flight = h.in_flight.saturating_sub(1);
                if h.in_flight == 0 {
                    h.pending_since = None;
                }
            }
            if let Some(c) = p.chunks.get_mut(&t.seq) {
                c.wants.retain(|(pp, tt)| !(pp == peer && *tt == tag));
            }
        }
        Some(t)
    }

    // ---- the store's answers

    fn plan(&mut self, row: RowId, step: PlanStep, out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(&row) else {
            return;
        };
        p.awaiting_plan = false;
        match step {
            PlanStep::Ready(head) => {
                if p.head.is_some() {
                    // Already planned (a re-ask after a wait): the plan stands.
                    if p.completion_wait.is_some() {
                        p.completion_wait = None;
                    }
                } else {
                    p.head = Some(head);
                    p.manifest = false;
                }
                let was_parked = matches!(p.state, PState::Parked(_));
                if !p.announced {
                    p.announced = true;
                    Self::event(
                        row,
                        PullEvent::Planned {
                            chunks: head.chunks,
                            plain_len: head.plain_len,
                        },
                        out,
                    );
                }
                if was_parked {
                    // Resume unless parked on holders that are still missing.
                    let holders_wait = matches!(
                        self.pulls.get(&row).map(|p| &p.state),
                        Some(PState::Parked(k)) if k.cause == ParkCause::NoHolder
                    );
                    if !holders_wait {
                        self.resume(&row, out);
                    }
                }
            }
            PlanStep::Fetch(ids) => {
                p.manifest = true;
                for (i, id) in ids.into_iter().take(64).enumerate() {
                    let seq = u32::try_from(i).unwrap_or(u32::MAX);
                    p.chunks.entry(seq).or_insert(Chunk {
                        id,
                        stored_len: None,
                        plain_len: None,
                        stage: Stage::Unchecked,
                        wants: Vec::new(),
                        bytes: None,
                        from: None,
                        storing: 0,
                        retry_until: 0,
                        attempts: 0,
                    });
                }
                let ids: Vec<BlobId> = p.chunks.values().map(|c| c.id).collect();
                p.awaiting_has += 1;
                out.push(PullOut::AskHas { row, ids });
                let was_parked = matches!(p.state, PState::Parked(_));
                if was_parked {
                    self.resume(&row, out);
                }
            }
            PlanStep::Waiting(kind) => {
                self.park(&row, ParkCause::Waiting(kind), ParkAsk::Plan, None, out);
            }
            PlanStep::Defer { retry_after_ms } => {
                self.park(
                    &row,
                    ParkCause::Deferred { retry_after_ms },
                    ParkAsk::Plan,
                    Some(u64::from(retry_after_ms)),
                    out,
                );
            }
            PlanStep::No(name) => {
                // The ONLY refusal: the node's own store said so.
                Self::event(row, PullEvent::Ended(name), out);
                self.remove_pull(&row, true, out);
            }
        }
    }

    fn chunk_page(
        &mut self,
        row: RowId,
        from_seq: u32,
        entries: &[ChunkEntry],
        out: &mut Vec<PullOut>,
    ) {
        let Some(p) = self.pulls.get_mut(&row) else {
            return;
        };
        p.awaiting_chunks = false;
        if from_seq != p.next_plan_seq || entries.is_empty() {
            if from_seq == p.next_plan_seq {
                // The store listed nothing for a page it should have: wait.
                out.push(PullOut::Count(PULL_PLAN_UNUSABLE));
                self.park(
                    &row,
                    ParkCause::Waiting(WaitKind::Other(Arc::from("plan_chunks"))),
                    ParkAsk::Plan,
                    None,
                    out,
                );
            } else {
                out.push(PullOut::Count(PULL_STALE));
            }
            return;
        }
        let total = p.head.map_or(0, |h| h.chunks);
        let mut next = p.next_plan_seq;
        let mut ids = Vec::new();
        for e in entries.iter().take(self.cfg.plan_page as usize) {
            if e.seq != next || next >= total {
                out.push(PullOut::Count(PULL_PLAN_UNUSABLE));
                break;
            }
            if e.stored_len > MAX_BLOB_LEN {
                // No frame can carry it, and the plan is the node's own
                // store's: the pull ends by name (CIRISEdge#1068), it does
                // not hold a parked slot for as long as the row is wanted.
                out.push(PullOut::Count(PULL_CHUNK_OVER_WIRE));
                Self::event(
                    row,
                    PullEvent::Ended(RefusalName::new(PULL_END_CHUNK_OVER_WIRE)),
                    out,
                );
                self.remove_pull(&row, true, out);
                return;
            }
            if e.stored_len == 0 {
                out.push(PullOut::Count(PULL_PLAN_UNUSABLE));
                self.park(
                    &row,
                    ParkCause::Waiting(WaitKind::Other(Arc::from("chunk_over_wire_limit"))),
                    ParkAsk::Plan,
                    None,
                    out,
                );
                return;
            }
            let Some(p) = self.pulls.get_mut(&row) else {
                return;
            };
            p.chunks.insert(
                e.seq,
                Chunk {
                    id: e.id,
                    stored_len: Some(e.stored_len),
                    plain_len: Some(e.plain_len),
                    stage: Stage::Unchecked,
                    wants: Vec::new(),
                    bytes: None,
                    from: None,
                    storing: 0,
                    retry_until: 0,
                    attempts: 0,
                },
            );
            ids.push(e.id);
            next += 1;
        }
        let Some(p) = self.pulls.get_mut(&row) else {
            return;
        };
        if next == p.next_plan_seq {
            // Nothing usable in the page: the store's problem, a wait.
            self.park(
                &row,
                ParkCause::Waiting(WaitKind::Other(Arc::from("plan_chunks"))),
                ParkAsk::Plan,
                None,
                out,
            );
            return;
        }
        p.next_plan_seq = next;
        for part in ids.chunks(MAX_HAS_BLOBS) {
            p.awaiting_has += 1;
            out.push(PullOut::AskHas {
                row,
                ids: part.to_vec(),
            });
        }
    }

    fn has(&mut self, row: RowId, held: &[(BlobId, bool)], out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(&row) else {
            return;
        };
        p.awaiting_has = p.awaiting_has.saturating_sub(1);
        let mut done = Vec::new();
        for (id, is_held) in held {
            for (seq, c) in &mut p.chunks {
                if c.id == *id && c.stage == Stage::Unchecked {
                    if *is_held {
                        done.push(*seq);
                    } else {
                        c.stage = Stage::Open;
                    }
                }
            }
        }
        for seq in done {
            if let Some(c) = p.chunks.remove(&seq) {
                p.held_chunks += 1;
                p.held_bytes += u64::from(c.plain_len.or(c.stored_len).unwrap_or(0));
            }
        }
        Self::progress(&row, p, out);
    }

    fn progress(row: &RowId, p: &Pull, out: &mut Vec<PullOut>) {
        if let Some(h) = p.head {
            if !p.manifest {
                Self::event(
                    *row,
                    PullEvent::Progress {
                        chunks_held: p.held_chunks,
                        chunks: h.chunks,
                        bytes_held: p.held_bytes,
                        plain_len: h.plain_len,
                    },
                    out,
                );
            }
        }
    }

    fn holders(&mut self, row: RowId, answer: Holders, out: &mut Vec<PullOut>) {
        let max = self.cfg.max_holders;
        let Some(p) = self.pulls.get_mut(&row) else {
            return;
        };
        p.awaiting_holders = false;
        // Parked on its holder question, whatever the cause: no holder could
        // be asked, or the store could not list any (and a scan of the linked
        // peers found none yet).
        let parked_no_holder = matches!(&p.state, PState::Parked(k) if k.ask == ParkAsk::Holders);
        match answer {
            Holders::Peers(list) => {
                p.holders_known = true;
                for h in p.holders.values_mut() {
                    h.listed = false;
                }
                let room = p.room;
                let fresh = std::mem::take(&mut p.holders_fresh);
                for peer in list {
                    if let Some(h) = p.holders.get_mut(&peer) {
                        h.listed = true;
                        if fresh {
                            // What it lacked may have come since.
                            h.lacking.clear();
                        }
                        continue;
                    }
                    if p.holders.len() >= max {
                        out.push(PullOut::Count(PULL_HOLDERS_FULL));
                        continue;
                    }
                    p.holders.insert(
                        peer.clone(),
                        Holder {
                            hard: false,
                            soft: false,
                            strikes: 0,
                            missed: BTreeSet::new(),
                            ewma: None,
                            in_flight: 0,
                            pending_since: None,
                            listed: true,
                            receipted: false,
                            lacking: BTreeSet::new(),
                        },
                    );
                    if !self.links.contains_key(&peer) {
                        out.push(PullOut::WantLink { peer, room });
                    }
                }
                // Holders the store no longer lists, and nothing out to them.
                p.holders.retain(|_, h| h.listed || h.in_flight > 0);
                if parked_no_holder {
                    // A fresh answer forgives silence and misses, not dishonesty.
                    for h in p.holders.values_mut() {
                        h.soft = false;
                        h.missed.clear();
                    }
                    let room = p.room;
                    for (peer, h) in &p.holders {
                        if !h.demoted() && !self.links.contains_key(peer) {
                            out.push(PullOut::WantLink {
                                peer: peer.clone(),
                                room,
                            });
                        }
                    }
                    if self.askable(&row) {
                        self.resume(&row, out);
                    }
                }
            }
            Holders::Waiting(kind) => {
                // A newer ask was wanted while this one was out (a link came
                // up): this wait is older than that, so it is asked again now
                // rather than parked on until the backoff (#1165).
                if std::mem::take(&mut p.holders_due) {
                    self.ask_holders(&row, out);
                    return;
                }
                if p.holders.is_empty() {
                    p.holders_known = true;
                    self.park(&row, ParkCause::Waiting(kind), ParkAsk::Holders, None, out);
                }
            }
        }
    }

    /// The store lists `peers` by the receipts it holds.
    fn receipted(&mut self, row: &RowId, peers: &[PeerRef]) {
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        for peer in peers {
            if let Some(h) = p.holders.get_mut(peer) {
                h.receipted = true;
            }
        }
    }

    // ---- links

    fn link(&mut self, peer: &PeerRef, up: Option<LinkFacts>, out: &mut Vec<PullOut>) {
        if let Some(f) = up {
            if let Some(l) = self.links.get_mut(peer) {
                l.facts = f;
            } else {
                self.links.insert(
                    peer.clone(),
                    LinkEntry {
                        facts: f,
                        live: 0,
                        next_tag: 0,
                        streams: false,
                    },
                );
            }
            // A running pull that does not know the peer asks for its holders
            // again, if it lacks one ([`Self::reask_holders`]).
            for p in self.pulls.values_mut() {
                p.holders_due |= matches!(p.state, PState::Active) && !p.holders.contains_key(peer);
            }
            // A parked pull with this holder can move.
            let rows: Vec<RowId> = self
                .pulls
                .iter()
                .filter(|(_, p)| {
                    matches!(&p.state, PState::Parked(k) if k.cause == ParkCause::NoHolder)
                        && p.holders.get(peer).is_some_and(|h| !h.demoted())
                })
                .map(|(r, _)| *r)
                .collect();
            for r in rows {
                self.resume(&r, out);
            }
            // A pull parked asking for holders (the store listed none, or
            // every listed holder missed) asks again: the new link may be a
            // candidate. Parked pulls ask once per link up, never in a loop.
            let rows: Vec<RowId> = self
                .pulls
                .iter()
                .filter(|(_, p)| {
                    matches!(&p.state, PState::Parked(k) if k.ask == ParkAsk::Holders)
                        && p.holders.get(peer).is_none_or(Holder::demoted)
                })
                .map(|(r, _)| *r)
                .collect();
            for r in rows {
                self.reask(&r, out);
            }
        } else {
            let keys: Vec<(PeerRef, u32)> = self
                .tags
                .keys()
                .filter(|(p, _)| p == peer)
                .cloned()
                .collect();
            for (p, t) in keys {
                self.release_tag(&p, t);
            }
            self.links.remove(peer);
        }
    }

    // ---- pieces, misses

    fn demote_hard(&mut self, row: &RowId, peer: &PeerRef, out: &mut Vec<PullOut>) {
        if let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        {
            h.hard = true;
        }
        self.drop_holder_tags(row, peer, out);
    }

    fn demote_soft(&mut self, row: &RowId, peer: &PeerRef, out: &mut Vec<PullOut>) {
        if let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        {
            h.soft = true;
        }
        self.drop_holder_tags(row, peer, out);
    }

    /// Cancel every live want to `peer` for `row`; the chunks go back to open.
    fn drop_holder_tags(&mut self, row: &RowId, peer: &PeerRef, out: &mut Vec<PullOut>) {
        let mut keys: Vec<u32> = self
            .tags
            .iter()
            .filter(|((p, _), t)| p == peer && t.row == *row)
            .map(|((_, tag), _)| *tag)
            .collect();
        // A want held at the receive gate was never sent: nothing to cancel.
        keys.retain(|t| self.release_tag(peer, *t).is_some_and(|t| !t.held));
        if !keys.is_empty() {
            let mut m = BTreeMap::new();
            m.insert(peer.clone(), keys);
            Self::flush_cancels(m, out);
        }
    }

    fn piece(
        &mut self,
        from: &PeerRef,
        tag: u32,
        offset: u32,
        total: u32,
        bytes: &[u8],
        out: &mut Vec<PullOut>,
    ) {
        let key = (from.clone(), tag);
        let Some(t) = self.tags.get_mut(&key) else {
            out.push(PullOut::Count(PULL_STALE));
            return;
        };
        let row = t.row;
        let seq = t.seq;
        // The holder answered: it is not silent.
        let now = self.now;
        let expected = self
            .pulls
            .get(&row)
            .and_then(|p| p.chunks.get(&seq))
            .and_then(|c| c.stored_len);
        let bad_total = total == 0
            || total > MAX_BLOB_LEN
            || expected.is_some_and(|e| e != total)
            || t.total.is_some_and(|x| x != total);
        if bad_total {
            out.push(PullOut::Count(PULL_BAD_TOTAL));
            self.demote_hard(&row, from, out);
            return;
        }
        t.total = Some(total);
        let alpha = self.cfg.ewma_alpha;
        let rtt = if t.first_piece {
            None
        } else {
            Some(now.saturating_sub(t.sent_ms))
        };
        t.first_piece = true;
        t.last_ms = now;
        t.rewants = 0;
        Self::take_piece(t, offset, total, bytes, out);
        // The bytes in order go to the store, into this want's own receiver:
        // begun with the first of them, then a run at a time. A manifest is
        // gathered: the store takes it whole.
        let gathered = self.pulls.get(&row).is_some_and(|p| p.manifest);
        if !gathered && !t.buf.is_empty() {
            let want = Recv {
                row,
                seq,
                from: from.clone(),
                tag: Some(tag),
            };
            let recv = Self::receiver_of(&mut self.recvs, &mut self.next_recv, t, want, total, out);
            let run = usize::try_from(self.cfg.store_run).unwrap_or(usize::MAX);
            if t.buf.len() >= run
                || t.got >= total
                || now.saturating_sub(t.handed_ms) >= STORE_RUN_WAIT_MS
            {
                t.handed_ms = now;
                out.push(PullOut::Store {
                    recv,
                    bytes: Arc::from(std::mem::take(&mut t.buf)),
                });
            }
        }
        let finished = t.got >= total;
        // A hole is asked for only once the stream has ended: a re-want of a
        // live tag restarts the holder's serve, and the old stream's pieces
        // still on their way would be re-sent behind it.
        let gap = Self::hole_to_ask(t, finished);
        let id = t.id;
        self.came(&row);
        if let Some(h) = self
            .pulls
            .get_mut(&row)
            .and_then(|p| p.holders.get_mut(from))
        {
            h.pending_since = None;
            if let Some(ms) = rtt {
                #[allow(clippy::cast_precision_loss)]
                let sample = ms as f64;
                h.ewma = Some(
                    h.ewma
                        .map_or(sample, |prev| alpha * sample + (1.0 - alpha) * prev),
                );
            }
        }
        if let Some(got) = gap {
            out.push(PullOut::Count(PULL_GAP));
            out.push(PullOut::Count(PULL_HOLE_REWANT));
            out.push(PullOut::Send {
                to: from.clone(),
                frame: BlobFrame::Want {
                    row_id: wire_row(&row),
                    wants: vec![BlobWantEntry {
                        tag,
                        blob_id: id,
                        offset: got,
                    }],
                },
            });
        }
        if finished {
            self.finish_chunk(&row, seq, from, tag, out);
        }
    }

    /// The receiver the want `t` writes into: the one it has, or a new one,
    /// begun at the store with the blob's stated length.
    fn receiver_of(
        recvs: &mut HashMap<u32, Recv>,
        next: &mut u32,
        t: &mut TagState,
        want: Recv,
        total: u32,
        out: &mut Vec<PullOut>,
    ) -> u32 {
        if let Some(r) = t.recv {
            return r;
        }
        let mut r = *next;
        while recvs.contains_key(&r) {
            r = r.wrapping_add(1);
        }
        *next = r.wrapping_add(1);
        out.push(PullOut::Begin {
            recv: r,
            row: want.row,
            id: t.id,
            total,
            from: want.from.clone(),
        });
        recvs.insert(r, want);
        t.recv = Some(r);
        r
    }

    /// Take one piece of a want: in order it joins the bytes that came, with
    /// every kept piece the hole no longer separates; past a hole it is
    /// kept, once per offset, until the hole fills; anything else is a
    /// repeat.
    fn take_piece(t: &mut TagState, offset: u32, total: u32, bytes: &[u8], out: &mut Vec<PullOut>) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let end = offset.saturating_add(len);
        if end >= total {
            t.ended = true;
        }
        if offset <= t.got && end > t.got {
            let skip = usize::try_from(t.got - offset).unwrap_or(0);
            t.buf.extend_from_slice(&bytes[skip..]);
            t.got = end;
            Self::join_ahead(t);
        } else if offset > t.got && end <= total {
            if let std::collections::btree_map::Entry::Vacant(v) = t.ahead.entry(offset) {
                v.insert(bytes.to_vec());
                t.ahead_bytes = t.ahead_bytes.saturating_add(len);
            } else {
                out.push(PullOut::Count(PULL_RESENT_DROPPED));
            }
        } else {
            out.push(PullOut::Count(PULL_DUPLICATE_PIECE));
            out.push(PullOut::Count(PULL_RESENT_DROPPED));
        }
    }

    /// Append every kept piece that now starts at or before the bytes that
    /// came in order, trimming what overlaps.
    fn join_ahead(t: &mut TagState) {
        while let Some((&k, _)) = t.ahead.first_key_value() {
            if k > t.got {
                break;
            }
            let Some(b) = t.ahead.remove(&k) else {
                break;
            };
            t.ahead_bytes = t
                .ahead_bytes
                .saturating_sub(u32::try_from(b.len()).unwrap_or(u32::MAX));
            let skip = usize::try_from(t.got - k).unwrap_or(usize::MAX);
            if skip < b.len() {
                t.buf.extend_from_slice(&b[skip..]);
                t.got = t
                    .got
                    .saturating_add(u32::try_from(b.len() - skip).unwrap_or(u32::MAX));
            }
        }
    }

    /// The offset to ask again from, when the want's stream has ended with
    /// bytes still missing. A stream ends once (its last piece, or the note
    /// that it was shed), and the holder sends in order, so no piece of an
    /// ended stream is still on its way: the re-want restarts nothing.
    fn hole_to_ask(t: &mut TagState, finished: bool) -> Option<u32> {
        if finished || !t.ended {
            return None;
        }
        // The re-want starts a new stream.
        t.ended = false;
        Some(t.got)
    }

    /// The wire shed a piece of a live want. When the shed piece was the
    /// stream's last, the hole is asked for now (not at silence).
    fn shed(&mut self, from: &PeerRef, tag: u32, reached_end: bool, out: &mut Vec<PullOut>) {
        let Some(t) = self.tags.get_mut(&(from.clone(), tag)) else {
            out.push(PullOut::Count(PULL_STALE));
            return;
        };
        if reached_end {
            t.ended = true;
        }
        let finished = t.total.is_some_and(|x| t.got >= x);
        let Some(got) = Self::hole_to_ask(t, finished) else {
            return;
        };
        let (row, id) = (t.row, t.id);
        t.last_ms = self.now;
        out.push(PullOut::Count(PULL_GAP));
        out.push(PullOut::Count(PULL_HOLE_REWANT));
        out.push(PullOut::Send {
            to: from.clone(),
            frame: BlobFrame::Want {
                row_id: wire_row(&row),
                wants: vec![BlobWantEntry {
                    tag,
                    blob_id: id,
                    offset: got,
                }],
            },
        });
    }

    /// The pieces still owed on every live want that can be shed, node-wide:
    /// each want's remaining bytes over its link's piece size. A want held at
    /// the receive gate was never sent and owes none; it is counted only
    /// `with_held`. A want to a holder whose pieces come on a stream owes
    /// none: they wait for room.
    fn owed_pieces(&self, with_held: bool) -> usize {
        self.tags
            .iter()
            .filter(|(_, t)| with_held || !t.held)
            .filter(|((peer, _), _)| !self.streams(peer))
            .map(|((peer, _), t)| {
                let total = t.total.unwrap_or_else(|| {
                    self.pulls
                        .get(&t.row)
                        .and_then(|p| p.chunks.get(&t.seq))
                        .and_then(|c| c.stored_len)
                        .unwrap_or(MAX_BLOB_LEN)
                });
                let left = total.saturating_sub(t.got.saturating_add(t.ahead_bytes));
                Self::pieces_of(left, self.piece_max(peer))
            })
            .sum()
    }

    fn piece_max(&self, peer: &PeerRef) -> u32 {
        self.links.get(peer).map_or(1, |l| {
            u32::try_from(l.facts.piece_max.max(1)).unwrap_or(u32::MAX)
        })
    }

    /// How this holder's pieces come is what the last piece it was asked for
    /// shows: on a stream, or as a frame.
    fn came_how(&mut self, from: &PeerRef, tag: u32, stream: bool) {
        if self.tags.contains_key(&(from.clone(), tag)) {
            if let Some(l) = self.links.get_mut(from) {
                l.streams = stream;
            }
        }
    }

    /// Whether this holder's pieces come on a stream.
    fn streams(&self, peer: &PeerRef) -> bool {
        self.links.get(peer).is_some_and(|l| l.streams)
    }

    fn pieces_of(bytes: u32, piece_max: u32) -> usize {
        usize::try_from(bytes.div_ceil(piece_max.max(1))).unwrap_or(usize::MAX)
    }

    /// Whether a new want of `len` bytes to `peer` fits the window. One want
    /// is always allowed, and so is every want to a holder whose pieces come
    /// on a stream. A want that will itself be held counts the held ones:
    /// they may all go at once when the receipts come.
    fn window_allows(&self, row: &RowId, id: &BlobId, peer: &PeerRef, len: u32) -> bool {
        if self.streams(peer) {
            return true;
        }
        let gated = self
            .pulls
            .get(row)
            .and_then(|p| p.holders.get(peer))
            .is_some_and(|h| h.lacking.contains(id));
        let owed = self.owed_pieces(gated);
        owed == 0
            || owed.saturating_add(Self::pieces_of(len, self.piece_max(peer)))
                <= self.cfg.pieces_in_flight
    }

    /// All bytes of a tag arrived: verify, then queue for the store.
    fn finish_chunk(
        &mut self,
        row: &RowId,
        seq: u32,
        from: &PeerRef,
        tag: u32,
        out: &mut Vec<PullOut>,
    ) {
        let gathered = self.pulls.get(row).is_some_and(|p| p.manifest);
        if !gathered {
            // Every byte went to the store: it checks them and keeps them,
            // and its answer comes back. This want is done. Any other want
            // for the blob goes on until the store has kept it.
            let recv = self
                .tags
                .get_mut(&(from.clone(), tag))
                .and_then(|t| t.recv.take());
            self.release_tag(from, tag);
            let Some(recv) = recv else {
                return;
            };
            if let Some(r) = self.recvs.get_mut(&recv) {
                r.tag = None;
            }
            if let Some(c) = self.pulls.get_mut(row).and_then(|p| p.chunks.get_mut(&seq)) {
                c.stage = Stage::Storing;
                c.storing += 1;
            }
            out.push(PullOut::Finish { recv });
            return;
        }
        let Some(t) = self.release_tag(from, tag) else {
            return;
        };
        // A manifest is asked for by an address the store gave (a chunked
        // file's stream), not by a digest of its bytes: the store checks it
        // (canonical, bound to its head, the head signed) before it keeps it,
        // and a manifest that fails is a `Mismatch`/`Refused` at adopt.
        // Gathered whole: every other want for it is cancelled.
        let others: Vec<(PeerRef, u32)> = self
            .pulls
            .get(row)
            .and_then(|p| p.chunks.get(&seq))
            .map(|c| c.wants.clone())
            .unwrap_or_default();
        let mut cancels: BTreeMap<PeerRef, Vec<u32>> = BTreeMap::new();
        for (peer, tg) in others {
            if self.release_tag(&peer, tg).is_some_and(|t| !t.held) {
                cancels.entry(peer).or_default().push(tg);
            }
        }
        Self::flush_cancels(cancels, out);
        if let Some(c) = self.pulls.get_mut(row).and_then(|p| p.chunks.get_mut(&seq)) {
            c.stage = Stage::Verified;
            c.bytes = Some(Arc::from(t.buf));
            c.from = Some(from.clone());
        }
    }

    /// The store's answer for a blob written to it.
    fn stored(&mut self, recv: u32, outcome: AdoptOutcome, out: &mut Vec<PullOut>) {
        let Some(r) = self.recvs.remove(&recv) else {
            out.push(PullOut::Count(PULL_STALE_VERDICT));
            return;
        };
        let (row, seq, from) = (r.row, r.seq, r.from);
        if let Some(tag) = r.tag {
            // Decided before every byte was in: this want is over, and its
            // holder is told to stop.
            if let Some(t) = self.tags.get_mut(&(from.clone(), tag)) {
                t.recv = None;
            }
            if self.release_tag(&from, tag).is_some_and(|t| !t.held) {
                let mut m = BTreeMap::new();
                m.insert(from.clone(), vec![tag]);
                Self::flush_cancels(m, out);
            }
        } else if let Some(c) = self
            .pulls
            .get_mut(&row)
            .and_then(|p| p.chunks.get_mut(&seq))
        {
            c.storing = c.storing.saturating_sub(1);
        }
        self.came(&row);
        let now = self.now;
        let max_wait = self.cfg.park_backoff_max_ms;
        let Some(c) = self
            .pulls
            .get_mut(&row)
            .and_then(|p| p.chunks.get_mut(&seq))
        else {
            return;
        };
        // What the blob waits for when no want and no answer is out for it.
        let mut wait_until: Option<u64> = None;
        let mut strike = false;
        let mut end: Option<RefusalName> = None;
        match outcome {
            AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld => {
                self.chunk_kept(&row, seq, None, out);
                return;
            }
            AdoptOutcome::Held { waiting_on } => {
                // Kept; the completion waits on the store's mark.
                self.chunk_kept(&row, seq, Some(waiting_on), out);
                return;
            }
            AdoptOutcome::Defer { retry_after_ms } => {
                out.push(PullOut::Count(PULL_ADOPT_RETRY));
                // The store names the first wait. Put off again and again
                // for the same blob, the wait doubles, up to the longest a
                // pull waits for anything: each try has the blob's bytes
                // sent again, and a store that cannot keep them now (its
                // disk is full) is not helped by the same bytes every few
                // seconds.
                let first = u64::from(retry_after_ms);
                wait_until = Some(now + (first << c.attempts.min(10)).min(max_wait.max(first)));
                c.attempts = c.attempts.saturating_add(1);
            }
            AdoptOutcome::Mismatch => {
                out.push(PullOut::Count(PULL_STORE_MISMATCH));
                strike = true;
            }
            AdoptOutcome::Refused { name, retryable } => {
                if retryable && matches!(&*name.0, "sender_no_receipt" | "sender_receipt_pending") {
                    // The sender's receipt is not held: these bytes are not
                    // ours to keep. The blob is wanted again through the
                    // receive gate, which holds it.
                    out.push(PullOut::Count(PULL_ADOPT_RETRY));
                } else if retryable {
                    out.push(PullOut::Count(PULL_ADOPT_RETRY));
                    c.attempts = c.attempts.saturating_add(1);
                    wait_until = Some(now + (1_000u64 << c.attempts.min(10)).min(max_wait));
                } else {
                    end = Some(name);
                }
            }
        }
        if c.storing == 0 {
            // No answer is out for it: it is asked for again, at once or
            // after the wait, unless a want for it is still live.
            match wait_until {
                Some(until) if c.wants.is_empty() => {
                    c.stage = Stage::Retry;
                    c.retry_until = until;
                }
                _ => c.stage = Stage::Open,
            }
        }
        if strike {
            let limit = self.cfg.dishonest_strike_limit;
            let over = self
                .pulls
                .get_mut(&row)
                .and_then(|p| p.holders.get_mut(&from))
                .is_some_and(|h| {
                    h.strikes += 1;
                    h.strikes >= limit
                });
            if over {
                self.demote_hard(&row, &from, out);
            }
        }
        if let Some(name) = end {
            // The node's own store refused the bytes for good.
            Self::event(row, PullEvent::Ended(name), out);
            self.remove_pull(&row, true, out);
            return;
        }
        if let Some(p) = self.pulls.get(&row) {
            Self::progress(&row, p, out);
        }
    }

    /// The store keeps the blob at `seq`: every want still out for it is
    /// cancelled, and answers still out for it are of no interest.
    fn chunk_kept(
        &mut self,
        row: &RowId,
        seq: u32,
        waiting_on: Option<WaitKind>,
        out: &mut Vec<PullOut>,
    ) {
        let others: Vec<(PeerRef, u32)> = self
            .pulls
            .get(row)
            .and_then(|p| p.chunks.get(&seq))
            .map(|c| c.wants.clone())
            .unwrap_or_default();
        let mut cancels: BTreeMap<PeerRef, Vec<u32>> = BTreeMap::new();
        for (peer, tg) in others {
            if self.release_tag(&peer, tg).is_some_and(|t| !t.held) {
                cancels.entry(peer).or_default().push(tg);
            }
        }
        Self::flush_cancels(cancels, out);
        self.recvs.retain(|_, r| !(r.row == *row && r.seq == seq));
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if let Some(c) = p.chunks.remove(&seq) {
            p.held_chunks += 1;
            p.held_bytes += Self::plain_held(&c);
        }
        if waiting_on.is_some() {
            p.completion_wait = waiting_on;
        }
        Self::progress(row, p, out);
    }

    fn miss(&mut self, from: &PeerRef, tags: &[u32], out: &mut Vec<PullOut>) {
        let limit = self.cfg.miss_limit;
        let mut demote: Vec<RowId> = Vec::new();
        for tag in tags {
            let Some(t) = self.release_tag(from, *tag) else {
                out.push(PullOut::Count(PULL_STALE));
                continue;
            };
            if let Some(h) = self
                .pulls
                .get_mut(&t.row)
                .and_then(|p| p.holders.get_mut(from))
            {
                // A miss is an answer: the holder is not silent.
                h.pending_since = None;
                h.missed.insert(t.id);
                if u32::try_from(h.missed.len()).unwrap_or(u32::MAX) >= limit && !h.soft {
                    demote.push(t.row);
                }
            }
        }
        for row in demote {
            out.push(PullOut::Count(PULL_MISS_DEMOTED));
            self.demote_soft(&row, from, out);
        }
    }

    // ---- adopting

    fn adopted(&mut self, batch: u32, outcomes: Vec<AdoptOutcome>, out: &mut Vec<PullOut>) {
        let Some((row, seqs)) = self.batches.remove(&batch) else {
            out.push(PullOut::Count(PULL_STALE_BATCH));
            return;
        };
        if let Some(p) = self.pulls.get_mut(&row) {
            p.batch_out = None;
        }
        self.came(&row);
        let now = self.now;
        let mut end: Option<RefusalName> = None;
        let mut struck: Vec<PeerRef> = Vec::new();
        for (seq, outcome) in seqs.into_iter().zip(outcomes) {
            let Some(p) = self.pulls.get_mut(&row) else {
                return;
            };
            let Some(c) = p.chunks.get_mut(&seq) else {
                continue;
            };
            if c.stage != Stage::Adopting(batch) {
                continue;
            }
            match outcome {
                AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld => {
                    let len = Self::plain_held(c);
                    p.chunks.remove(&seq);
                    p.held_chunks += 1;
                    p.held_bytes += len;
                }
                AdoptOutcome::Held { waiting_on } => {
                    // Kept; the completion waits on the store's mark.
                    let len = Self::plain_held(c);
                    p.chunks.remove(&seq);
                    p.held_chunks += 1;
                    p.held_bytes += len;
                    p.completion_wait = Some(waiting_on);
                }
                AdoptOutcome::Defer { retry_after_ms } => {
                    out.push(PullOut::Count(PULL_ADOPT_RETRY));
                    c.stage = Stage::Retry;
                    c.retry_until = now + u64::from(retry_after_ms);
                }
                AdoptOutcome::Mismatch => {
                    out.push(PullOut::Count(PULL_STORE_MISMATCH));
                    if let Some(f) = c.from.take() {
                        struck.push(f);
                    }
                    c.bytes = None;
                    c.stage = Stage::Open;
                }
                AdoptOutcome::Refused { name, retryable } => {
                    if retryable
                        && matches!(&*name.0, "sender_no_receipt" | "sender_receipt_pending")
                    {
                        // The sender's receipt is not held: these bytes are
                        // not ours to keep. Dropped; the chunk is wanted again
                        // through the receive gate, which holds it.
                        out.push(PullOut::Count(PULL_ADOPT_RETRY));
                        c.bytes = None;
                        c.from = None;
                        c.stage = Stage::Open;
                    } else if retryable {
                        out.push(PullOut::Count(PULL_ADOPT_RETRY));
                        c.attempts = c.attempts.saturating_add(1);
                        let wait =
                            (1_000u64 << c.attempts.min(10)).min(self.cfg.park_backoff_max_ms);
                        c.stage = Stage::Retry;
                        c.retry_until = now + wait;
                    } else {
                        end = Some(name);
                    }
                }
            }
        }
        for peer in struck {
            self.demote_hard(&row, &peer, out);
        }
        if let Some(name) = end {
            // The node's own store refused the bytes for good.
            Self::event(row, PullEvent::Ended(name), out);
            self.remove_pull(&row, true, out);
            return;
        }
        if let Some(p) = self.pulls.get(&row) {
            Self::progress(&row, p, out);
        }
    }

    /// Hand verified chunks to the store, one batch at a time per pull.
    fn adopt_ready(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let batch_cap = self.cfg.adopt_batch.clamp(1, MAX_ADOPT_ITEMS);
        let k = self.cfg.chunks_in_flight;
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if p.batch_out.is_some() {
            return;
        }
        let verified: Vec<u32> = p
            .chunks
            .iter()
            .filter(|(_, c)| c.stage == Stage::Verified)
            .map(|(s, _)| *s)
            .collect();
        if verified.is_empty() {
            return;
        }
        // A full batch goes at once; a short one goes when nothing is out to
        // fill it (the in-flight cap counts verified chunks, so waiting for a
        // full batch could wait for ever). A want held at the receive gate, or
        // one whose holder went quiet, fills nothing: were it waited for, two
        // devices of one person could each have the chunk the other needs, and
        // neither would store it and say so (CIRISEdge#1153).
        let busy = p.chunks.values().any(|c| {
            c.stage == Stage::Open
                && c.wants.iter().any(|(q, tag)| {
                    self.tags
                        .get(&(q.clone(), *tag))
                        .is_some_and(|t| !t.held && t.rewants == 0)
                })
        });
        if verified.len() < batch_cap.min(k) && busy {
            return;
        }
        let take: Vec<u32> = verified.into_iter().take(batch_cap).collect();
        let batch = self.next_batch;
        self.next_batch = self.next_batch.wrapping_add(1);
        let mut items = Vec::new();
        for s in &take {
            if let Some(c) = p.chunks.get_mut(s) {
                c.stage = Stage::Adopting(batch);
                if let (Some(bytes), Some(from)) = (c.bytes.clone(), c.from.clone()) {
                    items.push(AdoptItem {
                        id: c.id,
                        bytes,
                        from,
                    });
                }
            }
        }
        p.batch_out = Some(batch);
        self.batches.insert(batch, (*row, take));
        out.push(PullOut::Adopt {
            batch,
            row: *row,
            items,
        });
    }

    // ---- wanting

    fn eligible_holders(&self, row: &RowId, seq: u32) -> Vec<Eligible> {
        let Some(p) = self.pulls.get(row) else {
            return Vec::new();
        };
        let Some(c) = p.chunks.get(&seq) else {
            return Vec::new();
        };
        p.holders
            .iter()
            .filter(|(peer, h)| {
                !h.demoted()
                    && self.links.contains_key(*peer)
                    && !h.missed.contains(&c.id)
                    && !c.wants.iter().any(|(w, _)| w == *peer)
            })
            .map(|(peer, h)| {
                let l = &self.links[peer];
                let room = h.in_flight < self.cfg.per_holder && l.live < self.cfg.per_link_wants;
                Eligible {
                    peer: peer.clone(),
                    order: (!h.receipted, !h.lacking.is_empty(), l.facts.path_rank),
                    ewma: h.ewma,
                    room,
                    gated: h.lacking.contains(&c.id),
                }
            })
            .collect()
    }

    /// A holder the store lists by its receipt goes before one it does not,
    /// and one the receive gate has held nothing back for before one it has.
    /// Then only the best path rank among holders still eligible for this
    /// chunk (a busy direct holder is waited for, never spilled past), then
    /// untimed holders, then the lowest round-trip average; ties go to the
    /// seeded draw. A holder this chunk was held back for is taken only
    /// `or_gated`, and only when no other is eligible.
    fn pick_holder(&mut self, row: &RowId, seq: u32, or_gated: bool) -> Option<PeerRef> {
        let mut eligible = self.eligible_holders(row, seq);
        if eligible.iter().any(|e| !e.gated) || !or_gated {
            eligible.retain(|e| !e.gated);
        }
        let best = eligible.iter().map(|e| e.order).min()?;
        let mut cands: Vec<&Eligible> = eligible
            .iter()
            .filter(|e| e.order == best && e.room)
            .collect();
        if cands.is_empty() {
            return None;
        }
        // Untimed first, then the lowest average.
        cands.sort_by(|a, b| match (a.ewma, b.ewma) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some(_), None) => std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => x.total_cmp(&y),
        });
        let first = cands[0];
        let n = cands
            .iter()
            .take_while(|c| match (c.ewma, first.ewma) {
                (None, None) => true,
                (Some(x), Some(y)) => x.total_cmp(&y).is_eq(),
                _ => false,
            })
            .count();
        let r = self.rand();
        let pick = usize::try_from(r % u64::try_from(n).unwrap_or(1)).unwrap_or(0);
        Some(cands[pick].peer.clone())
    }

    /// Take back every held want of `row` whose chunk another holder can be
    /// asked for, or already is: the chunk is wanted there next. Nothing was
    /// sent, so nothing is cancelled.
    fn move_held(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let mut held: Vec<(PeerRef, u32, u32)> = self
            .tags
            .iter()
            .filter(|(_, t)| t.held && t.row == *row)
            .map(|((p, tag), t)| (p.clone(), *tag, t.seq))
            .collect();
        held.sort();
        for (peer, tag, seq) in held {
            let wanted = self
                .pulls
                .get(row)
                .and_then(|p| p.chunks.get(&seq))
                .is_some_and(|c| c.wants.iter().any(|(q, _)| *q != peer));
            if wanted || self.eligible_holders(row, seq).iter().any(|e| !e.gated) {
                out.push(PullOut::Count(PULL_HELD_MOVED));
                self.release_tag(&peer, tag);
            }
        }
    }

    fn alloc_tag(&mut self, peer: &PeerRef) -> Option<u32> {
        let l = self.links.get_mut(peer)?;
        if l.live >= self.cfg.per_link_wants {
            return None;
        }
        for _ in 0..=self.cfg.per_link_wants + 1 {
            let t = l.next_tag;
            l.next_tag = l.next_tag.wrapping_add(1);
            if !self.tags.contains_key(&(peer.clone(), t)) {
                l.live += 1;
                return Some(t);
            }
        }
        None
    }

    fn in_flight_stats(p: &Pull) -> (usize, u64) {
        let mut n = 0;
        let mut bytes = 0u64;
        for c in p.chunks.values() {
            let flying = match c.stage {
                Stage::Unchecked => false,
                Stage::Open => !c.wants.is_empty(),
                Stage::Storing | Stage::Verified | Stage::Adopting(_) | Stage::Retry => true,
            };
            if flying {
                n += 1;
                bytes += u64::from(c.stored_len.unwrap_or(MAX_BLOB_LEN));
            }
        }
        (n, bytes)
    }

    fn next_open(&self, row: &RowId) -> Option<(u32, BlobId, u32)> {
        let p = self.pulls.get(row)?;
        let (n, bytes) = Self::in_flight_stats(p);
        let open = |c: &Chunk| c.stage == Stage::Open && c.wants.is_empty();
        let seq = p
            .prio
            .iter()
            .find_map(|r| {
                p.chunks
                    .range(r.clone())
                    .find(|(_, c)| open(c))
                    .map(|(s, _)| *s)
            })
            .or_else(|| p.chunks.iter().find(|(_, c)| open(c)).map(|(s, _)| *s))?;
        let c = p.chunks.get(&seq)?;
        let len = c.stored_len.unwrap_or(MAX_BLOB_LEN);
        if n >= self.cfg.chunks_in_flight
            || (n > 0 && bytes + u64::from(len) > self.cfg.bytes_in_flight)
        {
            return None;
        }
        Some((seq, c.id, len))
    }

    fn want_more(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let mut frames: BTreeMap<PeerRef, Vec<BlobWantEntry>> = BTreeMap::new();
        let now = self.now;
        while let Some((seq, id, len)) = self.next_open(row) {
            let Some(peer) = self.pick_holder(row, seq, true) else {
                break;
            };
            if !self.window_allows(row, &id, &peer, len) {
                out.push(PullOut::Count(PULL_WINDOW_FULL));
                break;
            }
            let Some(tag) = self.alloc_tag(&peer) else {
                break;
            };
            self.register_want(row, seq, id, &peer, tag, now);
            frames.entry(peer).or_default().push(BlobWantEntry {
                tag,
                blob_id: id,
                offset: 0,
            });
        }
        self.endgame(row, now, &mut frames, out);
        for (to, wants) in frames {
            for part in wants.chunks(MAX_BLOB_ENTRIES) {
                out.push(PullOut::Send {
                    to: to.clone(),
                    frame: BlobFrame::Want {
                        row_id: wire_row(row),
                        wants: part.to_vec(),
                    },
                });
            }
        }
    }

    fn register_want(
        &mut self,
        row: &RowId,
        seq: u32,
        id: BlobId,
        peer: &PeerRef,
        tag: u32,
        now: u64,
    ) {
        self.tags.insert(
            (peer.clone(), tag),
            TagState {
                row: *row,
                seq,
                id,
                got: 0,
                buf: Vec::new(),
                handed_ms: 0,
                recv: None,
                total: None,
                sent_ms: now,
                last_ms: now,
                rewants: 0,
                first_piece: false,
                held: false,
                ahead: BTreeMap::new(),
                ahead_bytes: 0,
                ended: false,
            },
        );
        if let Some(p) = self.pulls.get_mut(row) {
            if let Some(c) = p.chunks.get_mut(&seq) {
                c.wants.push((peer.clone(), tag));
            }
            if let Some(h) = p.holders.get_mut(peer) {
                h.in_flight += 1;
                if h.pending_since.is_none() {
                    h.pending_since = Some(now);
                }
            }
        }
    }

    /// When pending plus in flight is at most the threshold, ask a second
    /// holder (never one already asked for the chunk) for each chunk in
    /// flight. The first chunk to verify wins; the other tag is cancelled.
    fn endgame(
        &mut self,
        row: &RowId,
        now: u64,
        frames: &mut BTreeMap<PeerRef, Vec<BlobWantEntry>>,
        out: &mut Vec<PullOut>,
    ) {
        let Some(p) = self.pulls.get(row) else {
            return;
        };
        let all_listed = p.head.is_some_and(|h| p.next_plan_seq >= h.chunks)
            && !p.awaiting_chunks
            && p.awaiting_has == 0;
        let open: Vec<u32> = p
            .chunks
            .iter()
            .filter(|(_, c)| c.stage == Stage::Open)
            .map(|(s, _)| *s)
            .collect();
        if !all_listed || open.len() > self.cfg.endgame_threshold {
            return;
        }
        for seq in open {
            let single = self
                .pulls
                .get(row)
                .and_then(|p| p.chunks.get(&seq))
                .is_some_and(|c| c.wants.len() == 1);
            if !single {
                continue;
            }
            let Some(peer) = self.pick_holder(row, seq, false) else {
                continue;
            };
            let len = self.pulls[row].chunks[&seq]
                .stored_len
                .unwrap_or(MAX_BLOB_LEN);
            let id = self.pulls[row].chunks[&seq].id;
            if !self.window_allows(row, &id, &peer, len) {
                continue;
            }
            let Some(tag) = self.alloc_tag(&peer) else {
                continue;
            };
            self.register_want(row, seq, id, &peer, tag, now);
            out.push(PullOut::Count(PULL_ENDGAME_DUP));
            frames.entry(peer).or_default().push(BlobWantEntry {
                tag,
                blob_id: id,
                offset: 0,
            });
        }
    }

    // ---- the settle pass

    fn askable(&self, row: &RowId) -> bool {
        self.pulls.get(row).is_some_and(|p| {
            p.holders
                .iter()
                .any(|(peer, h)| !h.demoted() && self.links.contains_key(peer))
        })
    }

    /// Everything that follows an input: promote queued pulls, ask for the
    /// next page, want chunks, adopt verified ones, park or complete.
    fn settle(&mut self, out: &mut Vec<PullOut>) {
        for _ in 0..8 {
            // Promote queued pulls into free slots.
            while let Some(row) = self.next_queued() {
                self.activate(&row, out);
            }
            let rows: Vec<RowId> = self
                .pulls
                .iter()
                .filter(|(_, p)| matches!(p.state, PState::Active))
                .map(|(r, _)| *r)
                .collect();
            let before = self.fingerprint();
            for row in rows {
                self.advance(&row, out);
            }
            if self.fingerprint() == before {
                break;
            }
        }
    }

    /// A cheap summary of what `advance` may change, to stop the settle loop.
    fn fingerprint(&self) -> (usize, usize, usize) {
        (
            self.tags.len(),
            self.pulls
                .values()
                .filter(|p| matches!(p.state, PState::Active))
                .count(),
            self.batches.len() + self.recvs.len(),
        )
    }

    fn advance(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let page = self.cfg.plan_page;
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if !matches!(p.state, PState::Active) {
            return;
        }
        // Ask what is missing: a pull that was parked and resumed may have
        // an unanswered plan or holder question.
        if p.head.is_none() && !p.manifest && !p.awaiting_plan {
            p.awaiting_plan = true;
            out.push(PullOut::AskPlan(*row));
        }
        if !p.holders_known && !p.awaiting_holders {
            self.ask_holders(row, out);
        }
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        // The next page of the chunk list, when fewer than a page is unfinished.
        if let Some(h) = p.head {
            if !p.manifest
                && !p.awaiting_chunks
                && p.awaiting_has == 0
                && p.next_plan_seq < h.chunks
                && u32::try_from(p.chunks.len()).unwrap_or(u32::MAX) < page
            {
                p.awaiting_chunks = true;
                out.push(PullOut::AskChunks {
                    row: *row,
                    from_seq: p.next_plan_seq,
                    limit: page,
                });
            }
        }
        self.move_held(row, out);
        self.want_more(row, out);
        self.adopt_ready(row, out);
        self.finish_or_park(row, out);
    }

    /// The plaintext a kept chunk adds to the progress: the plan's plaintext
    /// length, else the bytes received (a manifest, a clear file).
    fn plain_held(c: &Chunk) -> u64 {
        c.plain_len.map_or_else(
            || u64::try_from(c.bytes.as_ref().map_or(0, |b| b.len())).unwrap_or(0),
            u64::from,
        )
    }

    fn finish_or_park(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get(row) else {
            return;
        };
        // The manifest blobs are all held: ask the plan again.
        if p.manifest && p.chunks.is_empty() && p.awaiting_has == 0 && !p.awaiting_plan {
            if let Some(p) = self.pulls.get_mut(row) {
                p.manifest = false;
                p.awaiting_plan = true;
                p.head = None;
                // The manifest is not a chunk of the file: progress counts
                // the file's chunks from here.
                p.held_chunks = 0;
                p.held_bytes = 0;
                out.push(PullOut::AskPlan(*row));
                // Only now can the store read a receipt as this file's: what
                // it answered before was the linked peers.
                self.ask_holders(row, out);
            }
            return;
        }
        // With no plan yet the pull is fetching a manifest: its holders are
        // asked, and missed, as a chunk's are.
        if let Some(h) = p.head {
            let listed = p.next_plan_seq >= h.chunks;
            if !p.manifest
                && listed
                && p.chunks.is_empty()
                && !p.awaiting_chunks
                && p.awaiting_has == 0
            {
                if let Some(kind) = p.completion_wait.clone() {
                    self.park(
                        row,
                        ParkCause::Waiting(kind),
                        ParkAsk::Completion,
                        None,
                        out,
                    );
                    return;
                }
                Self::event(*row, PullEvent::Complete { root: h.root }, out);
                self.remove_pull(row, false, out);
                return;
            }
        } else if !p.manifest {
            return;
        }
        // Chunks remain and no holder can be asked for any of them: a wait,
        // not a failure. (A holder that missed a chunk is not asked for it
        // again this pull, so "no holder" is per chunk.)
        let live = p.chunks.values().any(|c| !c.wants.is_empty());
        let open: Vec<u32> = p
            .chunks
            .iter()
            .filter(|(_, c)| c.stage == Stage::Open && c.wants.is_empty())
            .map(|(s, _)| *s)
            .take(16)
            .collect();
        let unchecked = p.chunks.values().any(|c| c.stage == Stage::Unchecked);
        if !open.is_empty()
            && !live
            && !unchecked
            && p.holders_known
            && !p.awaiting_holders
            && open
                .iter()
                .all(|s| self.eligible_holders(row, *s).is_empty())
        {
            self.park(row, ParkCause::NoHolder, ParkAsk::Holders, None, out);
        }
    }

    // ---- marks and timers

    fn reask(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        let PState::Parked(k) = &p.state else {
            return;
        };
        // A pull can wait on two things at once (the plan and the holders);
        // ask whatever is still missing, and the parking question always.
        let need_plan = p.head.is_none() || k.ask != ParkAsk::Holders;
        let need_holders = p.holders.is_empty() || k.ask == ParkAsk::Holders;
        // A pull parked because every holder missed asks again with the
        // misses forgiven: the answers that follow (the plan, the holder
        // list) can land in either order, and a wait that the holder meant
        // ("come back when my receipt is signed") is not a refusal to keep.
        if k.cause == ParkCause::NoHolder {
            for h in p.holders.values_mut() {
                h.soft = false;
                h.missed.clear();
            }
        }
        if need_plan && !p.awaiting_plan {
            p.awaiting_plan = true;
            out.push(PullOut::AskPlan(*row));
        }
        if need_holders {
            self.ask_holders(row, out);
        }
    }

    /// The store's mark moved: every parked pull asks its parking question
    /// once. Between marks a parked pull asks nothing but its backoff.
    ///
    /// What moved may be a receipt, so a running pull with no holder the store
    /// lists by one asks for its holders again ([`Self::reask_holders`]).
    fn store_changed(&mut self, out: &mut Vec<PullOut>) {
        // Noted for every pull; [`Self::reask_holders`] asks for a running one
        // when its interval is up, for a mark moves on every admitted row.
        for p in self.pulls.values_mut() {
            p.holders_due = true;
        }
        let rows: Vec<RowId> = self
            .pulls
            .iter()
            .filter(|(_, p)| matches!(p.state, PState::Parked(_)))
            .map(|(r, _)| *r)
            .collect();
        let now = self.now;
        for row in rows {
            self.reask(&row, out);
            if let Some(PState::Parked(k)) = self.pulls.get_mut(&row).map(|p| &mut p.state) {
                k.retry_at = now + k.backoff;
            }
        }
        self.reask_holders(out);
    }

    /// Whether `p` has no linked holder that the store lists by its receipt and
    /// the receive gate has held nothing back for.
    fn lacks_holder(&self, p: &Pull) -> bool {
        !p.holders.iter().any(|(q, h)| {
            h.receipted && h.lacking.is_empty() && !h.demoted() && self.links.contains_key(q)
        })
    }

    /// Whether every want `row` has out is held back at the receive gate.
    /// The other holders missed what it wants, or are retired: it is as stuck
    /// as a pull parked on its holder question, and is asked about as one.
    fn stalled(&self, row: &RowId) -> bool {
        let mut out = self.tags.values().filter(|t| t.row == *row).peekable();
        out.peek().is_some() && out.all(|t| t.held)
    }

    /// When a running pull's holders may be asked for again: after a mark or a
    /// new link while it lacks a holder ([`Self::lacks_holder`]), and now and
    /// then while it is stalled. `None`: not at all, or the question is out.
    fn holders_due_at(&self, row: &RowId, p: &Pull) -> Option<u64> {
        if p.awaiting_holders || !matches!(p.state, PState::Active) {
            return None;
        }
        let stalled = self.stalled(row);
        let wait = if p.holders_due && (stalled || self.lacks_holder(p)) {
            self.cfg.holder_reask_min_ms
        } else if stalled {
            self.cfg.holder_rescan_max_ms
        } else {
            return None;
        };
        Some(p.holders_asked_ms + wait)
    }

    /// Ask who holds each running pull's file again, where a mark moved since
    /// and the interval is up. However many rows the store admits, a pull
    /// asks once per interval, and not at all while it has a holder to ask.
    fn reask_holders(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        let rows: Vec<RowId> = self
            .pulls
            .iter()
            .filter(|(r, p)| self.holders_due_at(r, p).is_some_and(|at| at <= now))
            .map(|(r, _)| *r)
            .collect();
        for row in rows {
            // A stalled pull forgives its holders what they missed, as a
            // parked one does: "not yet" is not "never".
            if self.stalled(&row) {
                if let Some(p) = self.pulls.get_mut(&row) {
                    for h in p.holders.values_mut() {
                        h.soft = false;
                        h.missed.clear();
                    }
                }
            }
            out.push(PullOut::Count(PULL_HOLDERS_REASKED));
            self.ask_holders(&row, out);
        }
    }

    /// The receive gate holds `tags` to `peer` back for its receipts: not
    /// silence, and no mark against the holder. [`Self::move_held`] takes them
    /// back when another holder can be asked.
    fn held(&mut self, peer: &PeerRef, row: &RowId, tags: &[u32]) {
        for tag in tags {
            let Some(t) = self.tags.get_mut(&(peer.clone(), *tag)) else {
                continue;
            };
            if t.row != *row {
                continue;
            }
            t.held = true;
            let id = t.id;
            if let Some(h) = self
                .pulls
                .get_mut(row)
                .and_then(|p| p.holders.get_mut(peer))
            {
                h.lacking.insert(id);
            }
        }
        self.touch(peer, row, tags);
    }

    /// `tags` to `peer` passed the receive gate and went. The clocks of those
    /// held back until now start; a want the holder has already and is asked
    /// for again keeps its own, or a silent holder would never be retired.
    fn gate_open(&mut self, peer: &PeerRef, row: &RowId, tags: &[u32]) {
        let mut released = Vec::new();
        for tag in tags {
            let Some(t) = self.tags.get_mut(&(peer.clone(), *tag)) else {
                continue;
            };
            if std::mem::take(&mut t.held) {
                released.push(*tag);
            }
            let id = t.id;
            if let Some(h) = self
                .pulls
                .get_mut(row)
                .and_then(|p| p.holders.get_mut(peer))
            {
                h.lacking.remove(&id);
            }
        }
        if released.is_empty() {
            return;
        }
        self.touch(peer, row, &released);
        let now = self.now;
        if let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        {
            h.pending_since.get_or_insert(now);
        }
    }

    /// Restart the clocks of the wants `tags`: none of them was with the
    /// holder until now. The holder's own silence clock restarts only when it
    /// was sent no other want: one it has and does not answer keeps counting.
    fn touch(&mut self, peer: &PeerRef, row: &RowId, tags: &[u32]) {
        let now = self.now;
        let mut sent_another = false;
        for ((p, tag), t) in &mut self.tags {
            if p != peer || t.row != *row {
                continue;
            }
            if tags.contains(tag) {
                t.sent_ms = now;
                t.last_ms = now;
                t.rewants = 0;
            } else {
                sent_another |= !t.held;
            }
        }
        if sent_another {
            return;
        }
        if let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        {
            if h.pending_since.is_some() {
                h.pending_since = Some(now);
            }
        }
    }

    /// What the store did not take yet and whose wait is over: a manifest
    /// held here goes back to the queue for the store, any other blob is
    /// asked for again.
    fn retries_due(&mut self) {
        let now = self.now;
        for p in self.pulls.values_mut() {
            for c in p.chunks.values_mut() {
                if c.stage == Stage::Retry && c.retry_until <= now {
                    c.stage = if c.bytes.is_some() {
                        Stage::Verified
                    } else {
                        Stage::Open
                    };
                }
            }
        }
    }

    fn timers(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        // Parked pulls whose backoff ran out ask again, doubling up to the max.
        let max = self.cfg.park_backoff_max_ms;
        let due: Vec<RowId> = self
            .pulls
            .iter()
            .filter(|(_, p)| matches!(&p.state, PState::Parked(k) if k.retry_at <= now))
            .map(|(r, _)| *r)
            .collect();
        for row in due {
            self.reask(&row, out);
            if let Some(PState::Parked(k)) = self.pulls.get_mut(&row).map(|p| &mut p.state) {
                // A pull parked on its holder question asks again at least
                // this often: who is in the audience and linked can change
                // with no event this book hears.
                let cap = if k.ask == ParkAsk::Holders {
                    max.min(self.cfg.holder_rescan_max_ms)
                } else {
                    max
                };
                k.backoff = (k.backoff * 2).min(cap);
                k.retry_at = now + k.backoff;
            }
        }
        self.reask_holders(out);
        self.retries_due();
        // Silence: a quiet want is asked for again, at first after one window
        // and then ever more rarely; a holder that has answered nothing for the
        // whole silence limit is retired.
        self.ask_quiet_again(out);
        let silence = self.cfg.piece_silence_ms;
        let limit = u64::from(self.cfg.silence_windows) * silence;
        let mut retire: Vec<(RowId, PeerRef)> = Vec::new();
        for (row, p) in &self.pulls {
            for (peer, h) in &p.holders {
                if h.in_flight > 0
                    && !h.demoted()
                    && h.pending_since
                        .is_some_and(|t| now.saturating_sub(t) >= limit)
                {
                    retire.push((*row, peer.clone()));
                }
            }
        }
        for (row, peer) in retire {
            out.push(PullOut::Count(PULL_SILENT_RETIRED));
            self.demote_soft(&row, &peer, out);
        }
    }

    /// Ask again for each want that has been quiet for its wait: at its
    /// holder from the bytes held, unless that holder's stream for it is
    /// open here, and at another holder with room under a tag of its own.
    fn ask_quiet_again(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        let quiet =
            |t: &TagState| now.saturating_sub(t.sent_ms.max(t.last_ms)) >= self.quiet_limit(t);
        let due = self.tags.iter().filter(|(_, t)| quiet(t));
        let mut keys: Vec<(PeerRef, u32)> = due.map(|(k, _)| k.clone()).collect();
        keys.sort();
        for (peer, tag) in keys {
            let in_stream = self.in_stream.contains(&(peer.clone(), tag));
            let Some(t) = self.tags.get_mut(&(peer.clone(), tag)) else {
                continue;
            };
            t.rewants = t.rewants.saturating_add(1);
            t.last_ms = now;
            let (row, seq, id) = (t.row, t.seq, t.id);
            if in_stream && t.rewants <= self.cfg.stream_quiet_waits {
                // The holder's stream for this want is open here: what it
                // wrote arrives, or the stream ends and says so. A repeat
                // would make the holder start over behind the pieces that
                // are on their way.
                out.push(PullOut::Count(PULL_QUIET_IN_STREAM));
            } else {
                // A new stream from the bytes held.
                t.ended = false;
                let want = BlobWantEntry {
                    tag,
                    blob_id: t.id,
                    offset: t.got,
                };
                out.push(PullOut::Count(PULL_REWANT_SILENCE));
                out.push(PullOut::Send {
                    to: peer,
                    frame: BlobFrame::Want {
                        row_id: wire_row(&row),
                        wants: vec![want],
                    },
                });
            }
            // The want also moves to another holder with room, under its own
            // tag (CIRISEdge#1072): the first chunk to verify wins and the
            // other tag is cancelled, as in the endgame. With no other holder
            // the quiet one is waited on, as before.
            let len = self
                .pulls
                .get(&row)
                .and_then(|p| p.chunks.get(&seq))
                .and_then(|c| c.stored_len)
                .unwrap_or(MAX_BLOB_LEN);
            if let Some(other) = self
                .pick_holder(&row, seq, false)
                .filter(|o| self.window_allows(&row, &id, o, len))
            {
                if let Some(tag2) = self.alloc_tag(&other) {
                    self.register_want(&row, seq, id, &other, tag2, now);
                    out.push(PullOut::Count(PULL_SILENCE_SPILL));
                    out.push(PullOut::Send {
                        to: other,
                        frame: BlobFrame::Want {
                            row_id: wire_row(&row),
                            wants: vec![BlobWantEntry {
                                tag: tag2,
                                blob_id: id,
                                offset: 0,
                            }],
                        },
                    });
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "pull/tests.rs"]
mod tests;
