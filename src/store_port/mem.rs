//! An in-memory [`StorePort`] for tests and for a three-node witness.
//!
//! It keeps the port's rules honestly: bytes come back unchanged, a held row
//! is kept and released when what it names arrives, a refused statement is
//! not kept, a row's audience can be narrowed later, and a row may carry
//! several statements, each its own feed item.
//!
//! Its clock is an injected counter, never the wall clock: each admission
//! takes the next tick (see [`MemStore::set_clock`]). Rows are programmed by
//! row id or by a predicate over the bytes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

mod blob;

use super::HelloSet;
use super::{
    AccordItem, AccordSet, AdoptItem, AdoptOutcome, AnchorOutcome, AnswersFor, Audience, BlobId,
    BlobWriter, BootstrapHints, ChunkEntry, ConcludedGrant, ContactCode, Cursor, DeviceListMissing,
    DialHints, EarlierGrant, FeedItem, Holders, MayReceive, MayServe, MayShow, NodeAtAnswer,
    NodeIdentities, NodeRoute, NodeStanding, ObjectId, OnionRelayFacts, OwnDeviceList,
    OwnerOutcome, Page, PeerRef, PersonPage, PersonRowOut, PersonWork, PlanStep, PortError,
    Published, PutOutcome, ReadAnswer, RefusalName, Refuses, RoomMember, RoomVoices, RouteAnswer,
    RowFacts, RowId, SetKept, Statement, StatementId, StorePort, TransitKey, Unreached, WaitKind,
    WriteOutcome,
};

/// The identity type of a transit identity (persist's `identity_type::NODE`).
const NODE_TYPE: &str = "node";

/// How [`MemStore`] derives ids from bytes. The statement id is always the
/// SHA-256 of all the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdRule {
    /// The row id is the SHA-256 of all the bytes: one statement per row.
    Sha256,
    /// The row id is the SHA-256 of the first `n` bytes, so two different
    /// statements that share a prefix are two statements of one row.
    RowPrefix(usize),
}

/// A predicate that holds a row until its wait is met.
pub type HoldFn = Arc<dyn Fn(&[u8]) -> Option<WaitKind> + Send + Sync>;
/// A predicate that refuses a statement: a name and whether it is retryable.
pub type RefuseFn = Arc<dyn Fn(&[u8]) -> Option<(RefusalName, bool)> + Send + Sync>;
/// A predicate that picks a row's audience.
pub type AudienceFn = Arc<dyn Fn(&[u8]) -> Option<Audience> + Send + Sync>;

/// A route a test installs when a statement that begins with `prefix` is
/// admitted: the stand-in for the real store reading a route row.
struct RouteHook {
    prefix: Vec<u8>,
    node: PeerRef,
    route: NodeRoute,
}

/// Counters a test can read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Calls to `put`.
    pub puts: u64,
    /// Calls to `apply`.
    pub applies: u64,
    /// Offers answered `AlreadyHeld`.
    pub already_held: u64,
    /// Offers answered `Held`.
    pub held: u64,
    /// Offers answered `Refused`.
    pub refused: u64,
    /// Held rows later admitted.
    pub released: u64,
    /// Further statements kept under a row already known.
    pub extra_statements: u64,
    /// Offers answered `Waiting` (nothing kept).
    pub waiting: u64,
    /// Calls to `may_serve_blob`.
    pub may_serve_asks: u64,
    /// Calls to plain `get` (a Want is never served through it).
    pub gets: u64,
    /// Calls to `get_for_peer`.
    pub gets_for_peer: u64,
}

#[derive(Debug)]
enum State {
    Admitted,
    Held(WaitKind),
}

struct Row {
    statements: Vec<(StatementId, Arc<[u8]>)>,
    state: State,
    audience: Audience,
}

/// Where [`MemStore::shut_feed`] shut the feed: its last item then, if it had one.
#[derive(Clone, Copy)]
struct ShutAt(Option<Cursor>);

#[allow(clippy::struct_excessive_bools)] // independent test switches, not a state machine
struct Inner {
    clock: i64,
    rows: HashMap<RowId, Row>,
    stmt_row: HashMap<StatementId, RowId>,
    feed: BTreeMap<Cursor, FeedItem>,
    feed_shut: Option<ShutAt>,
    route_feed: BTreeMap<Cursor, PeerRef>,
    routes: HashMap<PeerRef, NodeRoute>,
    /// Each key's identity types, as its own key record would state them. A
    /// key a route is installed for is a `node` unless set otherwise
    /// ([`MemStore::set_key_types`]); a key with no entry is unknown.
    key_types: HashMap<PeerRef, Vec<String>>,
    /// The keys each installed route row is a route of.
    route_keys: HashMap<RowId, Vec<PeerRef>>,
    /// A route's life: usable from `.0` up to (not including) `.1`, in POSIX
    /// milliseconds; `None` is unbounded on that side.
    route_windows: HashMap<PeerRef, (Option<i64>, Option<i64>)>,
    route_hooks: Vec<RouteHook>,
    /// Strict routes: a statement that a route hook installs a route for is
    /// kept only when the statements the route lists BEFORE it are held, as
    /// the real door keeps a route row only after its signer's key record.
    strict_routes: bool,
    accord: Vec<AccordItem>,
    accord_lacks: usize,
    wait_kept: bool,
    object_wait_row: Option<RowId>,
    refuse_object: bool,
    bundle_bytes: std::collections::HashSet<Vec<u8>>,
    in_object: bool,
    /// Row ids the MLS backend reads statements under ([`MemStore::mls_by`]):
    /// such a statement is kept here under the backend's row, not one derived
    /// by this store's rule, so it replicates as the row it is.
    backend_rows: HashMap<StatementId, RowId>,
    keys: std::collections::HashSet<String>,
    hold_ids: HashMap<RowId, WaitKind>,
    wait_ids: HashMap<RowId, WaitKind>,
    refuse_ids: HashMap<RowId, (RefusalName, bool)>,
    audience_ids: HashMap<RowId, Audience>,
    class_rows: HashMap<RowId, u8>,
    class_stmts: HashMap<StatementId, u8>,
    families: HashMap<StatementId, Arc<str>>,
    hold_fns: Vec<HoldFn>,
    refuse_fns: Vec<RefuseFn>,
    audience_fns: Vec<AudienceFn>,
    shows: HashMap<PeerRef, Result<MayShow, PortError>>,
    directs: HashMap<PeerRef, MayShow>,
    refused: HashMap<PeerRef, Refuses>,
    bootstrap: Option<Result<BootstrapHints, PortError>>,
    members: HashMap<([u8; 32], [u8; 32]), RoomMember>,
    node_members: HashMap<([u8; 32], [u8; 32]), NodeStanding>,
    key_rooms: HashMap<[u8; 32], Option<[u8; 32]>>,
    /// `(node, key)` pairs the store answers `node_answers_for` Yes to.
    answers_for: std::collections::HashSet<([u8; 32], [u8; 32])>,
    /// Identity keys the store "holds a record of": for these an unprogrammed
    /// pair answers No; for any other key, `UnknownKey`.
    known_keys: std::collections::HashSet<[u8; 32]>,
    room_voices: HashMap<[u8; 32], RoomVoices>,
    room_voices_reads: u64,
    earlier_grants: HashMap<String, Vec<EarlierGrant>>,
    concluded_grants: HashMap<String, Vec<ConcludedGrant>>,
    onion_relays: Option<Vec<OnionRelayFacts>>,
    onion_exits: Vec<Vec<u8>>,
    /// The serve seats `serve_seats` answers; `None`: `Unavailable`.
    seats: Option<Vec<PeerRef>>,
    /// This store's own node, for `node_identities(None)`.
    own_node: Option<PeerRef>,
    /// The extra identities `node_identities` names per node (the node itself
    /// is always named).
    identities: HashMap<PeerRef, Vec<Arc<str>>>,
    counters: Counters,
    blob: blob::BlobState,
    anchor: AnchorScript,
    disc: DiscState,
    devices: DeviceState,
}

/// The device lists of a mem store: which rows make up a person's list, who
/// is owed it, and which rows this store needs.
#[derive(Default)]
struct DeviceState {
    /// The person this store's node belongs to.
    own: Option<PeerRef>,
    /// The rows of each person's list, in the list's order. A row counts once
    /// the store holds it admitted.
    lists: HashMap<PeerRef, Vec<RowId>>,
    /// The peers owed each person's list.
    owed: HashMap<PeerRef, std::collections::HashSet<PeerRef>>,
    /// The rows this store needs of each person's list.
    needed: BTreeMap<PeerRef, Vec<RowId>>,
    /// Part of the mark: changed with no change of any list.
    mark_salt: u64,
    /// Whether the three verbs answer `Unavailable`.
    unavailable: bool,
    reads: DeviceReads,
}

/// How often the device list verbs of a [`MemStore`] were asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceReads {
    /// Calls to `own_device_list`.
    pub own: u64,
    /// Calls to `device_list_owed`.
    pub owed: u64,
    /// Calls to `device_lists_missing`.
    pub missing: u64,
}

/// The disclosure plane of a mem store: what it holds, what a tombstone or a
/// withdrawal cut, and which rows a late reader may want.
#[derive(Default)]
struct DiscState {
    /// The set each row's disclosures are kept as.
    held: HashMap<RowId, Vec<Vec<u8>>>,
    /// Rows whose set is erased (final).
    erased: std::collections::HashSet<RowId>,
    /// Rows with an admitted withdrawal.
    withdrawn: std::collections::HashSet<RowId>,
    /// Rows the store lists as wanting a set (while it holds none).
    wanting: std::collections::BTreeSet<RowId>,
    /// A set `put_disclosures` must equal for a row (its commitment).
    commitment: HashMap<RowId, Vec<Vec<u8>>>,
    /// Calls to `fetch_disclosures` and `put_disclosures`.
    fetches: u64,
    puts: Vec<(PeerRef, RowId, Vec<Vec<u8>>)>,
}

/// One recorded `admit_contact_owner` call: code, owner key record, binding.
pub type OwnerCall = (ContactCode, Arc<[u8]>, Vec<Arc<[u8]>>);

/// Programmable answers and a recorder for the contact-code verbs.
#[derive(Default)]
struct AnchorScript {
    hello_answers: std::collections::VecDeque<AnchorOutcome>,
    hello_calls: Vec<(ContactCode, HelloSet)>,
    owner_answers: std::collections::VecDeque<OwnerOutcome>,
    owner_calls: Vec<OwnerCall>,
    hints: HashMap<ContactCode, DialHints>,
    hint_calls: Vec<ContactCode>,
}

/// The in-memory store. See the module docs.
pub struct MemStore {
    many_calls: std::sync::atomic::AtomicU64,
    /// Every time the store's state was read or written, by any method.
    asks: std::sync::atomic::AtomicU64,
    class_feed_off: std::sync::atomic::AtomicBool,
    refuse_peer_gets: std::sync::atomic::AtomicBool,
    /// While set, `may_receive_blob` computes its answer at once but hands it
    /// back only when [`Self::release_receive_answers`] is called: the answer
    /// of a slow store, computed before what happens next.
    receive_hold: std::sync::atomic::AtomicBool,
    receive_release: tokio::sync::Notify,
    /// Each feed page waits this long before it answers: a slow store's walk.
    feed_delay_ms: std::sync::atomic::AtomicU64,
    /// Each answer to a peer's want waits this long: a slow store's reads.
    get_delay_ms: std::sync::atomic::AtomicU64,
    /// Feed reads running now, and the most seen at once.
    feed_reads: std::sync::atomic::AtomicU64,
    feed_reads_all: std::sync::atomic::AtomicU64,
    feed_reads_max: std::sync::atomic::AtomicU64,
    rule: IdRule,
    inner: Mutex<Inner>,
    person: Mutex<PersonScript>,
    /// Where MLS rows and readings go ([`MemStore::mls_by`]).
    mls: std::sync::OnceLock<Arc<dyn StorePort>>,
}

/// What a test programs for `person_rows`: the rows an identity has for a
/// stranger, the identities whose rows no stranger may receive (they answer
/// as an unknown identity does, at the same cost), and what was asked.
#[derive(Default)]
struct PersonScript {
    rows: HashMap<String, Vec<PersonRowOut>>,
    hidden: std::collections::HashSet<String>,
    asked: Vec<PersonAsk>,
    unavailable: bool,
}

/// One `person_rows` call a [`MemStore`] answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonAsk {
    /// The identity asked about.
    pub identity: String,
    /// The peer it was asked for.
    pub peer: PeerRef,
    /// The statement-id limit.
    pub limit: u32,
    /// The row cursor.
    pub cursor: Option<RowId>,
    /// The work the answer reported.
    pub work: PersonWork,
}

/// The magic a mem statement carrying [`RowFacts`] starts with.
const FACTS_MAGIC: &[u8; 4] = b"CEF1";

/// Statement bytes a [`MemStore`] reads [`RowFacts`] from: the facts, then
/// `body` (which keeps two statements of like facts apart). The real adapter
/// reads the same facts off a signed row.
#[must_use]
pub fn facts_bytes(facts: &RowFacts, body: &[u8]) -> Vec<u8> {
    let mut out = FACTS_MAGIC.to_vec();
    out.push(u8::from(facts.everyone) | (u8::from(facts.revocation) << 1));
    let mut texts: Vec<&str> = vec![&facts.family, &facts.signer];
    texts.extend(facts.names.iter().map(AsRef::as_ref));
    out.push(u8::try_from(texts.len()).unwrap_or(u8::MAX));
    for t in texts.iter().take(usize::from(u8::MAX)) {
        let b = t.as_bytes();
        let n = b.len().min(usize::from(u8::MAX));
        out.push(u8::try_from(n).unwrap_or(u8::MAX));
        out.extend_from_slice(&b[..n]);
    }
    out.extend_from_slice(body);
    out
}

/// The [`RowFacts`] of bytes made by [`facts_bytes`]; `None` for any other.
#[must_use]
pub fn facts_of(bytes: &[u8]) -> Option<RowFacts> {
    let rest = bytes.strip_prefix(FACTS_MAGIC.as_slice())?;
    let (&flags, rest) = rest.split_first()?;
    let (&count, mut rest) = rest.split_first()?;
    let mut texts: Vec<Arc<str>> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (&n, r) = rest.split_first()?;
        let n = usize::from(n);
        if r.len() < n {
            return None;
        }
        texts.push(Arc::from(std::str::from_utf8(&r[..n]).ok()?));
        rest = &r[n..];
    }
    if texts.len() < 2 {
        return None;
    }
    let names = texts.split_off(2);
    Some(RowFacts {
        everyone: flags & 1 != 0,
        revocation: flags & 2 != 0,
        family: Arc::clone(&texts[0]),
        signer: Arc::clone(&texts[1]),
        names,
    })
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn derive(rule: IdRule, bytes: &[u8]) -> Option<(StatementId, RowId)> {
    if bytes.is_empty() {
        return None;
    }
    let row = match rule {
        IdRule::Sha256 => sha(bytes),
        IdRule::RowPrefix(n) => sha(&bytes[..n.min(bytes.len())]),
    };
    Some((StatementId(sha(bytes)), RowId(row)))
}

fn refused(name: &str, retryable: bool) -> PutOutcome {
    PutOutcome::Refused {
        name: RefusalName::new(name),
        retryable,
    }
}

impl Inner {
    /// Whether the feed gives out the item at `at` ([`MemStore::shut_feed`]).
    fn feed_shows(&self, at: &Cursor) -> bool {
        self.feed_shut
            .is_none_or(|shut| shut.0.is_some_and(|last| *at <= last))
    }

    fn admitted(&self, row: &RowId) -> bool {
        self.rows
            .get(row)
            .is_some_and(|r| matches!(r.state, State::Admitted))
    }

    /// The rows of `person`'s device list this store holds admitted.
    fn admitted_list(&self, person: &PeerRef) -> Vec<RowId> {
        self.devices
            .lists
            .get(person)
            .into_iter()
            .flatten()
            .filter(|r| self.admitted(r))
            .copied()
            .collect()
    }

    fn tick(&mut self) -> i64 {
        self.clock += 1;
        self.clock
    }

    fn satisfied(&self, wait: &WaitKind) -> bool {
        match wait {
            WaitKind::MissingRow(id) => self
                .rows
                .get(id)
                .is_some_and(|r| matches!(r.state, State::Admitted)),
            WaitKind::MissingKey(k) => self.keys.contains(k),
            WaitKind::Other(_) => false,
        }
    }

    /// Admit every held row whose wait is now met, until none changes.
    fn release_fixpoint(&mut self) {
        loop {
            let ready: Vec<RowId> = self
                .rows
                .iter()
                .filter(|(_, r)| matches!(&r.state, State::Held(w) if self.satisfied(w)))
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                return;
            }
            for id in ready {
                if let Some(r) = self.rows.get_mut(&id) {
                    r.state = State::Admitted;
                    self.counters.released += 1;
                }
            }
        }
    }

    fn add_feed(&mut self, sid: StatementId, rid: RowId) {
        let cursor = Cursor {
            admitted_us: self.tick(),
            statement_id: sid.0,
        };
        self.feed.insert(
            cursor,
            FeedItem {
                cursor,
                statement_id: sid,
                row_id: rid,
                class: self
                    .class_stmts
                    .get(&sid)
                    .or_else(|| self.class_rows.get(&rid))
                    .copied()
                    .unwrap_or(2),
                family: self
                    .families
                    .get(&sid)
                    .cloned()
                    .unwrap_or_else(|| Arc::from("scores:test")),
                size: self
                    .rows
                    .get(&rid)
                    .and_then(|r| r.statements.iter().find(|(s, _)| *s == sid))
                    .map_or(0, |(_, b)| b.len()),
                facts: self
                    .rows
                    .get(&rid)
                    .and_then(|r| r.statements.iter().find(|(s, _)| *s == sid))
                    .and_then(|(_, b)| facts_of(b))
                    .map(Arc::new),
            },
        );
    }

    /// Admit a statement, then install the route of every hook it matches.
    fn ingest(&mut self, rule: IdRule, bytes: Arc<[u8]>, offered: Option<RowId>) -> PutOutcome {
        let keep = bytes.clone();
        if self.strict_routes {
            // The first statement a matching route lists before this one that
            // is not held: this one waits for it, and is not kept.
            let missing = self
                .route_hooks
                .iter()
                .filter(|h| keep.starts_with(&h.prefix))
                .find_map(|h| {
                    h.route
                        .statements
                        .iter()
                        .take_while(|s| *s.bytes != *keep)
                        .find(|s| !self.stmt_row.contains_key(&s.statement_id))
                        .map(|s| s.row_id)
                });
            if let Some(row) = missing {
                self.counters.held += 1;
                return PutOutcome::Waiting {
                    on: WaitKind::MissingRow(row),
                };
            }
        }
        let outcome = self.ingest_one(rule, bytes, offered);
        if matches!(outcome, PutOutcome::Admitted) {
            let hits: Vec<(PeerRef, NodeRoute)> = self
                .route_hooks
                .iter()
                .filter(|h| keep.starts_with(&h.prefix))
                .map(|h| (h.node.clone(), h.route.clone()))
                .collect();
            for (node, route) in hits {
                self.install_route(node, route);
            }
        }
        outcome
    }

    fn route_live(&self, node: &PeerRef, at_ms: i64) -> bool {
        self.route_windows.get(node).is_none_or(|(from, until)| {
            from.is_none_or(|f| at_ms >= f) && until.is_none_or(|u| at_ms < u)
        })
    }

    fn install_route(&mut self, node: PeerRef, route: NodeRoute) {
        let cursor = Cursor {
            admitted_us: self.tick(),
            statement_id: route.row_id.0,
        };
        self.key_types
            .entry(node.clone())
            .or_insert_with(|| vec![NODE_TYPE.to_owned()]);
        let of = self.route_keys.entry(route.row_id).or_default();
        if !of.contains(&node) {
            of.push(node.clone());
        }
        self.routes.insert(node.clone(), route);
        self.route_feed.insert(cursor, node);
    }

    fn ingest_one(&mut self, rule: IdRule, bytes: Arc<[u8]>, offered: Option<RowId>) -> PutOutcome {
        let Some((sid, rid)) =
            derive(rule, &bytes).map(|(s, r)| (s, self.backend_rows.get(&s).copied().unwrap_or(r)))
        else {
            self.counters.refused += 1;
            return refused("malformed", false);
        };
        if !self.in_object && self.bundle_bytes.contains(&bytes[..]) {
            // A bundle statement is not a row: the real door refuses it so.
            self.counters.refused += 1;
            return refused("edition2_not_a_row", false);
        }
        if offered.is_some_and(|o| o != rid) {
            self.counters.refused += 1;
            return refused("row_id_mismatch", false);
        }
        if self.stmt_row.contains_key(&sid) {
            self.counters.already_held += 1;
            return PutOutcome::AlreadyHeld;
        }
        let refusal = self
            .refuse_ids
            .get(&rid)
            .cloned()
            .or_else(|| self.refuse_fns.iter().find_map(|f| f(&bytes)));
        if let Some((name, retryable)) = refusal {
            self.counters.refused += 1;
            return PutOutcome::Refused { name, retryable };
        }
        let waiting = self
            .wait_ids
            .get(&rid)
            .filter(|w| !self.satisfied(w))
            .cloned();
        let mut forced_wait = None;
        if let Some(on) = waiting {
            self.counters.waiting += 1;
            if !self.wait_kept {
                return PutOutcome::Waiting { on };
            }
            // The new door: the statement is STORED as held and becomes kept
            // by itself when its dependency lands; the answer is still a wait.
            forced_wait = Some(on);
        }
        if let Some(row) = self.rows.get_mut(&rid) {
            row.statements.push((sid, bytes));
            let outcome = match &row.state {
                State::Admitted => PutOutcome::Admitted,
                State::Held(w) => PutOutcome::Held {
                    waiting_on: w.clone(),
                },
            };
            if matches!(outcome, PutOutcome::Held { .. }) {
                self.counters.held += 1;
            }
            self.counters.extra_statements += 1;
            self.stmt_row.insert(sid, rid);
            self.add_feed(sid, rid);
            return outcome;
        }
        let wait = forced_wait.clone().or_else(|| {
            self.hold_ids
                .get(&rid)
                .cloned()
                .or_else(|| self.hold_fns.iter().find_map(|f| f(&bytes)))
                .filter(|w| !self.satisfied(w))
        });
        let audience = self
            .audience_ids
            .get(&rid)
            .cloned()
            .or_else(|| self.audience_fns.iter().find_map(|f| f(&bytes)))
            .unwrap_or(Audience::Everyone);
        let (state, outcome) = match wait {
            Some(w) if forced_wait.is_some() => {
                (State::Held(w.clone()), PutOutcome::Waiting { on: w })
            }
            Some(w) => {
                self.counters.held += 1;
                (State::Held(w.clone()), PutOutcome::Held { waiting_on: w })
            }
            None => (State::Admitted, PutOutcome::Admitted),
        };
        self.rows.insert(
            rid,
            Row {
                statements: vec![(sid, bytes)],
                state,
                audience,
            },
        );
        self.stmt_row.insert(sid, rid);
        self.add_feed(sid, rid);
        self.release_fixpoint();
        outcome
    }
}

impl MemStore {
    /// Hold the receive gate's answers back (see `receive_hold`).
    pub fn hold_receive_answers(&self) {
        self.receive_hold
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Hand back every receive-gate answer held, and stop holding.
    pub fn release_receive_answers(&self) {
        self.receive_hold
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.receive_release.notify_waiters();
    }

    /// From here on the feed answers as it stands now: what is put later is
    /// held and served, and is in no feed page until [`Self::open_feed`].
    pub fn shut_feed(&self) {
        let mut g = self.lock();
        g.feed_shut = Some(ShutAt(g.feed.keys().next_back().copied()));
    }

    /// The feed answers everything again. It wakes nobody.
    pub fn open_feed(&self) {
        self.lock().feed_shut = None;
    }

    /// Make each feed page (`since`, `since_class`) wait `ms` before it
    /// answers, as a slow store's walk does.
    pub fn set_feed_delay_ms(&self, ms: u64) {
        self.feed_delay_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// Make each answer to a peer's want (`get_for_peer`) wait `ms`, as a
    /// slow store's reads do.
    pub fn set_get_delay_ms(&self, ms: u64) {
        self.get_delay_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// Every feed read so far (`since`, `since_class`): one page each.
    pub fn feed_reads(&self) -> u64 {
        self.feed_reads_all
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The most feed reads (`since`, `since_class`) seen running at once.
    pub fn max_concurrent_feed_reads(&self) -> u64 {
        self.feed_reads_max
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Wait out the feed delay, counting this read among those running.
    async fn feed_read_waits(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.feed_reads_all.fetch_add(1, Relaxed);
        let now = self.feed_reads.fetch_add(1, Relaxed) + 1;
        self.feed_reads_max.fetch_max(now, Relaxed);
        let delay = self.feed_delay_ms.load(Relaxed);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        self.feed_reads.fetch_sub(1, Relaxed);
    }

    /// An empty store that derives ids by `rule`, its clock at 0.
    pub fn new(rule: IdRule) -> Self {
        Self {
            many_calls: std::sync::atomic::AtomicU64::new(0),
            asks: std::sync::atomic::AtomicU64::new(0),
            class_feed_off: std::sync::atomic::AtomicBool::new(false),
            refuse_peer_gets: std::sync::atomic::AtomicBool::new(false),
            receive_hold: std::sync::atomic::AtomicBool::new(false),
            receive_release: tokio::sync::Notify::new(),
            feed_delay_ms: std::sync::atomic::AtomicU64::new(0),
            get_delay_ms: std::sync::atomic::AtomicU64::new(0),
            feed_reads: std::sync::atomic::AtomicU64::new(0),
            feed_reads_all: std::sync::atomic::AtomicU64::new(0),
            feed_reads_max: std::sync::atomic::AtomicU64::new(0),
            rule,
            person: Mutex::new(PersonScript::default()),
            mls: std::sync::OnceLock::new(),
            inner: Mutex::new(Inner {
                clock: 0,
                rows: HashMap::new(),
                stmt_row: HashMap::new(),
                feed: BTreeMap::new(),
                feed_shut: None,
                route_feed: BTreeMap::new(),
                routes: HashMap::new(),
                key_types: HashMap::new(),
                route_keys: HashMap::new(),
                route_windows: HashMap::new(),
                route_hooks: Vec::new(),
                strict_routes: true,
                accord: Vec::new(),
                accord_lacks: 0,
                wait_kept: false,
                object_wait_row: None,
                refuse_object: false,
                bundle_bytes: std::collections::HashSet::new(),
                in_object: false,
                backend_rows: HashMap::new(),
                keys: std::collections::HashSet::default(),
                hold_ids: HashMap::new(),
                wait_ids: HashMap::new(),
                refuse_ids: HashMap::new(),
                audience_ids: HashMap::new(),
                class_rows: HashMap::new(),
                class_stmts: HashMap::new(),
                families: HashMap::new(),
                hold_fns: Vec::new(),
                refuse_fns: Vec::new(),
                audience_fns: Vec::new(),
                shows: HashMap::new(),
                directs: HashMap::new(),
                refused: HashMap::new(),
                bootstrap: None,
                members: HashMap::new(),
                node_members: HashMap::new(),
                key_rooms: HashMap::new(),
                answers_for: std::collections::HashSet::new(),
                known_keys: std::collections::HashSet::new(),
                room_voices: HashMap::new(),
                room_voices_reads: 0,
                earlier_grants: HashMap::new(),
                concluded_grants: HashMap::new(),
                onion_relays: None,
                onion_exits: Vec::new(),
                seats: None,
                own_node: None,
                identities: HashMap::new(),
                counters: Counters::default(),
                blob: blob::BlobState::default(),
                disc: DiscState::default(),
                anchor: AnchorScript::default(),
                devices: DeviceState::default(),
            }),
        }
    }

    /// Program the rows `person_rows` answers for `identity`.
    pub fn set_person_rows(&self, identity: &str, rows: Vec<PersonRowOut>) {
        self.person
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rows
            .insert(identity.to_owned(), rows);
    }

    /// `identity` has rows no stranger may receive: `person_rows` answers an
    /// empty page for it, with the work it does for an unknown identity.
    pub fn hide_person(&self, identity: &str) {
        self.person
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hidden
            .insert(identity.to_owned());
    }

    /// Make `person_rows` answer `Unavailable` (or answer again).
    pub fn person_rows_unavailable(&self, on: bool) {
        self.person
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unavailable = on;
    }

    /// Every `person_rows` call answered so far.
    pub fn person_asked(&self) -> Vec<PersonAsk> {
        self.person
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .asked
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queue the next answer of `admit_dialled_hello` (the last one repeats).
    pub fn program_anchor(&self, outcome: AnchorOutcome) {
        self.lock().anchor.hello_answers.push_back(outcome);
    }

    /// The `admit_dialled_hello` calls so far: the code and the set offered.
    pub fn anchor_calls(&self) -> Vec<(ContactCode, HelloSet)> {
        self.lock().anchor.hello_calls.clone()
    }

    /// Queue the next answer of `admit_contact_owner` (the last one repeats).
    pub fn program_owner(&self, outcome: OwnerOutcome) {
        self.lock().anchor.owner_answers.push_back(outcome);
    }

    /// The `admit_contact_owner` calls so far.
    pub fn owner_calls(&self) -> Vec<OwnerCall> {
        self.lock().anchor.owner_calls.clone()
    }

    /// What `record_dial_hints` answers for `code`.
    pub fn program_hints(&self, code: ContactCode, hints: DialHints) {
        self.lock().anchor.hints.insert(code, hints);
    }

    /// The codes `record_dial_hints` was called with.
    pub fn hint_calls(&self) -> Vec<ContactCode> {
        self.lock().anchor.hint_calls.clone()
    }

    /// Set the injected clock; the next admission takes `us + 1`. Never moves
    /// the clock back below what was already issued is the caller's duty.
    pub fn set_clock(&self, us: i64) {
        self.lock().clock = us;
    }

    /// The ids this store gives these bytes (test helper; `None` for empty).
    pub fn ids_for(&self, bytes: &[u8]) -> Option<(StatementId, RowId)> {
        derive(self.rule, bytes)
    }

    /// Hold the row `row` until the row `waits_on` is admitted.
    pub fn hold_until(&self, row: RowId, waits_on: RowId) {
        self.lock()
            .hold_ids
            .insert(row, WaitKind::MissingRow(waits_on));
    }

    /// Answer `Waiting` (keeping nothing) for statements of the row `row`
    /// until `on` is met: a row admitted, or a key provided. After that the
    /// same bytes offered again are admitted.
    pub fn wait_until(&self, row: RowId, on: WaitKind) {
        self.lock().wait_ids.insert(row, on);
    }

    /// How many times the store was asked anything at all, by any method
    /// (test helper): an upper bound on the questions a plane put to it.
    pub fn asks(&self) -> u64 {
        self.asks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many times `may_receive_many` was called (test helper).
    pub fn may_receive_many_calls(&self) -> u64 {
        self.many_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Make `since_class` answer `Unavailable`, as a store with no per-class
    /// feed does.
    pub fn disable_class_feed(&self) {
        self.class_feed_off
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Choose what a `Waiting` answer means. `false` (the old door): the
    /// statement is NOT kept and must be offered again. `true` (the new door):
    /// it is stored as held and becomes kept by itself when its dependency
    /// lands. Either way the answer is `Waiting`.
    pub fn set_waiting_kept(&self, kept: bool) {
        self.lock().wait_kept = kept;
    }

    /// Give every statement of the row `row` the serving class `class`. Set it
    /// before the statement is admitted: the class is read when the statement
    /// enters the feed. The default is 2.
    pub fn set_class_of_row(&self, row: RowId, class: u8) {
        self.lock().class_rows.insert(row, class);
    }

    /// Give the statement `id` the serving class `class` (it wins over its
    /// row's). Set it before the statement is admitted.
    pub fn set_class_of_statement(&self, id: StatementId, class: u8) {
        self.lock().class_stmts.insert(id, class);
    }

    /// Name the family the store answers for a statement (before it is put).
    pub fn set_family_of_statement(&self, id: StatementId, family: &str) {
        self.lock().families.insert(id, Arc::from(family));
    }

    /// Hold any row for which `f` names a wait.
    pub fn hold_when(&self, f: HoldFn) {
        self.lock().hold_fns.push(f);
    }

    /// Refuse statements of the row `row` by name.
    pub fn refuse_row(&self, row: RowId, name: &str, retryable: bool) {
        self.lock()
            .refuse_ids
            .insert(row, (RefusalName::new(name), retryable));
    }

    /// Refuse any statement for which `f` returns a refusal.
    pub fn refuse_when(&self, f: RefuseFn) {
        self.lock().refuse_fns.push(f);
    }

    /// Set the audience of the row `row`, held now or arriving later. On a
    /// held row this is a revocation or narrowing.
    pub fn set_audience(&self, row: RowId, audience: Audience) {
        let mut g = self.lock();
        if let Some(r) = g.rows.get_mut(&row) {
            r.audience = audience.clone();
        }
        g.audience_ids.insert(row, audience);
    }

    /// Pick the audience of any arriving row for which `f` returns one.
    pub fn audience_when(&self, f: AudienceFn) {
        self.lock().audience_fns.push(f);
    }

    /// Set the identity types `key`'s own key record states (test helper),
    /// for [`StorePort::transit_key`]. Kept when a route of the key is
    /// installed later.
    pub fn set_key_types(&self, key: PeerRef, types: &[&str]) {
        self.lock()
            .key_types
            .insert(key, types.iter().map(|t| (*t).to_owned()).collect());
    }

    /// Forget `key`'s identity types (test helper): [`StorePort::transit_key`]
    /// then waits on the key, as for a key whose own records give no one type.
    pub fn clear_key_types(&self, key: &PeerRef) {
        self.lock().key_types.remove(key);
    }

    /// Say that a key has arrived, releasing rows that wait on it.
    pub fn provide_key(&self, key: &str) {
        let mut g = self.lock();
        g.keys.insert(key.to_string());
        g.release_fixpoint();
    }

    /// Admit a held row by hand (for an `Other` wait). `false` when the row
    /// is not held.
    pub fn release(&self, row: &RowId) -> bool {
        let mut g = self.lock();
        let held = matches!(
            g.rows.get(row),
            Some(Row {
                state: State::Held(_),
                ..
            })
        );
        if held {
            if let Some(r) = g.rows.get_mut(row) {
                r.state = State::Admitted;
            }
            g.counters.released += 1;
            g.release_fixpoint();
        }
        held
    }

    /// Set a node's route directly and bump the route change feed.
    pub fn set_node_route(&self, node: PeerRef, route: NodeRoute) {
        self.lock().install_route(node, route);
    }

    /// Set a node's route with a life: usable from `from_ms` up to (not
    /// including) `until_ms`, in POSIX milliseconds (`None`: unbounded).
    pub fn set_node_route_window(
        &self,
        node: PeerRef,
        route: NodeRoute,
        from_ms: Option<i64>,
        until_ms: Option<i64>,
    ) {
        let mut g = self.lock();
        g.route_windows.insert(node.clone(), (from_ms, until_ms));
        g.install_route(node, route);
    }

    /// Set what [`StorePort::accord_set`] answers: these statements, in this
    /// order, every one rank 1 (test helper). Use
    /// [`MemStore::set_accord_items`] to set ranks.
    pub fn set_accord(&self, rows: &[&[u8]]) {
        let items: Vec<(u8, &[u8])> = rows.iter().map(|r| (1, *r)).collect();
        self.set_accord_items(&items);
    }

    /// Set the accord set as `(rank, statement)` pairs, in insertion order
    /// (test helper). The ids come from this store's rule. The store orders
    /// them by rank when it answers.
    pub fn set_accord_items(&self, rows: &[(u8, &[u8])]) {
        let items = rows
            .iter()
            .filter_map(|(rank, b)| {
                derive(self.rule, b).map(|(statement_id, row_id)| AccordItem {
                    statement_id,
                    row_id: Some(row_id),
                    object_id: None,
                    bytes: Arc::from(*b),
                    rank: *rank,
                    kind: Arc::from("test"),
                })
            })
            .collect();
        self.lock().accord = items;
    }

    /// Add an accord object (a bundle): these statements, one object, at
    /// `rank` (test helper). Its items carry an object id and no row id. The
    /// statements are refused as rows (`edition2_not_a_row`) and admitted
    /// only by [`StorePort::apply_object`], as the real door does.
    pub fn add_accord_object(&self, rank: u8, statements: &[&[u8]]) -> ObjectId {
        let mut h = Sha256::new();
        for b in statements {
            h.update(sha(b));
        }
        let oid = ObjectId(h.finalize().into());
        let mut g = self.lock();
        for b in statements {
            g.bundle_bytes.insert(b.to_vec());
            if let Some((statement_id, _)) = derive(self.rule, b) {
                g.accord.push(AccordItem {
                    statement_id,
                    row_id: None,
                    object_id: Some(oid),
                    bytes: Arc::from(*b),
                    rank,
                    kind: Arc::from("bundle"),
                });
            }
        }
        oid
    }

    /// Make `apply_object` answer a retryable `Waiting` until the row `row` is
    /// held (a cited row that is neither in the list nor held). `None` clears
    /// it.
    pub fn object_waits_for_row(&self, row: Option<RowId>) {
        self.lock().object_wait_row = row;
    }

    /// Make `apply_object` refuse for good.
    pub fn refuse_objects(&self, refuse: bool) {
        self.lock().refuse_object = refuse;
    }

    /// Say which rows a bundle cites that this store does not hold (test
    /// helper for the `lacks` telemetry).
    pub fn set_accord_lacks(&self, n: usize) {
        self.lock().accord_lacks = n;
    }

    /// When a statement whose bytes begin with `prefix` is admitted, the
    /// store then holds `route` for `node`, as the real store does when it
    /// reads a route row. A held, refused or already-held statement installs
    /// nothing.
    pub fn route_on_apply(&self, prefix: &[u8], node: PeerRef, route: NodeRoute) {
        self.lock().route_hooks.push(RouteHook {
            prefix: prefix.to_vec(),
            node,
            route,
        });
    }

    /// Turn strict routes on or off (default on). Strict: a route row applied
    /// before the statements its route lists ahead of it (its signer's key
    /// record) is a wait and is not kept, as the real door does.
    pub fn set_strict_routes(&self, strict: bool) {
        self.lock().strict_routes = strict;
    }

    /// Every statement kept under `row`, in arrival order.
    pub fn statements(&self, row: &RowId) -> Vec<Arc<[u8]>> {
        self.lock()
            .rows
            .get(row)
            .map(|r| r.statements.iter().map(|(_, b)| b.clone()).collect())
            .unwrap_or_default()
    }

    /// Program what the store answers to `room_member` for `(room, key)`.
    pub fn set_room_member(&self, room: [u8; 32], key: [u8; 32], answer: RoomMember) {
        self.lock().members.insert((room, key), answer);
    }

    /// Program what the store answers to `node_member` for `(room, node)`.
    pub fn set_node_member(&self, room: [u8; 32], node: [u8; 32], answer: NodeStanding) {
        self.lock().node_members.insert((room, node), answer);
    }

    /// Program the store to answer `node_answers_for(node, key)` Yes: the
    /// node is owned by the person `key` belongs to. The key becomes one the
    /// store knows: any other node answers No for it.
    pub fn set_node_answers_for(&self, node: [u8; 32], key: [u8; 32]) {
        let mut g = self.lock();
        g.answers_for.insert((node, key));
        g.known_keys.insert(key);
    }

    /// Program an identity key the store holds a record of, owned by no node
    /// programmed yet: `node_answers_for` answers No for it (not
    /// `UnknownKey`).
    pub fn set_known_identity_key(&self, key: [u8; 32]) {
        self.lock().known_keys.insert(key);
    }

    /// Program what the store answers to `room_of_key` for `key`.
    pub fn set_room_of_key(&self, key: [u8; 32], room: Option<[u8; 32]>) {
        self.lock().key_rooms.insert(key, room);
    }

    /// Program what the store answers to `room_voices` for `room`.
    pub fn set_room_voices(&self, room: [u8; 32], answer: RoomVoices) {
        self.lock().room_voices.insert(room, answer);
    }

    /// How many times `room_voices` was asked.
    pub fn room_voices_reads(&self) -> u64 {
        self.lock().room_voices_reads
    }

    /// Hold an earlier-shape epoch grant whose `sub` is `sub` (what
    /// `earlier_grants_about` answers for its room).
    pub fn hold_earlier_grant(&self, sub: &str, grant: EarlierGrant) {
        let mut g = self.lock();
        let v = g.earlier_grants.entry(sub.to_owned()).or_default();
        if !v.contains(&grant) {
            v.push(grant);
        }
    }

    /// Hold a concluding grant to `voice` (what `concluded_grants_to`
    /// answers, and what `unreached` takes away from the wrap set).
    pub fn hold_concluded_grant(&self, voice: &str, grant: ConcludedGrant) {
        let mut g = self.lock();
        let v = g.concluded_grants.entry(voice.to_owned()).or_default();
        if !v.contains(&grant) {
            v.push(grant);
        }
    }

    /// Program the onion relay set the store answers. Until set, the verb is a
    /// wait (`Unavailable`), as on the real adapter.
    pub fn set_onion_relays(&self, facts: Vec<OnionRelayFacts>) {
        self.lock().onion_relays = Some(facts);
    }

    /// The publications the final hop handed to the store, in order.
    pub fn onion_exits(&self) -> Vec<Vec<u8>> {
        self.lock().onion_exits.clone()
    }

    /// Program the serve seats `serve_seats` answers. Until set the verb is
    /// `Unavailable`, and replication keeps the whole diff.
    pub fn set_serve_seats(&self, seats: Vec<PeerRef>) {
        self.lock().seats = Some(seats);
    }

    /// This store's node belongs to `person` (`None`: to nobody).
    pub fn set_own_person(&self, person: Option<PeerRef>) {
        self.lock().devices.own = person;
    }

    /// The rows of `person`'s device list, in order. A row named here is in
    /// the list from when the store holds it admitted.
    pub fn set_device_list(&self, person: &PeerRef, rows: Vec<RowId>) {
        self.lock().devices.lists.insert(person.clone(), rows);
    }

    /// `peer` is owed `person`'s device list.
    pub fn owe_device_list(&self, person: &PeerRef, peer: &PeerRef) {
        self.lock()
            .devices
            .owed
            .entry(person.clone())
            .or_default()
            .insert(peer.clone());
    }

    /// This store needs `rows` of `person`'s device list:
    /// `device_lists_missing` names those it does not hold.
    pub fn need_device_list(&self, person: &PeerRef, rows: Vec<RowId>) {
        self.lock().devices.needed.insert(person.clone(), rows);
    }

    /// Change the mark of the own list and nothing else, as a store may.
    pub fn move_device_list_mark(&self) {
        self.lock().devices.mark_salt += 1;
    }

    /// Make the device list verbs answer `Unavailable` (or answer again).
    pub fn device_lists_unavailable(&self, on: bool) {
        self.lock().devices.unavailable = on;
    }

    /// How often the device list verbs were asked.
    pub fn device_reads(&self) -> DeviceReads {
        self.lock().devices.reads
    }

    /// Name this store's own node (`node_identities(None)`), and the extra
    /// identities it is read by (its owner, its person's devices).
    pub fn set_own_node(&self, node: PeerRef, extra: &[&str]) {
        let mut g = self.lock();
        g.identities
            .insert(node.clone(), extra.iter().map(|e| Arc::from(*e)).collect());
        g.own_node = Some(node);
    }

    /// Program the extra identities `node_identities(Some(node))` names
    /// besides the node itself.
    pub fn set_node_identities(&self, node: PeerRef, extra: &[&str]) {
        self.lock()
            .identities
            .insert(node, extra.iter().map(|e| Arc::from(*e)).collect());
    }

    /// Program the genesis seats' dial hints the store answers. Until set the
    /// store answers empty, as a store before genesis does.
    pub fn set_bootstrap_hints(&self, hints: BootstrapHints) {
        self.lock().bootstrap = Some(Ok(hints));
    }

    /// Make `bootstrap_hints` fail with this error.
    pub fn set_bootstrap_hints_error(&self, error: PortError) {
        self.lock().bootstrap = Some(Err(error));
    }

    /// Program what the store answers to `may_show_address` for `peer`. A peer
    /// never set is answered `No`: the safe default, never `Yes`.
    pub fn set_may_show(&self, peer: PeerRef, answer: MayShow) {
        self.lock().shows.insert(peer, Ok(answer));
    }

    /// Program what the store answers to `may_go_direct` for `peer`, apart from
    /// `may_show_address`, as the real store has it. A peer never set is answered as
    /// `may_show_address` answers.
    pub fn set_may_direct(&self, peer: PeerRef, answer: MayShow) {
        self.lock().directs.insert(peer, answer);
    }

    /// Program what the store answers to `refuses` for `peer`. A peer never
    /// set is not refused.
    pub fn set_refuses(&self, peer: PeerRef, answer: Refuses) {
        self.lock().refused.insert(peer, answer);
    }

    /// Make `may_show_address` for `peer` fail with this error, as a store that
    /// cannot answer does.
    pub fn set_may_show_error(&self, peer: PeerRef, error: PortError) {
        self.lock().shows.insert(peer, Err(error));
    }

    /// A copy of the counters.
    pub fn counters(&self) -> Counters {
        self.lock().counters
    }

    /// Hold `set` as the disclosures of `row`.
    pub fn hold_disclosures(&self, row: RowId, set: Vec<Vec<u8>>) {
        let mut g = self.lock();
        g.disc.held.insert(row, set);
    }

    /// The disclosures held for `row`.
    #[must_use]
    pub fn disclosures_of(&self, row: &RowId) -> Option<Vec<Vec<u8>>> {
        self.lock().disc.held.get(row).cloned()
    }

    /// List `row` as a row a late reader wants the set of, until a set is held.
    pub fn want_disclosures(&self, row: RowId) {
        self.lock().disc.wanting.insert(row);
    }

    /// The set `row` commits to: a presented set must equal it.
    pub fn commit_disclosures(&self, row: RowId, set: Vec<Vec<u8>>) {
        self.lock().disc.commitment.insert(row, set);
    }

    /// Erase `row`'s set: held bytes go and nothing is kept again.
    pub fn erase_disclosures(&self, row: RowId) {
        let mut g = self.lock();
        g.disc.held.remove(&row);
        g.disc.erased.insert(row);
    }

    /// Hold an admitted withdrawal of `row`.
    pub fn withdraw_row(&self, row: RowId) {
        self.lock().disc.withdrawn.insert(row);
    }

    /// Calls to `fetch_disclosures`.
    #[must_use]
    pub fn disclosure_fetches(&self) -> u64 {
        self.lock().disc.fetches
    }

    /// Every `put_disclosures` call: presenter, row, set.
    #[must_use]
    pub fn disclosure_puts(&self) -> Vec<(PeerRef, RowId, Vec<Vec<u8>>)> {
        self.lock().disc.puts.clone()
    }

    /// Make `get_for_peer` answer `None` for every id (a peer the audience
    /// excludes, an unknown id and a waiting row all look like this).
    pub fn refuse_peer_gets(&self, on: bool) {
        self.refuse_peer_gets
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    fn held_statement(&self, id: &StatementId) -> Option<Statement> {
        let g = self.lock();
        let rid = g.stmt_row.get(id)?;
        g.rows.get(rid).and_then(|r| {
            r.statements
                .iter()
                .find(|(s, _)| s == id)
                .map(|(s, b)| Statement {
                    statement_id: *s,
                    row_id: *rid,
                    bytes: b.clone(),
                })
        })
    }

    /// Hand MLS rows and readings to `backend` (a test's MLS ledger, shared
    /// with other members): a statement `backend` knows the id of is put
    /// there and its id read there, and every `mls_*` verb is its. Everything
    /// else stays this store's. Set once.
    ///
    /// Such a statement is ALSO kept here, under the backend's row, once the
    /// backend admits it (a put) or it arrives by replication (an apply), so
    /// replication offers and carries it as any other row. Which MLS rows a
    /// node's readings see is then what this store holds
    /// ([`Self::holds_row`]).
    pub fn mls_by(&self, backend: Arc<dyn StorePort>) {
        let _ = self.mls.set(backend);
    }

    /// Whether this store holds the row `row` (admitted or held).
    #[must_use]
    pub fn holds_row(&self, row: &RowId) -> bool {
        self.lock().rows.contains_key(row)
    }

    /// The backend's ids of `statement`, if it is an MLS row the backend knows.
    async fn backend_ids(
        &self,
        statement: &[u8],
    ) -> Result<Option<(StatementId, RowId)>, PortError> {
        match self.mls.get() {
            Some(b) => b.id_of(statement).await,
            None => Ok(None),
        }
    }

    fn mls_backend(&self) -> Result<&Arc<dyn StorePort>, PortError> {
        self.mls
            .get()
            .ok_or_else(|| PortError::Unavailable("mls not provided".to_owned()))
    }
}

#[async_trait]
impl StorePort for MemStore {
    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        if let Some((sid, rid)) = self.backend_ids(&statement).await? {
            let b = self.mls_backend()?;
            let out = b.put(Arc::clone(&statement), offered_row_id).await?;
            if matches!(out, PutOutcome::Admitted | PutOutcome::AlreadyHeld) {
                let mut g = self.lock();
                g.backend_rows.insert(sid, rid);
                g.counters.puts += 1;
                let _ = g.ingest(self.rule, statement, Some(rid));
            }
            return Ok(out);
        }
        self.b_note_statement(None, &statement);
        let mut g = self.lock();
        g.counters.puts += 1;
        Ok(g.ingest(self.rule, statement, offered_row_id))
    }

    async fn apply(
        &self,
        from: &PeerRef,
        statement: Arc<[u8]>,
        offered_row_id: RowId,
    ) -> Result<PutOutcome, PortError> {
        if let Some((sid, rid)) = self.backend_ids(&statement).await? {
            self.lock().backend_rows.insert(sid, rid);
        }
        self.b_note_statement(Some(from), &statement);
        let mut g = self.lock();
        g.counters.applies += 1;
        Ok(g.ingest(self.rule, statement, Some(offered_row_id)))
    }

    async fn fetch_disclosures(
        &self,
        peer: &PeerRef,
        row: &RowId,
    ) -> Result<Option<Vec<Vec<u8>>>, PortError> {
        let mut g = self.lock();
        g.disc.fetches += 1;
        let Some(r) = g.rows.get(row) else {
            return Ok(None);
        };
        let placed = match (&r.state, &r.audience) {
            (State::Admitted, Audience::Everyone) => true,
            (State::Admitted, Audience::Keys(k)) => k.contains(peer),
            _ => false,
        };
        if !placed || g.disc.erased.contains(row) {
            return Ok(None);
        }
        Ok(g.disc.held.get(row).filter(|s| !s.is_empty()).cloned())
    }

    async fn put_disclosures(
        &self,
        presenter: &PeerRef,
        row: &RowId,
        set: &[Vec<u8>],
    ) -> Result<SetKept, PortError> {
        let mut g = self.lock();
        g.disc.puts.push((presenter.clone(), *row, set.to_vec()));
        let Some(r) = g.rows.get(row) else {
            return Ok(SetKept::NoRow);
        };
        let in_audience = match &r.audience {
            Audience::Everyone => true,
            Audience::Keys(k) => k.contains(presenter),
        };
        if !in_audience {
            return Ok(SetKept::NotInAudience);
        }
        if g.disc.withdrawn.contains(row) {
            return Ok(SetKept::Withdrawn);
        }
        if g.disc.erased.contains(row) {
            return Ok(SetKept::Erased);
        }
        if g.disc.commitment.get(row).is_some_and(|c| c != set) {
            return Ok(SetKept::Refused(Arc::from("not_opened")));
        }
        let held = g.disc.held.get(row).map_or(0, Vec::len);
        g.disc.held.insert(*row, set.to_vec());
        Ok(SetKept::Kept {
            new: set.len().saturating_sub(held),
            held: held.min(set.len()),
        })
    }

    async fn disclosures_wanted_since(
        &self,
        cursor: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<(Vec<RowId>, Option<[u8; 32]>), PortError> {
        let g = self.lock();
        let mut next = cursor;
        let mut out = Vec::new();
        let mut scanned = 0u32;
        for row in &g.disc.wanting {
            if cursor.is_some_and(|c| row.0 <= c) {
                continue;
            }
            if scanned >= limit {
                break;
            }
            scanned += 1;
            next = Some(row.0);
            let live = g.rows.contains_key(row)
                && !g.disc.held.contains_key(row)
                && !g.disc.erased.contains(row)
                && !g.disc.withdrawn.contains(row);
            if live {
                out.push(*row);
            }
        }
        Ok((out, next))
    }

    async fn get_for_peer(
        &self,
        peer: &PeerRef,
        id: &StatementId,
    ) -> Result<Option<Statement>, PortError> {
        self.lock().counters.gets_for_peer += 1;
        let delay = self.get_delay_ms.load(std::sync::atomic::Ordering::Relaxed);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        // The presenter's own gate: a peer outside the row's audience is
        // handed nothing, the same answer as an unknown id.
        {
            let g = self.lock();
            if let Some(row) = g.stmt_row.get(id).and_then(|r| g.rows.get(r)) {
                if matches!(&row.audience, Audience::Keys(k) if !k.contains(peer)) {
                    return Ok(None);
                }
            }
        }
        if self
            .refuse_peer_gets
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(None);
        }
        Ok(self.held_statement(id))
    }

    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
        self.lock().counters.gets += 1;
        Ok(self.held_statement(id))
    }

    async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
        Ok(self.lock().stmt_row.contains_key(id))
    }

    async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError> {
        Ok(self
            .lock()
            .rows
            .get(row)
            .map(|r| r.statements.iter().map(|(s, _)| *s).collect())
            .unwrap_or_default())
    }

    async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.feed_read_waits().await;
        let g = self.lock();
        let lower = cursor.map_or(Unbounded, Excluded);
        let mut it = g
            .feed
            .range((lower, Unbounded))
            .filter(|(at, _)| g.feed_shows(at))
            .map(|(_, v)| v.clone());
        let items: Vec<FeedItem> = it.by_ref().take(limit).collect();
        let more = it.next().is_some();
        Ok(Page { items, more })
    }

    async fn since_class(
        &self,
        class: u8,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<Page, PortError> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.feed_read_waits().await;
        if self
            .class_feed_off
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PortError::Unavailable("no per-class feed".into()));
        }
        let g = self.lock();
        let lower = cursor.map_or(Unbounded, Excluded);
        let mut it = g
            .feed
            .range((lower, Unbounded))
            .filter(|(at, _)| g.feed_shows(at))
            .map(|(_, v)| v.clone())
            .filter(|i| i.class == class);
        let items: Vec<FeedItem> = it.by_ref().take(limit).collect();
        let more = it.next().is_some();
        Ok(Page { items, more })
    }

    async fn person_rows(
        &self,
        identity: &str,
        peer: &PeerRef,
        limit: u32,
        cursor: Option<&RowId>,
    ) -> Result<PersonPage, PortError> {
        let mut g = self
            .person
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.unavailable {
            return Err(PortError::Unavailable("person_rows".to_owned()));
        }
        // Paged as the engine pages: `limit` counts statement ids, a page is
        // cut on a row boundary, a lone row over the limit comes back alone,
        // and `next` is the last row of a full page.
        let mut all = if g.hidden.contains(identity) {
            Vec::new()
        } else {
            g.rows.get(identity).cloned().unwrap_or_default()
        };
        all.sort_by_key(|r| r.row);
        let limit = limit as usize;
        let mut out: Vec<PersonRowOut> = Vec::new();
        let mut total = 0usize;
        let mut cut = false;
        for r in all
            .into_iter()
            .filter(|r| cursor.is_none_or(|c| r.row > *c))
        {
            if !out.is_empty() && total + r.statements.len() > limit {
                cut = true;
                break;
            }
            total += r.statements.len();
            out.push(r);
            if total >= limit {
                cut = true;
                break;
            }
        }
        let next = if cut { out.last().map(|r| r.row) } else { None };
        let work = PersonWork {
            store_reads: 1 + u32::try_from(out.len()).unwrap_or(u32::MAX),
            candidates: u32::try_from(out.len()).unwrap_or(u32::MAX),
        };
        g.asked.push(PersonAsk {
            identity: identity.to_owned(),
            peer: peer.clone(),
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            cursor: cursor.copied(),
            work,
        });
        Ok(PersonPage {
            rows: out,
            next,
            work,
        })
    }

    async fn held_reason(&self, row: &RowId) -> Result<Option<WaitKind>, PortError> {
        Ok(self.lock().rows.get(row).and_then(|r| match &r.state {
            State::Held(w) => Some(w.clone()),
            State::Admitted => None,
        }))
    }

    async fn may_receive_many(
        &self,
        peer: &PeerRef,
        ids: &[StatementId],
    ) -> Result<Vec<MayReceive>, PortError> {
        self.many_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.may_receive(peer, id).await?);
        }
        Ok(out)
    }

    async fn may_receive(&self, peer: &PeerRef, id: &StatementId) -> Result<MayReceive, PortError> {
        let g = self.lock();
        let Some(row) = g.stmt_row.get(id).and_then(|r| g.rows.get(r)) else {
            return Ok(MayReceive::No(RefusalName::new("not-held")));
        };
        Ok(match (&row.state, &row.audience) {
            (State::Held(w), _) => MayReceive::Waiting(w.clone()),
            (State::Admitted, Audience::Everyone) => MayReceive::Yes,
            (State::Admitted, Audience::Keys(k)) if k.contains(peer) => MayReceive::Yes,
            (State::Admitted, Audience::Keys(_)) => {
                MayReceive::No(RefusalName::new("not-in-audience"))
            }
        })
    }

    async fn room_member(&self, room: &[u8; 32], key: &[u8; 32]) -> Result<RoomMember, PortError> {
        // Not programmed: the store cannot say (a wait), never "not a member".
        self.lock()
            .members
            .get(&(*room, *key))
            .cloned()
            .ok_or_else(|| PortError::Unavailable("room_member not programmed".to_owned()))
    }

    async fn node_member(
        &self,
        room: &[u8; 32],
        node: &[u8; 32],
    ) -> Result<NodeStanding, PortError> {
        // Programmed, else the node's own key as the room's member answer (the
        // real read starts there), else a wait.
        let g = self.lock();
        if let Some(a) = g.node_members.get(&(*room, *node)) {
            return Ok(a.clone());
        }
        match g.members.get(&(*room, *node)) {
            Some(m @ RoomMember::Member { .. }) => Ok(NodeStanding::Itself(m.clone())),
            Some(RoomMember::NotMember) => Ok(NodeStanding::NotMember),
            Some(RoomMember::Waiting(w)) => Ok(NodeStanding::Waiting(w.clone())),
            None => Err(PortError::Unavailable(
                "node_member not programmed".to_owned(),
            )),
        }
    }

    async fn node_answers_for(
        &self,
        node: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<AnswersFor, PortError> {
        let g = self.lock();
        if node == key || g.answers_for.contains(&(*node, *key)) {
            Ok(AnswersFor::Yes)
        } else if g.known_keys.contains(key) {
            Ok(AnswersFor::No)
        } else {
            Ok(AnswersFor::UnknownKey)
        }
    }

    async fn room_of_key(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, PortError> {
        self.lock()
            .key_rooms
            .get(key)
            .copied()
            .ok_or_else(|| PortError::Unavailable("room_of_key not programmed".to_owned()))
    }

    async fn room_voices(&self, room: &[u8; 32]) -> Result<RoomVoices, PortError> {
        let programmed = {
            let mut g = self.lock();
            g.room_voices_reads += 1;
            g.room_voices.get(room).cloned()
        };
        // A test of the MLS rows states the room's keys where it states the rows.
        match (programmed, self.mls_backend()) {
            (Some(v), _) => Ok(v),
            (None, Ok(mls)) => mls.room_voices(room).await,
            (None, Err(_)) => Err(PortError::Unavailable(
                "room_voices not programmed".to_owned(),
            )),
        }
    }

    async fn earlier_grants_about(
        &self,
        sub: &str,
        room: &str,
    ) -> Result<Vec<EarlierGrant>, PortError> {
        Ok(self
            .lock()
            .earlier_grants
            .get(sub)
            .map(|v| v.iter().filter(|g| g.room == room).cloned().collect())
            .unwrap_or_default())
    }

    async fn unreached(
        &self,
        room: &str,
        minter: &str,
        epoch: u64,
    ) -> Result<Unreached, PortError> {
        let g = self.lock();
        let gid = super::room_group_id(room)
            .ok_or_else(|| PortError::Unavailable("unreached: no group id".to_owned()))?;
        let voices = match g.room_voices.get(&gid) {
            Some(RoomVoices::Seated(v)) => v,
            Some(RoomVoices::Waiting(w)) => return Ok(Unreached::Waiting(w.clone())),
            None => {
                return Err(PortError::Unavailable(
                    "room_voices not programmed".to_owned(),
                ))
            }
        };
        let reached: BTreeSet<&str> = g
            .concluded_grants
            .values()
            .flatten()
            .filter(|c| c.room == room && c.minter == minter && c.epoch == epoch)
            .map(|c| c.key.as_str())
            .collect();
        Ok(Unreached::Keys(
            voices
                .iter()
                .flat_map(|v| v.keys.iter())
                .filter(|k| !reached.contains(k.key.as_str()))
                .map(|k| k.key.clone())
                .collect(),
        ))
    }

    async fn concluded_grants_to(&self, voice: &str) -> Result<Vec<ConcludedGrant>, PortError> {
        Ok(self
            .lock()
            .concluded_grants
            .get(voice)
            .cloned()
            .unwrap_or_default())
    }

    async fn onion_relays(&self, _at_ms: i64) -> Result<Vec<OnionRelayFacts>, PortError> {
        self.lock()
            .onion_relays
            .clone()
            .ok_or_else(|| PortError::Unavailable("onion_relays not programmed".to_owned()))
    }

    async fn onion_exit(&self, payload: &[u8]) -> Result<PutOutcome, PortError> {
        self.lock().onion_exits.push(payload.to_vec());
        Ok(PutOutcome::Admitted)
    }

    fn row_facts(&self, bytes: &[u8]) -> Option<RowFacts> {
        facts_of(bytes)
    }

    /// The route a hook installs for the set's route row, where the set also
    /// carries what that route lists before it. Nothing is stored.
    async fn check_hello(
        &self,
        statements: &[(RowId, Arc<[u8]>)],
        _at_ms: i64,
    ) -> Result<Option<crate::store_port::CheckedHello>, PortError> {
        let g = self.lock();
        for (_, b) in statements {
            let held = derive(self.rule, b).is_some_and(|(s, _)| g.stmt_row.contains_key(&s));
            let Some(h) = g.route_hooks.iter().find(|h| b.starts_with(&h.prefix)) else {
                continue;
            };
            let whole = h
                .route
                .statements
                .iter()
                .all(|s| statements.iter().any(|(_, x)| **x == *s.bytes));
            if !held && whole {
                return Ok(Some(crate::store_port::CheckedHello {
                    node: h.node.clone(),
                    destination_hash: h.route.destination_hash,
                    transit: h.route.transit_xwing_pubkey.clone(),
                }));
            }
        }
        Ok(None)
    }

    async fn serve_seats(&self) -> Result<Vec<PeerRef>, PortError> {
        self.lock()
            .seats
            .clone()
            .ok_or_else(|| PortError::Unavailable("serve_seats".into()))
    }

    async fn node_identities(&self, node: Option<&PeerRef>) -> Result<NodeIdentities, PortError> {
        let g = self.lock();
        let Some(node) = node.cloned().or_else(|| g.own_node.clone()) else {
            return Err(PortError::Unavailable("node_identities".into()));
        };
        let mut names: Vec<Arc<str>> = vec![Arc::clone(&node.0)];
        for e in g.identities.get(&node).into_iter().flatten() {
            if !names.contains(e) {
                names.push(Arc::clone(e));
            }
        }
        Ok(NodeIdentities {
            node: Some(node),
            names,
        })
    }

    async fn own_device_list(&self) -> Result<Option<OwnDeviceList>, PortError> {
        let mut g = self.lock();
        g.devices.reads.own += 1;
        if g.devices.unavailable {
            return Err(PortError::Unavailable("own_device_list".into()));
        }
        let Some(person) = g.devices.own.clone() else {
            return Ok(None);
        };
        let mut h = Sha256::new();
        h.update(g.devices.mark_salt.to_be_bytes());
        for row in g.admitted_list(&person) {
            h.update(row.0);
            let mut voices: Vec<StatementId> = g
                .rows
                .get(&row)
                .map(|r| r.statements.iter().map(|(s, _)| *s).collect())
                .unwrap_or_default();
            voices.sort();
            h.update((voices.len() as u64).to_be_bytes());
            for v in voices {
                h.update(v.0);
            }
        }
        Ok(Some(OwnDeviceList {
            person,
            mark: h.finalize().into(),
        }))
    }

    async fn device_list_owed(
        &self,
        person: &PeerRef,
        peer: &PeerRef,
    ) -> Result<Vec<RowId>, PortError> {
        let mut g = self.lock();
        g.devices.reads.owed += 1;
        if g.devices.unavailable {
            return Err(PortError::Unavailable("device_list_owed".into()));
        }
        if !g.devices.owed.get(person).is_some_and(|p| p.contains(peer)) {
            return Ok(Vec::new());
        }
        Ok(g.admitted_list(person))
    }

    async fn device_lists_missing(&self) -> Result<Vec<DeviceListMissing>, PortError> {
        let mut g = self.lock();
        g.devices.reads.missing += 1;
        if g.devices.unavailable {
            return Err(PortError::Unavailable("device_lists_missing".into()));
        }
        Ok(g.devices
            .needed
            .iter()
            .filter_map(|(person, rows)| {
                let rows: Vec<RowId> = rows.iter().filter(|r| !g.admitted(r)).copied().collect();
                (!rows.is_empty()).then(|| DeviceListMissing {
                    person: person.clone(),
                    rows,
                })
            })
            .collect())
    }

    async fn bootstrap_hints(&self) -> Result<BootstrapHints, PortError> {
        self.lock()
            .bootstrap
            .clone()
            .unwrap_or_else(|| Ok(BootstrapHints::default()))
    }

    async fn refuses(&self, _me: &PeerRef, peer: &PeerRef) -> Result<Refuses, PortError> {
        let g = self.lock();
        Ok(g.refused.get(peer).cloned().unwrap_or(Refuses::No))
    }

    async fn may_go_direct(&self, me: &PeerRef, peer: &PeerRef) -> Result<MayShow, PortError> {
        let _ = me;
        let set = self.lock().directs.get(peer).cloned();
        match set {
            Some(answer) => Ok(answer),
            None => self.may_show_address(peer).await,
        }
    }

    async fn may_show_address(&self, peer: &PeerRef) -> Result<MayShow, PortError> {
        self.lock()
            .shows
            .get(peer)
            .cloned()
            .unwrap_or(Ok(MayShow::No))
    }

    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        self.b_plan(row)
    }

    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        self.b_chunks(row, from_seq, limit)
    }

    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError> {
        self.b_holders(row)
    }

    async fn has_blobs(&self, _row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.b_has(ids)
    }

    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.b_may_serve(peer, row, id)
    }

    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        self.b_get(id)
    }

    async fn adopt_blobs(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        self.b_adopt(row, items)
    }

    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        self.b_owed(after, limit, max_size)
    }

    async fn read_plain(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        self.b_read(row, viewer, offset, len)
    }

    async fn begin_blob(
        &self,
        ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        self.b_begin(ctx, declared_len)
    }

    async fn write_part(
        &self,
        w: BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        self.b_write(w, seq, plaintext)
    }

    async fn finish_blob(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        self.b_finish(w)
    }

    async fn abort_blob(&self, w: BlobWriter) -> Result<(), PortError> {
        self.b_abort(w)
    }

    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.b_received(row)
    }

    async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError> {
        let g = self.lock();
        Ok(g.stmt_row
            .get(id)
            .and_then(|r| g.rows.get(r))
            .map(|r| r.audience.clone()))
    }

    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
        if let Some(b) = self.mls.get() {
            if let Some(ids) = b.id_of(bytes).await? {
                return Ok(Some(ids));
            }
        }
        Ok(derive(self.rule, bytes))
    }

    async fn transit_key(&self, node: &PeerRef, route: &RowId) -> Result<TransitKey, PortError> {
        let g = self.lock();
        let Some(types) = g.key_types.get(node) else {
            return Ok(TransitKey::Waiting(WaitKind::MissingKey(
                node.0.to_string(),
            )));
        };
        let Some(of) = g.route_keys.get(route) else {
            return Ok(TransitKey::Waiting(WaitKind::MissingRow(*route)));
        };
        Ok(if !of.contains(node) {
            TransitKey::OtherKey
        } else if types.iter().any(|t| t == NODE_TYPE) {
            TransitKey::Node
        } else {
            TransitKey::NotANode
        })
    }

    async fn node_route(&self, node: &PeerRef, at_ms: i64) -> Result<RouteAnswer, PortError> {
        let g = self.lock();
        if !g.route_live(node, at_ms) {
            return Ok(RouteAnswer::NoRoute);
        }
        Ok(g.routes
            .get(node)
            .cloned()
            .map_or(RouteAnswer::NoRoute, |route| RouteAnswer::Usable {
                route,
                pinned: false,
            }))
    }

    async fn apply_object(
        &self,
        _from: &PeerRef,
        statements: &[Arc<[u8]>],
    ) -> Result<PutOutcome, PortError> {
        let mut g = self.lock();
        if g.refuse_object {
            g.counters.refused += 1;
            return Ok(refused("object_refused", false));
        }
        if let Some(r) = g.object_wait_row {
            let held = g
                .rows
                .get(&r)
                .is_some_and(|row| matches!(row.state, State::Admitted));
            if !held {
                g.counters.waiting += 1;
                return Ok(PutOutcome::Waiting {
                    on: WaitKind::MissingRow(r),
                });
            }
        }
        // All or nothing: the whole list is offered under one lock.
        let rule = self.rule;
        g.in_object = true;
        let mut outcome = PutOutcome::AlreadyHeld;
        for b in statements {
            match g.ingest(rule, Arc::clone(b), None) {
                PutOutcome::Admitted => outcome = PutOutcome::Admitted,
                PutOutcome::Refused { name, retryable } => {
                    g.in_object = false;
                    return Ok(PutOutcome::Refused { name, retryable });
                }
                _ => {}
            }
        }
        g.in_object = false;
        Ok(outcome)
    }

    async fn accord_set(
        &self,
        max_statements: usize,
        max_bytes: usize,
    ) -> Result<AccordSet, PortError> {
        // Serving order is rank, then the order set (stable). The bound cuts
        // in that order, never dropping a lower rank for a higher one. Unlike
        // persist, this store does not keep a multi-statement row whole: the
        // tests that use it set single statements.
        let g = self.lock();
        // Group the statements of one row: a group goes whole or not at all.
        let mut groups: Vec<Vec<&AccordItem>> = Vec::new();
        for it in &g.accord {
            let same = |first: &AccordItem| match (it.row_id, it.object_id) {
                (Some(r), _) => first.row_id == Some(r),
                (None, Some(o)) => first.object_id == Some(o),
                (None, None) => false,
            };
            if let Some(grp) = groups
                .iter_mut()
                .find(|grp| grp.first().is_some_and(|f| same(f)))
            {
                grp.push(it);
                continue;
            }
            groups.push(vec![it]);
        }
        // A group's rank is its lowest; the sort is stable.
        groups.sort_by_key(|grp| grp.iter().map(|i| i.rank).min().unwrap_or(u8::MAX));
        let mut items = Vec::new();
        let mut bytes = 0usize;
        let mut cut = false;
        for grp in groups {
            let size: usize = grp.iter().map(|i| i.bytes.len()).sum();
            if cut
                || items.len() + grp.len() > max_statements
                || bytes.saturating_add(size) > max_bytes
            {
                cut = true;
                continue;
            }
            bytes += size;
            items.extend(grp.into_iter().cloned());
        }
        let total = g.accord.len();
        let not_included_count = total - items.len();
        Ok(AccordSet {
            truncated: not_included_count > 0,
            not_included: not_included_count,
            not_included_count,
            items,
            lacks: g.accord_lacks,
            cited_other: 0,
        })
    }

    async fn admit_dialled_hello(
        &self,
        code: &ContactCode,
        statements: &[(RowId, Arc<[u8]>)],
    ) -> Result<AnchorOutcome, PortError> {
        let mut g = self.lock();
        g.anchor
            .hello_calls
            .push((code.clone(), statements.to_vec()));
        let a = &mut g.anchor.hello_answers;
        let out = if a.len() > 1 {
            a.pop_front()
        } else {
            a.front().cloned()
        };
        out.ok_or_else(|| PortError::Unavailable("no anchor answer programmed".into()))
    }

    async fn record_dial_hints(&self, code: &ContactCode) -> Result<DialHints, PortError> {
        let mut g = self.lock();
        g.anchor.hint_calls.push(code.clone());
        g.anchor
            .hints
            .get(code)
            .cloned()
            .ok_or_else(|| PortError::Unavailable("no dial hints programmed".into()))
    }

    async fn admit_contact_owner(
        &self,
        code: &ContactCode,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        let mut g = self.lock();
        g.anchor
            .owner_calls
            .push((code.clone(), Arc::from(owner_key_record), binding.to_vec()));
        let a = &mut g.anchor.owner_answers;
        let out = if a.len() > 1 {
            a.pop_front()
        } else {
            a.front().cloned()
        };
        out.ok_or_else(|| PortError::Unavailable("no owner answer programmed".into()))
    }

    async fn node_at(&self, destination: &[u8; 16], at_ms: i64) -> Result<NodeAtAnswer, PortError> {
        let g = self.lock();
        let mut hits: Vec<PeerRef> = g
            .routes
            .iter()
            .filter(|(n, r)| &r.destination_hash == destination && g.route_live(n, at_ms))
            .map(|(n, _)| n.clone())
            .collect();
        hits.sort();
        Ok(match hits.len() {
            0 => NodeAtAnswer::None,
            1 => NodeAtAnswer::One(hits.remove(0)),
            _ => NodeAtAnswer::Ambiguous(hits),
        })
    }

    async fn routes_changed_since(
        &self,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let g = self.lock();
        let lower = cursor.map_or(Unbounded, Excluded);
        let mut peers: Vec<PeerRef> = Vec::new();
        let mut last = cursor;
        for (c, p) in g.route_feed.range((lower, Unbounded)).take(limit) {
            if !peers.contains(p) {
                peers.push(p.clone());
            }
            last = Some(*c);
        }
        Ok((peers, last))
    }

    // This store's gates go by the digest: no test of it has one chunk in
    // two files, so the row is not read.
    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        _row: &RowId,
        id: &BlobId,
        link: &crate::store_port::BlobLink,
        bytes_held: bool,
    ) -> Result<crate::store_port::BlobVerdict, PortError> {
        self.b_may_offer(peer, id, link, bytes_held)
    }

    async fn may_receive_blob(
        &self,
        from: &PeerRef,
        _row: &RowId,
        id: &BlobId,
        link: &crate::store_port::BlobLink,
    ) -> Result<crate::store_port::BlobVerdict, PortError> {
        let answer = self.b_may_receive(from, id, link);
        while self.receive_hold.load(std::sync::atomic::Ordering::SeqCst) {
            let released = self.receive_release.notified();
            tokio::pin!(released);
            // Registered before the flag is read again: a release between
            // the two is not missed.
            released.as_mut().enable();
            if !self.receive_hold.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            released.await;
        }
        answer
    }

    async fn own_blob_receipt(
        &self,
        row: &RowId,
        id: &BlobId,
        state: crate::store_port::ReceiptState,
    ) -> Result<crate::store_port::OwnReceipt, PortError> {
        self.b_own_receipt(row, id, state)
    }

    async fn sign_blob_receipt(
        &self,
        draft: &crate::store_port::ReceiptDraft,
    ) -> Result<Arc<[u8]>, PortError> {
        self.b_sign_receipt(draft)
    }

    async fn cut_blob_if_withdrawn(&self, row: &RowId) -> Result<bool, PortError> {
        self.b_cut(row)
    }

    async fn mls_node_kid(&self) -> Result<[u8; 32], PortError> {
        self.mls_backend()?.mls_node_kid().await
    }

    async fn mls_door_read(
        &self,
        presentation: &[u8],
        at: super::mls::MlsDoorAt,
    ) -> Result<super::mls::MlsDoorRead, PortError> {
        self.mls_backend()?.mls_door_read(presentation, at).await
    }

    async fn mls_draft_ends(
        &self,
        room: &str,
        commit: super::mls::MlsEndsDraft<'_>,
    ) -> Result<super::mls::MlsRead<Vec<super::mls::MlsVouchEnd>>, PortError> {
        self.mls_backend()?.mls_draft_ends(room, commit).await
    }

    async fn mls_uncited_withdrawals(
        &self,
        room: &str,
        group: super::mls::MlsGroupSel,
        on: Option<RowId>,
        adds: &[String],
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<Vec<super::mls::MlsWithdrawal>>, PortError> {
        self.mls_backend()?
            .mls_uncited_withdrawals(room, group, on, adds, trees)
            .await
    }

    async fn mls_roster_heads(
        &self,
        room: &str,
        ask: super::mls::MlsHeadsDraft<'_>,
    ) -> Result<super::mls::MlsRead<super::mls::MlsRosterHeads>, PortError> {
        self.mls_backend()?.mls_roster_heads(room, ask).await
    }

    async fn mls_uncited_key_endings(
        &self,
        room: &str,
        group: super::mls::MlsGroupSel,
        adds: &[String],
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<Vec<RowId>>, PortError> {
        self.mls_backend()?
            .mls_uncited_key_endings(room, group, adds, trees)
            .await
    }

    async fn mls_device_seated(
        &self,
        room: &str,
        device: &str,
    ) -> Result<super::mls::MlsRead<bool>, PortError> {
        self.mls_backend()?.mls_device_seated(room, device).await
    }

    async fn mls_draft_vouch_withdrawal(
        &self,
        pen: &super::mls::MlsPen,
        presentation: &[u8],
        room: &super::mls::MlsRoomRef,
        asserted_at_ms: u64,
    ) -> Result<super::mls::MlsWithdrawalDraft, PortError> {
        self.mls_backend()?
            .mls_draft_vouch_withdrawal(pen, presentation, room, asserted_at_ms)
            .await
    }

    async fn mls_signer_seat(&self, device: &str) -> Result<super::mls::MlsSignerSeat, PortError> {
        self.mls_backend()?.mls_signer_seat(device).await
    }

    async fn mls_row_voice(
        &self,
        row: &RowId,
    ) -> Result<super::mls::MlsRead<Option<String>>, PortError> {
        self.mls_backend()?.mls_row_voice(row).await
    }

    async fn mls_key_package_message(
        &self,
        row: &RowId,
    ) -> Result<super::mls::MlsRead<Option<Vec<u8>>>, PortError> {
        self.mls_backend()?.mls_key_package_message(row).await
    }

    async fn mls_draft_key_package(
        &self,
        pen: &super::mls::MlsPen,
        req: &super::mls::KeyPackageDraft,
    ) -> Result<super::mls::MlsDraft, PortError> {
        self.mls_backend()?.mls_draft_key_package(pen, req).await
    }

    async fn mls_draft_commit(
        &self,
        pen: &super::mls::MlsPen,
        req: &super::mls::CommitDraft,
    ) -> Result<super::mls::MlsDraft, PortError> {
        self.mls_backend()?.mls_draft_commit(pen, req).await
    }

    async fn mls_draft_welcome(
        &self,
        pen: &super::mls::MlsPen,
        req: &super::mls::WelcomeDraft,
    ) -> Result<super::mls::MlsDraft, PortError> {
        self.mls_backend()?.mls_draft_welcome(pen, req).await
    }

    async fn mls_draft_leaf_vouch(
        &self,
        pen: &super::mls::MlsPen,
        req: &super::mls::LeafVouchDraft,
    ) -> Result<super::mls::MlsBlindDraft, PortError> {
        self.mls_backend()?.mls_draft_leaf_vouch(pen, req).await
    }

    async fn mls_commit_head(
        &self,
        room: &str,
        group: super::mls::MlsGroupSel,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::CommitHeadAnswer, PortError> {
        self.mls_backend()?
            .mls_commit_head(room, group, trees)
            .await
    }

    async fn mls_welcome_starts(
        &self,
        room: &str,
        group: super::mls::MlsGroupSel,
        welcome: &super::mls::WelcomeRow,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<bool>, PortError> {
        self.mls_backend()?
            .mls_welcome_starts(room, group, welcome, trees)
            .await
    }

    async fn mls_welcome_counts(
        &self,
        welcome: &super::mls::WelcomeRow,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<bool>, PortError> {
        self.mls_backend()?.mls_welcome_counts(welcome, trees).await
    }

    async fn mls_branch_standing(
        &self,
        room: &str,
        commit: &RowId,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<bool>, PortError> {
        self.mls_backend()?
            .mls_branch_standing(room, commit, trees)
            .await
    }

    async fn mls_commit_delta(
        &self,
        room: &str,
        commit: &RowId,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<super::mls::MlsDelta>, PortError> {
        self.mls_backend()?
            .mls_commit_delta(room, commit, trees)
            .await
    }

    async fn mls_key_package_spent_by(
        &self,
        room: &str,
        package: &RowId,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<std::collections::BTreeSet<RowId>>, PortError> {
        self.mls_backend()?
            .mls_key_package_spent_by(room, package, trees)
            .await
    }

    async fn mls_key_package_servable(
        &self,
        package: &RowId,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<bool>, PortError> {
        self.mls_backend()?
            .mls_key_package_servable(package, trees)
            .await
    }

    async fn mls_unspent_key_packages(
        &self,
        room: &str,
        member: &str,
        trees: super::mls::MlsTrees<'_>,
    ) -> Result<super::mls::MlsRead<Vec<super::mls::KeyPackageRow>>, PortError> {
        self.mls_backend()?
            .mls_unspent_key_packages(room, member, trees)
            .await
    }

    async fn mls_welcomes_for(
        &self,
        joiner: &str,
        cursor: Option<&super::mls::MlsCursor>,
    ) -> Result<super::mls::MlsPage<super::mls::WelcomeRow>, PortError> {
        self.mls_backend()?.mls_welcomes_for(joiner, cursor).await
    }

    async fn mls_welcomes_unread(
        &self,
        joiner: &str,
        read: &std::collections::HashSet<RowId>,
    ) -> Result<(Vec<RowId>, Vec<super::mls::WelcomeRow>), PortError> {
        self.mls_backend()?.mls_welcomes_unread(joiner, read).await
    }

    async fn mls_commits_after(
        &self,
        room: &str,
        group: super::mls::MlsGroupSel,
        cursor: Option<&super::mls::MlsCursor>,
    ) -> Result<super::mls::MlsPage<super::mls::CommitRow>, PortError> {
        self.mls_backend()?
            .mls_commits_after(room, group, cursor)
            .await
    }
}

#[cfg(test)]
mod store_port_tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;

    fn b(v: &[u8]) -> Arc<[u8]> {
        Arc::from(v)
    }

    fn peer(s: &str) -> PeerRef {
        PeerRef::new(s)
    }

    async fn all(s: &dyn StorePort, limit: usize) -> Vec<FeedItem> {
        let mut out = Vec::new();
        let mut cur = None;
        loop {
            let p = s.since(cur, limit).await.unwrap();
            if let Some(last) = p.items.last() {
                cur = Some(last.cursor);
            }
            out.extend(p.items);
            if !p.more {
                return out;
            }
        }
    }

    /// Catches a device list read that tells "not owed" from "not known", that
    /// leaves out a row the peer may already hold or includes one not
    /// admitted, and a mark that stays when a row gains a voice.
    #[tokio::test]
    async fn store_port_a_device_list_is_owed_whole_and_its_mark_moves_with_a_voice() {
        let s = MemStore::new(IdRule::RowPrefix(8));
        let (p, owed, stranger) = (peer("person"), peer("owed"), peer("stranger"));
        let row = |v: &[u8]| s.ids_for(v).unwrap().1;
        let (r1, r2) = (row(b"LISTROW1-a"), row(b"LISTROW2-a"));
        s.put(b(b"LISTROW1-a"), None).await.unwrap();
        s.set_own_person(Some(p.clone()));
        s.set_device_list(&p, vec![r1, r2]);
        s.owe_device_list(&p, &owed);
        s.need_device_list(&p, vec![r1, r2]);
        assert_eq!(s.device_list_owed(&p, &owed).await.unwrap(), vec![r1]);
        assert_eq!(s.device_lists_missing().await.unwrap()[0].rows, vec![r2]);
        let first = s.own_device_list().await.unwrap().unwrap();
        assert_eq!(first.person, p);
        s.put(b(b"LISTROW2-a"), None).await.unwrap();
        let second = s.own_device_list().await.unwrap().unwrap();
        assert_ne!(first.mark, second.mark, "a row joined");
        s.put(b(b"LISTROW1-b"), None).await.unwrap();
        let third = s.own_device_list().await.unwrap().unwrap();
        assert_ne!(second.mark, third.mark, "a row gained a voice");
        assert_eq!(s.device_list_owed(&p, &owed).await.unwrap(), vec![r1, r2]);
        assert!(s.device_lists_missing().await.unwrap().is_empty());
        assert!(s.device_list_owed(&p, &stranger).await.unwrap().is_empty());
        let nobody = peer("nobody");
        assert!(s.device_list_owed(&nobody, &owed).await.unwrap().is_empty());
        s.set_own_person(None);
        assert_eq!(s.own_device_list().await.unwrap(), None);
    }

    /// Rule 1. Breaks if the store copies, trims, pads or re-encodes bytes.
    #[tokio::test]
    async fn store_port_bytes_put_are_the_bytes_got() {
        let s = MemStore::new(IdRule::Sha256);
        for n in [1usize, 1024, 64 * 1024] {
            let v: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap_or(0))
                .collect();
            let bytes: Arc<[u8]> = Arc::from(v);
            assert_eq!(
                s.put(bytes.clone(), None).await.unwrap(),
                PutOutcome::Admitted
            );
            let (sid, rid) = s.id_of(&bytes).await.unwrap().unwrap();
            let got = s.get(&sid).await.unwrap().unwrap();
            assert_eq!((got.statement_id, got.row_id), (sid, rid));
            assert_eq!(&*got.bytes, &*bytes);
        }
    }

    /// Rule 4. Breaks if a repeat is admitted again or stored twice.
    #[tokio::test]
    async fn store_port_identical_bytes_put_twice_are_already_held_and_stored_once() {
        let s = MemStore::new(IdRule::Sha256);
        let x = b(b"row-one");
        let (_, rid) = s.ids_for(&x).unwrap();
        assert_eq!(s.put(x.clone(), None).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(
            s.put(x.clone(), None).await.unwrap(),
            PutOutcome::AlreadyHeld
        );
        assert_eq!(
            s.apply(&peer("p"), x.clone(), rid).await.unwrap(),
            PutOutcome::AlreadyHeld
        );
        assert_eq!(s.statements(&rid).len(), 1);
        assert_eq!(all(&s, 10).await.len(), 1);
        let c = s.counters();
        assert_eq!((c.puts, c.applies, c.already_held), (2, 1, 2));
    }

    /// Rule 4. Breaks if a second, different statement of a known row is
    /// dropped or merged, or does not get its own feed item.
    #[tokio::test]
    async fn store_port_a_second_statement_of_a_held_row_is_kept_and_both_are_served() {
        let s = MemStore::new(IdRule::RowPrefix(4));
        let first = b(b"ROW1-signer-a");
        let second = b(b"ROW1-signer-b");
        let (sid1, rid) = s.ids_for(&first).unwrap();
        let (sid2, rid2) = s.ids_for(&second).unwrap();
        assert_eq!(rid, rid2);
        assert_ne!(sid1, sid2);
        // Hold the row, so the second statement joins a HELD row.
        s.hold_until(rid, RowId([9; 32]));
        assert!(matches!(
            s.put(first.clone(), None).await.unwrap(),
            PutOutcome::Held { .. }
        ));
        assert!(matches!(
            s.apply(&peer("p"), second.clone(), rid).await.unwrap(),
            PutOutcome::Held { .. }
        ));
        assert_eq!(s.statements_of(&rid).await.unwrap(), vec![sid1, sid2]);
        assert_eq!(&*s.get(&sid1).await.unwrap().unwrap().bytes, &*first);
        assert_eq!(&*s.get(&sid2).await.unwrap().unwrap().bytes, &*second);
        let feed = all(&s, 10).await;
        assert_eq!(feed.len(), 2);
        assert!(feed.iter().all(|i| i.row_id == rid));
        assert_eq!(s.counters().extra_statements, 1);
    }

    /// Rule 2 of the port contract (the store computes its own row id). Breaks
    /// if a wrong offered row id is admitted.
    #[tokio::test]
    async fn store_port_a_wrong_offered_row_id_is_refused_by_name() {
        let s = MemStore::new(IdRule::Sha256);
        let x = b(b"mismatch");
        let want = PutOutcome::Refused {
            name: RefusalName::new("row_id_mismatch"),
            retryable: false,
        };
        assert_eq!(s.put(x.clone(), Some(RowId([1; 32]))).await.unwrap(), want);
        assert_eq!(s.apply(&peer("p"), x, RowId([1; 32])).await.unwrap(), want);
        assert!(all(&s, 10).await.is_empty());
    }

    /// Rule 3. Breaks if a held row is dropped, hidden from the feed, given
    /// no reason, or not released when what it waits on arrives (either
    /// arrival order).
    #[tokio::test]
    async fn store_port_a_held_row_is_kept_listed_explained_and_released() {
        let s = MemStore::new(IdRule::Sha256);
        let parent = b(b"parent");
        let child = b(b"child");
        let (_, parent_rid) = s.ids_for(&parent).unwrap();
        let (c_stmt, c_row) = s.ids_for(&child).unwrap();
        s.hold_until(c_row, parent_rid);

        let out = s.apply(&peer("p"), child.clone(), c_row).await.unwrap();
        assert_eq!(
            out,
            PutOutcome::Held {
                waiting_on: WaitKind::MissingRow(parent_rid)
            }
        );
        assert!(s.has(&c_stmt).await.unwrap());
        let feed = all(&s, 10).await;
        assert_eq!(
            feed.iter().map(|i| i.statement_id).collect::<Vec<_>>(),
            vec![c_stmt]
        );
        assert_eq!(
            s.held_reason(&c_row).await.unwrap(),
            Some(WaitKind::MissingRow(parent_rid))
        );
        assert_eq!(
            s.may_receive(&peer("q"), &c_stmt).await.unwrap(),
            MayReceive::Waiting(WaitKind::MissingRow(parent_rid))
        );
        assert_eq!(
            s.put(parent.clone(), None).await.unwrap(),
            PutOutcome::Admitted
        );
        assert_eq!(s.held_reason(&c_row).await.unwrap(), None);
        assert_eq!(
            s.may_receive(&peer("q"), &c_stmt).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(s.counters().released, 1);
        assert_eq!(&*s.get(&c_stmt).await.unwrap().unwrap().bytes, &*child);
        // Release does not move the feed item.
        assert_eq!(all(&s, 10).await.len(), 2);

        // Parent first: the child is admitted straight away.
        let s2 = MemStore::new(IdRule::Sha256);
        s2.hold_until(c_row, parent_rid);
        assert_eq!(s2.put(parent, None).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s2.put(child, None).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s2.counters().held, 0);

        // A key wait is released by the key.
        let s3 = MemStore::new(IdRule::Sha256);
        s3.hold_when(Arc::new(|bytes: &[u8]| {
            (bytes == b"needs-key").then(|| WaitKind::MissingKey("k1".into()))
        }));
        let r = b(b"needs-key");
        let (_, krid) = s3.ids_for(&r).unwrap();
        assert!(matches!(
            s3.put(r, None).await.unwrap(),
            PutOutcome::Held { .. }
        ));
        s3.provide_key("k1");
        assert_eq!(s3.held_reason(&krid).await.unwrap(), None);
    }

    /// Rule 3 (the other half). Breaks if a refused statement is kept or
    /// listed.
    #[tokio::test]
    async fn store_port_a_refused_row_is_not_kept_and_not_in_the_feed() {
        let s = MemStore::new(IdRule::Sha256);
        s.refuse_when(Arc::new(|bytes: &[u8]| {
            bytes
                .starts_with(b"bad")
                .then(|| (RefusalName::new("bad-row"), false))
        }));
        let bad = b(b"bad-row-bytes");
        let (sid, _) = s.ids_for(&bad).unwrap();
        assert_eq!(
            s.put(bad, None).await.unwrap(),
            PutOutcome::Refused {
                name: RefusalName::new("bad-row"),
                retryable: false
            }
        );
        assert!(!s.has(&sid).await.unwrap());
        assert!(s.get(&sid).await.unwrap().is_none());
        assert!(all(&s, 10).await.is_empty());
        assert_eq!(s.counters().refused, 1);
        assert!(s.id_of(&[]).await.unwrap().is_none());
        assert!(matches!(
            s.put(b(b""), None).await.unwrap(),
            PutOutcome::Refused { .. }
        ));
    }

    /// Rule 2. Breaks if the answer ignores the audience or is cached past a
    /// narrowing.
    #[tokio::test]
    async fn store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it() {
        let store = MemStore::new(IdRule::Sha256);
        let row = b(b"audience-row");
        let (sid, rid) = store.ids_for(&row).unwrap();
        let (alice, carol) = (peer("a"), peer("c"));
        store.set_audience(
            rid,
            Audience::Keys(BTreeSet::from([alice.clone(), carol.clone()])),
        );
        store.put(row, None).await.unwrap();
        assert_eq!(
            store.may_receive(&alice, &sid).await.unwrap(),
            MayReceive::Yes
        );
        let no = MayReceive::No(RefusalName::new("not-in-audience"));
        assert_eq!(store.may_receive(&peer("z"), &sid).await.unwrap(), no);
        store.set_audience(rid, Audience::Keys(BTreeSet::from([alice.clone()])));
        assert_eq!(store.may_receive(&carol, &sid).await.unwrap(), no);
        assert_eq!(
            store.may_receive(&alice, &sid).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(
            store.audience(&sid).await.unwrap(),
            Some(Audience::Keys(BTreeSet::from([alice])))
        );
        let dflt = b(b"default-row");
        let (dsid, _) = store.ids_for(&dflt).unwrap();
        store.put(dflt, None).await.unwrap();
        assert_eq!(
            store.audience(&dsid).await.unwrap(),
            Some(Audience::Everyone)
        );
        let (unknown, _) = store.ids_for(b"nope").unwrap();
        assert_eq!(store.audience(&unknown).await.unwrap(), None);
        assert!(matches!(
            store.may_receive(&carol, &unknown).await.unwrap(),
            MayReceive::No(_)
        ));
    }

    /// Feed order. Breaks if paging loses or repeats an item while rows
    /// arrive from several tasks, or if the order is not by cursor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn store_port_since_pages_without_loss_or_repeat_across_concurrent_puts() {
        let s = Arc::new(MemStore::new(IdRule::Sha256));
        let mut writers = Vec::new();
        for t in 0..6u8 {
            let s = s.clone();
            writers.push(tokio::spawn(async move {
                for i in 0..40u8 {
                    s.put(Arc::from(vec![t, i, 9]), None).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }));
        }
        let reader = {
            let s = s.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut cur = None;
                for _ in 0..200 {
                    let p = s.since(cur, 7).await.unwrap();
                    if let Some(last) = p.items.last() {
                        cur = Some(last.cursor);
                    }
                    seen.extend(p.items);
                    tokio::task::yield_now().await;
                }
                (seen, cur)
            })
        };
        for w in writers {
            w.await.unwrap();
        }
        let (mut seen, mut cur) = reader.await.unwrap();
        loop {
            let p = s.since(cur, 7).await.unwrap();
            if let Some(last) = p.items.last() {
                cur = Some(last.cursor);
            }
            seen.extend(p.items);
            if !p.more {
                break;
            }
        }
        assert_eq!(seen.len(), 240);
        let unique: HashSet<_> = seen.iter().map(|i| i.statement_id).collect();
        assert_eq!(unique.len(), 240);
        assert!(seen.windows(2).all(|w| w[0].cursor < w[1].cursor));
    }

    /// The route read. Breaks if a set route is not served or does not bump
    /// the change feed, or if the returned cursor loses its place.
    #[tokio::test]
    async fn store_port_a_node_route_is_served_and_its_change_is_fed() {
        let s = MemStore::new(IdRule::Sha256);
        let route = |n: u8| NodeRoute {
            reticulum_x25519_pubkey: [n; 32],
            reticulum_ed25519_pubkey: [n; 32],
            destination_hash: [n; 16],
            app_name: "ciris".into(),
            aspects: vec!["edge".into()],
            transit_xwing_pubkey: Box::new([n; 1216]),
            row_id: RowId([n; 32]),
            statements: Vec::new(),
        };
        let (n1, n2) = (peer("n1"), peer("n2"));
        assert_eq!(s.node_route(&n1, 0).await.unwrap(), RouteAnswer::NoRoute);
        s.set_node_route(n1.clone(), route(1));
        s.set_node_route(n2.clone(), route(2));
        assert_eq!(
            s.node_route(&n1, 0).await.unwrap(),
            RouteAnswer::Usable {
                route: route(1),
                pinned: false
            }
        );
        let (peers, cur) = s.routes_changed_since(None, 1).await.unwrap();
        assert_eq!(peers, vec![n1.clone()]);
        let (peers, cur) = s.routes_changed_since(cur, 10).await.unwrap();
        assert_eq!(peers, vec![n2.clone()]);
        let (peers, same) = s.routes_changed_since(cur, 10).await.unwrap();
        assert!(peers.is_empty());
        assert_eq!(same, cur);
        s.set_node_route(n1.clone(), route(3));
        let (peers, _) = s.routes_changed_since(cur, 10).await.unwrap();
        assert_eq!(peers, vec![n1]);
    }

    /// Would catch a store that reads an unknown key as "not a node" (#1082),
    /// or a route of one key as another's: a key a route is installed for is
    /// a node; one set to `agent` is not; a key with no record and a row that
    /// is no installed route are waits; a row of another key is `OtherKey`.
    #[tokio::test]
    async fn store_port_transit_key_is_a_node_key_and_its_own_route_or_a_wait() {
        use crate::store_port::TransitKey;
        let s = MemStore::new(IdRule::Sha256);
        let route = |n: u8| NodeRoute {
            reticulum_x25519_pubkey: [n; 32],
            reticulum_ed25519_pubkey: [n; 32],
            destination_hash: [n; 16],
            app_name: "ciris".into(),
            aspects: vec![],
            transit_xwing_pubkey: Box::new([n; 1216]),
            row_id: RowId([n; 32]),
            statements: Vec::new(),
        };
        let (node, agent, stranger) = (peer("node"), peer("agent"), peer("stranger"));
        assert_eq!(
            s.transit_key(&stranger, &RowId([1; 32])).await.unwrap(),
            TransitKey::Waiting(WaitKind::MissingKey(stranger.0.to_string()))
        );
        s.set_node_route(node.clone(), route(1));
        s.set_key_types(agent.clone(), &["agent"]);
        s.set_node_route(agent.clone(), route(2));
        assert_eq!(
            s.transit_key(&node, &RowId([1; 32])).await.unwrap(),
            TransitKey::Node
        );
        assert_eq!(
            s.transit_key(&agent, &RowId([2; 32])).await.unwrap(),
            TransitKey::NotANode
        );
        assert_eq!(
            s.transit_key(&node, &RowId([2; 32])).await.unwrap(),
            TransitKey::OtherKey
        );
        assert_eq!(
            s.transit_key(&node, &RowId([9; 32])).await.unwrap(),
            TransitKey::Waiting(WaitKind::MissingRow(RowId([9; 32])))
        );
        // A type set later replaces the one a route gave.
        s.set_key_types(node.clone(), &["user"]);
        assert_eq!(
            s.transit_key(&node, &RowId([1; 32])).await.unwrap(),
            TransitKey::NotANode
        );
        // A key whose types are forgotten waits; it is never "not a node".
        s.clear_key_types(&node);
        assert_eq!(
            s.transit_key(&node, &RowId([1; 32])).await.unwrap(),
            TransitKey::Waiting(WaitKind::MissingKey(node.0.to_string()))
        );
    }

    /// A route with a life is not usable before its start or at its end.
    /// Breaks if the instant is ignored.
    #[tokio::test]
    async fn store_port_a_route_outside_its_life_is_not_usable() {
        let s = MemStore::new(IdRule::Sha256);
        let n = peer("n");
        let route = NodeRoute {
            reticulum_x25519_pubkey: [3; 32],
            reticulum_ed25519_pubkey: [3; 32],
            destination_hash: [3; 16],
            app_name: "ciris".into(),
            aspects: vec![],
            transit_xwing_pubkey: Box::new([3; 1216]),
            row_id: RowId([3; 32]),
            statements: Vec::new(),
        };
        s.set_node_route_window(n.clone(), route, Some(1_000), Some(2_000));
        assert_eq!(s.node_route(&n, 999).await.unwrap(), RouteAnswer::NoRoute);
        assert!(matches!(
            s.node_route(&n, 1_000).await.unwrap(),
            RouteAnswer::Usable { .. }
        ));
        assert!(matches!(
            s.node_route(&n, 1_999).await.unwrap(),
            RouteAnswer::Usable { .. }
        ));
        assert_eq!(s.node_route(&n, 2_000).await.unwrap(), RouteAnswer::NoRoute);
        assert_eq!(
            s.node_at(&[3; 16], 2_000).await.unwrap(),
            NodeAtAnswer::None
        );
        assert_eq!(
            s.node_at(&[3; 16], 1_500).await.unwrap(),
            NodeAtAnswer::One(n)
        );
    }

    /// A route row applied before its signer's key record is a wait and is
    /// not kept, as the real door does; after the record it lands and the
    /// route reads. Breaks if the strict mode keeps the row or never lets it
    /// land.
    #[tokio::test]
    async fn store_port_strict_routes_make_a_route_row_wait_for_its_key_record() {
        let s = MemStore::new(IdRule::Sha256);
        let (rec, row) = (b"key:n".as_slice(), b"route:n".as_slice());
        let stmt = |b: &[u8]| {
            let (statement_id, row_id) = s.ids_for(b).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(b),
            }
        };
        let node = peer("n");
        let route = NodeRoute {
            reticulum_x25519_pubkey: [1; 32],
            reticulum_ed25519_pubkey: [1; 32],
            destination_hash: [1; 16],
            app_name: "t".into(),
            aspects: vec![],
            transit_xwing_pubkey: Box::new([1; 1216]),
            row_id: RowId([1; 32]),
            statements: vec![stmt(rec), stmt(row)],
        };
        s.route_on_apply(row, node.clone(), route.clone());
        let (_, rec_row) = s.ids_for(rec).unwrap();
        let first = s.put(Arc::from(row), None).await.unwrap();
        assert_eq!(
            first,
            PutOutcome::Waiting {
                on: WaitKind::MissingRow(rec_row)
            }
        );
        assert_eq!(s.node_route(&node, 0).await.unwrap(), RouteAnswer::NoRoute);
        assert!(
            !s.has(&s.ids_for(row).unwrap().0).await.unwrap(),
            "not kept"
        );
        assert_eq!(
            s.put(Arc::from(rec), None).await.unwrap(),
            PutOutcome::Admitted
        );
        assert_eq!(
            s.put(Arc::from(row), None).await.unwrap(),
            PutOutcome::Admitted
        );
        let RouteAnswer::Usable { route: got, .. } = s.node_route(&node, 0).await.unwrap() else {
            panic!("the route reads once its record is held");
        };
        assert_eq!(got.statements.len(), 2, "the record then the row");
        // Off: the old behaviour, kept for a test that wants it.
        let off = MemStore::new(IdRule::Sha256);
        off.set_strict_routes(false);
        off.route_on_apply(row, node, route);
        assert_eq!(
            off.put(Arc::from(row), None).await.unwrap(),
            PutOutcome::Admitted
        );
    }

    /// Rule 5. Breaks if the trait stops being object-safe.
    #[tokio::test]
    async fn store_port_the_trait_is_object_safe() {
        let s: Arc<dyn StorePort> = Arc::new(MemStore::new(IdRule::Sha256));
        let bytes = b(b"through-the-object");
        assert_eq!(
            s.put(bytes.clone(), None).await.unwrap(),
            PutOutcome::Admitted
        );
        let (sid, rid) = s.id_of(&bytes).await.unwrap().unwrap();
        assert!(s.has(&sid).await.unwrap());
        assert_eq!(s.statements_of(&rid).await.unwrap(), vec![sid]);
        assert_eq!(&*s.get(&sid).await.unwrap().unwrap().bytes, &*bytes);
        assert_eq!(s.since(None, 5).await.unwrap().items.len(), 1);
        assert_eq!(
            s.may_receive(&peer("p"), &sid).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(format!("{sid}").len(), 64);
    }

    /// Rule 3 for the address question. Breaks if an unset peer reads `Yes`, a
    /// wait reads as `No`, or an unavailable store reads as an answer.
    #[tokio::test]
    async fn store_port_may_show_address_is_no_until_set_and_keeps_waiting_apart() {
        let s = MemStore::new(IdRule::Sha256);
        let p = peer("urn:peer:a");
        assert_eq!(s.may_show_address(&p).await.unwrap(), MayShow::No);
        s.set_may_show(p.clone(), MayShow::Yes);
        assert_eq!(s.may_show_address(&p).await.unwrap(), MayShow::Yes);
        let wait = MayShow::Waiting(WaitKind::Other(Arc::from("room")));
        s.set_may_show(p.clone(), wait.clone());
        assert_eq!(s.may_show_address(&p).await.unwrap(), wait);
        s.set_may_show_error(p.clone(), PortError::Unavailable("busy".into()));
        assert!(matches!(
            s.may_show_address(&p).await,
            Err(PortError::Unavailable(_))
        ));
        assert_eq!(
            s.may_show_address(&peer("urn:peer:b")).await.unwrap(),
            MayShow::No
        );
    }
}
