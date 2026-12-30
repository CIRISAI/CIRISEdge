//! The async task that runs one [`PeerSession`] for one attributed link.
//!
//! The session is a pure state machine. This task is its hands: it executes
//! each [`Action`] against a [`StorePort`] or a channel and feeds the answer
//! back as an [`Event`]. One action is one store call or one channel send.
//!
//! * **Store calls** for one session run one at a time, in action order. The
//!   session assumes answers arrive in the order it asked.
//! * **A store failure is not an answer.** `PortError::Unavailable` is waited
//!   out and the same call is repeated (bounded backoff, at most 5 s), and it
//!   is counted. `PortError::Corrupt` ends the task. The session never sees a
//!   failure as a refusal or a `No`.
//! * **Sends never block the task.** A frame to send goes into an outbox and a
//!   `select!` arm drains it, so the task keeps reading its inbound channel
//!   while its outbound channel is full. Two peers each blocked on the other
//!   therefore cannot deadlock. The outbox is bounded by the protocol's own
//!   windows (rows go out only for wants, wants are capped, and the driver
//!   holds back feed reads while the outbox is long).
//! * **Shutdown** returns the session within one loop turn, even with a send
//!   pending.
//!
//! `PeerSession::accepting` is not consulted: holding back a `Have` would hold
//! back the `Want`s queued behind it on the same channel, and two peers each
//! doing that could deadlock. A `Have` over the session's bound is dropped
//! and counted by the session and is advertised again on the peer's next
//! refresh.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
#[cfg(any(test, feature = "mesh-harness"))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

use super::frame::Frame;
use super::person_rows::OfferFeed;
use super::replicate::{Action, Event, LanePolicy, PeerSession, ReplicateConfig};
use super::required::{self, Intake, Reach};
use super::strangers::{LinkGate, Why};
use crate::store_port::{
    MayReceive, NewRow, PeerRef, PortError, PutOutcome, RowId, StatementId, StorePort, WaitKind,
};

/// Count: the store was unavailable and the call was repeated.
pub const TOKEN_STORE_UNAVAILABLE: &str = "mesh_driver_store_unavailable";
/// Count: the store reported corruption and the task ended.
pub const TOKEN_STORE_CORRUPT: &str = "mesh_driver_store_corrupt";
/// Count: an audience read (may this peer be sent this row?) that the store
/// answered as corrupt. It is an answer about the rows asked, not about the
/// link: those rows wait and are asked again; the session goes on.
pub const TOKEN_AUDIENCE_FAULT: &str = "mesh_driver_audience_fault";
/// The wait a row's audience fault answers with.
const AUDIENCE_FAULT: &str = "audience_read_fault";

/// A Want the store did not serve this peer: unknown, outside the audience or
/// still waiting, all counted alike and never told apart.
pub const TOKEN_GET_NOT_SERVED: &str = "mesh_get_not_served";
/// A Want the store could not answer (counted per failed try).
pub const TOKEN_GET_UNAVAILABLE: &str = "mesh_get_unavailable";
/// Count: the store failed a held check (`id_of` or `has`) on an accord
/// statement; it went to the door instead of being dropped or waited on.
pub const TOKEN_ACCORD_CHECK_FAILED: &str = "mesh_driver_accord_check_failed";
/// Count: a `Row` whose bytes are another statement than the one its frame
/// names. Refused before the door and before any rule that goes by the id.
pub const TOKEN_ROW_NOT_THE_STATEMENT: &str = "mesh_row_not_the_statement";
/// Count: the store could not name a `Row`'s bytes (`statement_id_of`
/// failed). The row went to the door as one nobody asked for, whatever id its
/// frame names.
pub const TOKEN_ROW_NAME_UNCHECKED: &str = "mesh_row_name_unchecked";
/// The refusal a `Row` gets whose bytes are not the statement its frame names.
pub const ROW_NOT_THE_STATEMENT: &str = "row_not_the_statement";
/// Count: accord `Row` frames handed to a link as its first frames.
pub const TOKEN_ACCORD_ROW_SENT: &str = "mesh_accord_row_sent";
/// Count: accord `Object` frames handed to a link as its first frames.
pub const TOKEN_ACCORD_OBJECT_SENT: &str = "mesh_accord_object_sent";
/// Count: the store has no `apply_object` door; the object was refused.
pub const TOKEN_APPLY_OBJECT_UNAVAILABLE: &str = "mesh_driver_apply_object_unavailable";
/// Count: a `since_class` read answered `Unavailable`.
pub const TOKEN_CLASS_FEED_UNAVAILABLE: &str = "mesh_driver_class_feed_unavailable";

/// The longest wait between repeats of an unavailable store call.
const MAX_STORE_BACKOFF_MS: u64 = 5_000;
/// Feed reads are held back while the outbox holds this many frames.
const OUTBOX_HIGH: usize = 256;
/// The peer's frames come first for at most this long; then the timers, the
/// store's changes and the rest have turns between frames until none is due.
const FRAMES_FIRST_MS: u64 = 250;
/// A page (the walk's next, or new rows) that has waited this long goes before
/// the peer's frames and the timers, once.
const PAGE_WAITS_MS: u64 = 2_000;

/// A source of time, in milliseconds.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// The current time in milliseconds. It never goes backwards.
    fn now_ms(&self) -> u64;

    /// The wall-clock instant, in POSIX milliseconds, that a route read
    /// decides at: the device's date NOW. A host reads it afresh each time,
    /// never as a base plus a monotonic timer, which stops while a device
    /// sleeps and leaves the date behind by every minute slept (a key dated
    /// after the lag then reads as not yet live: no route). It may jump
    /// forward after a sleep, and back when the device's clock is set;
    /// nothing in Edge needs it monotonic.
    fn wall_ms(&self) -> i64;
}

/// Time since this clock was made, from the monotonic system clock; and the
/// wall instant, from the system's wall clock read each time.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
    /// The host's base less the system's wall clock when this clock was made:
    /// zero for a host that passes the real time.
    wall_offset_ms: i64,
}

/// The system's wall clock, in POSIX milliseconds.
fn system_wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl SystemClock {
    /// A clock that reads zero now, and whose wall instant starts at zero.
    /// For tests that do not read the wall instant; a host uses
    /// [`Self::with_wall_base`].
    pub fn new() -> Self {
        Self::with_wall_base(0)
    }

    /// A clock that reads zero now, whose wall instant is `wall_base_ms` (the
    /// host's own reading of the system clock, taken once, in POSIX
    /// milliseconds) plus the monotonic time since.
    pub fn with_wall_base(wall_base_ms: i64) -> Self {
        Self {
            start: Instant::now(),
            wall_offset_ms: wall_base_ms.saturating_sub(system_wall_ms()),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> i64 {
        // Read afresh: the monotonic timer stops while the device sleeps.
        system_wall_ms().saturating_add(self.wall_offset_ms)
    }
}

/// A clock the caller moves by hand: a TEST DOUBLE, present only in test builds
/// and the `mesh-harness` feature (a release node could not otherwise be made to
/// stop its own deadlines and backoffs).
#[cfg(any(test, feature = "mesh-harness"))]
#[derive(Debug, Default)]
pub struct ManualClock {
    mono: AtomicU64,
    wall: std::sync::atomic::AtomicI64,
}

#[cfg(any(test, feature = "mesh-harness"))]
impl ManualClock {
    /// A clock reading `ms`, whose wall instant is zero until set.
    pub fn new(ms: u64) -> Self {
        Self {
            mono: AtomicU64::new(ms),
            wall: std::sync::atomic::AtomicI64::new(0),
        }
    }

    /// A clock reading `ms` whose wall instant is `wall_ms`.
    pub fn with_wall(ms: u64, wall_ms: i64) -> Self {
        Self {
            mono: AtomicU64::new(ms),
            wall: std::sync::atomic::AtomicI64::new(wall_ms),
        }
    }

    /// Set the wall instant.
    pub fn set_wall_ms(&self, wall_ms: i64) {
        self.wall.store(wall_ms, Ordering::SeqCst);
    }

    /// Move the clock forward by `ms`; the wall instant moves with it.
    pub fn advance(&self, ms: u64) {
        self.mono.fetch_add(ms, Ordering::SeqCst);
        self.wall
            .fetch_add(i64::try_from(ms).unwrap_or(i64::MAX), Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "mesh-harness"))]
impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }

    fn wall_ms(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }
}

/// A wake that fires when the store admits a statement. Share one per node:
/// every peer session on the node subscribes to it, so a row admitted by one
/// session wakes the others.
#[derive(Debug)]
pub struct AdmittedWake {
    tx: watch::Sender<u64>,
    /// How many of the rows admitted were file rows.
    files: std::sync::atomic::AtomicU64,
}

impl AdmittedWake {
    /// A wake that has fired no times.
    pub fn new() -> Self {
        Self {
            tx: watch::Sender::new(0),
            files: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A file row is among the rows the next [`Self::bump`] tells of. Called
    /// before it, so whoever wakes reads the count with the row in it.
    pub fn note_file(&self) {
        self.files.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many file rows were admitted.
    pub fn files(&self) -> u64 {
        self.files.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Fire the wake once.
    pub fn bump(&self) {
        self.tx.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Fire the wake once and return the count it fired to: a subscriber that
    /// fires it can tell its own fire from another's by the count.
    pub fn bump_get(&self) -> u64 {
        let mut now = 0;
        self.tx.send_modify(|n| {
            *n = n.wrapping_add(1);
            now = *n;
        });
        now
    }

    /// A receiver for the wake, to pass to `run_peer` as `changed`.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    /// How many times the wake has fired.
    pub fn count(&self) -> u64 {
        *self.tx.borrow()
    }
}

impl Default for AdmittedWake {
    fn default() -> Self {
        Self::new()
    }
}

/// Named counters. The surviving telemetry module has no per-token counter
/// hook, so the driver keeps its own and exposes a snapshot.
#[derive(Default)]
pub struct Counters {
    inner: Mutex<BTreeMap<&'static str, u64>>,
    sink: Option<Arc<dyn Fn(&'static str, u64) + Send + Sync>>,
}

impl std::fmt::Debug for Counters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Counters").finish_non_exhaustive()
    }
}

impl Counters {
    /// Counters that also hand every count to `sink`, so a caller can add the
    /// scope it knows.
    pub fn forwarding(sink: Arc<dyn Fn(&'static str) + Send + Sync>) -> Self {
        // One call per unit, as before. A big amount (bytes) should use
        // `forwarding_by`.
        Self::forwarding_by(Arc::new(move |token, n| {
            for _ in 0..n {
                sink(token);
            }
        }))
    }

    /// Counters that hand every count to `sink` with its amount, once. Use this
    /// for counts that carry bytes: the sink adds `n` in one step.
    pub fn forwarding_by(sink: Arc<dyn Fn(&'static str, u64) + Send + Sync>) -> Self {
        Self {
            inner: Mutex::new(BTreeMap::new()),
            sink: Some(sink),
        }
    }

    /// Add one to `token`.
    pub fn add(&self, token: &'static str) {
        self.add_by(token, 1);
    }

    /// Add `n` to `token`.
    pub fn add_by(&self, token: &'static str, n: u64) {
        if let Some(s) = &self.sink {
            s(token, n);
        }
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let c = g.entry(token).or_insert(0);
        *c = c.saturating_add(n);
    }

    /// The count for `token`.
    pub fn get(&self, token: &str) -> u64 {
        self.snapshot().get(token).copied().unwrap_or(0)
    }

    /// Every counter now.
    pub fn snapshot(&self) -> BTreeMap<&'static str, u64> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// An attributed link as a pair of channels of decoded frames.
#[derive(Debug)]
pub struct PeerChannels {
    /// The peer on the other end.
    pub peer: PeerRef,
    /// Frames from the peer. Closing it means the link is down.
    pub frames_in: mpsc::Receiver<Frame>,
    /// Frames to the peer.
    pub frames_out: mpsc::Sender<Frame>,
}

/// The most statements the family book remembers.
pub const ROW_BOOK_MAX: usize = 16_384;

/// The book's families and their order of arrival.
type RowBookInner = (HashMap<[u8; 32], Arc<str>>, VecDeque<[u8; 32]>);

/// The family the store named for each statement it fed to a session, kept
/// (oldest forgotten first, bounded) so the shaper can ask the plane rule about
/// a row it is handed as a frame. Edge never reads a family off a row.
#[derive(Debug, Default)]
pub struct RowBook {
    inner: Mutex<RowBookInner>,
}

impl RowBook {
    /// Remember the family the store named for `id`.
    pub fn note(&self, id: [u8; 32], family: &Arc<str>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.0.insert(id, Arc::clone(family)).is_none() {
            g.1.push_back(id);
            while g.1.len() > ROW_BOOK_MAX {
                if let Some(old) = g.1.pop_front() {
                    g.0.remove(&old);
                }
            }
        }
    }

    /// The family the store named for `id`, if it is remembered.
    #[must_use]
    pub fn family_of(&self, id: &[u8; 32]) -> Option<Arc<str>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .get(id)
            .cloned()
    }
}

/// Count: a session was kicked by the node (`resume`): one round, at once.
pub const TOKEN_KICKED: &str = "mesh_node_repl_kicked";
/// Count: a feed read waited for the load ladder's pause between pages.
pub const TOKEN_PAGE_PAUSED: &str = "mesh_load_page_paused";

/// Count: a statement served to a peer that carried the row's disclosure set.
pub const TOKEN_DISCLOSURE_PRESENTED: &str = "mesh_disclosure_presented";
/// Count: a statement served to a peer bare.
pub const TOKEN_DISCLOSURE_BARE: &str = "mesh_disclosure_bare";

/// Statements whose refusal is a deletion duty, remembered across every
/// session of the node and bounded; the oldest is forgotten first (the
/// store still refuses it, so a lapse costs one apply, never a row).
#[derive(Debug)]
pub struct FinalBook {
    max: usize,
    inner: std::sync::Mutex<(BTreeSet<StatementId>, VecDeque<StatementId>)>,
}

impl FinalBook {
    /// A book that holds at most `max` ids.
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: max.max(1),
            inner: std::sync::Mutex::new((BTreeSet::new(), VecDeque::new())),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (BTreeSet<StatementId>, VecDeque<StatementId>)> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Remember `id`.
    pub fn note(&self, id: StatementId) {
        let mut g = self.lock();
        if !g.0.insert(id) {
            return;
        }
        g.1.push_back(id);
        while g.1.len() > self.max {
            if let Some(old) = g.1.pop_front() {
                g.0.remove(&old);
            }
        }
    }

    /// Whether `id` is remembered as final.
    #[must_use]
    pub fn contains(&self, id: &StatementId) -> bool {
        self.lock().0.contains(id)
    }

    /// How many ids are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().0.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What the node's lifecycle and load ladder reach a running session by.
#[derive(Debug, Clone)]
pub struct DriverPulse {
    /// Fires when the node kicks every session (`resume`). One kick is one
    /// `StoreChanged`; kicks that arrive while the session is busy coalesce.
    pub kick: watch::Receiver<u64>,
    /// The least time between two feed reads of this session, in
    /// milliseconds (the ladder's lever); `0` is no wait. The identity
    /// class's pages never wait.
    pub page_pause_ms: Arc<std::sync::atomic::AtomicU64>,
    /// One walk at a time across the node's sessions, on a node that is not a
    /// serve seat: a page is read and decided only while holding it, and the
    /// session then waits as long as the page took, so walking uses at most
    /// about half a core. `None`: no gate, no pause (a seat).
    pub walk_gate: Option<Arc<WalkGate>>,
}

/// How far back a new link (or lane) looks for rows to offer before its walk:
/// what was written while there was no link to send it on.
const AHEAD_WINDOW_US: i64 = 10 * 60 * 1_000_000;
/// The slack between a row's position (the store's clock, read inside its
/// write) and the instant this session is told the store changed.
const AHEAD_SLACK_US: i64 = 2 * 1_000_000;
/// The least time between two pages a paced session reads ahead of its walk:
/// rows that land one by one are read a few at a time. The first one never
/// waits.
const AHEAD_GAP: Duration = Duration::from_millis(50);

/// So long a page may take: whatever comes meanwhile waits for it, the peer's frames too,
/// and the node's other sessions for the gate.
const PAGE_US: u64 = 500_000;
/// The least rows of a page: reading one has a cost of its own.
const PAGE_LEAST: usize = 8;

/// Count: a paced session's page waited because another session of the node
/// held the walk gate.
pub const TOKEN_WALK_GATE_BUSY: &str = "mesh_driver_walk_gate_busy";

/// One feed page at a time across a node's sessions. A session takes it only
/// at the moment it reads, never while it waits for anything else, so one with
/// a busy peer keeps no other from its walk; the ones that found it taken are
/// woken when it is free.
#[derive(Debug)]
pub struct WalkGate {
    taken: std::sync::atomic::AtomicBool,
    freed: watch::Sender<u64>,
}

impl Default for WalkGate {
    fn default() -> Self {
        Self {
            taken: std::sync::atomic::AtomicBool::new(false),
            freed: watch::Sender::new(0),
        }
    }
}

impl WalkGate {
    /// Take the gate, or `None` while another session reads its page.
    fn try_take(self: &Arc<Self>) -> Option<WalkTurn> {
        (!self.taken.swap(true, Ordering::AcqRel)).then(|| WalkTurn(Arc::clone(self)))
    }
}

/// The gate held for one page; dropping it wakes the sessions that wait.
struct WalkTurn(Arc<WalkGate>);

impl Drop for WalkTurn {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::Release);
        self.0.freed.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// Settings for [`run_peer`].
#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// The session's limits and timings.
    pub replicate: ReplicateConfig,
    /// How often the session is ticked, in milliseconds.
    pub tick_ms: u64,
    /// The first wait before repeating an unavailable store call, in
    /// milliseconds. It doubles up to 5 s.
    pub store_retry_ms: u64,
    /// Where the session's and the driver's counts go.
    pub counters: Arc<Counters>,
    /// The link's agreed shaped rate in bytes per second, `None` while it is
    /// unshaped. A want waits longer for a row on a slow link.
    pub link_rate: Option<watch::Receiver<Option<u32>>>,
    /// Where the families of the statements this session reads are kept for
    /// the shaper. `None`: nothing is kept.
    pub row_book: Option<Arc<RowBook>>,
    /// The lane this session serves, when the peer has two sessions (one per
    /// link). `None`: it advertises everything.
    pub lane: Option<LanePolicy>,
    /// Fires when the lane of some statements changed.
    pub lane_changed: Option<watch::Receiver<u64>>,
    /// The ids a PERSON_ROWS fetch offers this session. `None`: none.
    pub offers: Option<OfferFeed>,
    /// The node's kick and page cap. `None`: the session has neither.
    pub pulse: Option<DriverPulse>,
    /// The late reader's re-wants, one per statement list, to every session.
    pub rewants: Option<tokio::sync::broadcast::Sender<Vec<StatementId>>>,
    /// The rows this node writes that others wait for, to every session
    /// (`Event::OfferFirst`).
    pub first: Option<tokio::sync::broadcast::Sender<NewRow>>,
    /// The node's remembered final refusals (a deletion duty).
    pub finals: Option<Arc<FinalBook>>,
    /// The limit on strangers' rows, as this session's link asks it. `None`:
    /// there is none.
    pub strangers: Option<LinkGate>,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            replicate: ReplicateConfig::default(),
            tick_ms: 250,
            store_retry_ms: 500,
            counters: Arc::new(Counters::default()),
            link_rate: None,
            row_book: None,
            lane: None,
            lane_changed: None,
            offers: None,
            pulse: None,
            rewants: None,
            first: None,
            finals: None,
            strangers: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Shutdown,
    Closed,
    Corrupt,
}

/// What a store call needs besides the session.
struct Ctx {
    store: Arc<dyn StorePort>,
    peer: PeerRef,
    counters: Arc<Counters>,
    retry_ms: u64,
    shutdown: watch::Receiver<bool>,
    row_book: Option<Arc<RowBook>>,
    finals: Option<Arc<FinalBook>>,
    strangers: Option<LinkGate>,
    /// The audience-fault reasons already logged by this session.
    faults_logged: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

impl Ctx {
    /// Apply a row within the limit on strangers' rows. `None`: the limit is
    /// reached and the row did not go to the store.
    async fn apply_counted(
        &self,
        peer: &PeerRef,
        bytes: &Arc<[u8]>,
        row: RowId,
        why: Why,
    ) -> Result<Option<PutOutcome>, Stop> {
        let permit = match &self.strangers {
            None => None,
            Some(g) => match g.admit(bytes, why).await {
                Some(p) => Some(p),
                None => return Ok(None),
            },
        };
        let outcome = self
            .retry(|| self.store.apply(peer, Arc::clone(bytes), row))
            .await?;
        if let Some(p) = permit {
            p.settle(&outcome);
        }
        Ok(Some(outcome))
    }

    /// Run a store call, repeating it while the store is unavailable. A
    /// corrupt answer ends the session, counted and logged with the store's
    /// own words (they name the read, never an address).
    async fn retry<T, F, Fut>(&self, f: F) -> Result<T, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        match self.retry_answer(f).await? {
            Ok(v) => Ok(v),
            Err(why) => {
                self.counters.add(TOKEN_STORE_CORRUPT);
                tracing::warn!(
                    peer = %self.peer.0,
                    why = %why,
                    "replication: the store answered corrupt; this link's session ends"
                );
                Err(Stop::Corrupt)
            }
        }
    }

    /// An audience read. A corrupt answer is about the rows asked, not about
    /// the link: it is counted, logged once per reason, and handed back as
    /// `None` for the caller to answer those rows with a wait.
    async fn audience<T, F, Fut>(&self, f: F) -> Result<Option<T>, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        match self.retry_answer(f).await? {
            Ok(v) => Ok(Some(v)),
            Err(why) => {
                self.counters.add(TOKEN_AUDIENCE_FAULT);
                let first = {
                    let mut seen = self
                        .faults_logged
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    seen.len() < MAX_FAULTS_LOGGED && seen.insert(why.clone())
                };
                if first {
                    tracing::warn!(
                        peer = %self.peer.0,
                        why = %why,
                        "replication: an audience read answered corrupt; its rows wait"
                    );
                }
                Ok(None)
            }
        }
    }

    /// The store call's answer, or the corrupt answer's words; repeated while
    /// the store is unavailable.
    async fn retry_answer<T, F, Fut>(&self, mut f: F) -> Result<Result<T, String>, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        let mut wait = self.retry_ms.max(1);
        loop {
            match f().await {
                Ok(v) => return Ok(Ok(v)),
                Err(PortError::Corrupt(why)) => return Ok(Err(why)),
                Err(PortError::Unavailable(_)) => {
                    self.counters.add(TOKEN_STORE_UNAVAILABLE);
                    let mut sd = self.shutdown.clone();
                    if *sd.borrow() {
                        return Err(Stop::Shutdown);
                    }
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(wait)) => {}
                        r = sd.changed() => {
                            if r.is_ok() && *sd.borrow() {
                                return Err(Stop::Shutdown);
                            }
                        }
                    }
                    wait = wait.saturating_mul(2).min(MAX_STORE_BACKOFF_MS);
                }
            }
        }
    }
}

/// A session logs at most this many distinct audience-fault reasons.
const MAX_FAULTS_LOGGED: usize = 16;

/// The wait a row whose audience read faulted is answered with.
fn audience_fault_wait() -> MayReceive {
    MayReceive::Waiting(WaitKind::Other(Arc::from(AUDIENCE_FAULT)))
}

/// `rows` of them took so long: what one takes of late, in microseconds.
fn took_each(us: &mut u64, rows: usize, took: Duration) {
    let each = u64::try_from(took.as_micros())
        .ok()
        .and_then(|all| all.checked_div(rows as u64));
    if let Some(each) = each {
        *us = if *us == 0 {
            each.max(1)
        } else {
            u64::midpoint(*us, each).max(1)
        };
    }
}

/// Which of the things a session has ready gets the next turn
/// (`SessionLoop.tla`).
///
/// The peer's frames come first, because its queue is bounded and what does
/// not fit is lost; but a peer can send for as long as it likes faster than a
/// slow store answers, so they are first for a time and not always.
#[derive(Debug, Default)]
struct Turns {
    /// When the first frame was taken since the other things last had a look.
    frames_since: Option<u64>,
    /// The last turn was a frame.
    last_frame: bool,
    /// Since when a page is due.
    page_since: Option<u64>,
}

impl Turns {
    /// The next turn is looked for among the other things before the frames.
    fn others_first(&self, now_ms: u64) -> bool {
        self.last_frame
            && self
                .frames_since
                .is_some_and(|t| now_ms.saturating_sub(t) >= FRAMES_FIRST_MS)
    }

    /// A page is due (or not): whether it has waited its time.
    fn page_owed(&mut self, due: bool, now_ms: u64) -> bool {
        if !due {
            self.page_since = None;
            return false;
        }
        let since = *self.page_since.get_or_insert(now_ms);
        now_ms.saturating_sub(since) >= PAGE_WAITS_MS
    }

    /// A turn that began at `now_ms` is over.
    fn took(&mut self, others_first: bool, what: Took, now_ms: u64) {
        match what {
            // Nothing else was ready: the frames are first again from here.
            Took::Frame if others_first => self.frames_since = Some(now_ms),
            Took::Frame => {
                self.frames_since.get_or_insert(now_ms);
            }
            // No frame was waiting.
            _ if !others_first => self.frames_since = None,
            _ => {}
        }
        self.last_frame = what == Took::Frame;
        if what == Took::Page {
            self.page_since = None;
        }
    }
}

/// What a turn of the session's loop did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Took {
    Frame,
    Page,
    Other,
}

/// Frames waiting to be sent, one queue per serving class.
#[derive(Debug, Default)]
struct Outbox {
    q: [VecDeque<Frame>; 3],
}

impl Outbox {
    fn push(&mut self, class: u8, frame: Frame) {
        let i = usize::from(class.min(2));
        self.q[i].push_back(frame);
    }

    fn pop(&mut self) -> Option<Frame> {
        self.q.iter_mut().find_map(VecDeque::pop_front)
    }

    fn len(&self) -> usize {
        self.q.iter().map(VecDeque::len).sum()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[allow(clippy::struct_excessive_bools)] // independent facts of one loop
struct Driver {
    session: PeerSession,
    ctx: Ctx,
    admitted: Arc<AdmittedWake>,
    /// Frames waiting for the channel, one queue per serving class. The
    /// lowest class with a frame goes first, so a class 0 row is never
    /// behind class 2 rows queued earlier.
    outbox: Outbox,
    held_read: Option<(Option<u8>, Option<crate::store_port::Cursor>, usize)>,
    /// Withheld rows to ask about again, as many a turn as fit in [`PAGE_US`].
    held_asks: VecDeque<(StatementId, crate::store_port::RowId)>,
    /// The last page's turn went to these: a page goes next.
    asks_last: bool,
    /// A feed page was read in this turn of the loop: a further page waits
    /// for the next turn, so frames that came meanwhile are taken first.
    page_in_turn: bool,
    /// A paced session's next page waits until then: as long as the last page
    /// took. Real time, not the session's clock: it is about the processor.
    paced_until: Option<tokio::time::Instant>,
    /// The same for the pages read ahead of the walk: twice as long as the
    /// last one took, and at least [`AHEAD_GAP`]. The walk's own wait never
    /// holds a new row.
    ahead_until: Option<tokio::time::Instant>,
    /// The last page read was one ahead of the walk: the walk goes next.
    ahead_last: bool,
    /// The store's clock when this session last learnt of a change, in
    /// microseconds: what lands later is past it in the feed.
    told_us: i64,
    /// The next page found the gate taken and waits to be told it is free.
    gate_waits: bool,
    /// How this session is told.
    gate_freed: Option<watch::Receiver<u64>>,
    /// When the last feed page was read, and until when the held read waits
    /// (the ladder's wait between pages), in the clock's milliseconds.
    last_feed_read_ms: Option<u64>,
    read_not_before: Option<u64>,
    clock: Arc<dyn Clock>,
    /// The time the session said it is next due, in the clock's milliseconds.
    wake_at: Option<u64>,
    /// The link's agreed rate, read by `run`.
    link_rate: Option<watch::Receiver<Option<u32>>>,
    /// Fires when the lane of some statements changed (a bulk link came up or
    /// went down).
    lane_changed: Option<watch::Receiver<u64>>,
    /// The ids a PERSON_ROWS fetch offers this session.
    offers: Option<OfferFeed>,
    /// The node's kick and page cap.
    pulse: Option<DriverPulse>,
    /// The late reader's re-wants, subscribed when the session runs.
    rewants: Option<tokio::sync::broadcast::Sender<Vec<StatementId>>>,
    /// The rows this node writes that others wait for, subscribed as well.
    first: Option<tokio::sync::broadcast::Sender<NewRow>>,
    /// What one row of a page took to read and decide of late, in microseconds (0: no
    /// page yet).
    row_us: u64,
    /// The same for one withheld row asked about again.
    ask_us: u64,
    /// The link's reading of the required-set rule (CC 5.2); `None`: not
    /// read, or the store cannot name its seats: the whole diff both ways.
    reach: Option<Reach>,
    /// What this node takes from the link, when it is not a seat.
    intake: Option<Intake>,
    /// When the rule was last read, in the clock's milliseconds.
    reach_read_ms: Option<u64>,
    /// The wait before the next reading, in milliseconds.
    reach_wait_ms: u64,
    /// The store changed since the rule was last read, or the last reading
    /// failed.
    reach_stale: bool,
    /// What this node asked for (its own fetches), whichever session the
    /// rows arrive on.
    asked: Option<Arc<super::person_rows::OfferBook>>,
}

impl Driver {
    /// Read the link's required-set rule (CC 5.2) and give it to the
    /// session. The first reading is made before the link comes up, so no
    /// row is advertised before it. A later one adds what joined; a peer
    /// that became a seat is read the feed again from its start. A reading
    /// the store could not answer leaves the whole diff and is tried again.
    async fn read_reach(&mut self) -> Result<(), Stop> {
        self.reach_read_ms = Some(self.clock.now_ms());
        self.reach_stale = false;
        let got = required::read_reach(&*self.ctx.store, &self.ctx.peer).await;
        self.ctx.counters.add(required::TOKEN_REACH_READ);
        let slower = self
            .reach_wait_ms
            .saturating_mul(2)
            .min(required::REACH_REFRESH_MAX_MS);
        let Some(r) = got else {
            self.ctx.counters.add(required::TOKEN_REACH_UNAVAILABLE);
            self.reach_stale = true;
            self.reach_wait_ms = slower;
            return Ok(());
        };
        let Some(old) = self.reach.take() else {
            if r.peer_seat {
                self.ctx.counters.add(required::TOKEN_REACH_SEAT_LINK);
                self.session.set_reach(None);
            } else {
                self.session.set_reach(Some(r.set()));
            }
            self.intake = (!r.self_seat).then(|| Intake::new(r.set()));
            self.reach_wait_ms = required::REACH_REFRESH_MS;
            self.reach = Some(r);
            return Ok(());
        };
        let new_of = |now: &[Arc<str>], was: &[Arc<str>]| -> Vec<Arc<str>> {
            now.iter().filter(|n| !was.contains(n)).cloned().collect()
        };
        let grew = new_of(&r.people, &old.people);
        let grew_seats = new_of(&r.seats, &old.seats);
        let grown = !grew.is_empty() || !grew_seats.is_empty();
        let found = grown || r.peer_seat != old.peer_seat || r.self_seat != old.self_seat;
        if r.peer_seat && !old.peer_seat {
            self.ctx.counters.add(required::TOKEN_REACH_SEAT_LINK);
            self.session.set_reach(None);
            self.handle(Event::LaneChanged).await?;
        } else if !r.peer_seat && old.peer_seat {
            self.session.set_reach(Some(r.set()));
        } else if grown && !r.peer_seat {
            self.ctx.counters.add_by(
                required::TOKEN_REACH_GREW,
                (grew.len() + grew_seats.len()) as u64,
            );
            self.handle(Event::ReachGrew {
                people: grew.clone(),
                keys: grew_seats.clone(),
            })
            .await?;
        }
        if r.self_seat {
            self.intake = None;
        } else {
            let intake = self.intake.get_or_insert_with(|| Intake::new(r.set()));
            let again = intake.grow(&grew, &grew_seats);
            self.reoffer(again).await?;
        }
        self.reach_wait_ms = if found {
            required::REACH_REFRESH_MS
        } else {
            slower
        };
        self.reach = Some(r);
        Ok(())
    }

    /// Offer rows not taken again: a row received later names them.
    async fn reoffer(&mut self, ids: Vec<StatementId>) -> Result<(), Stop> {
        let peer = self.ctx.peer.clone();
        let mut fetch = Vec::new();
        let mut admitted = false;
        for id in ids {
            let kept = self.intake.as_mut().and_then(|i| i.take_kept(&id));
            let Some((r, b)) = kept else {
                fetch.push(id);
                continue;
            };
            self.ctx.counters.add(required::TOKEN_KEPT_APPLIED);
            // Put back by the limit on strangers' rows: wanted again.
            match self.ctx.apply_counted(&peer, &b, r, Why::Offered).await? {
                Some(o) => admitted |= matches!(o, PutOutcome::Admitted),
                None => fetch.push(id),
            }
        }
        if admitted {
            self.admitted.bump();
            self.handle(Event::StoreChanged).await?;
        }
        if fetch.is_empty() {
            return Ok(());
        }
        self.ctx
            .counters
            .add_by(required::TOKEN_REOFFERED, fetch.len() as u64);
        let entries = fetch.into_iter().map(|id| (id, 0u8)).collect();
        self.handle(Event::Offer { entries }).await
    }

    /// A `Have` without the ids this node did not take on this link. `None`
    /// when nothing is left of the frame.
    fn without_not_required(&self, f: Frame) -> Option<Frame> {
        let (Some(intake), Frame::Have { entries }) = (&self.intake, &f) else {
            return Some(f);
        };
        if intake.skipped_len() == 0 || entries.iter().all(|e| intake.wants(&StatementId(e.id.0))) {
            return Some(f);
        }
        let kept: Vec<_> = entries
            .iter()
            .filter(|e| intake.wants(&StatementId(e.id.0)))
            .copied()
            .collect();
        self.ctx.counters.add_by(
            required::TOKEN_HAVE_NOT_REQUIRED,
            (entries.len() - kept.len()) as u64,
        );
        (!kept.is_empty()).then_some(Frame::Have { entries: kept })
    }

    /// The rows held about `identity` on the key plane that the peer may
    /// receive (the store's own audience read), with their signers: the
    /// proofs of a signer of what the peer is sent.
    async fn rows_about(&self, identity: &str) -> Event<'static> {
        let s = &*self.ctx.store;
        let mut entries: Vec<(StatementId, u8)> = Vec::new();
        let mut signers: Vec<Arc<str>> = Vec::new();
        let mut cursor: Option<crate::store_port::RowId> = None;
        for _ in 0..required::PROOF_PAGES {
            let Ok(page) = s
                .person_rows(
                    identity,
                    &self.ctx.peer,
                    required::PROOF_PAGE,
                    cursor.as_ref(),
                )
                .await
            else {
                self.ctx.counters.add(required::TOKEN_PROOF_UNAVAILABLE);
                break;
            };
            for row in &page.rows {
                if !crate::store_port::is_key_plane_family(&row.family) {
                    continue;
                }
                for sid in &row.statements {
                    entries.push((*sid, row.class));
                    if let Ok(Some(st)) = s.get(sid).await {
                        if let Some(f) = s.row_facts(&st.bytes) {
                            if &*f.signer != identity && !signers.contains(&f.signer) {
                                signers.push(f.signer);
                            }
                        }
                    }
                }
            }
            match page.next {
                Some(n) if cursor != Some(n) => cursor = Some(n),
                _ => break,
            }
        }
        Event::Advertise { entries, signers }
    }

    /// Feed one event and carry out everything it sets going, in order.
    async fn handle(&mut self, ev: Event<'_>) -> Result<(), Stop> {
        self.page_in_turn = false;
        self.say_where_it_landed(&ev);
        let mut queue: VecDeque<Action> = self.session.on(ev).into();
        while let Some(act) = queue.pop_front() {
            let row = matches!(act, Action::Apply { wanted: true, .. });
            let since = self.clock.now_ms();
            let follows = self.execute(act).await?;
            if row {
                self.session
                    .row_took(self.clock.now_ms().saturating_sub(since));
            }
            for follow in follows {
                self.say_where_it_landed(&follow);
                queue.extend(self.session.on(follow));
            }
        }
        Ok(())
    }

    /// A `Have` without the ids a deletion duty made final: they are never
    /// wanted again from any peer. `None` when nothing is left of the frame.
    fn without_final(&self, f: Frame) -> Option<Frame> {
        let (Some(book), Frame::Have { entries }) = (&self.ctx.finals, &f) else {
            return Some(f);
        };
        if book.is_empty() || !entries.iter().any(|e| book.contains(&StatementId(e.id.0))) {
            return Some(f);
        }
        let kept: Vec<_> = entries
            .iter()
            .filter(|e| !book.contains(&StatementId(e.id.0)))
            .copied()
            .collect();
        self.ctx.counters.add_by(
            super::replicate::TOKEN_ROW_PURGE_TOMBSTONED_SKIPPED,
            (entries.len() - kept.len()) as u64,
        );
        (!kept.is_empty()).then_some(Frame::Have { entries: kept })
    }

    #[allow(clippy::too_many_lines)]
    async fn execute(&mut self, act: Action) -> Result<Vec<Event<'static>>, Stop> {
        let store = Arc::clone(&self.ctx.store);
        let s = &*store;
        let peer = self.ctx.peer.clone();
        match act {
            Action::Send(f) => {
                self.outbox.push(0, f);
                Ok(Vec::new())
            }
            Action::SendClassed { class, frame } => {
                self.outbox.push(class, frame);
                Ok(Vec::new())
            }
            Action::CountBy { token, n } => {
                self.ctx.counters.add_by(token, n);
                Ok(Vec::new())
            }
            Action::Count { token } => {
                self.ctx.counters.add(token);
                Ok(Vec::new())
            }
            Action::WakeAt { now_ms } => {
                // The session's own next due time (a re-ask held back by its
                // interval, a want timeout): `run` sleeps to it, so a due
                // thing never waits for the next tick.
                self.wake_at = Some(now_ms);
                Ok(Vec::new())
            }
            Action::ReadFeed {
                class,
                cursor,
                limit,
            } => {
                // One page a turn: a walk of a slow store must not keep the
                // peer's frames (a row this node asked for among them) and
                // its own timers waiting until the walk ends.
                if self.outbox.len() >= OUTBOX_HIGH
                    || self.page_must_wait(class)
                    || self.page_in_turn
                    || self.walk_gate().is_some()
                {
                    self.held_read = Some((class, cursor, limit));
                    return Ok(Vec::new());
                }
                self.page_in_turn = true;
                self.read_feed(class, cursor, limit).await.map(|e| vec![e])
            }
            // Asked a few at a time, each a turn of the loop ([`Self::ask_again`]).
            Action::AskMayReceiveMany { items, again: true } => {
                self.held_asks.extend(items);
                Ok(Vec::new())
            }
            Action::AskMayReceiveMany {
                items,
                again: false,
            } => Ok(vec![self.audience_of(items).await?]),
            Action::AskMayReceive {
                statement_id,
                row_id,
            } => {
                let answer = self
                    .ctx
                    .audience(|| s.may_receive(&peer, &statement_id))
                    .await?
                    .unwrap_or_else(audience_fault_wait);
                Ok(vec![Event::MayReceive {
                    statement_id,
                    row_id,
                    answer,
                }])
            }
            Action::Has { statement_id } => {
                let has = self.ctx.retry(|| s.has(&statement_id)).await?;
                if let Some(g) = &self.ctx.strangers {
                    if has {
                        g.is_held(&statement_id);
                    } else if !self
                        .asked
                        .as_ref()
                        .is_some_and(|b| b.was_offered(&statement_id))
                        && g.turned_away(&statement_id).await
                    {
                        return Ok(vec![Event::NotWorthAsking { statement_id }]);
                    }
                }
                Ok(vec![Event::Held { statement_id, has }])
            }
            Action::NoteFinal { statement_id } => {
                if let Some(book) = &self.ctx.finals {
                    book.note(statement_id);
                }
                Ok(Vec::new())
            }
            Action::Get { statement_id } => {
                let found = self
                    .ctx
                    .retry(|| async {
                        s.get_for_peer(&peer, &statement_id).await.map_err(|e| {
                            if matches!(e, PortError::Unavailable(_)) {
                                self.ctx.counters.add(TOKEN_GET_UNAVAILABLE);
                            }
                            e
                        })
                    })
                    .await?;
                match &found {
                    None => self.ctx.counters.add(TOKEN_GET_NOT_SERVED),
                    Some(st) if s.presents_disclosures(&st.bytes) => {
                        self.ctx.counters.add(TOKEN_DISCLOSURE_PRESENTED);
                    }
                    Some(_) => self.ctx.counters.add(TOKEN_DISCLOSURE_BARE),
                }
                Ok(vec![Event::Statement {
                    statement_id,
                    found,
                }])
            }
            Action::AccordIdOf { token, bytes } => {
                // A hash: the store names the statement without admitting it.
                // This check is best effort: an error or `Unavailable` is NOT
                // waited out (that would hold the whole window) and the frame is
                // never dropped for it. The statement is treated as not known to
                // be held and goes to the door, which judges it.
                let ids = if let Ok(ids) = s.id_of(&bytes).await {
                    ids
                } else {
                    self.ctx.counters.add(TOKEN_ACCORD_CHECK_FAILED);
                    None
                };
                Ok(vec![Event::AccordIdOf { token, ids }])
            }
            Action::AccordHas {
                token,
                statement_id,
            } => {
                // Best effort, as above: a failed check means "not known to be
                // held", so the statement goes to the door.
                let has = if let Ok(h) = s.has(&statement_id).await {
                    h
                } else {
                    self.ctx.counters.add(TOKEN_ACCORD_CHECK_FAILED);
                    false
                };
                Ok(vec![Event::AccordHas { token, has }])
            }
            Action::ApplyObject {
                object_id,
                statements,
            } => {
                // A store with no object door says `Unavailable`: that is an
                // answer here, not a fault to wait out. The object is refused
                // for good and counted.
                let outcome = match s.apply_object(&peer, &statements).await {
                    Ok(o) => o,
                    Err(PortError::Unavailable(_)) => {
                        self.ctx.counters.add(TOKEN_APPLY_OBJECT_UNAVAILABLE);
                        PutOutcome::Refused {
                            name: crate::store_port::RefusalName::new("object_unavailable"),
                            retryable: false,
                        }
                    }
                    Err(PortError::Corrupt(why)) => {
                        self.ctx.counters.add(TOKEN_STORE_CORRUPT);
                        tracing::warn!(peer = %peer.0, why = %why, "replication: applying an object answered corrupt; this link's session ends");
                        return Err(Stop::Corrupt);
                    }
                };
                let admitted = matches!(outcome, PutOutcome::Admitted);
                let mut events = vec![Event::AppliedObject { object_id, outcome }];
                if admitted {
                    self.admitted.bump();
                    events.push(Event::StoreChanged);
                }
                Ok(events)
            }
            Action::RowsAbout { identity } => Ok(vec![self.rows_about(&identity).await]),
            Action::Apply {
                row_id,
                statement_id,
                bytes,
                wanted,
            } => {
                // The sender writes the statement id beside the bytes, and
                // what this node asked for, what it requires and what it books
                // as arrived all go by that id. The door compares the ROW id
                // only and keeps the bytes for what they are. So the bytes
                // are named first: a row that is not the statement its frame
                // names is refused here, as the door refuses a wrong row id.
                // By the statement id alone: a genesis bundle voice has no
                // row id, and comes as a `Row` under its statement id.
                let named = match s.statement_id_of(&bytes).await {
                    Ok(Some(is)) => Some(is == statement_id),
                    // Not a statement: the door says so, under its own name.
                    Ok(None) => None,
                    // Not waited out (the door call that follows waits for
                    // the store): the row goes on as one nobody asked for.
                    Err(_) => {
                        self.ctx.counters.add(TOKEN_ROW_NAME_UNCHECKED);
                        None
                    }
                };
                if named == Some(false) {
                    self.ctx.counters.add(TOKEN_ROW_NOT_THE_STATEMENT);
                    return Ok(vec![Event::Applied {
                        statement_id,
                        outcome: PutOutcome::Refused {
                            name: crate::store_port::RefusalName::new(ROW_NOT_THE_STATEMENT),
                            retryable: false,
                        },
                    }]);
                }
                // Asked for by id: only a row whose bytes were named counts.
                let offered = named == Some(true)
                    && self
                        .asked
                        .as_ref()
                        .is_some_and(|b| b.was_offered(&statement_id));
                // CC 5.2: a row placed for everyone is taken from an
                // automatic `Have` only when this node requires it or asked
                // for it. Judged before the door: no verify, no write.
                let mut again = Vec::new();
                // Read off the facts this rule decodes anyway. A seat has no
                // such rule and decodes nothing here, so it never tells of one.
                let mut file_row = false;
                if wanted && self.intake.is_some() {
                    let facts = s.row_facts(&bytes);
                    file_row = facts
                        .as_ref()
                        .is_some_and(|f| crate::store_port::is_file_family(&f.family));
                    // Asked for by one of this node's own fetches, by id or
                    // by an identity the row names: requested, whichever
                    // session it arrives on.
                    let asked = offered
                        || self.asked.as_ref().is_some_and(|b| {
                            facts
                                .as_ref()
                                .is_some_and(|f| f.names.iter().any(|n| b.asked_about(n)))
                        });
                    if let Some(intake) = self.intake.as_mut() {
                        if asked {
                            intake.requested([statement_id]);
                        }
                        let mut full = false;
                        let take = intake.take_row(
                            statement_id,
                            Some((row_id, &bytes)),
                            facts.as_ref(),
                            &mut again,
                            &mut full,
                        );
                        if full {
                            self.ctx.counters.add(required::TOKEN_SIGNERS_FULL);
                        }
                        if !take {
                            // Which row, by id, family and signer: the counter
                            // alone cannot say what a node refused.
                            tracing::debug!(
                                statement = %statement_id,
                                family = facts.as_ref().map_or("", |f| &*f.family),
                                signer = facts.as_ref().map_or("", |f| &*f.signer),
                                "a key-plane row this node neither requires nor asked for was not applied"
                            );
                            return Ok(vec![Event::NotRequired { statement_id }]);
                        }
                    }
                }
                let why = if offered { Why::Asked } else { Why::Offered };
                // Put back by the limit on strangers' rows: the peer offers
                // it again, and it is wanted again then.
                let Some(outcome) = self.ctx.apply_counted(&peer, &bytes, row_id, why).await?
                else {
                    return Ok(vec![Event::PutBack { statement_id }]);
                };
                if let (Some(g), PutOutcome::Admitted | PutOutcome::AlreadyHeld) =
                    (&self.ctx.strangers, &outcome)
                {
                    g.is_held(&statement_id);
                }
                let mut admitted = matches!(outcome, PutOutcome::Admitted);
                if admitted && file_row {
                    self.admitted.note_file();
                }
                let mut events = vec![Event::Applied {
                    statement_id,
                    outcome,
                }];
                // The rows not taken that this one names: applied from the
                // bytes kept, or else wanted again.
                let mut fetch = Vec::new();
                for id in again {
                    let kept = self.intake.as_mut().and_then(|i| i.take_kept(&id));
                    let Some((r, b)) = kept else {
                        fetch.push(id);
                        continue;
                    };
                    self.ctx.counters.add(required::TOKEN_KEPT_APPLIED);
                    match self.ctx.apply_counted(&peer, &b, r, Why::Offered).await? {
                        Some(o) => admitted |= matches!(o, PutOutcome::Admitted),
                        None => fetch.push(id),
                    }
                }
                if !fetch.is_empty() {
                    self.ctx
                        .counters
                        .add_by(required::TOKEN_REOFFERED, fetch.len() as u64);
                    events.push(Event::Offer {
                        entries: fetch.into_iter().map(|id| (id, 0u8)).collect(),
                    });
                }
                if admitted {
                    // A row from the peer may be the one that ties it to its
                    // owner: the rule is read again soon.
                    self.reach_stale = true;
                    self.reach_wait_ms = required::REACH_REFRESH_MS;
                    self.admitted.bump();
                    events.push(Event::StoreChanged);
                }
                Ok(events)
            }
        }
    }

    /// Whether the peer may have each of `items`.
    async fn audience_of(
        &self,
        items: Vec<(StatementId, crate::store_port::RowId)>,
    ) -> Result<Event<'static>, Stop> {
        let (s, peer) = (&*self.ctx.store, &self.ctx.peer);
        // ONE store call for the whole page, with the row ids the feed
        // gave: the store does not read each statement again.
        let page = self
            .ctx
            .audience(|| s.may_receive_rows(peer, &items))
            .await?;
        let got = if let Some(got) = page {
            got
        } else {
            // One row's fault fails the page's read: ask each alone,
            // so only the rows that fault wait.
            let mut each = Vec::with_capacity(items.len());
            for (id, _) in &items {
                each.push(
                    self.ctx
                        .audience(|| s.may_receive(peer, id))
                        .await?
                        .unwrap_or_else(audience_fault_wait),
                );
            }
            each
        };
        // One answer per id. A store that answers short is read as
        // "cannot say yet" for the rest: a wait, never a No.
        let mut got = got.into_iter();
        let answers = items
            .into_iter()
            .map(|(i, r)| {
                let ans = got.next().unwrap_or_else(|| {
                    MayReceive::Waiting(WaitKind::Other(Arc::from("batch_answer_short")))
                });
                (i, r, ans)
            })
            .collect();
        Ok(Event::MayReceiveMany { answers })
    }

    /// Ask about withheld rows again, as many as the last ones say fit in [`PAGE_US`]. A
    /// pass over hundreds of them took seconds on a slow device, with the peer's frames and
    /// what a call waits for behind it (CIRISServer#1121).
    async fn ask_again(&mut self) -> Option<Stop> {
        let fit = match self.ask_us {
            0 => PAGE_LEAST,
            us => usize::try_from(PAGE_US / us)
                .unwrap_or(usize::MAX)
                .max(PAGE_LEAST),
        };
        let n = self.held_asks.len().min(fit);
        let items = self.held_asks.drain(..n).collect();
        let began = tokio::time::Instant::now();
        let stop = match self.audience_of(items).await {
            Ok(ev) => {
                took_each(&mut self.ask_us, n, began.elapsed());
                self.handle(ev).await.err()
            }
            Err(e) => Some(e),
        };
        self.asks_last = true;
        stop
    }

    /// Whether the ladder holds this feed read back for now: at a shed tier
    /// a session reads its next page no sooner than the wait after its last.
    /// The page is never made smaller (a page has a fixed cost, so a smaller
    /// one makes the walk cost more), and the identity class's pages never
    /// wait (the identity lane is not a lever). Sets when the read may go.
    fn page_must_wait(&mut self, class: Option<u8>) -> bool {
        let pause = self
            .pulse
            .as_ref()
            .map_or(0, |p| p.page_pause_ms.load(Ordering::Relaxed));
        let (Some(last), true, true) = (self.last_feed_read_ms, pause > 0, class != Some(0)) else {
            self.read_not_before = None;
            return false;
        };
        let at = last.saturating_add(pause);
        if self.clock.now_ms() >= at {
            self.read_not_before = None;
            return false;
        }
        if self.read_not_before != Some(at) {
            self.ctx.counters.add(TOKEN_PAGE_PAUSED);
        }
        self.read_not_before = Some(at);
        true
    }

    fn walk_gate(&self) -> Option<Arc<WalkGate>> {
        self.pulse.as_ref().and_then(|p| p.walk_gate.clone())
    }

    /// Take the node's walk gate for one page: `Some(None)` where there is no
    /// gate, `None` when another session holds it (this one then waits to be
    /// told it is free).
    #[allow(clippy::option_option)]
    fn take_turn(&mut self, gate: Option<&Arc<WalkGate>>) -> Option<Option<WalkTurn>> {
        let Some(g) = gate else {
            return Some(None);
        };
        // Seen before the try, so a gate freed right after it still wakes this
        // session.
        self.gate_freed
            .get_or_insert_with(|| g.freed.subscribe())
            .borrow_and_update();
        let turn = g.try_take();
        if turn.is_none() {
            self.ctx.counters.add(TOKEN_WALK_GATE_BUSY);
            self.gate_waits = true;
        }
        turn.map(Some)
    }

    /// The store's clock now, in microseconds: the instants its feed is
    /// ordered by.
    fn store_us(&self) -> i64 {
        self.clock.wall_ms().saturating_mul(1_000)
    }

    /// Before a change, a link or a lane is fed to the session: where the rows
    /// that came with it can be in the feed.
    fn say_where_it_landed(&mut self, ev: &Event<'_>) {
        let from = match ev {
            Event::LinkUp { .. } | Event::LaneChanged => {
                self.store_us().saturating_sub(AHEAD_WINDOW_US)
            }
            Event::StoreChanged => self.told_us.saturating_sub(AHEAD_SLACK_US),
            _ => return,
        };
        self.session.landed_since(crate::store_port::Cursor {
            admitted_us: from,
            statement_id: [0; 32],
        });
    }

    /// How many of `limit` rows the next page reads: no more than the last ones say it
    /// decides in [`PAGE_US`].
    fn page_rows(&self, limit: usize) -> usize {
        let fit = usize::try_from(PAGE_US / self.row_us.max(1)).unwrap_or(limit);
        limit.min(fit.max(PAGE_LEAST))
    }

    /// Read and decide the page of new rows that goes ahead of the walk. It
    /// takes the walk gate like any page, and not the walk's wait.
    async fn next_ahead(&mut self) -> Option<Stop> {
        let gate = self.walk_gate();
        let turn = self.take_turn(gate.as_ref())?;
        let (from, limit) = self.session.ahead_due()?;
        let limit = self.page_rows(limit);
        let began = tokio::time::Instant::now();
        self.last_feed_read_ms = Some(self.clock.now_ms());
        let page = {
            let s = &*self.ctx.store;
            self.ctx.retry(|| s.since(Some(from), limit)).await
        };
        let stop = match page {
            Ok(page) => {
                self.note_page(&page);
                let rows = page.items.len();
                let stop = self
                    .handle(Event::AheadPage {
                        from,
                        items: page.items,
                        more: page.more,
                    })
                    .await
                    .err();
                took_each(&mut self.row_us, rows, began.elapsed());
                stop
            }
            Err(e) => Some(e),
        };
        drop(turn);
        if gate.is_some() {
            let now = tokio::time::Instant::now();
            self.ahead_until = Some(now + ((now - began) * 2).max(AHEAD_GAP));
        }
        stop
    }

    /// Remember the family of each row of a page, for the row book.
    fn note_page(&self, page: &crate::store_port::Page) {
        if let Some(book) = &self.ctx.row_book {
            for i in &page.items {
                book.note(i.statement_id.0, &i.family);
            }
        }
    }

    /// Read and decide the held page. A paced session holds the node's walk
    /// gate while it does (another session's page makes it wait to be told
    /// the gate is free), then waits as long as the page took.
    async fn next_page(&mut self) -> Option<Stop> {
        let gate = self.walk_gate();
        let turn = self.take_turn(gate.as_ref())?;
        let (class, cursor, limit) = self.held_read.take()?;
        let limit = self.page_rows(limit);
        let began = tokio::time::Instant::now();
        let stop = match self.read_feed(class, cursor, limit).await {
            Ok(ev) => {
                let rows = match &ev {
                    Event::FeedPage { items, .. } => items.len(),
                    _ => 0,
                };
                let stop = self.handle(ev).await.err();
                took_each(&mut self.row_us, rows, began.elapsed());
                stop
            }
            Err(e) => Some(e),
        };
        drop(turn);
        if gate.is_some() {
            let now = tokio::time::Instant::now();
            self.paced_until = Some(now + (now - began));
        }
        stop
    }

    async fn read_feed(
        &mut self,
        class: Option<u8>,
        cursor: Option<crate::store_port::Cursor>,
        limit: usize,
    ) -> Result<Event<'static>, Stop> {
        self.last_feed_read_ms = Some(self.clock.now_ms());
        let s = &*self.ctx.store;
        let page = match class {
            None => self.ctx.retry(|| s.since(cursor, limit)).await?,
            // A store with no per-class feed says `Unavailable`: that is an
            // answer here, not a fault to wait out. The session falls back.
            Some(c) => match s.since_class(c, cursor, limit).await {
                Ok(p) => p,
                Err(PortError::Unavailable(_)) => {
                    self.ctx.counters.add(TOKEN_CLASS_FEED_UNAVAILABLE);
                    return Ok(Event::ClassFeedUnavailable);
                }
                Err(PortError::Corrupt(why)) => {
                    self.ctx.counters.add(TOKEN_STORE_CORRUPT);
                    tracing::warn!(peer = %self.ctx.peer.0, why = %why, "replication: the class feed answered corrupt; this link's session ends");
                    return Err(Stop::Corrupt);
                }
            },
        };
        self.note_page(&page);
        Ok(Event::FeedPage {
            items: page.items,
            more: page.more,
        })
    }

    /// Hand the link what it has room for now, without waiting.
    fn send_what_fits(&mut self, frames_out: &mpsc::Sender<Frame>) -> Option<Stop> {
        while !self.outbox.is_empty() {
            match frames_out.try_reserve() {
                Ok(p) => {
                    if let Some(f) = self.outbox.pop() {
                        p.send(f);
                    }
                }
                Err(mpsc::error::TrySendError::Full(())) => break,
                Err(mpsc::error::TrySendError::Closed(())) => return Some(Stop::Closed),
            }
        }
        None
    }

    /// One frame of the peer's.
    async fn take_frame(&mut self, f: Frame, now_ms: u64) -> Option<Stop> {
        let f = self
            .without_final(f)
            .and_then(|f| self.without_not_required(f))?;
        self.handle(Event::Frame { frame: &f, now_ms }).await.err()
    }

    /// The next page: of new rows, or of the walk (`resume`); in turns with them the
    /// withheld rows to ask about again.
    async fn page_turn(&mut self, new_rows: bool, resume: bool) -> Option<Stop> {
        if !self.held_asks.is_empty() && !(self.asks_last && (new_rows || resume)) {
            return Box::pin(self.ask_again()).await;
        }
        self.asks_last = false;
        self.ahead_last = new_rows;
        if new_rows {
            Box::pin(self.next_ahead()).await
        } else {
            self.next_page().await
        }
    }

    #[allow(clippy::too_many_lines)] // one event loop with its arms
    async fn run(
        mut self,
        mut frames_in: mpsc::Receiver<Frame>,
        frames_out: mpsc::Sender<Frame>,
        mut changed: watch::Receiver<u64>,
        clock: Arc<dyn Clock>,
        tick_ms: u64,
        mut shutdown: watch::Receiver<bool>,
    ) -> PeerSession {
        let mut link_rate = self.link_rate.take();
        let mut lane_changed = self.lane_changed.take();
        let mut kick = self.pulse.as_ref().map(|p| p.kick.clone());
        let mut first = self
            .first
            .as_ref()
            .map(tokio::sync::broadcast::Sender::subscribe);
        let mut rewants = self
            .rewants
            .as_ref()
            .map(tokio::sync::broadcast::Sender::subscribe);
        let mut offers = self.offers.take();
        let mut ticker = tokio::time::interval(Duration::from_millis(tick_ms.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut shutdown_gone = false;
        let mut changed_gone = false;
        let mut dirty = false;
        self.told_us = self.store_us();
        let mut dirty_us = self.told_us;
        let mut stop = self.read_reach().await.err();
        if stop.is_none() {
            stop = self
                .handle(Event::LinkUp {
                    now_ms: clock.now_ms(),
                })
                .await
                .err();
        }
        if stop.is_none() {
            if let Some(r) = link_rate.as_mut() {
                let rate = *r.borrow_and_update();
                if rate.is_some() {
                    stop = self
                        .handle(Event::LinkRate { bytes_per_s: rate })
                        .await
                        .err();
                }
            }
        }
        // Ids offered before this session started (kept up to a minute).
        if stop.is_none() {
            if let Some(o) = offers.as_ref() {
                let owed = o.book.take(&self.ctx.peer, clock.now_ms());
                if !owed.is_empty() {
                    if let Some(i) = self.intake.as_mut() {
                        i.requested(owed.iter().map(|(id, _)| *id));
                    }
                    stop = self.handle(Event::Offer { entries: owed }).await.err();
                }
            }
        }
        let mut turns = Turns::default();
        while stop.is_none() {
            // What others wait for goes before everything else, the peer's frames too:
            // it is a row or two, written by this node.
            while let Some(Ok(row)) = first
                .as_mut()
                .filter(|_| stop.is_none())
                .map(tokio::sync::broadcast::Receiver::try_recv)
            {
                stop = self.handle(Event::OfferFirst(row)).await.err();
            }
            if stop.is_some() {
                break;
            }
            // What is decided leaves before the next thing is taken up: an
            // answer that waits for a quiet moment never leaves while the
            // peer's requests come faster than the store answers them.
            stop = self.send_what_fits(&frames_out);
            if stop.is_some() {
                break;
            }
            // A held feed page is read when nothing else is ready, or when it
            // has waited its time: a walk of a slow store keeps the peer's
            // frames, this node's sends and its timers waiting for one page at
            // most, and they do not keep it waiting for good.
            let held_class = self.held_read.as_ref().map(|(class, _, _)| *class);
            let room = self.outbox.len() < OUTBOX_HIGH && !self.gate_waits;
            // New rows go before the walk's next page, and in turns with it.
            let ahead_due = self.session.ahead_due().is_some();
            let new_rows =
                room && ahead_due && self.ahead_until.is_none() && !self.page_must_wait(None);
            let resume = room
                && held_class.is_some()
                && self.paced_until.is_none()
                && !held_class.is_some_and(|class| self.page_must_wait(class));
            let new_rows = new_rows && !(self.ahead_last && resume);
            let page = new_rows || resume || !self.held_asks.is_empty();
            let began = clock.now_ms();
            let others_first = turns.others_first(began);
            let page_owed = turns.page_owed(page, began);
            let mut took = Took::Other;
            let early = if others_first || shutdown.has_changed().unwrap_or(false) {
                None
            } else {
                // The peer's frames before this node's own sends and timers: a
                // full inbound queue drops frames, a full outbox only waits.
                frames_in.try_recv().ok()
            };
            if let Some(f) = early {
                took = Took::Frame;
                stop = self.take_frame(f, began).await;
            } else {
                tokio::select! {
                    biased;
                    r = shutdown.changed(), if !shutdown_gone => {
                        match r {
                            Ok(()) if *shutdown.borrow() => stop = Some(Stop::Shutdown),
                            Ok(()) => {}
                            Err(_) => shutdown_gone = true,
                        }
                    }
                    // A page that has waited its time.
                    () = std::future::ready(()), if page_owed => {
                        took = Took::Page;
                        stop = self.page_turn(new_rows, resume).await;
                    }
                    permit = frames_out.reserve(), if !self.outbox.is_empty() => {
                        match (permit, self.outbox.pop()) {
                            (Ok(p), Some(f)) => p.send(f),
                            (Err(_), _) => stop = Some(Stop::Closed),
                            (Ok(_), None) => {}
                        }
                    }
                    r = async {
                        match first.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        use tokio::sync::broadcast::error::RecvError;
                        match r {
                            Ok(row) => {
                                stop = self.handle(Event::OfferFirst(row)).await.err();
                            }
                            // What a session missed comes with its pages.
                            Err(RecvError::Lagged(_)) => {}
                            Err(RecvError::Closed) => first = None,
                        }
                    }
                    r = async {
                        match rewants.as_mut() {
                            Some(rx) => Some(rx.recv().await),
                            None => std::future::pending().await,
                        }
                    } => {
                        match r {
                            Some(Ok(ids)) => {
                                stop = self.handle(Event::WantAgain { ids }).await.err();
                            }
                            // A lagging session misses some re-wants; the late
                            // reader asks again within its bound.
                            Some(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                            Some(Err(tokio::sync::broadcast::error::RecvError::Closed)) | None => {
                                rewants = None;
                            }
                        }
                    }
                    Some(ev) = next_aux_event(&mut link_rate, &mut lane_changed) => {
                        stop = self.handle(ev).await.err();
                    }
                    r = async {
                        match kick.as_mut() {
                            Some(k) => k.changed().await.ok(),
                            None => std::future::pending().await,
                        }
                    } => {
                        match r {
                            Some(()) => {
                                self.ctx.counters.add(TOKEN_KICKED);
                                stop = self.handle(Event::StoreChanged).await.err();
                            }
                            None => kick = None,
                        }
                    }
                    r = async {
                        match offers.as_mut() {
                            Some(o) => o.wake.changed().await.ok(),
                            None => std::future::pending().await,
                        }
                    } => {
                        match r {
                            Some(()) => {
                                let now_ms = clock.now_ms();
                                let entries = offers
                                    .as_ref()
                                    .map(|o| o.book.take(&self.ctx.peer, now_ms))
                                    .unwrap_or_default();
                                if !entries.is_empty() {
                                    if let Some(i) = self.intake.as_mut() {
                                        i.requested(entries.iter().map(|(id, _)| *id));
                                    }
                                    stop = self.handle(Event::Offer { entries }).await.err();
                                }
                            }
                            None => offers = None,
                        }
                    }
                    r = changed.changed(), if !changed_gone => {
                        match r {
                            Ok(()) => {
                                dirty = true;
                                dirty_us = self.store_us();
                            }
                            Err(_) => changed_gone = true,
                        }
                    }
                    _ = ticker.tick() => {
                        let now_ms = clock.now_ms();
                        stop = self.handle(Event::Tick { now_ms }).await.err();
                    }
                    () = sleep_until_wake(self.wake_at, &*clock) => {
                        self.wake_at = None;
                        let now_ms = clock.now_ms();
                        stop = self.handle(Event::Tick { now_ms }).await.err();
                    }
                    // The ladder's wait between pages is over: the held read goes
                    // below.
                    () = sleep_until_wake(self.read_not_before, &*clock) => {
                        self.read_not_before = None;
                    }
                    // A paced session's wait after a page is over.
                    () = async {
                        match self.paced_until {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        self.paced_until = None;
                    }
                    // The wait after a page of new rows is over.
                    () = async {
                        match self.ahead_until {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        self.ahead_until = None;
                    }
                    // Another session's page is done: try the gate again.
                    () = async {
                        match self.gate_freed.as_mut() {
                            // The gate cannot go away while this session holds it
                            // through its pulse; if it did, the next try says so.
                            Some(freed) => drop(freed.changed().await),
                            None => std::future::pending().await,
                        }
                    }, if self.gate_waits => {
                        self.gate_waits = false;
                    }
                    // The next frame, when none was waiting above or the other
                    // things had their look.
                    f = frames_in.recv() => {
                        match f {
                            Some(f) => {
                                took = Took::Frame;
                                stop = self.take_frame(f, clock.now_ms()).await;
                            }
                            None => stop = Some(Stop::Closed),
                        }
                    }
                    // Last, and only when nothing above is ready: the next page.
                    () = std::future::ready(()), if page => {
                        took = Took::Page;
                        stop = self.page_turn(new_rows, resume).await;
                    }
                }
            }
            turns.took(others_first, took, began);
            if stop.is_some() {
                break;
            }
            // The rule is read before the change is advertised, so a row
            // that came with the change is judged by the reading it made due.
            // No timer is armed for it: a link nothing wakes has nothing to
            // advertise.
            self.reach_stale |= dirty;
            if self.reach_stale {
                let wait = self.reach_wait_ms;
                let due = self
                    .reach_read_ms
                    .is_none_or(|t| clock.now_ms() >= t.saturating_add(wait));
                if due {
                    stop = self.read_reach().await.err();
                }
            }
            if dirty && stop.is_none() {
                dirty = false;
                stop = self.handle(Event::StoreChanged).await.err();
                self.told_us = dirty_us;
            }
        }
        // The link is down for this session; keep its cursor and retry sets.
        let _ = self.session.on(Event::LinkDown);
        self.session
    }
}

/// The next thing that is not a frame, a store wake or a tick: the link's agreed
/// rate changed, or the lane of some statements did. `None` when neither
/// source can fire (the arm then waits on the others).
async fn next_aux_event(
    link_rate: &mut Option<watch::Receiver<Option<u32>>>,
    lane_changed: &mut Option<watch::Receiver<u64>>,
) -> Option<Event<'static>> {
    tokio::select! {
        r = async {
            match link_rate.as_mut() {
                Some(w) => w.changed().await.ok().map(|()| *w.borrow_and_update()),
                None => std::future::pending().await,
            }
        } => r.map(|bytes_per_s| Event::LinkRate { bytes_per_s }),
        r = async {
            match lane_changed.as_mut() {
                Some(w) => w.changed().await.ok(),
                None => std::future::pending().await,
            }
        } => r.map(|()| Event::LaneChanged),
    }
}

/// Sleep until the session's next due time, or forever when it named none.
async fn sleep_until_wake(wake_at: Option<u64>, clock: &dyn Clock) {
    match wake_at {
        Some(at) => {
            tokio::time::sleep(Duration::from_millis(at.saturating_sub(clock.now_ms()))).await;
        }
        None => std::future::pending().await,
    }
}

/// The accord frames to send first on a new link, before [`run_peer`] starts
/// and so before any `Have`: ask the store, guard its answer against the
/// bounds, count what the plan says, and return the frames in order. A store
/// with no accord read gives no frames (counted). Direction neutral: call it
/// at a dialler and at a dialled node alike. See `mesh::accord`.
pub async fn accord_frames_to_send_first(store: &dyn StorePort, counters: &Counters) -> Vec<Frame> {
    accord_frames_to_send_first_with(store, counters, super::accord::AccordBundles::default()).await
}

/// [`accord_frames_to_send_first`] with the bundles `bundles` allows.
pub async fn accord_frames_to_send_first_with(
    store: &dyn StorePort,
    counters: &Counters,
    bundles: super::accord::AccordBundles,
) -> Vec<Frame> {
    let frames = accord_frames_of(store, counters, bundles).await;
    count_accord_sent(&frames, counters);
    frames
}

/// The accord frames a link's peer may be handed first, in order; none is
/// counted as sent yet ([`count_accord_sent`]).
pub(crate) async fn accord_frames_of(
    store: &dyn StorePort,
    counters: &Counters,
    bundles: super::accord::AccordBundles,
) -> Vec<Frame> {
    use super::accord::{
        accord_first_frames, guard_accord, keep_bundles, MAX_ACCORD_BYTES, MAX_ACCORD_STATEMENTS,
        TOKEN_ACCORD_BUNDLE_WITHHELD, TOKEN_ACCORD_UNAVAILABLE,
    };
    let Ok(set) = store
        .accord_set(MAX_ACCORD_STATEMENTS, MAX_ACCORD_BYTES)
        .await
    else {
        counters.add(TOKEN_ACCORD_UNAVAILABLE);
        return Vec::new();
    };
    let plan = guard_accord(set, MAX_ACCORD_STATEMENTS, MAX_ACCORD_BYTES);
    for (token, n) in &plan.counts {
        counters.add_by(token, *n);
    }
    let (frames, counts) = accord_first_frames(&plan);
    for (token, n) in &counts {
        counters.add_by(token, *n);
    }
    let (frames, withheld) = keep_bundles(frames, bundles);
    if withheld > 0 {
        counters.add_by(TOKEN_ACCORD_BUNDLE_WITHHELD, withheld);
    }
    frames
}

/// Count the accord frames that go out.
pub(crate) fn count_accord_sent(frames: &[Frame], counters: &Counters) {
    let rows = frames
        .iter()
        .filter(|f| matches!(f, Frame::Row { .. }))
        .count() as u64;
    let objects = frames
        .iter()
        .filter(|f| matches!(f, Frame::Object { .. }))
        .count() as u64;
    if rows > 0 {
        counters.add_by(TOKEN_ACCORD_ROW_SENT, rows);
    }
    if objects > 0 {
        counters.add_by(TOKEN_ACCORD_OBJECT_SENT, objects);
    }
}

/// Run one peer's replication session until `frames_in` closes, `shutdown`
/// fires, `frames_out` closes, or the store reports corruption. Returns the
/// session in its link-down state: pass it back as `resume` for the next link
/// to the same peer so it keeps its cursor and retry sets.
///
/// `changed` should be a subscription to the node's [`AdmittedWake`] (or any
/// watch that fires when the store gains a row or an audience changes).
/// Changes that arrive while the task is busy become one `StoreChanged`.
/// `shutdown` fires when its value becomes true. If its sender is dropped it
/// can no longer fire.
#[allow(clippy::too_many_arguments)]
pub async fn run_peer(
    ch: PeerChannels,
    store: Arc<dyn StorePort>,
    changed: watch::Receiver<u64>,
    admitted: Arc<AdmittedWake>,
    clock: Arc<dyn Clock>,
    cfg: DriverConfig,
    resume: Option<PeerSession>,
    shutdown: watch::Receiver<bool>,
) -> PeerSession {
    let PeerChannels {
        peer,
        frames_in,
        frames_out,
    } = ch;
    let counters = Arc::clone(&cfg.counters);
    let session = resume
        .filter(|s| *s.peer() == peer)
        .unwrap_or_else(|| PeerSession::new(peer.clone(), cfg.replicate.clone()));
    let mut session = session;
    session.set_lane(cfg.lane.clone());
    let asked = cfg.offers.as_ref().map(|o| Arc::clone(&o.book));
    let driver = Driver {
        session,
        ctx: Ctx {
            store,
            peer,
            counters,
            retry_ms: cfg.store_retry_ms,
            shutdown: shutdown.clone(),
            row_book: cfg.row_book.clone(),
            finals: cfg.finals.clone(),
            strangers: cfg.strangers.clone(),
            faults_logged: std::sync::Mutex::new(std::collections::BTreeSet::new()),
        },
        admitted,
        outbox: Outbox::default(),
        held_read: None,
        held_asks: VecDeque::new(),
        asks_last: false,
        page_in_turn: false,
        paced_until: None,
        ahead_until: None,
        ahead_last: false,
        told_us: 0,
        gate_waits: false,
        gate_freed: None,
        last_feed_read_ms: None,
        read_not_before: None,
        clock: Arc::clone(&clock),
        wake_at: None,
        link_rate: cfg.link_rate,
        lane_changed: cfg.lane_changed,
        offers: cfg.offers,
        pulse: cfg.pulse,
        rewants: cfg.rewants,
        first: cfg.first,
        row_us: 0,
        ask_us: 0,
        reach: None,
        intake: None,
        reach_read_ms: None,
        reach_wait_ms: required::REACH_REFRESH_MS,
        reach_stale: false,
        asked,
    };
    // On the heap: the loop holds every arm's state, and a node runs one per
    // peer on whatever stack its caller has.
    Box::pin(driver.run(frames_in, frames_out, changed, clock, cfg.tick_ms, shutdown)).await
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use crate::mesh::replicate::TOKEN_ROW_REFUSED;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{
        Audience, Cursor, MayReceive, Page, RowFacts, RowId, Statement, StatementId, StorePort,
    };
    use async_trait::async_trait;
    use std::collections::BTreeSet;
    use tokio::task::JoinHandle;

    fn fast() -> ReplicateConfig {
        ReplicateConfig {
            readvertise_ms: 200,
            want_timeout_ms: 300,
            waiting_retry_ms: 20,
            min_retry_ms: 10,
            max_retry_ms: 50,
            ..ReplicateConfig::default()
        }
    }

    fn dcfg() -> DriverConfig {
        DriverConfig {
            link_rate: None,
            row_book: None,
            lane: None,
            lane_changed: None,
            offers: None,
            pulse: None,
            rewants: None,
            first: None,
            finals: None,
            strangers: None,
            replicate: fast(),
            tick_ms: 5,
            store_retry_ms: 2,
            counters: Arc::new(Counters::default()),
        }
    }

    struct Node {
        peer: PeerRef,
        mem: Arc<MemStore>,
        port: Arc<dyn StorePort>,
        wake: Arc<AdmittedWake>,
        counters: Arc<Counters>,
        finals: Option<Arc<FinalBook>>,
        offers: Mutex<Option<OfferFeed>>,
        pulse: Mutex<Option<DriverPulse>>,
        first: Mutex<Option<tokio::sync::broadcast::Sender<NewRow>>>,
    }

    fn node(name: &str) -> Node {
        let mem = Arc::new(MemStore::new(IdRule::Sha256));
        Node {
            peer: PeerRef::new(name),
            port: mem.clone(),
            mem,
            wake: Arc::new(AdmittedWake::new()),
            counters: Arc::new(Counters::default()),
            finals: None,
            offers: Mutex::new(None),
            pulse: Mutex::new(None),
            first: Mutex::new(None),
        }
    }

    impl Node {
        fn put(&self, bytes: &[u8]) -> (StatementId, RowId) {
            let ids = self.mem.ids_for(bytes).unwrap();
            futures::executor::block_on(self.mem.put(Arc::from(bytes), None)).unwrap();
            self.wake.bump();
            ids
        }

        fn ids(&self) -> BTreeSet<StatementId> {
            futures::executor::block_on(self.mem.since(None, 100_000))
                .unwrap()
                .items
                .into_iter()
                .map(|i| i.statement_id)
                .collect()
        }
    }

    type Log = Arc<Mutex<Vec<(PeerRef, Frame)>>>;

    fn log() -> Log {
        Arc::new(Mutex::new(Vec::new()))
    }

    /// A relay that records every frame it carries (with its destination).
    fn relay(
        mut rx: mpsc::Receiver<Frame>,
        tx: mpsc::Sender<Frame>,
        to: PeerRef,
        log: Log,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                log.lock().unwrap().push((to.clone(), f.clone()));
                if tx.send(f).await.is_err() {
                    break;
                }
            }
        })
    }

    struct Link {
        a: JoinHandle<PeerSession>,
        b: JoinHandle<PeerSession>,
        stop: watch::Sender<bool>,
    }

    /// Run both ends of a link. With `log`, frames pass through a recording
    /// relay; without it the two tasks are joined by the channels directly.
    fn connect(
        a: &Node,
        b: &Node,
        cap: usize,
        log: Option<&Log>,
        resume: (Option<PeerSession>, Option<PeerSession>),
    ) -> Link {
        connect_on(a, b, cap, log, resume, None)
    }

    /// [`connect`], both ends on `clock` when one is given.
    fn connect_on(
        a: &Node,
        b: &Node,
        cap: usize,
        log: Option<&Log>,
        resume: (Option<PeerSession>, Option<PeerSession>),
        clock: Option<&Arc<dyn Clock>>,
    ) -> Link {
        let (a_tx, a_rx) = mpsc::channel(cap);
        let (b_tx, b_rx) = mpsc::channel(cap);
        let (a_in, b_in);
        let (a_out, b_out);
        if let Some(log) = log {
            let (ra_tx, ra_rx) = mpsc::channel(cap);
            let (rb_tx, rb_rx) = mpsc::channel(cap);
            relay(a_rx, ra_tx, b.peer.clone(), Arc::clone(log));
            relay(b_rx, rb_tx, a.peer.clone(), Arc::clone(log));
            a_in = rb_rx;
            b_in = ra_rx;
            a_out = a_tx;
            b_out = b_tx;
        } else {
            a_in = b_rx;
            b_in = a_rx;
            a_out = a_tx;
            b_out = b_tx;
        }
        let (stop, stop_rx) = watch::channel(false);
        let start = |me: &Node, other: &Node, frames_in, frames_out, resume| {
            let cfg = DriverConfig {
                link_rate: None,
                first: me.first.lock().unwrap().clone(),
                counters: Arc::clone(&me.counters),
                finals: me.finals.clone(),
                offers: me.offers.lock().unwrap().clone(),
                pulse: me.pulse.lock().unwrap().clone(),
                ..dcfg()
            };
            tokio::spawn(run_peer(
                PeerChannels {
                    peer: other.peer.clone(),
                    frames_in,
                    frames_out,
                },
                Arc::clone(&me.port),
                me.wake.subscribe(),
                Arc::clone(&me.wake),
                clock
                    .cloned()
                    .unwrap_or_else(|| Arc::new(SystemClock::new())),
                cfg,
                resume,
                stop_rx.clone(),
            ))
        };
        let (ra, rb) = resume;
        Link {
            a: start(a, b, a_in, a_out, ra),
            b: start(b, a, b_in, b_out, rb),
            stop,
        }
    }

    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..2_000 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("timed out waiting for {what}");
    }

    fn rows_in(log: &Log, id: StatementId) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(_, f)| matches!(f, Frame::Row { statement_id, .. } if statement_id.0 == id.0))
            .count()
    }

    /// Catches a driver that does not execute actions, or feeds answers back
    /// out of order. Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused, through real tasks and channels.
    #[tokio::test]
    async fn two_nodes_converge_through_real_tasks() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        for i in 0..20u8 {
            a.put(&[b'a', i, 1]);
            b.put(&[b'b', i, 2]);
        }
        let link = connect(&a, &b, 8, None, (None, None));
        until("convergence", || a.ids().len() == 40 && b.ids().len() == 40).await;
        assert_eq!(a.ids(), b.ids());
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a load lever that makes a walk cost more, or that stops one: at
    /// a shed tier a session waits between its feed pages (counted), reads
    /// each page whole, and the walk still ends. Before, the lever made the
    /// page smaller, and a page has a fixed cost (a feed read, an audience
    /// context), so the same walk cost several times more exactly when the
    /// node was loaded.
    #[tokio::test]
    async fn a_shed_tier_waits_between_feed_pages_and_the_walk_still_ends() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        let page = fast().feed_page_limit;
        let rows = page * 3 + 1;
        for i in 0..rows {
            let i = u16::try_from(i).unwrap();
            a.put(&[b'a', (i >> 8) as u8, (i & 0xff) as u8]);
        }
        let (_kick, kick) = watch::channel(0u64);
        let wait_ms = 40u64;
        *a.pulse.lock().unwrap() = Some(DriverPulse {
            kick,
            page_pause_ms: Arc::new(std::sync::atomic::AtomicU64::new(wait_ms)),
            walk_gate: None,
        });
        let began = std::time::Instant::now();
        let link = connect(&a, &b, 8, None, (None, None));
        until("the walk ends", || b.ids().len() == rows).await;
        // Four pages: three waits at the least.
        assert!(
            began.elapsed() >= Duration::from_millis(wait_ms * 3),
            "{:?}",
            began.elapsed()
        );
        assert!(a.counters.get(TOKEN_PAGE_PAUSED) >= 3);
        // The lever lifts: the next rows cross with no wait counted.
        let paused = a.counters.get(TOKEN_PAGE_PAUSED);
        if let Some(p) = a.pulse.lock().unwrap().as_ref() {
            p.page_pause_ms.store(0, Ordering::Relaxed);
        }
        for i in 0..rows {
            let i = u16::try_from(i).unwrap();
            a.put(&[b'c', (i >> 8) as u8, (i & 0xff) as u8]);
        }
        until("the next rows cross", || b.ids().len() == rows * 2).await;
        assert_eq!(a.counters.get(TOKEN_PAGE_PAUSED), paused);
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// A device that takes 40 ms to say who may have a row has 300 to offer, one session at a
    /// time, when a call's Commit is written. Catches a Commit that waits for all of them:
    /// it was the last of a page that took seconds, with twice as long a pause after it. And
    /// a page so long that everything else of the session stands still behind it.
    #[tokio::test]
    async fn what_a_call_waits_for_goes_before_a_slow_devices_pages() {
        let (mut a, b) = (node("urn:a"), node("urn:b"));
        a.port = Arc::new(Flaky {
            judge_ms: Arc::new(40.into()),
            inner: Arc::clone(&a.mem),
            fail_first: 0,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on: None,
            always_unavailable: None,
            row_fault: None,
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
        let (_kick, kick) = watch::channel(0u64);
        *a.pulse.lock().unwrap() = Some(DriverPulse {
            kick,
            page_pause_ms: Arc::default(),
            walk_gate: Some(Arc::default()),
        });
        let first = tokio::sync::broadcast::channel(8).0;
        *a.first.lock().unwrap() = Some(first.clone());
        for i in 0..300u16 {
            a.put(&[b"message".as_slice(), &i.to_be_bytes()].concat());
        }
        let link = connect(&a, &b, 8, None, (None, None));
        until("some of them crossed", || b.ids().len() > 20).await;
        let before = b.ids().len();
        let (id, row) = a.put(b"the commit");
        let new = NewRow {
            id,
            row,
            family: Arc::from("mls:commit"),
            size: 10,
        };
        first.send(new).unwrap();
        until("the commit is there", || b.ids().contains(&id)).await;
        // A page is a dozen of them here: the one under way, and what crossed with it.
        let meanwhile = b.ids().len() - before;
        assert!(meanwhile <= 40, "{meanwhile} of 280 messages before it");
        assert_eq!(
            a.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_FIRST),
            1
        );
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// A slow device asks again about 150 rows it withholds from a peer when a call's Commit
    /// is written. Catches a Commit that waits for the whole pass: it took seconds, and
    /// nothing else of the session went on meanwhile. And a pass that does not go on after
    /// it: what the peer may have by then is never offered.
    #[tokio::test]
    async fn what_a_call_waits_for_goes_before_the_rest_of_a_pass_over_withheld_rows() {
        let (mut a, b) = (node("urn:a"), node("urn:b"));
        let judge_ms = Arc::<std::sync::atomic::AtomicU64>::default();
        a.port = Arc::new(Flaky {
            judge_ms: Arc::clone(&judge_ms),
            inner: Arc::clone(&a.mem),
            fail_first: 0,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on: None,
            always_unavailable: None,
            row_fault: None,
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
        let first = tokio::sync::broadcast::channel(8).0;
        *a.first.lock().unwrap() = Some(first.clone());
        let withheld: Vec<_> = (0..150u16)
            .map(|i| a.put(&[b"for others".as_slice(), &i.to_be_bytes()].concat()))
            .collect();
        for (_, row) in &withheld {
            a.mem.set_audience(*row, Audience::Keys(BTreeSet::new()));
        }
        let link = connect(&a, &b, 8, None, (None, None));
        let count = |t| a.counters.get(t);
        until("each was withheld", || {
            count(crate::mesh::replicate::TOKEN_ADVERTISE_WITHHELD) >= 150
        })
        .await;
        judge_ms.store(20, Ordering::Relaxed);
        let passes = count(crate::mesh::replicate::TOKEN_ADVERTISE_REASK_PASS);
        a.put(b"a change");
        until("a pass is under way", || {
            count(crate::mesh::replicate::TOKEN_ADVERTISE_REASK_PASS) > passes
        })
        .await;
        let before = a.mem.asks();
        let (id, row) = a.put(b"the commit");
        let new = NewRow {
            id,
            row,
            family: Arc::from("mls:commit"),
            size: 10,
        };
        first.send(new).unwrap();
        until("the commit is there", || b.ids().contains(&id)).await;
        // Half a second of them is 25, and the one under way was as many at most.
        let meanwhile = a.mem.asks() - before;
        assert!(meanwhile <= 60, "{meanwhile} of 150 questions before it");
        // Now the peer may have them all: this pass or the next offers them.
        for (_, row) in &withheld {
            a.mem
                .set_audience(*row, Audience::Keys(BTreeSet::from([b.peer.clone()])));
        }
        judge_ms.store(0, Ordering::Relaxed);
        a.wake.bump();
        until("the peer has what it may have", || b.ids().len() == 152).await;
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a serve path that reads the bare statement: every Want is
    /// answered through `get_for_peer` (the peer named), never plain `get`.
    #[tokio::test]
    async fn every_want_is_served_through_get_for_peer() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        for i in 0..5u8 {
            a.put(&[b'w', i, 1]);
        }
        let link = connect(&a, &b, 8, None, (None, None));
        until("B holds the rows", || b.ids().len() == 5).await;
        let c = a.mem.counters();
        assert_eq!(c.gets, 0, "a Want was served by a plain get");
        assert!(c.gets_for_peer >= 5, "{c:?}");
        assert_eq!(a.counters.get(TOKEN_GET_NOT_SERVED), 0);
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a second gate that disagrees with the presenter: a Want for a
    /// statement the store's `may_receive` cannot decide (a bundle voice or a
    /// key record has no row to be decided on) is still answered with the
    /// statement, because `get_for_peer` is the only gate on a Want.
    #[tokio::test]
    async fn a_want_for_a_statement_may_receive_cannot_decide_is_answered_with_it() {
        let a = node("urn:a");
        let (id, row) = a.put(b"a bundle voice");
        a.mem.wait_until(
            row,
            crate::store_port::WaitKind::Other(Arc::from("undecided")),
        );
        let (to_a, a_in) = mpsc::channel(8);
        let (a_out, mut from_a) = mpsc::channel(8);
        let (stop, stop_rx) = watch::channel(false);
        let cfg = DriverConfig {
            link_rate: None,
            counters: Arc::clone(&a.counters),
            ..dcfg()
        };
        let task = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: a_in,
                frames_out: a_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            cfg,
            None,
            stop_rx,
        ));
        to_a.send(Frame::Want {
            ids: vec![crate::mesh::frame::StatementId(id.0)],
        })
        .await
        .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(f) = from_a.recv().await {
                if let Frame::Row { statement_id, .. } = f {
                    if statement_id.0 == id.0 {
                        return true;
                    }
                }
            }
            false
        })
        .await;
        assert_eq!(got, Ok(true), "the voice was answered");
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A peer whose requests come faster than the store answers them, for as
    /// long as the test runs: 50 ms an answer, a request each 40 ms. What the
    /// session sends meanwhile goes to the returned receiver.
    async fn asked_faster_than_it_answers(
        a: &Node,
        id: StatementId,
    ) -> (mpsc::Receiver<Frame>, watch::Sender<bool>) {
        a.mem.set_get_delay_ms(50);
        let (to_a, a_in) = mpsc::channel(64);
        let (a_out, from_a) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        let cfg = DriverConfig {
            link_rate: None,
            counters: Arc::clone(&a.counters),
            ..dcfg()
        };
        tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: a_in,
                frames_out: a_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            cfg,
            None,
            stop_rx,
        ));
        tokio::spawn(async move {
            let want = Frame::Want {
                ids: vec![crate::mesh::frame::StatementId(id.0)],
            };
            while to_a.send(want.clone()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });
        (from_a, stop)
    }

    /// Whether a frame `is` looks for leaves within five seconds.
    async fn leaves(from_a: &mut mpsc::Receiver<Frame>, is: impl Fn(&Frame) -> bool) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(f) = from_a.recv().await {
                if is(&f) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    }

    /// Catches a session that answers and never sends: with the peer's next
    /// request always there when one is answered, a loop that takes the
    /// peer's frames first kept every answer. The peer asked again, and the
    /// row was served 82 times in a minute and never arrived.
    #[tokio::test]
    async fn an_answer_leaves_while_requests_keep_coming() {
        let a = node("urn:a");
        let (id, _) = a.put(b"asked for again and again");
        let (mut from_a, stop) = asked_faster_than_it_answers(&a, id).await;
        let row =
            |f: &Frame| matches!(f, Frame::Row { statement_id, .. } if statement_id.0 == id.0);
        assert!(
            leaves(&mut from_a, row).await,
            "served {} times, never sent",
            a.counters.get("mesh_row_served")
        );
        stop.send(true).unwrap();
    }

    /// Catches the same for what the session does by itself: its timers, the
    /// store's changes and its own walk had no turn while the peer's requests
    /// kept coming, so a row written meanwhile was not offered.
    #[tokio::test]
    async fn a_new_row_is_offered_while_requests_keep_coming() {
        let a = node("urn:a");
        let (id, _) = a.put(b"asked for again and again");
        let (mut from_a, stop) = asked_faster_than_it_answers(&a, id).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (new, _) = a.put(b"written meanwhile");
        let offered = |f: &Frame| matches!(f, Frame::Have { entries } if entries.iter().any(|e| e.id.0 == new.0));
        assert!(leaves(&mut from_a, offered).await, "never offered");
        stop.send(true).unwrap();
    }

    /// Catches a refusal that tells why: a `None` from the store (unknown id,
    /// peer outside the audience, row still waiting) is one token and a Miss,
    /// and nothing else is sent for the row.
    #[tokio::test]
    async fn a_want_the_store_does_not_serve_is_one_token_and_a_miss() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        a.mem.refuse_peer_gets(true);
        let (id, _) = a.put(b"not for you");
        let lg = log();
        let link = connect(&a, &b, 8, Some(&lg), (None, None));
        until("A counted the refusal", || {
            a.counters.get(TOKEN_GET_NOT_SERVED) >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!b.ids().contains(&id));
        assert_eq!(rows_in(&lg, id), 0);
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    fn misses_in(log: &Log, id: StatementId) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(
                |(_, f)| matches!(f, Frame::Miss { ids, .. } if ids.iter().any(|i| i.0 == id.0)),
            )
            .count()
    }

    /// Catches a serve read whose error for one row holds the peer's whole
    /// session: the engine's error for that row (a causal past over its
    /// limit) is answered as the same Miss a row not for the peer gets,
    /// counted by the adapter, never waited out, and rows go on moving both
    /// ways after it.
    #[tokio::test]
    async fn a_row_the_engine_cannot_serve_is_a_miss_and_the_session_goes_on() {
        let (mut a, b) = (node("urn:a"), node("urn:b"));
        let (bad, _) = a.put(b"a causal past over the limit");
        let store = flaky_row_fault(&mut a, bad);
        for i in 0..5u8 {
            a.put(&[b'a', i, 1]);
            b.put(&[b'b', i, 2]);
        }
        let lg = log();
        let link = connect(&a, &b, 8, Some(&lg), (None, None));
        until("B is told the row is not available", || {
            misses_in(&lg, bad) >= 1
        })
        .await;
        let (late_a, _) = a.put(b"from a after the miss");
        let (late_b, _) = b.put(b"from b after the miss");
        until("rows move both ways after the miss", || {
            b.ids().contains(&late_a) && a.ids().contains(&late_b) && b.ids().len() == 12
        })
        .await;
        assert!(!b.ids().contains(&bad));
        assert_eq!(rows_in(&lg, bad), 0);
        assert!(a.counters.get(TOKEN_GET_NOT_SERVED) >= 1);
        assert_eq!(a.counters.get(TOKEN_GET_UNAVAILABLE), 0, "never waited out");
        assert_eq!(a.counters.get(TOKEN_STORE_UNAVAILABLE), 0);
        assert!(store.unservable.load(Ordering::Relaxed) >= 1);
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a deletion duty that is asked for again: the store refuses a
    /// row as `purge_tombstoned`, the id is remembered across sessions, and a
    /// second peer that offers it is never asked for it, however many peers
    /// hold it.
    #[tokio::test]
    async fn a_tombstoned_row_is_not_wanted_again_from_any_peer() {
        let (a1, a2, mut b) = (node("urn:a1"), node("urn:a2"), node("urn:b"));
        let finals = FinalBook::new(16);
        b.finals = Some(Arc::clone(&finals));
        let (id, row) = a1.put(b"erased row");
        a2.put(b"erased row");
        b.mem
            .refuse_row(row, crate::store_port::PURGE_TOMBSTONED, false);
        let l1 = connect(&a1, &b, 8, None, (None, None));
        until("the refusal is final", || finals.contains(&id)).await;
        assert_eq!(b.counters.get("mesh_row_purge_tombstoned_final"), 1);
        let asked = a2.mem.counters().gets_for_peer;
        let l2 = connect(&a2, &b, 8, None, (None, None));
        until("the second peer's offer is skipped", || {
            b.counters.get("mesh_row_purge_tombstoned_skipped") >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(a2.mem.counters().gets_for_peer, asked, "never wanted again");
        assert!(!b.ids().contains(&id));
        for l in [l1, l2] {
            l.stop.send(true).unwrap();
            l.a.await.unwrap();
            l.b.await.unwrap();
        }
    }

    /// Catches a memory of final refusals with no bound: at most its size,
    /// the oldest forgotten first.
    #[test]
    fn the_final_book_is_bounded_oldest_out() {
        let book = FinalBook::new(3);
        for n in 1..=5u8 {
            book.note(StatementId([n; 32]));
        }
        book.note(StatementId([5; 32]));
        assert_eq!(book.len(), 3);
        assert!(!book.contains(&StatementId([1; 32])));
        assert!(book.contains(&StatementId([3; 32])) && book.contains(&StatementId([5; 32])));
    }

    /// Catches a node that cannot relay, and a row that reaches a node its
    /// audience excludes by way of a middle node.
    /// Spec: NoRowSentOutsideItsAudience (B never held it, so B cannot serve it).
    #[tokio::test]
    async fn three_nodes_in_a_line_relay_and_keep_a_narrow_row_from_the_far_end() {
        let (a, b, c) = (node("urn:a"), node("urn:b"), node("urn:c"));
        let lg = log();
        let (open, _) = a.put(b"open row");
        let (secret, secret_row) = a.put(b"row for c only");
        a.mem
            .set_audience(secret_row, Audience::Keys(BTreeSet::from([c.peer.clone()])));
        let l1 = connect(&a, &b, 4, Some(&lg), (None, None));
        let l2 = connect(&b, &c, 4, Some(&lg), (None, None));
        until("open row at C", || c.ids().contains(&open)).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(b.ids().contains(&open));
        assert!(!b.ids().contains(&secret));
        assert!(!c.ids().contains(&secret));
        let to_c = lg
            .lock()
            .unwrap()
            .iter()
            .filter(|(to, _)| *to == c.peer)
            .count();
        assert!(to_c > 0);
        let named = lg.lock().unwrap().iter().any(|(to, f)| {
            *to == c.peer
                && match f {
                    Frame::Have { entries } => entries.iter().any(|e| e.id.0 == secret.0),
                    Frame::Want { ids } | Frame::Miss { ids, .. } => {
                        ids.iter().any(|i| i.0 == secret.0)
                    }
                    Frame::Row { statement_id, .. } => statement_id.0 == secret.0,
                    _ => false,
                }
        });
        assert!(!named);
        for l in [l1, l2] {
            l.stop.send(true).unwrap();
            l.a.await.unwrap();
            l.b.await.unwrap();
        }
    }

    /// Run both ends joined directly, with `tick_ms` as the driver's tick and
    /// `replicate` as the session's limits.
    fn connect_tuned(a: &Node, b: &Node, tick_ms: u64, replicate: &ReplicateConfig) -> Link {
        let (a_tx, b_in) = mpsc::channel(8);
        let (b_tx, a_in) = mpsc::channel(8);
        let (stop, stop_rx) = watch::channel(false);
        let start = |me: &Node, other: &Node, frames_in, frames_out| {
            let cfg = DriverConfig {
                link_rate: None,
                counters: Arc::clone(&me.counters),
                tick_ms,
                replicate: replicate.clone(),
                ..dcfg()
            };
            tokio::spawn(run_peer(
                PeerChannels {
                    peer: other.peer.clone(),
                    frames_in,
                    frames_out,
                },
                Arc::clone(&me.port),
                me.wake.subscribe(),
                Arc::clone(&me.wake),
                Arc::new(SystemClock::new()),
                cfg,
                None,
                stop_rx.clone(),
            ))
        };
        Link {
            a: start(a, b, a_in, a_tx),
            b: start(b, a, b_in, b_tx),
            stop,
        }
    }

    /// Catches a session wake the driver never keeps: a change that arrives
    /// inside the re-ask interval owes a pass the session says is due at the
    /// end of the interval (`Action::WakeAt`), and a driver that ticks only
    /// every minute never runs it. Here the tick is a minute and the interval
    /// two seconds: the withheld rows must reach B once the interval has run,
    /// not at the next tick.
    #[tokio::test]
    async fn a_change_inside_the_reask_interval_is_asked_when_the_interval_ends() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        let (_, r1) = a.put(b"room-row-1");
        let (_, r2) = a.put(b"room-row-2");
        let only_a = BTreeSet::from([a.peer.clone()]);
        a.mem.set_audience(r1, Audience::Keys(only_a.clone()));
        a.mem.set_audience(r2, Audience::Keys(only_a));
        let slow = ReplicateConfig {
            readvertise_ms: 3_600_000,
            readvertise_max_ms: 3_600_000,
            reask_min_interval_ms: 2_000,
            ..fast()
        };
        let link = connect_tuned(&a, &b, 60_000, &slow);
        until("a withheld both rows", || {
            a.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_WITHHELD)
                >= 2
        })
        .await;
        // A first change starts a re-ask pass now; the rows are still refused.
        a.put(b"first change");
        until("a pass began", || {
            a.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_REASK_PASS)
                >= 1
        })
        .await;
        // B joins the room inside the interval: the audience widens and the
        // host's wake comes.
        let both = BTreeSet::from([a.peer.clone(), b.peer.clone()]);
        a.mem.set_audience(r1, Audience::Keys(both.clone()));
        a.mem.set_audience(r2, Audience::Keys(both));
        a.put(b"membership row");
        until("b holds both rows", || {
            let held = b.ids();
            held.len() >= 2
                && held.contains(&a.mem.ids_for(b"room-row-1").unwrap().0)
                && held.contains(&a.mem.ids_for(b"room-row-2").unwrap().0)
        })
        .await;
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// A store that fails its first `fail_first` calls of each kind, or
    /// reports corruption on one kind.
    struct Flaky {
        inner: Arc<MemStore>,
        /// How long one audience question takes.
        judge_ms: Arc<std::sync::atomic::AtomicU64>,
        fail_first: u32,
        seen: Mutex<BTreeMap<&'static str, u32>>,
        corrupt_on: Option<&'static str>,
        /// A call kind that answers `Unavailable` every time.
        always_unavailable: Option<&'static str>,
        /// A statement whose serve read the engine answers with an error for
        /// that one row (a causal past over its limit), mapped as the
        /// persist adapter maps it.
        row_fault: Option<StatementId>,
        /// The adapter's count of such answers.
        unservable: std::sync::atomic::AtomicU64,
        /// A statement whose audience read the store answers as corrupt (the
        /// persist adapter's reading of an engine audience error), until
        /// cleared.
        audience_fault: Mutex<Option<StatementId>>,
    }

    impl Flaky {
        fn gate(&self, kind: &'static str) -> Result<(), PortError> {
            if self.always_unavailable == Some(kind) {
                return Err(PortError::Unavailable("down".into()));
            }
            if self.corrupt_on == Some(kind) {
                return Err(PortError::Corrupt("test".into()));
            }
            let mut g = self.seen.lock().unwrap();
            let n = g.entry(kind).or_insert(0);
            if *n < self.fail_first {
                *n += 1;
                return Err(PortError::Unavailable("busy".into()));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl StorePort for Flaky {
        async fn put(
            &self,
            statement: Arc<[u8]>,
            offered_row_id: Option<RowId>,
        ) -> Result<crate::store_port::PutOutcome, PortError> {
            self.inner.put(statement, offered_row_id).await
        }
        async fn apply(
            &self,
            from: &PeerRef,
            statement: Arc<[u8]>,
            offered_row_id: RowId,
        ) -> Result<crate::store_port::PutOutcome, PortError> {
            self.gate("apply")?;
            self.inner.apply(from, statement, offered_row_id).await
        }
        async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
            self.gate("get")?;
            self.inner.get(id).await
        }
        async fn get_for_peer(
            &self,
            peer: &PeerRef,
            id: &StatementId,
        ) -> Result<Option<Statement>, PortError> {
            self.gate("get")?;
            if self.row_fault == Some(*id) {
                let got = Err(ciris_persist::ask::disclosures::DisclosureError::Rows(
                    ciris_persist::ask::rows::Error::PastLimit { limit: 1 },
                ));
                crate::store_port::persist::get_for_peer_answer(got, &self.unservable)?;
                return Ok(None);
            }
            self.inner.get_for_peer(peer, id).await
        }
        async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
            self.gate("has")?;
            self.inner.has(id).await
        }
        async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError> {
            self.inner.statements_of(row).await
        }
        async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError> {
            self.gate("since")?;
            self.inner.since(cursor, limit).await
        }
        async fn since_class(
            &self,
            class: u8,
            cursor: Option<Cursor>,
            limit: usize,
        ) -> Result<Page, PortError> {
            self.gate("since")?;
            self.inner.since_class(class, cursor, limit).await
        }
        async fn held_reason(
            &self,
            row: &RowId,
        ) -> Result<Option<crate::store_port::WaitKind>, PortError> {
            self.inner.held_reason(row).await
        }
        async fn may_receive(
            &self,
            peer: &PeerRef,
            id: &StatementId,
        ) -> Result<MayReceive, PortError> {
            self.gate("may_receive")?;
            let ms = self.judge_ms.load(Ordering::Relaxed);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            if *self.audience_fault.lock().unwrap() == Some(*id) {
                return Err(PortError::Corrupt("audience read: test".into()));
            }
            self.inner.may_receive(peer, id).await
        }
        async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError> {
            self.inner.audience(id).await
        }
        async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
            self.gate("id_of")?;
            self.inner.id_of(bytes).await
        }
        async fn statement_id_of(&self, bytes: &[u8]) -> Result<Option<StatementId>, PortError> {
            self.gate("statement_id_of")?;
            self.inner.statement_id_of(bytes).await
        }
        // The rule of what a device takes reads these three.
        async fn serve_seats(&self) -> Result<Vec<PeerRef>, PortError> {
            self.inner.serve_seats().await
        }
        async fn node_identities(
            &self,
            node: Option<&PeerRef>,
        ) -> Result<crate::store_port::NodeIdentities, PortError> {
            self.inner.node_identities(node).await
        }
        fn row_facts(&self, bytes: &[u8]) -> Option<RowFacts> {
            self.inner.row_facts(bytes)
        }
        async fn node_route(
            &self,
            node: &PeerRef,
            at_ms: i64,
        ) -> Result<crate::store_port::RouteAnswer, PortError> {
            self.inner.node_route(node, at_ms).await
        }
        async fn transit_key(
            &self,
            node: &PeerRef,
            route: &RowId,
        ) -> Result<crate::store_port::TransitKey, PortError> {
            self.inner.transit_key(node, route).await
        }
        async fn node_at(
            &self,
            destination: &[u8; 16],
            at_ms: i64,
        ) -> Result<crate::store_port::NodeAtAnswer, PortError> {
            self.inner.node_at(destination, at_ms).await
        }
        async fn blob_plan(&self, row: &RowId) -> Result<crate::store_port::PlanStep, PortError> {
            self.inner.blob_plan(row).await
        }
        async fn plan_chunks(
            &self,
            row: &RowId,
            from_seq: u32,
            limit: u32,
        ) -> Result<Vec<crate::store_port::ChunkEntry>, PortError> {
            self.inner.plan_chunks(row, from_seq, limit).await
        }
        async fn holders_of(&self, row: &RowId) -> Result<crate::store_port::Holders, PortError> {
            self.inner.holders_of(row).await
        }
        async fn has_blobs(
            &self,
            row: &RowId,
            ids: &[crate::store_port::BlobId],
        ) -> Result<Vec<bool>, PortError> {
            self.inner.has_blobs(row, ids).await
        }
        async fn may_serve_blob(
            &self,
            peer: &PeerRef,
            row: &RowId,
            id: &crate::store_port::BlobId,
        ) -> Result<crate::store_port::MayServe, PortError> {
            self.inner.may_serve_blob(peer, row, id).await
        }
        async fn get_blob(
            &self,
            id: &crate::store_port::BlobId,
        ) -> Result<Option<Arc<[u8]>>, PortError> {
            self.inner.get_blob(id).await
        }
        async fn adopt_blobs(
            &self,
            row: &RowId,
            items: &[crate::store_port::AdoptItem],
        ) -> Result<Vec<crate::store_port::AdoptOutcome>, PortError> {
            self.inner.adopt_blobs(row, items).await
        }
        async fn owed_blobs(
            &self,
            after: Option<RowId>,
            limit: usize,
            max_size: Option<u64>,
        ) -> Result<Vec<RowId>, PortError> {
            self.inner.owed_blobs(after, limit, max_size).await
        }
        async fn read_plain(
            &self,
            row: &RowId,
            viewer: &PeerRef,
            offset: u64,
            len: u32,
        ) -> Result<crate::store_port::ReadAnswer, PortError> {
            self.inner.read_plain(row, viewer, offset, len).await
        }
        async fn begin_blob(
            &self,
            ctx: &[u8],
            declared_len: u64,
        ) -> Result<Result<crate::store_port::BlobWriter, crate::store_port::RefusalName>, PortError>
        {
            self.inner.begin_blob(ctx, declared_len).await
        }
        async fn write_part(
            &self,
            w: crate::store_port::BlobWriter,
            seq: u32,
            plaintext: &[u8],
        ) -> Result<crate::store_port::WriteOutcome, PortError> {
            self.inner.write_part(w, seq, plaintext).await
        }
        async fn finish_blob(
            &self,
            w: crate::store_port::BlobWriter,
        ) -> Result<Result<crate::store_port::Published, crate::store_port::RefusalName>, PortError>
        {
            self.inner.finish_blob(w).await
        }
        async fn abort_blob(&self, w: crate::store_port::BlobWriter) -> Result<(), PortError> {
            self.inner.abort_blob(w).await
        }
        async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
            self.inner.received_by(row).await
        }
        async fn may_show_address(
            &self,
            peer: &PeerRef,
        ) -> Result<crate::store_port::MayShow, PortError> {
            self.inner.may_show_address(peer).await
        }
        async fn routes_changed_since(
            &self,
            cursor: Option<Cursor>,
            limit: usize,
        ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError> {
            self.inner.routes_changed_since(cursor, limit).await
        }
    }

    fn flaky(n: &mut Node, fail_first: u32, corrupt_on: Option<&'static str>) {
        n.port = Arc::new(Flaky {
            judge_ms: Arc::default(),
            inner: Arc::clone(&n.mem),
            fail_first,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on,
            always_unavailable: None,
            row_fault: None,
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
    }

    /// A store whose engine answers the serve read of `id` with an error for
    /// that one row. Returns the store, to read its count.
    fn flaky_row_fault(n: &mut Node, id: StatementId) -> Arc<Flaky> {
        let f = Arc::new(Flaky {
            judge_ms: Arc::default(),
            inner: Arc::clone(&n.mem),
            fail_first: 0,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on: None,
            always_unavailable: None,
            row_fault: Some(id),
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
        n.port = f.clone();
        f
    }

    /// A store on which one kind of call always answers `Unavailable`.
    fn flaky_always(n: &mut Node, kind: &'static str) {
        n.port = Arc::new(Flaky {
            judge_ms: Arc::default(),
            inner: Arc::clone(&n.mem),
            fail_first: 0,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on: None,
            always_unavailable: Some(kind),
            row_fault: None,
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
    }

    /// Catches a driver that feeds a store failure to the session as an
    /// answer (a No, a refusal, a miss) instead of waiting and repeating.
    /// Spec: NoRefusalBookedForAWait (a store that cannot answer is not a No).
    #[tokio::test]
    async fn a_store_that_is_unavailable_at_first_still_converges_and_books_no_refusal() {
        let (mut a, mut b) = (node("urn:a"), node("urn:b"));
        flaky(&mut a, 3, None);
        flaky(&mut b, 3, None);
        for i in 0..6u8 {
            a.put(&[b'a', i, 1]);
            b.put(&[b'b', i, 2]);
        }
        let link = connect(&a, &b, 8, None, (None, None));
        until("convergence", || a.ids().len() == 12 && b.ids().len() == 12).await;
        assert!(a.counters.get(TOKEN_STORE_UNAVAILABLE) >= 5 * 3 - 5);
        assert!(b.counters.get(TOKEN_STORE_UNAVAILABLE) >= 3);
        for n in [&a, &b] {
            assert_eq!(n.counters.get(TOKEN_ROW_REFUSED), 0);
            assert_eq!(n.mem.counters().refused, 0);
        }
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a session that ends on one row's audience fault while its link
    /// stays up: every later row in both directions then stalls, and the
    /// rows of that page never cross. Field: a code-linked pair whose chat
    /// stopped both ways after one `mesh_driver_store_corrupt` (h-share,
    /// 47.0.1). The faulting row waits; the others cross; it crosses once the
    /// store answers.
    #[tokio::test]
    async fn one_rows_audience_fault_waits_that_row_and_the_session_goes_on() {
        let (mut near, far) = (node("urn:a"), node("urn:b"));
        let flaky_store = Arc::new(Flaky {
            judge_ms: Arc::default(),
            inner: Arc::clone(&near.mem),
            fail_first: 0,
            seen: Mutex::new(BTreeMap::new()),
            corrupt_on: None,
            always_unavailable: None,
            row_fault: None,
            unservable: std::sync::atomic::AtomicU64::new(0),
            audience_fault: Mutex::new(None),
        });
        near.port = flaky_store.clone();
        let (faulting, _) = near.put(b"faulting row");
        *flaky_store.audience_fault.lock().unwrap() = Some(faulting);
        let (beside, _) = near.put(b"a row beside it");
        let link = connect(&near, &far, 8, None, (None, None));
        until("the row beside it crosses", || far.ids().contains(&beside)).await;
        assert!(!far.ids().contains(&faulting), "the faulting row waits");
        assert!(near.counters.get(TOKEN_AUDIENCE_FAULT) >= 1);
        assert_eq!(near.counters.get(TOKEN_STORE_CORRUPT), 0);
        // The session is still running: a later row crosses each way.
        let (later, _) = near.put(b"a later row");
        let (other_end, _) = far.put(b"a row from the other end");
        until("later rows cross both ways", || {
            far.ids().contains(&later) && near.ids().contains(&other_end)
        })
        .await;
        // The store answers again: the waiting row crosses.
        *flaky_store.audience_fault.lock().unwrap() = None;
        near.wake.bump();
        until("the waiting row crosses", || far.ids().contains(&faulting)).await;
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a driver that carries on past corruption, or loses the session.
    #[tokio::test]
    async fn a_corrupt_store_ends_the_task_and_returns_the_session() {
        let (mut a, b) = (node("urn:a"), node("urn:b"));
        flaky(&mut a, 0, Some("since"));
        a.put(b"x");
        let (_tx_in, rx_in) = mpsc::channel(1);
        let (tx_out, _rx_out) = mpsc::channel(1);
        let (_stop, stop_rx) = watch::channel(false);
        let cfg = DriverConfig {
            link_rate: None,
            counters: Arc::clone(&a.counters),
            ..dcfg()
        };
        let s = tokio::time::timeout(
            Duration::from_secs(5),
            run_peer(
                PeerChannels {
                    peer: b.peer.clone(),
                    frames_in: rx_in,
                    frames_out: tx_out,
                },
                Arc::clone(&a.port),
                a.wake.subscribe(),
                Arc::clone(&a.wake),
                Arc::new(SystemClock::new()),
                cfg,
                None,
                stop_rx,
            ),
        )
        .await
        .unwrap();
        assert_eq!(*s.peer(), b.peer);
        assert_eq!(a.counters.get(TOKEN_STORE_CORRUPT), 1);
    }

    /// Catches a driver that blocks on its own send while its peer blocks on
    /// the same, so neither reads. Capacity-1 channels, 200 rows each way.
    /// Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused (liveness under back-pressure).
    #[tokio::test]
    async fn two_peers_blocked_on_each_other_with_capacity_one_channels_do_not_deadlock() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        for i in 0..200u8 {
            a.put(&[b'a', i, 1, 1]);
            b.put(&[b'b', i, 2, 2]);
        }
        let link = connect(&a, &b, 1, None, (None, None));
        let done = tokio::time::timeout(Duration::from_secs(30), async {
            until("convergence", || {
                a.ids().len() == 400 && b.ids().len() == 400
            })
            .await;
        })
        .await;
        assert!(
            done.is_ok(),
            "deadlock: a has {}, b has {}",
            a.ids().len(),
            b.ids().len()
        );
        link.stop.send(true).unwrap();
        link.a.await.unwrap();
        link.b.await.unwrap();
    }

    /// Catches a shutdown that waits for a blocked send.
    #[tokio::test]
    async fn shutdown_returns_promptly_even_with_a_send_blocked() {
        let a = node("urn:a");
        for i in 0..200u8 {
            a.put(&[b'a', i, 1]);
        }
        let (_tx_in, rx_in) = mpsc::channel(1);
        // Nobody reads this: after one frame the channel is full.
        let (tx_out, rx_out) = mpsc::channel(1);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            dcfg(),
            None,
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(rx_out.len(), 1);
        stop.send(true).unwrap();
        let s = tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s.in_flight(), 0);
    }

    /// Catches a driver that returns a session that has forgotten its place,
    /// so a new link to the same peer re-sends rows the peer already holds.
    /// Model property: EveryAdvertisedRowEventuallyArrivesOrIsRefused across a link break; rows are sent once.
    #[tokio::test]
    async fn a_resumed_session_does_not_resend_rows_the_peer_already_holds() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        let lg = log();
        let mut ids = Vec::new();
        for i in 0..10u8 {
            ids.push(a.put(&[b'r', i, 3]).0);
        }
        let l1 = connect(&a, &b, 4, Some(&lg), (None, None));
        until("first link", || b.ids().len() == 10).await;
        l1.stop.send(true).unwrap();
        let sa = l1.a.await.unwrap();
        let sb = l1.b.await.unwrap();
        ids.push(a.put(b"after the break").0);
        let l2 = connect(&a, &b, 4, Some(&lg), (Some(sa), Some(sb)));
        until("second link", || b.ids().len() == 11).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        for id in ids {
            assert_eq!(rows_in(&lg, id), 1, "{id}");
        }
        l2.stop.send(true).unwrap();
        l2.a.await.unwrap();
        l2.b.await.unwrap();
    }

    /// Catches a task that outlives its link.
    #[tokio::test]
    async fn closing_the_inbound_channel_ends_the_task() {
        let a = node("urn:a");
        let (tx_in, rx_in) = mpsc::channel(1);
        let (tx_out, _rx_out) = mpsc::channel(8);
        let (_stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            dcfg(),
            None,
            stop_rx,
        ));
        drop(tx_in);
        tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .unwrap()
            .unwrap();
    }

    async fn want_for(rx: &mut mpsc::Receiver<Frame>, id: StatementId) {
        loop {
            let f = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            if matches!(&f, Frame::Want { ids } if ids.iter().any(|i| i.0 == id.0)) {
                return;
            }
        }
    }

    /// Catches a wake that fires for a row the store already held, or that
    /// misses an admission. A scripted peer plays the other end.
    #[tokio::test]
    async fn the_admitted_wake_fires_once_per_admitted_statement_and_not_for_already_held() {
        use crate::mesh::frame::{RowId as WRow, StatementId as WStmt};
        let a = node("urn:a");
        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, mut rx_out) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            dcfg(),
            None,
            stop_rx,
        ));
        let x: &[u8] = b"row x";
        let y: &[u8] = b"row y";
        let (xs, xr) = a.mem.ids_for(x).unwrap();
        let (ys, yr) = a.mem.ids_for(y).unwrap();
        // X: the peer offers it, then the host stores it before the row lands.
        tx_in
            .send(Frame::Have {
                entries: vec![crate::mesh::frame::HaveEntry {
                    id: WStmt(xs.0),
                    class: 2,
                }],
            })
            .await
            .unwrap();
        want_for(&mut rx_out, xs).await;
        futures::executor::block_on(a.mem.put(Arc::from(x), None)).unwrap();
        let base = a.wake.count();
        tx_in
            .send(Frame::Row {
                row_id: WRow(xr.0),
                statement_id: WStmt(xs.0),
                statement: Arc::from(x),
            })
            .await
            .unwrap();
        // Y: wanted and admitted.
        tx_in
            .send(Frame::Have {
                entries: vec![crate::mesh::frame::HaveEntry {
                    id: WStmt(ys.0),
                    class: 2,
                }],
            })
            .await
            .unwrap();
        want_for(&mut rx_out, ys).await;
        tx_in
            .send(Frame::Row {
                row_id: WRow(yr.0),
                statement_id: WStmt(ys.0),
                statement: Arc::from(y),
            })
            .await
            .unwrap();
        until("y admitted", || a.ids().contains(&ys)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(a.mem.counters().already_held, 1);
        assert_eq!(a.wake.count() - base, 1);
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    /// Catches a wake that fires for a statement the store did not keep.
    #[tokio::test]
    async fn the_admitted_wake_does_not_fire_for_a_waiting_outcome() {
        use crate::mesh::frame::{RowId as WRow, StatementId as WStmt};
        let a = node("urn:a");
        let x: &[u8] = b"row that waits";
        let (xs, xr) = a.mem.ids_for(x).unwrap();
        a.mem
            .wait_until(xr, crate::store_port::WaitKind::MissingRow(RowId([7; 32])));
        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, mut rx_out) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            dcfg(),
            None,
            stop_rx,
        ));
        tx_in
            .send(Frame::Have {
                entries: vec![crate::mesh::frame::HaveEntry {
                    id: WStmt(xs.0),
                    class: 2,
                }],
            })
            .await
            .unwrap();
        want_for(&mut rx_out, xs).await;
        tx_in
            .send(Frame::Row {
                row_id: WRow(xr.0),
                statement_id: WStmt(xs.0),
                statement: Arc::from(x),
            })
            .await
            .unwrap();
        until("waiting answered", || a.mem.counters().waiting >= 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(a.wake.count(), 0);
        assert!(a.ids().is_empty());
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    /// Catches an outbox that is first in, first out: with 200 class 2 rows
    /// queued behind a full channel and a class 0 row admitted after them, the
    /// class 0 row's `Row` frame is the next row sent.
    /// Property: RequiredBeforeAnyWalk (the model owes it).
    #[tokio::test]
    async fn a_class_0_row_is_the_next_row_sent_behind_200_queued_class_2_rows() {
        use crate::mesh::frame::StatementId as WStmt;
        let a = node("urn:a");
        let mut class2 = Vec::new();
        for i in 0..200u8 {
            class2.push(a.put(&[b'c', i, 2]).0);
        }
        let zero: &[u8] = b"accord row, admitted last";
        let (zs, zr) = a.mem.ids_for(zero).unwrap();
        a.mem.set_class_of_row(zr, 0);
        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, mut rx_out) = mpsc::channel(1);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new("urn:b"),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&a.port),
            a.wake.subscribe(),
            Arc::clone(&a.wake),
            Arc::new(SystemClock::new()),
            dcfg(),
            None,
            stop_rx,
        ));
        a.put(zero);
        // Read the Haves until every id has been advertised.
        let mut seen = std::collections::BTreeSet::new();
        while seen.len() < 201 {
            let f = tokio::time::timeout(Duration::from_secs(10), rx_out.recv())
                .await
                .unwrap()
                .unwrap();
            if let Frame::Have { entries } = f {
                for e in entries {
                    seen.insert((e.id.0, e.class));
                }
            }
        }
        assert!(seen.contains(&(zs.0, 0)));
        // Ask for every class 2 row; do not read, so rows pile up.
        tx_in
            .send(Frame::Want {
                ids: class2.iter().map(|i| WStmt(i.0)).collect(),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        tx_in
            .send(Frame::Want {
                ids: vec![WStmt(zs.0)],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut rows = Vec::new();
        while rows.len() < 3 {
            let f = tokio::time::timeout(Duration::from_secs(10), rx_out.recv())
                .await
                .unwrap()
                .unwrap();
            if let Frame::Row { statement_id, .. } = f {
                rows.push(statement_id.0);
            }
        }
        assert_eq!(
            rows[1], zs.0,
            "the class 0 row follows the one in the channel"
        );
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    /// Catches an accord path that does not reach the store: the sender's
    /// accord frames, sent first, are applied at the receiver's door, in the
    /// store's order (rank 0 first), counted, and a row the peer later sends
    /// unasked is not. Direction neutral: the same call on either side.
    #[tokio::test]
    async fn accord_frames_sent_first_are_applied_at_the_receiver_in_the_stores_order() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        a.mem.set_accord_items(&[
            (1, b"roster confirmation"),
            (0, b"halt order"),
            (0, b"bundle record"),
        ]);
        let sent = Counters::default();
        let frames = accord_frames_to_send_first(&*a.port, &sent).await;
        assert_eq!(frames.len(), 3);
        let order: Vec<&[u8]> = frames
            .iter()
            .map(|f| match f {
                Frame::Row { statement, .. } => &statement[..],
                _ => b"?",
            })
            .collect();
        assert_eq!(
            order,
            vec![&b"halt order"[..], b"bundle record", b"roster confirmation"]
        );
        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, _rx_out) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: a.peer.clone(),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&b.port),
            b.wake.subscribe(),
            Arc::clone(&b.wake),
            Arc::new(SystemClock::new()),
            DriverConfig {
                link_rate: None,
                counters: Arc::clone(&b.counters),
                ..dcfg()
            },
            None,
            stop_rx,
        ));
        for f in frames {
            tx_in.send(f).await.unwrap();
        }
        until("accord rows applied", || b.ids().len() == 3).await;
        assert_eq!(
            b.counters
                .get(crate::mesh::replicate::TOKEN_ACCORD_ROW_APPLIED),
            3
        );
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    /// Catches a successor bundle handed to a peer on a link's first frames:
    /// a node on persist 62.10 or older stores it beside its root and cannot
    /// start again. By default only the first bundle in the store's order (the
    /// root) goes, every row still goes, and the bundle left out is counted;
    /// `AccordBundles::All` sends both.
    #[tokio::test]
    async fn only_the_root_bundle_goes_in_the_accord_set_by_default() {
        use crate::mesh::accord::{AccordBundles, TOKEN_ACCORD_BUNDLE_WITHHELD};
        let a = node("urn:a");
        // `set_accord_items` replaces the set: rows first, then the bundles.
        a.mem.set_accord_items(&[(1, b"a cited record")]);
        a.mem.add_accord_object(0, &[b"bundle v1 voice"]);
        a.mem.add_accord_object(0, &[b"bundle v2 voice"]);
        let objects = |fs: &[Frame]| -> Vec<Vec<u8>> {
            fs.iter()
                .filter_map(|f| match f {
                    Frame::Object { statements, .. } => Some(statements[0].to_vec()),
                    _ => None,
                })
                .collect()
        };
        let rows = |fs: &[Frame]| fs.iter().filter(|f| matches!(f, Frame::Row { .. })).count();
        let c = Counters::default();
        let frames = accord_frames_to_send_first(&*a.port, &c).await;
        assert_eq!(objects(&frames), vec![b"bundle v1 voice".to_vec()]);
        assert_eq!(rows(&frames), 1, "rows still go");
        assert_eq!(c.get(TOKEN_ACCORD_BUNDLE_WITHHELD), 1);
        let c = Counters::default();
        let all = accord_frames_to_send_first_with(&*a.port, &c, AccordBundles::All).await;
        assert_eq!(objects(&all).len(), 2);
        assert_eq!(c.get(TOKEN_ACCORD_BUNDLE_WITHHELD), 0);
        let c = Counters::default();
        let none = accord_frames_to_send_first_with(&*a.port, &c, AccordBundles::None).await;
        assert!(objects(&none).is_empty());
        assert_eq!(rows(&none), 1);
        assert_eq!(c.get(TOKEN_ACCORD_BUNDLE_WITHHELD), 2);
    }

    /// Catches a store with no accord read breaking the link: nothing is sent
    /// and it is counted.
    #[tokio::test]
    async fn a_store_with_no_accord_read_sends_no_accord_frames_and_counts_it() {
        let a = node("urn:a");
        let c = Counters::default();
        // MemStore answers (empty): no frames, no fault.
        assert!(accord_frames_to_send_first(&*a.port, &c).await.is_empty());
        assert_eq!(c.get(crate::mesh::accord::TOKEN_ACCORD_UNAVAILABLE), 0);
    }

    /// Run B's side of a link, feed it the accord frames A sent first, and
    /// wait for them to settle. Returns B.
    async fn deliver_accord(a: &Node, b: &Node) {
        let sent = Counters::default();
        let frames = accord_frames_to_send_first(&*a.port, &sent).await;
        let (tx_in, rx_in) = mpsc::channel(32);
        let (tx_out, _rx_out) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        let h = tokio::spawn(run_peer(
            PeerChannels {
                peer: a.peer.clone(),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&b.port),
            b.wake.subscribe(),
            Arc::clone(&b.wake),
            Arc::new(SystemClock::new()),
            DriverConfig {
                link_rate: None,
                counters: Arc::clone(&b.counters),
                ..dcfg()
            },
            None,
            stop_rx,
        ));
        for f in frames {
            tx_in.send(f).await.unwrap();
        }
        // Give the window time to resolve, then close it as the peer's first
        // Have would.
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx_in.send(Frame::Have { entries: vec![] }).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    fn held(n: &Node, bytes: &[u8]) -> bool {
        let id = n.mem.ids_for(bytes).unwrap().0;
        futures::executor::block_on(n.mem.has(&id)).unwrap()
    }

    /// A bundle that comes first and cites rows that come after it: the store
    /// waits on the bundle until the cited row is held, so it is offered again
    /// after the row is admitted. Everything is held at the end.
    /// Property: AccordReachesAStranger.
    #[tokio::test]
    async fn a_bundle_first_with_its_cited_rows_after_it_is_held_whole_at_the_end() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        let bundle: [&[u8]; 3] = [b"bundle stmt 1", b"bundle stmt 2", b"bundle stmt 3"];
        let cited: &[u8] = b"cited key record";
        a.mem.set_accord_items(&[(1, cited), (1, b"seat binding")]);
        a.mem.add_accord_object(0, &bundle);
        let cited_row = b.mem.ids_for(cited).unwrap().1;
        b.mem.object_waits_for_row(Some(cited_row));
        deliver_accord(&a, &b).await;
        for st in bundle {
            assert!(held(&b, st), "{}", String::from_utf8_lossy(st));
        }
        assert!(held(&b, cited));
        assert!(held(&b, b"seat binding"));
        let g = |t| b.counters.get(t);
        assert_eq!(g(crate::mesh::replicate::TOKEN_ACCORD_OBJECT_APPLIED), 1);
        assert_eq!(g(crate::mesh::replicate::TOKEN_ACCORD_OBJECT_DROPPED), 0);
        // The bundle's statements are not rows: as Row frames the door says no.
        let st = b.mem.ids_for(bundle[0]).unwrap();
        let again = futures::executor::block_on(b.mem.put(Arc::from(bundle[0]), None)).unwrap();
        assert!(
            matches!(again, crate::store_port::PutOutcome::Refused { .. }) || held(&b, bundle[0]),
            "{st:?} {again:?}"
        );
    }

    /// The same set with the rows first and the bundle last: all held.
    /// Property: AccordReachesAStranger.
    #[tokio::test]
    async fn rows_first_and_the_bundle_last_are_all_held_at_the_end() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        let bundle: [&[u8]; 3] = [b"bundle stmt 1", b"bundle stmt 2", b"bundle stmt 3"];
        let cited: &[u8] = b"cited key record";
        a.mem.set_accord_items(&[(0, cited), (0, b"seat binding")]);
        a.mem.add_accord_object(1, &bundle);
        let cited_row = b.mem.ids_for(cited).unwrap().1;
        b.mem.object_waits_for_row(Some(cited_row));
        deliver_accord(&a, &b).await;
        for st in bundle {
            assert!(held(&b, st));
        }
        assert!(held(&b, cited));
        assert!(held(&b, b"seat binding"));
        assert_eq!(
            b.counters
                .get(crate::mesh::replicate::TOKEN_ACCORD_OBJECT_APPLIED),
            1
        );
    }

    /// Honest intake costs the door nothing: every node holds the accord set,
    /// so what the sender offers is already held and never reaches the door.
    /// Property: AccordIntakeBounded.
    #[tokio::test]
    async fn an_accord_set_the_receiver_already_holds_never_reaches_its_door() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        a.mem
            .set_accord_items(&[(0, b"halt order"), (1, b"roster confirmation")]);
        for st in [&b"halt order"[..], b"roster confirmation"] {
            futures::executor::block_on(b.mem.put(Arc::from(st), None)).unwrap();
        }
        let before = b.mem.counters().applies;
        deliver_accord(&a, &b).await;
        assert_eq!(b.mem.counters().applies, before, "the door was not called");
        assert_eq!(
            b.counters
                .get(crate::mesh::replicate::TOKEN_ACCORD_ALREADY_HELD),
            2
        );
    }

    /// A held check that fails never drops the frame: with `id_of` answering
    /// `Unavailable` every time, and then with `has` doing the same, the
    /// accord rows still reach the door, are counted received and applied, and
    /// the failed checks are counted. Property: AccordReachesAStranger.
    #[tokio::test]
    async fn an_accord_held_check_that_fails_falls_through_to_the_door_and_is_counted() {
        for kind in ["id_of", "has"] {
            let (a, mut b) = (node("urn:a"), node("urn:b"));
            a.mem
                .set_accord_items(&[(0, b"halt order"), (1, b"roster confirmation")]);
            flaky_always(&mut b, kind);
            deliver_accord(&a, &b).await;
            assert!(held(&b, b"halt order"), "{kind}");
            assert!(held(&b, b"roster confirmation"), "{kind}");
            let g = |t| b.counters.get(t);
            assert_eq!(
                g(crate::mesh::replicate::TOKEN_ACCORD_ROW_RECEIVED),
                2,
                "{kind}"
            );
            assert_eq!(
                g(crate::mesh::replicate::TOKEN_ACCORD_ROW_APPLIED),
                2,
                "{kind}"
            );
            assert!(g(TOKEN_ACCORD_CHECK_FAILED) >= 2, "{kind}");
            assert_eq!(
                g(crate::mesh::replicate::TOKEN_ACCORD_ALREADY_HELD),
                0,
                "{kind}"
            );
        }
    }

    /// Would catch ids offered to a session being ignored: A's session is
    /// offered an id B holds but never advertises (B's store was written
    /// without waking it). A wants it, B serves it and A holds it. An id
    /// offered before the session started (kept in the book) is wanted when
    /// it starts.
    #[tokio::test]
    async fn offered_ids_are_wanted_by_a_running_session_and_by_one_that_starts_later() {
        use crate::mesh::person_rows::OfferBook;
        let (a, b) = (node("urn:a"), node("urn:b"));
        let book = OfferBook::new();
        // Before the session starts.
        let early = {
            let ids = b.mem.ids_for(b"early row").unwrap();
            futures::executor::block_on(b.mem.put(Arc::from(&b"early row"[..]), None)).unwrap();
            ids
        };
        book.offer(&b.peer, &[(early.0, 2)], 0);
        let wake = book.session_up(&b.peer);
        *a.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let l = log();
        let link = connect(&a, &b, 64, Some(&l), (None, None));
        until("A holds the early offered row", || {
            a.ids().contains(&early.0)
        })
        .await;
        // While it runs: written to B's store without a wake, so B does not
        // advertise it.
        let late = {
            let ids = b.mem.ids_for(b"late row").unwrap();
            futures::executor::block_on(b.mem.put(Arc::from(&b"late row"[..]), None)).unwrap();
            ids
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!a.ids().contains(&late.0), "B did not advertise it");
        book.offer(&b.peer, &[(late.0, 2)], 0);
        until("A holds the later offered row", || {
            a.ids().contains(&late.0)
        })
        .await;
        assert_eq!(rows_in(&l, late.0), 1, "served once");
        let _ = link.stop.send(true);
    }

    // ------------------------------------------- the required set (#1131)

    fn facts(everyone: bool, signer: &str, names: &[&str], family: &str) -> RowFacts {
        RowFacts {
            everyone,
            revocation: false,
            signer: Arc::from(signer),
            family: Arc::from(family),
            names: names.iter().map(|n| Arc::from(*n)).collect(),
        }
    }

    /// Put a row with these facts at `n`'s store; its ids.
    fn put_row(n: &Node, f: &RowFacts, body: &str) -> (StatementId, RowId) {
        n.put(&crate::store_port::mem::facts_bytes(f, body.as_bytes()))
    }

    fn haves_naming(log: &Log, to: &PeerRef, id: StatementId) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(t, f)| {
                t == to && matches!(f, Frame::Have { entries } if entries.iter().any(|e| e.id.0 == id.0))
            })
            .count()
    }

    /// A seat `S` and a fresh device `D` (no contacts, no rooms) whose owner
    /// the seat can read. Both name the one seat.
    fn seat_and_device() -> (Node, Node) {
        let (s, d) = (node("urn:seat"), node("urn:device"));
        for n in [&s, &d] {
            n.mem.set_serve_seats(vec![s.peer.clone()]);
        }
        s.mem.set_own_node(s.peer.clone(), &[]);
        s.mem.set_node_identities(d.peer.clone(), &["urn:owner"]);
        d.mem.set_own_node(d.peer.clone(), &["urn:owner"]);
        (s, d)
    }

    /// CIRISEdge#1131, the field shape: a fresh device linked to a seat that
    /// holds 300 federation key records from 300 authors ends holding only
    /// its required set: its own record, its owner's, the seat's, a
    /// revocation and its signer's record, a row it may receive and the key
    /// record that proves that row's signer (so it holds no row whose signer
    /// it cannot prove). The seat sends no `Have` for any other of the 300,
    /// and none crosses the link.
    /// Would catch the whole-tier diff the 47 rebuild ran (17,757 statements
    /// on a phone in 44 minutes).
    #[tokio::test]
    async fn a_fresh_device_linked_to_a_seat_ends_holding_only_its_required_set() {
        let (s, d) = seat_and_device();
        let mut tier = Vec::new();
        for i in 0..300 {
            let a = format!("urn:author{i}");
            tier.push(put_row(&s, &facts(true, &a, &[&a], "key:record"), "rec").0);
        }
        let own = put_row(
            &s,
            &facts(true, "urn:device", &["urn:device"], "key:record"),
            "rec",
        )
        .0;
        let owner = put_row(
            &s,
            &facts(true, "urn:owner", &["urn:owner"], "key:record"),
            "rec",
        )
        .0;
        let seat = put_row(
            &s,
            &facts(true, "urn:seat", &["urn:seat"], "key:record"),
            "rec",
        )
        .0;
        let mut rev = facts(true, "urn:author7", &["urn:author7"], "key:revocation");
        rev.revocation = true;
        let rev = put_row(&s, &rev, "rev").0;
        // A row the device may receive (its audience decides), signed by a
        // key the device has no record of, and that key's record.
        let signer_rec = facts(true, "urn:writer", &["urn:writer"], "key:record");
        let (proof, proof_row) = put_row(&s, &signer_rec, "rec");
        s.mem.set_person_rows(
            "urn:writer",
            vec![crate::store_port::PersonRowOut {
                row: proof_row,
                family: Arc::from("key:record"),
                statements: vec![proof],
                class: 0,
            }],
        );
        let room = put_row(
            &s,
            &facts(false, "urn:writer", &["urn:writer"], "chat:message"),
            "hi",
        )
        .0;
        let l = log();
        let link = connect(&s, &d, 64, Some(&l), (None, None));
        // The revocation's signer is proven too: its key record is required.
        let want: BTreeSet<StatementId> = [own, owner, seat, rev, tier[7], proof, room].into();
        until("the device holds its required set", || d.ids() == want).await;
        // Several re-advertise passes (200 ms apart): still nothing more.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(d.ids(), want, "the device holds exactly its required set");
        for id in &tier {
            if *id == tier[7] {
                continue;
            }
            assert_eq!(haves_naming(&l, &d.peer, *id), 0, "a Have named a tier row");
            assert_eq!(rows_in(&l, *id), 0, "a tier row crossed");
        }
        assert!(
            s.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED)
                >= 300
        );
        assert!(
            s.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_PROOF_SIGNER)
                >= 1
        );
        // A proof that came before the row it proves was kept and applied
        // from memory: no row crossed twice.
        for id in &want {
            assert!(rows_in(&l, *id) <= 1, "a row crossed twice");
        }
        let _ = link.stop.send(true);
    }

    /// Seat to seat stays the whole diff: two seats converge on the full
    /// tier, both ways.
    #[tokio::test]
    async fn two_seats_converge_on_the_whole_tier() {
        let (s1, s2) = (node("urn:seat1"), node("urn:seat2"));
        for n in [&s1, &s2] {
            n.mem
                .set_serve_seats(vec![s1.peer.clone(), s2.peer.clone()]);
            n.mem.set_own_node(n.peer.clone(), &[]);
        }
        for i in 0..100 {
            let a = format!("urn:a{i}");
            put_row(&s1, &facts(true, &a, &[&a], "key:record"), "rec");
            let b = format!("urn:b{i}");
            put_row(&s2, &facts(true, &b, &[&b], "identity:occurrence"), "occ");
        }
        let link = connect(&s1, &s2, 64, None, (None, None));
        until("both seats hold all 200", || {
            s1.ids().len() == 200 && s2.ids().len() == 200
        })
        .await;
        assert_eq!(s1.ids(), s2.ids());
        assert_eq!(
            s1.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED),
            0
        );
        assert_eq!(s1.counters.get(required::TOKEN_REACH_SEAT_LINK), 1);
        let _ = link.stop.send(true);
    }

    /// A device with a contact still gets that contact's identity rows: the
    /// seat does not advertise them (the device's set does not name the
    /// contact), and PERSON_ROWS offers them, so the device asks and takes
    /// them.
    #[tokio::test]
    async fn a_contacts_rows_offered_by_person_rows_are_taken() {
        use crate::mesh::person_rows::OfferBook;
        let (s, d) = seat_and_device();
        let c = put_row(
            &s,
            &facts(true, "urn:contact", &["urn:contact"], "key:record"),
            "rec",
        )
        .0;
        let book = OfferBook::new();
        let wake = book.session_up(&s.peer);
        *d.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let l = log();
        let link = connect(&s, &d, 64, Some(&l), (None, None));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!d.ids().contains(&c), "not advertised: not required");
        assert_eq!(haves_naming(&l, &d.peer, c), 0);
        book.offer(&s.peer, &[(c, 0)], 0);
        until("the device holds the contact's record", || {
            d.ids().contains(&c)
        })
        .await;
        assert_eq!(
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED),
            0
        );
        let _ = link.stop.send(true);
    }

    /// A device fetching a stranger `K` by PERSON_ROWS (`fetch_person_from`)
    /// ends holding `K`'s key-plane rows, though none names an identity of
    /// the device: asked for is required. Unasked, they are not sent.
    #[tokio::test]
    async fn a_device_fetching_a_stranger_by_person_rows_holds_the_strangers_rows() {
        use crate::mesh::person_rows::OfferBook;
        let (s, d) = seat_and_device();
        let k: Vec<StatementId> = [
            "key:record",
            "identity:occurrence",
            "ownership:.relation:.target_kind:.version",
        ]
        .iter()
        .map(|fam| put_row(&s, &facts(true, "urn:k", &["urn:k"], fam), fam).0)
        .collect();
        let book = OfferBook::new();
        let wake = book.session_up(&s.peer);
        *d.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let link = connect(&s, &d, 64, None, (None, None));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            k.iter().all(|id| !d.ids().contains(id)),
            "not required unasked"
        );
        let offered: Vec<(StatementId, u8)> = k.iter().map(|id| (*id, 0)).collect();
        book.offer(&s.peer, &offered, 0);
        until("the device holds every row of the stranger", || {
            k.iter().all(|id| d.ids().contains(id))
        })
        .await;
        assert_eq!(
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED),
            0
        );
        let _ = link.stop.send(true);
    }

    /// Defence in depth, the receiving side: a seat that still diffs the
    /// whole tier (a store that cannot name its seats, as an older node
    /// does) floods a device; the device applies only its own rows, a
    /// revocation and the record of the revocation's signer; every other tier
    /// row crosses once and is not applied, and the repeated `Have`s for them
    /// are not wanted again.
    #[tokio::test]
    async fn a_device_does_not_apply_a_tier_flood_from_a_peer_that_diffs_everything() {
        let (old, d) = (node("urn:oldseat"), node("urn:device"));
        d.mem.set_serve_seats(vec![PeerRef::new("urn:someseat")]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let mut tier = Vec::new();
        for i in 0..50 {
            let a = format!("urn:author{i}");
            tier.push(put_row(&old, &facts(true, &a, &[&a], "key:record"), "rec").0);
        }
        let own = put_row(
            &old,
            &facts(true, "urn:device", &["urn:device"], "key:record"),
            "r",
        )
        .0;
        let mut rev = facts(true, "urn:author3", &["urn:author3"], "key:revocation");
        rev.revocation = true;
        let rev = put_row(&old, &rev, "rev").0;
        let l = log();
        let link = connect(&old, &d, 64, Some(&l), (None, None));
        // The revocation's signer's record is its proof, and is taken.
        let want: BTreeSet<StatementId> = [own, rev, tier[3]].into();
        until("the device holds its own record and the revocation", || {
            d.ids() == want
        })
        .await;
        until("every other tier row was judged", || {
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED)
                >= 49
        })
        .await;
        // Re-advertise passes (200 ms apart) repeat the Haves.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(d.ids(), want, "no other tier row was applied");
        for id in &tier {
            assert_eq!(rows_in(&l, *id), 1, "a tier row crossed more than once");
        }
        assert!(d.counters.get(required::TOKEN_HAVE_NOT_REQUIRED) > 0);
        let _ = link.stop.send(true);
    }

    /// Script `identity`'s key-plane rows as the seat's `person_rows` answers
    /// them.
    fn person_key_plane(n: &Node, identity: &str, rows: &[(StatementId, RowId, &str)]) {
        n.mem.set_person_rows(
            identity,
            rows.iter()
                .map(|(sid, rid, fam)| crate::store_port::PersonRowOut {
                    row: *rid,
                    family: Arc::from(*fam),
                    statements: vec![*sid],
                    class: 0,
                })
                .collect(),
        );
    }

    /// What a server needs a non-seat device to get without asking
    /// (CIRISEdge#1131 review), over a seat:
    /// - the accord: a halt invocation and a mesh config row, written at the
    ///   seat after the link is up, naming none of the device's identities;
    /// - the seat's own occurrence (its key plane), and a seat row of
    ///   another family (the rule narrows the key plane only);
    /// - the owner's key record and ownership row authored by ANOTHER of the
    ///   owner's nodes;
    /// - a consent row of the owner naming contact `C`, with `C`'s key record
    ///   and occurrence (the parties a row of the device's person names are
    ///   proven), and later the revocation of `C`'s key;
    /// - a contact request addressed to the owner from a stranger `K` never
    ///   seen, with `K`'s key record, so the request reads as proven;
    /// - a revocation of a key the device holds a record of.
    #[tokio::test]
    async fn a_device_gets_the_accord_its_owners_parties_and_their_revocations_unasked() {
        let (s, d) = seat_and_device();
        let other_node = "urn:owner-node2";
        let owner_rec = put_row(
            &s,
            &facts(true, other_node, &[other_node, "urn:owner"], "key:record"),
            "o",
        )
        .0;
        let ownership = put_row(
            &s,
            &facts(
                true,
                other_node,
                &[other_node, "urn:owner"],
                "ownership:.relation:.target_kind:.version",
            ),
            "own",
        )
        .0;
        let seat_occ = put_row(
            &s,
            &facts(true, "urn:seat", &["urn:seat"], "identity:occurrence"),
            "occ",
        )
        .0;
        let seat_other = put_row(
            &s,
            &facts(true, "urn:seat", &["urn:seat"], "receipt:.kind"),
            "rcpt",
        )
        .0;
        let consent = put_row(
            &s,
            &facts(true, "urn:owner", &["urn:owner", "urn:c"], "consent:.kind"),
            "c",
        )
        .0;
        let (c_rec, c_rec_row) =
            put_row(&s, &facts(true, "urn:c", &["urn:c"], "key:record"), "rec");
        let (c_occ, c_occ_row) = put_row(
            &s,
            &facts(true, "urn:c", &["urn:c"], "identity:occurrence"),
            "occ",
        );
        person_key_plane(
            &s,
            "urn:c",
            &[
                (c_rec, c_rec_row, "key:record"),
                (c_occ, c_occ_row, "identity:occurrence"),
            ],
        );
        let c_post = put_row(&s, &facts(true, "urn:c", &["urn:c"], "scores:test"), "post").0;
        // Addressed to the owner: not placed for everyone.
        let request = put_row(
            &s,
            &facts(false, "urn:k", &["urn:k", "urn:owner"], "consent:.kind"),
            "req",
        )
        .0;
        let (k_rec, k_rec_row) =
            put_row(&s, &facts(true, "urn:k", &["urn:k"], "key:record"), "rec");
        person_key_plane(&s, "urn:k", &[(k_rec, k_rec_row, "key:record")]);
        let link = connect(&s, &d, 64, None, (None, None));
        let mut want: BTreeSet<StatementId> = [
            owner_rec, ownership, seat_occ, consent, c_rec, c_occ, request, k_rec,
        ]
        .into();
        until(
            "the device holds its owner's rows, the parties and their proofs",
            || want.is_subset(&d.ids()),
        )
        .await;
        // Written at the seat while the link is up.
        let halt = put_row(
            &s,
            &facts(
                true,
                "urn:steward",
                &["urn:steward"],
                "accord:invoke:constitutional:.halt_id",
            ),
            "halt",
        )
        .0;
        let config = put_row(
            &s,
            &facts(true, "urn:steward", &["urn:steward"], "mesh_config:{key}"),
            "cfg",
        )
        .0;
        let mut revoked = facts(true, "urn:c", &["urn:c"], "key:revocation");
        revoked.revocation = true;
        let revocation = put_row(&s, &revoked, "rev").0;
        want.extend([halt, config, revocation]);
        until("the accord and the revocation reach the device", || {
            want.is_subset(&d.ids())
        })
        .await;
        // The rule narrows the key plane only: rows placed for everyone of
        // any other family move as their audience allows, as before, and
        // the ones naming none of the device's identities are counted.
        want.extend([seat_other, c_post]);
        until("rows off the key plane reach the device as before", || {
            want.is_subset(&d.ids())
        })
        .await;
        assert!(
            s.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_COMMONS_UNNAMED)
                >= 3,
            "the halt, the config row and the party's post are counted"
        );
        let _ = link.stop.send(true);
    }

    /// The receiving side never refuses a revocation, whoever sent it and
    /// whatever it names (a key whose revocation is missing reads as live:
    /// it fails open). A device with no reach to the key still takes it.
    #[tokio::test]
    async fn a_device_never_refuses_a_revocation_from_an_automatic_have() {
        let (old, d) = (node("urn:oldseat"), node("urn:device"));
        d.mem.set_serve_seats(vec![PeerRef::new("urn:someseat")]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let mut revs = Vec::new();
        for (i, fam) in [
            "key:revocation",
            "identity:occurrence_revocation",
            "key:revocation_snapshot",
        ]
        .iter()
        .enumerate()
        {
            let who = format!("urn:stranger{i}");
            let mut f = facts(true, &who, &[&who], fam);
            f.revocation = crate::store_port::is_revocation_family(fam);
            assert!(f.revocation);
            revs.push(put_row(&old, &f, "rev").0);
        }
        let link = connect(&old, &d, 64, None, (None, None));
        until("every revocation is held", || {
            revs.iter().all(|r| d.ids().contains(r))
        })
        .await;
        assert_eq!(
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED),
            0
        );
        let _ = link.stop.send(true);
    }

    /// The rule holds between two nodes neither of which is a listed seat (a
    /// harness canonical): each offers the other only what it requires.
    #[tokio::test]
    async fn two_non_seats_offer_each_other_only_what_each_requires() {
        let (a, b) = (node("urn:a"), node("urn:b"));
        for n in [&a, &b] {
            n.mem.set_serve_seats(vec![PeerRef::new("urn:listedseat")]);
            n.mem.set_own_node(n.peer.clone(), &[]);
        }
        let mut tier = Vec::new();
        for i in 0..40 {
            let x = format!("urn:x{i}");
            tier.push(put_row(&a, &facts(true, &x, &[&x], "key:record"), "rec").0);
        }
        let a_own = put_row(&a, &facts(true, "urn:a", &["urn:a"], "key:record"), "rec").0;
        let b_own = put_row(&a, &facts(true, "urn:b", &["urn:b"], "key:record"), "rec").0;
        let l = log();
        let link = connect(&a, &b, 64, Some(&l), (None, None));
        until("b holds its own record and a's", || {
            b.ids().contains(&a_own) && b.ids().contains(&b_own)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        for id in &tier {
            assert!(!b.ids().contains(id));
            assert_eq!(haves_naming(&l, &b.peer, *id), 0);
        }
        let _ = link.stop.send(true);
    }

    /// Any node offers a seat everything it holds that the seat may receive:
    /// the rule narrows what a node that is not a seat is sent, never what a
    /// seat is. A device holding key records the seat lacks (learned from a
    /// contact that never linked to a seat) carries them to the seat.
    /// Would catch a rule that narrowed the way to a seat and left rows only
    /// devices hold out of the federation.
    #[tokio::test]
    async fn a_device_offers_a_seat_everything_it_holds() {
        let (s, d) = seat_and_device();
        let mut held = Vec::new();
        for i in 0..20 {
            let x = format!("urn:met{i}");
            held.push(put_row(&d, &facts(true, &x, &[&x], "key:record"), "rec").0);
        }
        let link = connect(&s, &d, 64, None, (None, None));
        until("the seat holds every record the device held", || {
            held.iter().all(|id| s.ids().contains(id))
        })
        .await;
        assert_eq!(
            d.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED),
            0
        );
        assert_eq!(d.counters.get(required::TOKEN_REACH_SEAT_LINK), 1);
        let _ = link.stop.send(true);
    }

    /// What this node asked for is requested whichever session the row
    /// arrives on: an id one of its fetches offered (here queued for another
    /// peer, as after a link that dropped between the offer and the row), and
    /// any key-plane row naming an identity it fetched (a voice admitted at
    /// the peer after the fetch passed its place comes by ordinary
    /// replication). Everything else of the flood is still not applied.
    /// Would catch a contact add lost to a link flap: the session that took
    /// the offer is gone, and the next one judged the row not required.
    #[tokio::test]
    async fn a_row_this_node_asked_for_is_taken_whichever_session_it_arrives_on() {
        use crate::mesh::person_rows::OfferBook;
        let (old, d) = (node("urn:oldseat"), node("urn:device"));
        d.mem.set_serve_seats(vec![PeerRef::new("urn:someseat")]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let mut tier = Vec::new();
        for i in 0..10 {
            let a = format!("urn:author{i}");
            tier.push(put_row(&old, &facts(true, &a, &[&a], "key:record"), "rec").0);
        }
        let book = OfferBook::new();
        let wake = book.session_up(&old.peer);
        book.ask_about("urn:author2");
        book.offer(&PeerRef::new("urn:elsewhere"), &[(tier[4], 0)], 0);
        *d.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let link = connect(&old, &d, 64, None, (None, None));
        let want: BTreeSet<StatementId> = [tier[2], tier[4]].into();
        until("the device holds the two rows it asked for", || {
            d.ids() == want
        })
        .await;
        until("every other row was judged", || {
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED)
                >= 8
        })
        .await;
        assert_eq!(d.ids(), want, "nothing it did not ask for was applied");
        let _ = link.stop.send(true);
    }

    /// A scripted peer `name` at `d`: what it sends, what `d` answers, and the
    /// stop of the session.
    fn scripted(
        d: &Node,
        name: &str,
    ) -> (
        mpsc::Sender<Frame>,
        mpsc::Receiver<Frame>,
        watch::Sender<bool>,
    ) {
        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, rx_out) = mpsc::channel(64);
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(run_peer(
            PeerChannels {
                peer: PeerRef::new(name),
                frames_in: rx_in,
                frames_out: tx_out,
            },
            Arc::clone(&d.port),
            d.wake.subscribe(),
            Arc::clone(&d.wake),
            Arc::new(SystemClock::new()),
            DriverConfig {
                counters: Arc::clone(&d.counters),
                offers: d.offers.lock().unwrap().clone(),
                ..dcfg()
            },
            None,
            stop_rx,
        ));
        (tx_in, rx_out, stop)
    }

    fn have(id: StatementId) -> Frame {
        Frame::Have {
            entries: vec![crate::mesh::frame::HaveEntry {
                id: crate::mesh::frame::StatementId(id.0),
                class: 0,
            }],
        }
    }

    fn row_named(named: StatementId, row: RowId, bytes: &[u8]) -> Frame {
        Frame::Row {
            row_id: crate::mesh::frame::RowId(row.0),
            statement_id: crate::mesh::frame::StatementId(named.0),
            statement: Arc::from(bytes),
        }
    }

    /// The sender writes the statement id beside the bytes. A peer that
    /// answers the want for X with the bytes of Y, under Y's own row id, has
    /// the row refused before the door: Y is not kept and X is not booked as
    /// arrived. Y sent as itself is kept as before.
    /// Would catch a row kept for what it is while this node books, and
    /// judges, the statement its frame names.
    #[tokio::test]
    async fn a_row_that_is_not_the_statement_its_frame_names_is_refused() {
        let a = node("urn:a");
        let (tx, mut rx, stop) = scripted(&a, "urn:b");
        let (x, y): (&[u8], &[u8]) = (b"row x", b"row y");
        let (xs, _) = a.mem.ids_for(x).unwrap();
        let (ys, yr) = a.mem.ids_for(y).unwrap();
        tx.send(have(xs)).await.unwrap();
        want_for(&mut rx, xs).await;
        tx.send(row_named(xs, yr, y)).await.unwrap();
        until("the row is dealt with", || {
            a.counters.get(TOKEN_ROW_NOT_THE_STATEMENT) == 1 || !a.ids().is_empty()
        })
        .await;
        assert!(a.ids().is_empty(), "y was kept under x's name");
        until("the want ends as a refusal", || {
            a.counters.get(crate::mesh::replicate::TOKEN_ROW_REFUSED) == 1
        })
        .await;
        assert_eq!(a.counters.get(TOKEN_ROW_NAME_UNCHECKED), 0);
        // The same bytes under their own name.
        tx.send(have(ys)).await.unwrap();
        want_for(&mut rx, ys).await;
        tx.send(row_named(ys, yr, y)).await.unwrap();
        until("y is kept as itself", || a.ids() == [ys].into()).await;
        assert_eq!(a.counters.get(TOKEN_ROW_NOT_THE_STATEMENT), 1);
        let _ = stop.send(true);
    }

    /// The name is the statement id alone. A store that gives no row id for
    /// a statement (as for a genesis bundle voice, which belongs to no row)
    /// still names it: a mis-named row is refused, and none goes on unchecked.
    /// Would catch the check going by the pair of ids, which lets every
    /// statement without a row pass unnamed.
    #[tokio::test]
    async fn a_statement_without_a_row_id_is_named_all_the_same() {
        let mut a = node("urn:a");
        flaky_always(&mut a, "id_of");
        let (tx, mut rx, stop) = scripted(&a, "urn:b");
        let (x, y): (&[u8], &[u8]) = (b"row x", b"row y");
        let (xs, _) = a.mem.ids_for(x).unwrap();
        let (ys, yr) = a.mem.ids_for(y).unwrap();
        tx.send(have(xs)).await.unwrap();
        want_for(&mut rx, xs).await;
        tx.send(row_named(xs, yr, y)).await.unwrap();
        until("the row is dealt with", || {
            a.counters.get(TOKEN_ROW_NOT_THE_STATEMENT) == 1 || !a.ids().is_empty()
        })
        .await;
        assert!(a.ids().is_empty(), "y was kept under x's name");
        tx.send(have(ys)).await.unwrap();
        want_for(&mut rx, ys).await;
        tx.send(row_named(ys, yr, y)).await.unwrap();
        until("y is kept as itself", || a.ids() == [ys].into()).await;
        assert_eq!(a.counters.get(TOKEN_ROW_NAME_UNCHECKED), 0);
        let _ = stop.send(true);
    }

    /// Where the store cannot name the bytes at all, the id in the frame is
    /// only what a peer wrote: the row goes to the rule and the door as one
    /// nobody asked for, counted. Here it is the very row the device asked
    /// for, and it is still not taken on the strength of that id.
    /// Would catch the asked-for mark given to an id nothing checked.
    #[tokio::test]
    async fn an_id_the_store_cannot_check_asks_for_nothing() {
        use crate::mesh::person_rows::OfferBook;
        let mut d = node("urn:device");
        d.mem.set_serve_seats(vec![PeerRef::new("urn:someseat")]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let x = crate::store_port::mem::facts_bytes(
            &facts(true, "urn:author4", &["urn:author4"], "key:record"),
            b"rec",
        );
        let (xs, xr) = d.mem.ids_for(&x).unwrap();
        flaky_always(&mut d, "statement_id_of");
        let book = OfferBook::new();
        let wake = book.session_up(&PeerRef::new("urn:old"));
        book.offer(&PeerRef::new("urn:elsewhere"), &[(xs, 0)], 0);
        *d.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let (tx, mut rx, stop) = scripted(&d, "urn:old");
        tx.send(have(xs)).await.unwrap();
        want_for(&mut rx, xs).await;
        tx.send(row_named(xs, xr, &x)).await.unwrap();
        until("the row is judged as one nobody asked for", || {
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED)
                == 1
                || !d.ids().is_empty()
        })
        .await;
        assert!(d.ids().is_empty(), "taken on an id nothing checked");
        assert_eq!(d.counters.get(TOKEN_ROW_NAME_UNCHECKED), 1);
        assert_eq!(d.counters.get(TOKEN_ROW_NOT_THE_STATEMENT), 0);
        let _ = stop.send(true);
    }

    /// An id one of this node's fetches was offered is requested whichever
    /// session its row arrives on, and a requested row passes the rule of
    /// what a device takes. That holds for the row with that id, not for
    /// another row a peer sends under it: the device keeps neither, and
    /// takes the row it asked for when that comes.
    /// Would catch any key-plane row carried past the rule (and, on the
    /// same mark, past the limit on strangers' rows) by naming an asked id.
    #[tokio::test]
    async fn an_asked_for_id_carries_no_other_row_past_the_rule() {
        use crate::mesh::person_rows::OfferBook;
        let d = node("urn:device");
        d.mem.set_serve_seats(vec![PeerRef::new("urn:someseat")]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let key = |who: &str| {
            crate::store_port::mem::facts_bytes(&facts(true, who, &[who], "key:record"), b"rec")
        };
        let (x, y) = (key("urn:author4"), key("urn:author7"));
        let (xs, xr) = d.mem.ids_for(&x).unwrap();
        let (ys, yr) = d.mem.ids_for(&y).unwrap();
        let book = OfferBook::new();
        let wake = book.session_up(&PeerRef::new("urn:old"));
        book.offer(&PeerRef::new("urn:elsewhere"), &[(xs, 0)], 0);
        *d.offers.lock().unwrap() = Some(OfferFeed {
            book: Arc::clone(&book),
            wake,
        });
        let (tx, mut rx, stop) = scripted(&d, "urn:old");
        tx.send(have(xs)).await.unwrap();
        want_for(&mut rx, xs).await;
        tx.send(row_named(xs, yr, &y)).await.unwrap();
        until("the row is dealt with", || {
            d.counters.get(TOKEN_ROW_NOT_THE_STATEMENT) == 1 || !d.ids().is_empty()
        })
        .await;
        assert!(
            d.ids().is_empty(),
            "the device kept a row it neither requires nor asked for"
        );
        // The row it did not ask for, under its own name: judged, not taken.
        tx.send(have(ys)).await.unwrap();
        want_for(&mut rx, ys).await;
        tx.send(row_named(ys, yr, &y)).await.unwrap();
        until("y is judged not required", || {
            d.counters
                .get(crate::mesh::replicate::TOKEN_ROW_NOT_REQUIRED)
                == 1
        })
        .await;
        assert!(d.ids().is_empty(), "the device kept {:?}", d.ids());
        // The row it asked for is still taken when it comes.
        d.wake.bump();
        tx.send(have(xs)).await.unwrap();
        want_for(&mut rx, xs).await;
        tx.send(row_named(xs, xr, &x)).await.unwrap();
        until("the asked row is kept", || d.ids() == [xs].into()).await;
        assert_eq!(d.counters.get(TOKEN_ROW_NOT_THE_STATEMENT), 1);
        let _ = stop.send(true);
    }

    /// A reading of the rule that the store could not answer leaves the whole
    /// diff, is counted, and is tried again: once the store names its seats
    /// the link is narrowed for as long as it lives.
    /// Would catch a transient read failure at link-up that left a link
    /// diffing the whole key directory until it dropped.
    #[tokio::test]
    async fn a_reading_the_store_could_not_answer_is_tried_again() {
        let (s, d) = (node("urn:seat"), node("urn:device"));
        d.mem.set_serve_seats(vec![s.peer.clone()]);
        d.mem.set_own_node(d.peer.clone(), &[]);
        let clock = Arc::new(ManualClock::new(1_000));
        let on: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let l = log();
        let link = connect_on(&s, &d, 64, Some(&l), (None, None), Some(&on));
        let early = put_row(&s, &facts(true, "urn:x1", &["urn:x1"], "key:record"), "rec").0;
        until("the unread link still offers the whole plane", || {
            haves_naming(&l, &d.peer, early) >= 1
        })
        .await;
        assert_eq!(s.counters.get(required::TOKEN_REACH_UNAVAILABLE), 1);
        assert_eq!(
            s.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED),
            0
        );
        // The store can name its seats now; the wait passes.
        s.mem.set_serve_seats(vec![s.peer.clone()]);
        s.mem.set_own_node(s.peer.clone(), &[]);
        clock.advance(required::REACH_REFRESH_MS * 2 + 1);
        let late = put_row(&s, &facts(true, "urn:x2", &["urn:x2"], "key:record"), "rec").0;
        until("the link is narrowed", || {
            s.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED)
                >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(haves_naming(&l, &d.peer, late), 0, "a Have named the row");
        assert!(!d.ids().contains(&late));
        let _ = link.stop.send(true);
    }

    /// The production path, CIRISEdge#1131: two nodes on the REAL persist
    /// adapter, neither a seat of the genesis in force, linked by the driver.
    /// The serving node holds federation key records of five other nodes;
    /// the device ends holding the serving node's own record (its peer's) and
    /// none of the five: not advertised, not sent, each skip counted.
    #[tokio::test]
    async fn live_a_non_seat_device_on_the_persist_adapter_receives_only_its_required_set() {
        use crate::store_port::persist::live_tests::real_node;
        let (s, d) = (real_node(0xe0).await, real_node(0xe1).await);
        let mut tier = Vec::new();
        for seed in 0xe2..0xe7u8 {
            let x = real_node(seed).await;
            crate::store_port::persist::live_tests::keep_statement(&s.store, &x.record).await;
            tier.push(StatementId(
                ciris_persist::federation::edition2::receipts::statement_id_of(&x.record).unwrap(),
            ));
        }
        let seats = s.store.serve_seats().await.expect("the seats read");
        assert!(!seats.contains(&PeerRef::new(&s.key)) && !seats.contains(&PeerRef::new(&d.key)));
        let as_node = |n: &crate::store_port::persist::live_tests::RealNode| {
            let mut x = node(&n.key);
            x.port = n.store.clone();
            x
        };
        let (sn, dn) = (as_node(&s), as_node(&d));
        let s_rec = StatementId(
            ciris_persist::federation::edition2::receipts::statement_id_of(&s.record).unwrap(),
        );
        let held = |id: StatementId| {
            let st = d.store.clone();
            async move { st.get(&id).await.unwrap().is_some() }
        };
        assert!(!held(s_rec).await);
        let l = log();
        let link = connect(&sn, &dn, 64, Some(&l), (None, None));
        for _ in 0..2_000 {
            if held(s_rec).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(held(s_rec).await, "the device holds its peer's key record");
        tokio::time::sleep(Duration::from_millis(600)).await;
        for id in &tier {
            assert!(!held(*id).await, "a stranger's record is not required");
            assert_eq!(haves_naming(&l, &dn.peer, *id), 0, "nor advertised");
            assert_eq!(rows_in(&l, *id), 0, "nor sent");
        }
        assert!(
            sn.counters
                .get(crate::mesh::replicate::TOKEN_ADVERTISE_NOT_REQUIRED)
                >= 5
        );
        let _ = link.stop.send(true);
    }
}
