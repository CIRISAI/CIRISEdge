//! Typed telemetry: counters keyed by `(token, scope)`, and a stream of
//! refusals.
//!
//! The host runs a probe detector over this telemetry; the library holds no
//! detection logic. Every count carries the scope the runtime knew when it
//! happened: the peer on an attributed link, the link handle on a link that
//! is not attributed, the node otherwise.
//!
//! # Rules
//!
//! 1. **Bounded.** The table holds at most [`TABLE_CAP`] entries. New link and
//!    peer scopes stop being admitted a little below the cap and fold into
//!    [`Scope::Node`] instead (`mesh_telemetry_scope_folded`); node-scope
//!    entries use the reserve. Past the cap a count is lost and added to
//!    `mesh_telemetry_table_lost` in the snapshot. Nothing grows without
//!    bound.
//! 2. **Closed links fold.** [`Recorder::link_closed`] starts a timer of
//!    [`FOLD_AFTER_MS`]; then every entry of that link folds into the node
//!    scope.
//! 3. **Refusals stream, and the stream never waits.** A count whose token is
//!    a refusal ([`is_refusal`]) is also sent as a [`TelemetryEvent`] with
//!    `try_send` into a queue of [`EVENT_QUEUE`]. A full queue drops the
//!    event and counts `mesh_telemetry_events_dropped`.
//! 4. **Nothing sensitive.** A key is a static token and a scope. A scope
//!    names a node, an opaque link handle or a peer identity reference. No
//!    address, frame, row or key material enters a key or an event.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::mpsc;

use super::driver::Clock;
use super::link::LinkHandle;
use crate::store_port::PeerRef;

/// Most `(token, scope)` entries the table holds.
pub const TABLE_CAP: usize = 4_096;
/// Entries kept free for node-scope tokens when link and peer scopes fold.
pub const NODE_RESERVE: usize = 256;
/// Events the refusal stream queues before it drops.
pub const EVENT_QUEUE: usize = 1_024;
/// How long a closed link's entries stay before they fold into the node.
pub const FOLD_AFTER_MS: u64 = 60_000;

/// Count: a new link or peer scope was folded into the node because the
/// table is nearly full.
pub const TOKEN_SCOPE_FOLDED: &str = "mesh_telemetry_scope_folded";
/// Count: a refusal event was dropped because the queue was full.
pub const TOKEN_EVENTS_DROPPED: &str = "mesh_telemetry_events_dropped";
/// Count: a count was lost because the table was full.
pub const TOKEN_TABLE_LOST: &str = "mesh_telemetry_table_lost";

/// Where a count happened.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// No link or peer is known.
    Node,
    /// A link that is not attributed.
    Link(LinkHandle),
    /// An attributed link, by its peer.
    Peer(PeerRef),
}

impl Scope {
    /// The scope of a link: its peer when attributed, else the link.
    #[must_use]
    pub fn of(link: LinkHandle, peer: Option<&PeerRef>) -> Self {
        peer.map_or(Self::Link(link), |p| Self::Peer(p.clone()))
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Node => 0,
            Self::Link(_) => 1,
            Self::Peer(_) => 2,
        }
    }
}

impl PartialOrd for Scope {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Scope {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Link(a), Self::Link(b)) => a.0.cmp(&b.0),
            (Self::Peer(a), Self::Peer(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

/// One refusal, as the host's detector sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEvent {
    /// The stable token.
    pub token: &'static str,
    /// Where it happened.
    pub scope: Scope,
    /// The clock reading, in milliseconds.
    pub at_ms: u64,
}

/// Substrings that make a token a refusal. Every closed link is also one;
/// the runtime records those through [`Recorder::count`] as well.
const REFUSAL_MARKERS: &[&str] = &[
    "refus",
    "mismatch",
    "bad_proof",
    "rate_",
    "unexpected",
    "unattributed_frame",
    "malformed",
    "timeout",
    "plain_after_keyed",
    "second_hello",
    "replayed",
    "open_failed",
    "no_route",
    "backlog",
    "not_a_request",
    "duplicate_id",
    "pending_full",
    "link_hs_",
    "link_seal_",
    "not_yet_attributed",
    "hello_at_dialled_end",
    "stale",
];

/// Whether a token names a refusal, and so is streamed as an event.
#[must_use]
pub fn is_refusal(token: &str) -> bool {
    REFUSAL_MARKERS.iter().any(|m| token.contains(m))
}

struct Table {
    map: HashMap<(&'static str, Scope), u64>,
    closed: VecDeque<(LinkHandle, u64)>,
    lost: u64,
}

/// The counter table and the refusal stream.
pub struct Recorder {
    table: Mutex<Table>,
    tx: mpsc::Sender<TelemetryEvent>,
    rx: Mutex<Option<mpsc::Receiver<TelemetryEvent>>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").finish_non_exhaustive()
    }
}

impl Recorder {
    /// An empty recorder reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        Self {
            table: Mutex::new(Table {
                map: HashMap::new(),
                closed: VecDeque::new(),
                lost: 0,
            }),
            tx,
            rx: Mutex::new(Some(rx)),
            clock,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count `token` in `scope`, and stream it when it is a refusal.
    pub fn count(&self, token: &'static str, scope: Scope) {
        let now = self.clock.now_ms();
        let mut folded = false;
        {
            let mut t = self.lock();
            Self::sweep_locked(&mut t, now);
            let mut key = (token, scope.clone());
            if !t.map.contains_key(&key) {
                let node = matches!(scope, Scope::Node);
                let room = if node {
                    t.map.len() < TABLE_CAP
                } else {
                    t.map.len() < TABLE_CAP - NODE_RESERVE
                };
                if !room && !node {
                    folded = true;
                    key = (token, Scope::Node);
                }
            }
            Self::bump(&mut t, key);
            if folded {
                Self::bump(&mut t, (TOKEN_SCOPE_FOLDED, Scope::Node));
            }
        }
        if is_refusal(token) {
            let ev = TelemetryEvent {
                token,
                scope,
                at_ms: now,
            };
            if self.tx.try_send(ev).is_err() {
                let mut t = self.lock();
                Self::bump(&mut t, (TOKEN_EVENTS_DROPPED, Scope::Node));
            }
        }
    }

    fn bump(t: &mut Table, key: (&'static str, Scope)) {
        if let Some(n) = t.map.get_mut(&key) {
            *n = n.saturating_add(1);
        } else if t.map.len() < TABLE_CAP {
            t.map.insert(key, 1);
        } else {
            t.lost = t.lost.saturating_add(1);
        }
    }

    /// A link closed: its entries fold into the node after [`FOLD_AFTER_MS`].
    pub fn link_closed(&self, link: LinkHandle) {
        let now = self.clock.now_ms();
        let mut t = self.lock();
        t.closed.push_back((link, now));
        Self::sweep_locked(&mut t, now);
    }

    /// Fold the entries of links that closed long enough ago.
    pub fn sweep(&self) {
        let now = self.clock.now_ms();
        Self::sweep_locked(&mut self.lock(), now);
    }

    fn sweep_locked(t: &mut Table, now: u64) {
        let mut due: Vec<LinkHandle> = Vec::new();
        while let Some((link, at)) = t.closed.front().copied() {
            if now.saturating_sub(at) < FOLD_AFTER_MS {
                break;
            }
            t.closed.pop_front();
            due.push(link);
        }
        if due.is_empty() {
            return;
        }
        let moved: Vec<(&'static str, u64)> = t
            .map
            .iter()
            .filter(|((_, s), _)| matches!(s, Scope::Link(l) if due.contains(l)))
            .map(|((tok, _), n)| (*tok, *n))
            .collect();
        t.map
            .retain(|(_, s), _| !matches!(s, Scope::Link(l) if due.contains(l)));
        for (tok, n) in moved {
            let e = t.map.entry((tok, Scope::Node)).or_insert(0);
            *e = e.saturating_add(n);
        }
    }

    /// Every counter, by token and scope.
    #[must_use]
    pub fn snapshot(&self) -> BTreeMap<(&'static str, Scope), u64> {
        self.sweep();
        let t = self.lock();
        let mut m: BTreeMap<(&'static str, Scope), u64> =
            t.map.iter().map(|(k, v)| (k.clone(), *v)).collect();
        if t.lost > 0 {
            m.insert((TOKEN_TABLE_LOST, Scope::Node), t.lost);
        }
        m
    }

    /// Every counter summed over its scopes.
    #[must_use]
    pub fn totals(&self) -> BTreeMap<&'static str, u64> {
        let mut m: BTreeMap<&'static str, u64> = BTreeMap::new();
        for ((tok, _), n) in self.snapshot() {
            let e = m.entry(tok).or_insert(0);
            *e = e.saturating_add(n);
        }
        m
    }

    /// How many entries the table holds.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.lock().map.len()
    }

    /// The refusal stream. It can be taken once.
    #[must_use]
    pub fn take_events(&self) -> Option<mpsc::Receiver<TelemetryEvent>> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}
