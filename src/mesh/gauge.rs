//! Typed telemetry for the host's detector, and the gate the host pushes back.
//!
//! Edge holds no detection logic. It exposes what a detector needs and takes
//! the detector's verdicts:
//!
//! - [`Counters`]: every refusal counted by its registered token, by
//!   [`Scope`] (the node, one link, one attributed peer).
//! - [`RefusalFeed`]: a bounded feed of refusal events that never blocks the
//!   transport.
//! - [`GateTable`]: the host's PUSHED verdicts ([`GateVerdict`]) with expiries,
//!   read by the doors with no await and no allocation.
//!
//! Nothing here holds an address, a row's contents or key material: a scope is
//! a link handle (opaque, local) or a peer's identity reference.
//!
//! These are pure cores: time comes in as `now_ms`, nothing is wired to the
//! runtime here.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Mutex;

use tokio::sync::mpsc;

use super::link::LinkHandle;
use crate::store_port::PeerRef;

/// Most link and peer rows [`Counters`] keeps. Past it a new link or peer
/// scope is counted under the node.
pub const MAX_COUNTERS: usize = 4_096;
/// Most node rows [`Counters`] keeps, beside the link and peer rows. A node
/// row is one per token and tokens are a closed set, so this is never
/// reached; it is the bound that makes the table's size provable.
pub const MAX_NODE_COUNTERS: usize = 4_096;
/// Most entries [`GateTable`] keeps, across every scope.
pub const MAX_GATES: usize = 4_096;
/// Depth of the [`RefusalFeed`].
pub const FEED_DEPTH: usize = 1_024;
/// How long a closed link's counts stay under the link before they fold
/// into the node (ms).
pub const CLOSED_LINK_GRACE_MS: u64 = 60_000;

/// Counted, once per count, when a new link or peer scope did not fit and
/// the count was recorded under the node instead. The node's total is still
/// right; only which peer it was for is not kept.
pub const TOKEN_SCOPE_FOLDED: &str = "mesh_telemetry_scope_folded";
/// Counted, once per count, when even the node's row for a token did not fit
/// ([`MAX_NODE_COUNTERS`]): the count is gone.
pub const TOKEN_COUNTS_LOST: &str = "mesh_telemetry_counts_lost";
/// Counted when the feed was full and an event was dropped.
pub const TOKEN_EVENTS_DROPPED: &str = "mesh_telemetry_events_dropped";

/// What the host's gate says about a request, asked after the link-rate,
/// ceiling and repeated-id checks and before the signature (#1059).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// Carry on.
    Allow,
    /// Divide this link's per-window allowance by the multiplier (at least
    /// one request still fits).
    Slow(u8),
    /// Refuse with this token. Silence to a stranger.
    Refuse(&'static str),
}

/// Where a count or a verdict applies.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The whole node.
    Node,
    /// One link, by its local handle. Never an address.
    Link(LinkHandle),
    /// One attributed peer, by identity reference.
    Peer(PeerRef),
    /// Links the node has not seen before: keyed, unattributed, with no
    /// verdict of their own. Valid only for gate verdicts; counts given this
    /// scope are recorded under the node.
    UnknownLink,
}

impl Scope {
    const fn rank(&self) -> u8 {
        match self {
            Self::Node => 0,
            Self::Link(_) => 1,
            Self::Peer(_) => 2,
            Self::UnknownLink => 3,
        }
    }
}

impl Ord for Scope {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank()
            .cmp(&other.rank())
            .then_with(|| match (self, other) {
                (Self::Link(a), Self::Link(b)) => a.0.cmp(&b.0),
                (Self::Peer(a), Self::Peer(b)) => a.cmp(b),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for Scope {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// ----------------------------------------------------------------- counters

/// A bounded table of `(token, scope) -> count`.
#[derive(Debug, Default)]
pub struct Counters {
    map: HashMap<(&'static str, Scope), u64>,
    /// How many of `map`'s rows are the node's. A node row is never removed.
    node_rows: usize,
    /// Closed links and when they closed, for the fold into the node.
    closed: HashMap<LinkHandle, u64>,
    folded: u64,
    lost: u64,
}

impl Counters {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one `token` under `scope`. A new link or peer scope that does
    /// not fit is recorded under the node instead and counts
    /// [`TOKEN_SCOPE_FOLDED`]; [`Scope::UnknownLink`] is recorded under the
    /// node.
    pub fn add(&mut self, token: &'static str, scope: Scope) {
        self.bump(token, scope, 1);
    }

    /// Count `n` of `token` under `scope`, in one step (a count that carries an
    /// amount, such as bytes). Folding and loss are as for [`Self::add`], and
    /// are counted once per call whatever the amount.
    pub fn add_by(&mut self, token: &'static str, scope: Scope, n: u64) {
        self.bump(token, scope, n);
    }

    fn bump(&mut self, token: &'static str, scope: Scope, n: u64) {
        let scope = if scope == Scope::UnknownLink {
            Scope::Node
        } else {
            scope
        };
        let mut key = (token, scope);
        if !self.map.contains_key(&key) {
            // The bound is on link and peer rows. The node's row for a token
            // has its own room, so a full table folds a new peer's counts
            // into the node's total and loses none of them: a token only
            // ever counted under a peer still gets its node row.
            let scoped = self.map.len().saturating_sub(self.node_rows);
            if key.1 != Scope::Node && scoped >= MAX_COUNTERS {
                self.folded = self.folded.saturating_add(1);
                key.1 = Scope::Node;
            }
            if key.1 == Scope::Node && !self.map.contains_key(&key) {
                if self.node_rows >= MAX_NODE_COUNTERS {
                    self.lost = self.lost.saturating_add(1);
                    return;
                }
                self.node_rows += 1;
            }
        }
        let c = self.map.entry(key).or_insert(0);
        *c = c.saturating_add(n);
    }

    /// Every count, sorted by token then scope, with the table's own
    /// counters ([`TOKEN_SCOPE_FOLDED`], [`TOKEN_COUNTS_LOST`]) when nonzero.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(&'static str, Scope, u64)> {
        let mut out: Vec<_> = self
            .map
            .iter()
            .map(|((t, s), c)| (*t, s.clone(), *c))
            .collect();
        if self.folded > 0 {
            out.push((TOKEN_SCOPE_FOLDED, Scope::Node, self.folded));
        }
        if self.lost > 0 {
            out.push((TOKEN_COUNTS_LOST, Scope::Node, self.lost));
        }
        out.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
        out
    }

    /// The count of `token` under exactly `scope`.
    #[must_use]
    pub fn get(&self, token: &'static str, scope: &Scope) -> u64 {
        self.map.get(&(token, scope.clone())).copied().unwrap_or(0)
    }

    /// A link became attributed to `into`: its counts move under that peer
    /// (under the node when `into` is `None`).
    pub fn fold_link(&mut self, link: LinkHandle, into: Option<PeerRef>) {
        let moved: Vec<_> = self
            .map
            .keys()
            .filter(|(_, s)| *s == Scope::Link(link))
            .cloned()
            .collect();
        let to = into.map_or(Scope::Node, Scope::Peer);
        for key in moved {
            if let Some(n) = self.map.remove(&key) {
                self.bump(key.0, to.clone(), n);
            }
        }
        self.closed.remove(&link);
    }

    /// A link closed at `now_ms`: its counts stay under it for
    /// [`CLOSED_LINK_GRACE_MS`], then [`Self::tick`] folds them into the node.
    pub fn link_closed(&mut self, link: LinkHandle, now_ms: u64) {
        if self.map.keys().any(|(_, s)| *s == Scope::Link(link)) {
            self.closed.entry(link).or_insert(now_ms);
        }
    }

    /// Fold the counts of links closed [`CLOSED_LINK_GRACE_MS`] ago or more
    /// into the node. Returns how many links were folded.
    pub fn tick(&mut self, now_ms: u64) -> usize {
        let due: Vec<LinkHandle> = self
            .closed
            .iter()
            .filter(|(_, at)| now_ms.saturating_sub(**at) >= CLOSED_LINK_GRACE_MS)
            .map(|(l, _)| *l)
            .collect();
        for l in &due {
            self.fold_link(*l, None);
        }
        due.len()
    }

    /// How many entries the table holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when the table holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// --------------------------------------------------------------------- feed

/// One refusal, for the host's detector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEvent {
    /// The registered refusal name.
    pub token: &'static str,
    /// Where it happened: an attributed peer by reference, an unattributed
    /// link by its handle only.
    pub scope: Scope,
    /// When (ms, the node's clock).
    pub at_ms: u64,
}

/// A bounded feed of refusal events. [`Self::push`] never blocks and never
/// waits on the reader: a full feed drops the new event and counts it.
#[derive(Debug)]
pub struct RefusalFeed {
    tx: mpsc::Sender<TelemetryEvent>,
    rx: Mutex<Option<mpsc::Receiver<TelemetryEvent>>>,
    dropped: AtomicU64,
}

impl Default for RefusalFeed {
    fn default() -> Self {
        Self::new()
    }
}

impl RefusalFeed {
    /// A feed of [`FEED_DEPTH`] events.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(FEED_DEPTH);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            dropped: AtomicU64::new(0),
        }
    }

    /// Offer an event. Returns false when it was dropped (feed full, or the
    /// reader gone); the drop is counted ([`TOKEN_EVENTS_DROPPED`]).
    pub fn push(&self, event: TelemetryEvent) -> bool {
        if self.tx.try_send(event).is_ok() {
            true
        } else {
            self.dropped.fetch_add(1, AtomicOrdering::Relaxed);
            false
        }
    }

    /// Events dropped so far.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(AtomicOrdering::Relaxed)
    }

    /// The reading end, once. `None` after that.
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<TelemetryEvent>> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// Count a refusal and offer it to the feed: the one call a door's caller
/// makes. Returns whether the feed took the event.
pub fn record_refusal(
    counters: &mut Counters,
    feed: &RefusalFeed,
    token: &'static str,
    scope: Scope,
    at_ms: u64,
) -> bool {
    counters.add(token, scope.clone());
    feed.push(TelemetryEvent {
        token,
        scope,
        at_ms,
    })
}

// --------------------------------------------------------------------- gate

/// A [`GateTable::set`] that could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    /// The table holds [`MAX_GATES`] verdicts and this scope is not one.
    #[error("mesh_gate_table_full")]
    Full,
}

#[derive(Debug, Clone, Copy)]
struct Gate {
    verdict: GateVerdict,
    expires_at_ms: u64,
}

impl Gate {
    const fn live(&self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }
}

/// The host's pushed verdicts. The host is the only writer; the doors only
/// read, through [`Self::verdict_for`].
#[derive(Debug, Default)]
pub struct GateTable {
    links: HashMap<LinkHandle, Gate>,
    peers: HashMap<PeerRef, Gate>,
    unknown: Option<Gate>,
    node: Option<Gate>,
}

impl GateTable {
    /// An empty table: every verdict is `Allow`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Verdicts held now (live or not yet swept).
    #[must_use]
    pub fn len(&self) -> usize {
        self.links.len()
            + self.peers.len()
            + usize::from(self.unknown.is_some())
            + usize::from(self.node.is_some())
    }

    /// True when no verdict is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Set the verdict for `scope` until `expires_at_ms`, replacing any
    /// earlier one for that scope.
    ///
    /// # Errors
    /// [`GateError::Full`] when the table is at [`MAX_GATES`] and `scope` is
    /// not already in it.
    pub fn set(
        &mut self,
        scope: Scope,
        verdict: GateVerdict,
        expires_at_ms: u64,
    ) -> Result<(), GateError> {
        let gate = Gate {
            verdict,
            expires_at_ms,
        };
        let present = match &scope {
            Scope::Node => self.node.is_some(),
            Scope::UnknownLink => self.unknown.is_some(),
            Scope::Link(l) => self.links.contains_key(l),
            Scope::Peer(p) => self.peers.contains_key(p),
        };
        if !present && self.len() >= MAX_GATES {
            return Err(GateError::Full);
        }
        match scope {
            Scope::Node => self.node = Some(gate),
            Scope::UnknownLink => self.unknown = Some(gate),
            Scope::Link(l) => {
                self.links.insert(l, gate);
            }
            Scope::Peer(p) => {
                self.peers.insert(p, gate);
            }
        }
        Ok(())
    }

    /// Remove the verdict for `scope`, if any.
    pub fn clear(&mut self, scope: &Scope) {
        match scope {
            Scope::Node => self.node = None,
            Scope::UnknownLink => self.unknown = None,
            Scope::Link(l) => {
                self.links.remove(l);
            }
            Scope::Peer(p) => {
                self.peers.remove(p);
            }
        }
    }

    /// The verdict for a request on `link`, from `peer` (the verified peer, if
    /// the link is attributed). Most specific first: the link, the peer,
    /// [`Scope::UnknownLink`] (only when the link is NOT attributed), the
    /// node, else [`GateVerdict::Allow`]. An expired verdict is ignored and
    /// removed. Never awaits and never allocates.
    pub fn verdict_for(
        &mut self,
        link: LinkHandle,
        peer: Option<&PeerRef>,
        attributed: bool,
        now_ms: u64,
    ) -> GateVerdict {
        if let Some(g) = self.links.get(&link).copied() {
            if g.live(now_ms) {
                return g.verdict;
            }
            self.links.remove(&link);
        }
        if let Some(p) = peer {
            if let Some(g) = self.peers.get(p).copied() {
                if g.live(now_ms) {
                    return g.verdict;
                }
                self.peers.remove(p);
            }
        }
        if !attributed {
            if let Some(g) = self.unknown {
                if g.live(now_ms) {
                    return g.verdict;
                }
                self.unknown = None;
            }
        }
        if let Some(g) = self.node {
            if g.live(now_ms) {
                return g.verdict;
            }
            self.node = None;
        }
        GateVerdict::Allow
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const L1: LinkHandle = LinkHandle(1);
    const L2: LinkHandle = LinkHandle(2);

    fn peer(n: &str) -> PeerRef {
        PeerRef::new(n)
    }

    fn event(token: &'static str, scope: Scope, at_ms: u64) -> TelemetryEvent {
        TelemetryEvent {
            token,
            scope,
            at_ms,
        }
    }

    /// Catches a refusal on an attributed link that is counted under the
    /// link instead of its peer, or that makes no event, or two.
    #[test]
    fn a_refusal_on_an_attributed_link_is_counted_under_its_peer_and_is_one_event() {
        let mut c = Counters::new();
        let feed = RefusalFeed::new();
        let mut rx = feed.take_receiver().unwrap();
        let p = peer("urn:peer:a");
        assert!(record_refusal(
            &mut c,
            &feed,
            "mesh_request_rate_key",
            Scope::Peer(p.clone()),
            10
        ));
        assert_eq!(c.get("mesh_request_rate_key", &Scope::Peer(p.clone())), 1);
        assert_eq!(c.get("mesh_request_rate_key", &Scope::Link(L1)), 0);
        assert_eq!(
            rx.try_recv().unwrap(),
            event("mesh_request_rate_key", Scope::Peer(p), 10)
        );
        assert!(rx.try_recv().is_err(), "exactly one event");
    }

    /// Catches an unattributed refusal that names a peer, or loses its link.
    #[test]
    fn a_refusal_on_an_unattributed_link_carries_the_link_handle_and_no_peer() {
        let mut c = Counters::new();
        let feed = RefusalFeed::new();
        let mut rx = feed.take_receiver().unwrap();
        record_refusal(&mut c, &feed, "mesh_request_bad_proof", Scope::Link(L2), 5);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.scope, Scope::Link(L2));
        assert!(c
            .snapshot()
            .iter()
            .all(|(_, s, _)| !matches!(s, Scope::Peer(_))));
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Link(L2)), 1);
    }

    /// Catches a feed that waits for its reader: 10,000 pushes with nobody
    /// reading return at once (a sync call cannot wait), the first
    /// `FEED_DEPTH` are kept, and the drop counter holds the rest.
    #[test]
    fn a_slow_reader_loses_events_and_the_pusher_never_waits() {
        let feed = RefusalFeed::new();
        let mut kept = 0u64;
        for i in 0..10_000u64 {
            if feed.push(event("mesh_request_rate_link", Scope::Node, i)) {
                kept += 1;
            }
        }
        assert_eq!(kept, FEED_DEPTH as u64);
        assert_eq!(feed.dropped(), 10_000 - FEED_DEPTH as u64);
        let mut rx = feed.take_receiver().unwrap();
        let mut got = 0;
        while rx.try_recv().is_ok() {
            got += 1;
        }
        assert_eq!(got, FEED_DEPTH);
        assert!(feed.take_receiver().is_none(), "the reader is taken once");
        // Room again: the feed takes events once drained.
        assert!(feed.push(event("mesh_request_rate_link", Scope::Node, 0)));
    }

    /// Catches a counter table that grows past its bound, and a full table
    /// that loses a new link's count instead of folding it into the node.
    #[test]
    fn the_counter_table_is_bounded_and_folds_new_scopes_into_the_node() {
        let mut c = Counters::new();
        for i in 0..MAX_COUNTERS as u64 {
            c.add("mesh_request_rate_link", Scope::Link(LinkHandle(i)));
        }
        assert_eq!(c.len(), MAX_COUNTERS);
        // A new link while full: recorded under the node, and counted.
        c.add("mesh_request_rate_link", Scope::Link(LinkHandle(99_999)));
        c.add("mesh_request_rate_link", Scope::Peer(peer("urn:peer:x")));
        assert_eq!(
            c.get("mesh_request_rate_link", &Scope::Link(LinkHandle(99_999))),
            0
        );
        // The link and peer rows are full; the node's row for the token is
        // made beside them, so both counts are kept under the node and
        // neither is lost.
        assert_eq!(c.len(), MAX_COUNTERS + 1);
        assert_eq!(c.get("mesh_request_rate_link", &Scope::Node), 2);
        let snap = c.snapshot();
        let folded = snap
            .iter()
            .find(|(t, _, _)| *t == TOKEN_SCOPE_FOLDED)
            .map(|(_, _, n)| *n);
        assert_eq!(folded, Some(2));
        assert!(
            snap.iter().all(|(t, _, _)| *t != TOKEN_COUNTS_LOST),
            "a full table folds into the node and loses nothing"
        );
        // A token only ever counted under a peer, first seen after the table
        // filled (a session's start, on a seat that has met many peers): it
        // gets its node row, and an amount is folded as ONE count.
        c.add_by(
            "mesh_request_bad_proof",
            Scope::Peer(peer("urn:peer:late")),
            4_096,
        );
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Node), 4_096);
        let folded = c
            .snapshot()
            .iter()
            .find(|(t, _, _)| *t == TOKEN_SCOPE_FOLDED)
            .map(|(_, _, n)| *n);
        assert_eq!(folded, Some(3), "folding counts calls, not amounts");
        // A row that already exists still counts.
        c.add("mesh_request_rate_link", Scope::Link(LinkHandle(0)));
        assert_eq!(
            c.get("mesh_request_rate_link", &Scope::Link(LinkHandle(0))),
            2
        );
        // Room under the node: a folded count lands on its existing row.
        let mut c = Counters::new();
        for i in 0..(MAX_COUNTERS as u64 - 1) {
            c.add("mesh_request_rate_link", Scope::Link(LinkHandle(i)));
        }
        c.add("mesh_request_bad_proof", Scope::Node);
        c.add("mesh_request_bad_proof", Scope::Link(LinkHandle(500_000)));
        assert_eq!(c.len(), MAX_COUNTERS + 1);
        c.add("mesh_request_bad_proof", Scope::Link(LinkHandle(500_001)));
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Node), 2);
        assert_eq!(c.len(), MAX_COUNTERS + 1);
    }

    /// Catches a table whose node rows are unbounded: past the node's own
    /// bound a new token's count is lost, counted once, and the table stops
    /// growing.
    #[test]
    fn the_node_rows_are_bounded_too_and_a_count_past_them_is_counted_lost() {
        let mut c = Counters::new();
        for i in 0..MAX_NODE_COUNTERS {
            let token: &'static str = Box::leak(format!("test_token_{i}").into_boxed_str());
            c.add(token, Scope::Node);
        }
        assert_eq!(c.len(), MAX_NODE_COUNTERS);
        c.add_by("test_token_past_the_bound", Scope::Node, 7);
        c.add("test_token_past_the_bound", Scope::Link(LinkHandle(1)));
        assert_eq!(c.get("test_token_past_the_bound", &Scope::Node), 0);
        // The link's own row still fits: the bound reached is the node's.
        assert_eq!(
            c.get("test_token_past_the_bound", &Scope::Link(LinkHandle(1))),
            1
        );
        assert_eq!(c.len(), MAX_NODE_COUNTERS + 1);
        let lost = c
            .snapshot()
            .iter()
            .find(|(t, _, _)| *t == TOKEN_COUNTS_LOST)
            .map(|(_, _, n)| *n);
        assert_eq!(lost, Some(1), "loss counts calls, not amounts");
    }

    /// Catches an unknown-link scope that is kept as a counter scope.
    #[test]
    fn counts_given_the_unknown_link_scope_are_recorded_under_the_node() {
        let mut c = Counters::new();
        c.add("mesh_request_bad_proof", Scope::UnknownLink);
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Node), 1);
        assert!(c
            .snapshot()
            .iter()
            .all(|(_, s, _)| *s != Scope::UnknownLink));
    }

    /// Catches a link's counts that stay under the link after it is
    /// attributed, or that survive its closing past the grace.
    #[test]
    fn a_links_counts_move_to_its_peer_on_attribution_and_to_the_node_sixty_seconds_after_close() {
        let mut c = Counters::new();
        c.add("mesh_request_bad_proof", Scope::Link(L1));
        c.add("mesh_request_bad_proof", Scope::Link(L1));
        c.add("mesh_request_rate_link", Scope::Link(L1));
        let p = peer("urn:peer:b");
        c.add("mesh_request_bad_proof", Scope::Peer(p.clone()));
        c.fold_link(L1, Some(p.clone()));
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Peer(p.clone())), 3);
        assert_eq!(c.get("mesh_request_rate_link", &Scope::Peer(p)), 1);
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Link(L1)), 0);

        // An unattributed link that closes: folded into the node at 60 s.
        c.add("mesh_request_bad_proof", Scope::Link(L2));
        c.link_closed(L2, 1_000);
        assert_eq!(c.tick(60_999), 0);
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Link(L2)), 1);
        assert_eq!(c.tick(61_000), 1);
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Link(L2)), 0);
        assert_eq!(c.get("mesh_request_bad_proof", &Scope::Node), 1);
        assert_eq!(c.tick(200_000), 0, "folded once");
    }

    /// The snapshot is sorted by token then scope.
    #[test]
    fn the_snapshot_is_sorted() {
        let mut c = Counters::new();
        c.add("b_token", Scope::Node);
        c.add("a_token", Scope::Peer(peer("z")));
        c.add("a_token", Scope::Link(L2));
        c.add("a_token", Scope::Link(L1));
        c.add("a_token", Scope::Node);
        let order: Vec<_> = c.snapshot().into_iter().map(|(t, s, _)| (t, s)).collect();
        assert_eq!(
            order,
            vec![
                ("a_token", Scope::Node),
                ("a_token", Scope::Link(L1)),
                ("a_token", Scope::Link(L2)),
                ("a_token", Scope::Peer(peer("z"))),
                ("b_token", Scope::Node),
            ]
        );
    }

    const R: GateVerdict = GateVerdict::Refuse("host_probe");
    const S: GateVerdict = GateVerdict::Slow(4);
    const A: GateVerdict = GateVerdict::Allow;

    /// Precedence, most specific first, in every combination of the four
    /// scopes (set or not, with distinct verdicts), for an unattributed and
    /// an attributed link.
    #[test]
    fn gate_precedence_holds_in_every_combination() {
        let p = peer("urn:peer:c");
        let verdicts = [
            GateVerdict::Refuse("link_v"),
            GateVerdict::Refuse("peer_v"),
            GateVerdict::Refuse("unknown_v"),
            GateVerdict::Refuse("node_v"),
        ];
        for mask in 0u8..16 {
            for attributed in [false, true] {
                let mut g = GateTable::new();
                let scopes = [
                    Scope::Link(L1),
                    Scope::Peer(p.clone()),
                    Scope::UnknownLink,
                    Scope::Node,
                ];
                for (i, sc) in scopes.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        g.set(sc.clone(), verdicts[i], 1_000).unwrap();
                    }
                }
                let peer_arg = attributed.then_some(&p);
                // Most specific first: the link, the peer (only when the
                // link is attributed), UnknownLink (only when it is not),
                // the node.
                let want = (0..4)
                    .filter(|i| mask & (1 << i) != 0)
                    .filter(|i| match i {
                        1 => attributed,
                        2 => !attributed,
                        _ => true,
                    })
                    .map(|i| verdicts[i])
                    .next()
                    .unwrap_or(A);
                assert_eq!(
                    g.verdict_for(L1, peer_arg, attributed, 0),
                    want,
                    "mask {mask:04b} attributed {attributed}"
                );
            }
        }
    }

    /// Catches `UnknownLink` covering an attributed peer, a verdict on one
    /// link leaking to another, and an explicit Allow that does not override.
    #[test]
    fn unknown_link_never_applies_to_an_attributed_peer_and_a_specific_allow_overrides() {
        let p = peer("urn:peer:d");
        let mut g = GateTable::new();
        g.set(Scope::UnknownLink, R, 1_000).unwrap();
        assert_eq!(g.verdict_for(L1, None, false, 0), R, "a new stranger");
        assert_eq!(
            g.verdict_for(L1, Some(&p), true, 0),
            A,
            "an attributed peer"
        );
        g.set(Scope::Node, S, 1_000).unwrap();
        assert_eq!(g.verdict_for(L1, Some(&p), true, 0), S);
        assert_eq!(g.verdict_for(L2, None, false, 0), R);
        // An Allow on the link beats a node-wide Slow.
        g.set(Scope::Link(L1), A, 1_000).unwrap();
        assert_eq!(g.verdict_for(L1, None, false, 0), A);
        assert_eq!(g.verdict_for(L2, None, false, 0), R, "no leak to L2");
        g.clear(&Scope::Link(L1));
        assert_eq!(g.verdict_for(L1, None, false, 0), R);
    }

    /// Catches an expired verdict that still applies or stays in the table.
    #[test]
    fn an_expired_verdict_is_ignored_and_removed() {
        let p = peer("urn:peer:e");
        let mut g = GateTable::new();
        g.set(Scope::Link(L1), R, 100).unwrap();
        g.set(Scope::Peer(p.clone()), S, 200).unwrap();
        g.set(Scope::Node, R, 300).unwrap();
        assert_eq!(g.len(), 3);
        assert_eq!(g.verdict_for(L1, Some(&p), true, 99), R);
        assert_eq!(
            g.verdict_for(L1, Some(&p), true, 100),
            S,
            "the link's is gone"
        );
        assert_eq!(g.len(), 2);
        assert_eq!(
            g.verdict_for(L1, Some(&p), true, 200),
            R,
            "the peer's is gone"
        );
        assert_eq!(g.verdict_for(L1, Some(&p), true, 300), A, "all gone");
        assert!(g.is_empty());
    }

    /// Catches a table that grows past its bound, one that refuses to
    /// replace a verdict it already holds, or one that never frees room.
    #[test]
    fn the_gate_table_is_bounded_by_name() {
        let mut g = GateTable::new();
        for i in 0..MAX_GATES as u64 {
            g.set(Scope::Link(LinkHandle(i)), R, 10).unwrap();
        }
        assert_eq!(g.len(), MAX_GATES);
        assert_eq!(
            g.set(Scope::Link(LinkHandle(u64::MAX)), R, 10),
            Err(GateError::Full)
        );
        assert_eq!(g.set(Scope::Node, R, 10), Err(GateError::Full));
        // Replacing one it holds is fine.
        g.set(Scope::Link(LinkHandle(0)), S, 10).unwrap();
        assert_eq!(g.len(), MAX_GATES);
        // Expiry frees room, through reads.
        assert_eq!(g.verdict_for(LinkHandle(1), None, false, 10), A);
        g.set(Scope::Node, R, 20).unwrap();
        assert_eq!(GateError::Full.to_string(), "mesh_gate_table_full");
    }
}
