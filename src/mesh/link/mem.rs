//! An in-process network for tests: [`MemNet`] and its nodes, [`MemLink`].
//!
//! Messages on one link stay ordered, as on the real layer. Every event for a
//! node, `Up`, `Data` and `Closed`, goes through one queue per endpoint, so a
//! delay never reorders them.

use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::mpsc;

mod datagram;
mod direct;
mod stream;

pub use datagram::{DatagramModel, DatagramStats, BASE_DATAGRAM_MTU};
use datagram::{DgNode, DgState};
use direct::{DirectItem, DirectState};
pub use direct::{DirectScript, SCRIPTED_REJECT};
pub use stream::MAX_STREAM_META;

use super::{
    CloseReason, Datagram, DatagramError, Destination, DirectAnswer, LinkError, LinkEvent,
    LinkHandle, LinkLayer, PathKind, PeerKeys, StreamError, StreamIn, StreamMeta, StreamOptions,
    StreamOut, MAX_MESSAGE,
};

/// How long a node's connections take to come back after
/// [`LinkLayer::network_changed`].
pub const MEM_RECONNECT: std::time::Duration = std::time::Duration::from_millis(200);

/// The part size a [`MemLink`] reports.
pub const MEM_PART_SIZE: usize = BASE_DATAGRAM_MTU - 4;

type Dest = [u8; 16];
type Key = (Dest, u64);

enum Item {
    Up { initiator: bool, peer: Dest },
    Data(Vec<u8>),
    Direct(DirectItem),
    Closed(CloseReason),
}

struct Endpoint {
    peer: Key,
    /// Items for this endpoint's own node.
    inbox: mpsc::UnboundedSender<Item>,
    /// The stream key this end was told, if any.
    stream_key: Option<[u8; 32]>,
    /// The streams this end has opened on the link.
    streams_opened: u64,
}

struct NodeRec {
    events: mpsc::Sender<LinkEvent>,
    dg: Arc<DgNode>,
    /// Streams far ends open to this node.
    streams: mpsc::Sender<Box<dyn StreamIn>>,
    keys: PeerKeys,
}

/// The keys a node made with [`MemNet::node`] has: fixed by its destination,
/// so a test can name them without asking the node.
#[must_use]
pub fn default_keys(dest: [u8; 16]) -> PeerKeys {
    let mut x = [0u8; 32];
    x[..16].copy_from_slice(&dest);
    x[16..].copy_from_slice(&dest);
    let e = x.map(|b| !b);
    PeerKeys {
        reticulum_x25519: x,
        reticulum_ed25519: e,
    }
}

#[derive(Default)]
struct State {
    nodes: HashMap<Dest, NodeRec>,
    links: HashMap<Key, Endpoint>,
    partitions: HashSet<(Dest, Dest)>,
    /// Nodes whose transport is suspended: they dial, send and announce
    /// nothing, and nothing reaches them.
    paused: HashSet<Dest>,
    /// Nodes whose device moved to another network and whose connections are
    /// not made anew yet: nothing leaves them and nothing reaches them.
    roaming: HashSet<Dest>,
    next: u64,
    /// Per node, the dials it has run to the end (made or refused).
    dials_done: HashMap<Dest, u64>,
    /// Per node, the streams it has opened.
    streams_opened: HashMap<Dest, u64>,
    /// The rank each of a node's newest streams has now, in the order they
    /// were opened ([`MemNet::stream_ranks`]).
    stream_ranks: HashMap<Dest, std::collections::VecDeque<Arc<std::sync::atomic::AtomicU8>>>,
}

struct Shared {
    state: Mutex<State>,
    delay: Mutex<(u64, u64)>,
    rng: Mutex<StdRng>,
    dg: Mutex<DgState>,
    direct: Mutex<DirectState>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn pair(a: Dest, b: Dest) -> (Dest, Dest) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// An in-process network.
#[derive(Clone)]
pub struct MemNet {
    shared: Arc<Shared>,
}

impl MemNet {
    /// A new network. `seed` fixes the delays.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State::default()),
                delay: Mutex::new((0, 0)),
                rng: Mutex::new(StdRng::seed_from_u64(seed)),
                dg: Mutex::new(DgState::new(seed)),
                direct: Mutex::new(DirectState::default()),
            }),
        }
    }

    /// Add a node with this destination hash.
    #[must_use]
    pub fn node(&self, destination: [u8; 16]) -> Arc<MemLink> {
        self.node_with_keys(destination, default_keys(destination))
    }

    /// Add a node whose public keys are `keys`. [`LinkLayer::dial_with_identity`]
    /// to it succeeds only with those keys.
    #[must_use]
    pub fn node_with_keys(&self, destination: [u8; 16], keys: PeerKeys) -> Arc<MemLink> {
        let (tx, rx) = mpsc::channel(4096);
        let cap = lock(&self.shared.dg).queue_cap;
        let (dg, dg_rx) = DgNode::new(cap);
        let (streams, streams_rx) = mpsc::channel(stream::QUEUE);
        lock(&self.shared.state).nodes.insert(
            destination,
            NodeRec {
                events: tx,
                dg: Arc::clone(&dg),
                streams,
                keys,
            },
        );
        tokio::spawn(datagram::run(self.shared.clone(), dg));
        Arc::new(MemLink {
            shared: self.shared.clone(),
            dest: destination,
            events: Mutex::new(Some(rx)),
            datagrams: Mutex::new(Some(dg_rx)),
            streams: Mutex::new(Some(streams_rx)),
            forced_egress_age: AtomicU64::new(NO_FORCED_AGE),
            link_gauges: Mutex::new(HashMap::new()),
        })
    }

    /// The depth of the datagram queue of nodes made after this call
    /// (default 1,024). A full queue sheds and counts.
    pub fn set_datagram_queue(&self, capacity: usize) {
        lock(&self.shared.dg).queue_cap = capacity;
    }

    /// Set one direction's datagram path model. The default is a clean path.
    pub fn set_datagram_model(&self, from: [u8; 16], to: [u8; 16], model: DatagramModel) {
        lock(&self.shared.dg).set_model(from, to, model);
    }

    /// How long what `node` sends now waits on its uplink before it goes
    /// (ms): the queue of a capped uplink ([`DatagramModel::uplink`]), which
    /// everything the node sends to anybody goes through. For a test that
    /// gives a node the gauges its link layer would read on such a line.
    #[must_use]
    pub fn uplink_wait_ms(&self, node: [u8; 16]) -> u64 {
        let wait = lock(&self.shared.dg).uplink_wait(node, tokio::time::Instant::now());
        u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
    }

    /// Drop the next `n` datagrams `from` sends to `to`. They are numbered,
    /// so the receiver sees a gap.
    pub fn lose_next_datagrams(&self, from: [u8; 16], to: [u8; 16], n: u64) {
        lock(&self.shared.dg).lose_next(from, to, n);
    }

    /// Move the pair onto another path, both directions. Datagrams already in
    /// flight keep their old delivery times, so they can land after newer
    /// ones sent on the new path: the reorder of a path move.
    pub fn move_path(&self, a: [u8; 16], b: [u8; 16], to: DatagramModel) {
        let mut dg = lock(&self.shared.dg);
        dg.set_model(a, b, to.clone());
        dg.set_model(b, a, to);
    }

    /// Script what an upgrade of a link between `a` and `b` ends in, and (for
    /// `Accept`) the part size the link has after the move.
    pub fn script_direct(
        &self,
        a: [u8; 16],
        b: [u8; 16],
        script: DirectScript,
        part_size_after: Option<usize>,
    ) {
        lock(&self.shared.direct).script(a, b, script, part_size_after);
    }

    /// What `path_of` reads for a link between `a` and `b` that is not on the
    /// punched path: `Forwarded { hops }`.
    pub fn set_relayed(&self, a: [u8; 16], b: [u8; 16], hops: u8) {
        lock(&self.shared.direct).set_relayed(a, b, hops);
    }

    /// The direct path between `a` and `b` goes down, as a punched interface
    /// dying does: both ends get `DirectDown` and the link that was moved
    /// stays up. What is sent on a link dialled over that path is lost.
    pub fn direct_down(&self, a: [u8; 16], b: [u8; 16]) {
        let key = lock(&self.shared.direct).moved(a, b);
        if let Some(k) = key {
            let _ = direct::retire(&self.shared, k);
        }
    }

    /// The direct path between `a` and `b` is gone, and neither end is told: what is sent on
    /// it is lost, a dial over it reaches nobody. A message on the link that was moved is
    /// tried for `PATH_TRIES`, as the real layer does; then the path is given up, both ends
    /// get `DirectDown`, and the message arrives over the relay.
    pub fn direct_lost_unnoticed(&self, a: [u8; 16], b: [u8; 16]) {
        lock(&self.shared.direct).lose(a, b);
    }

    /// `b` closes the link between `a` and `b` that was dialled last.
    pub fn close_newest(&self, a: [u8; 16], b: [u8; 16]) {
        let key = lock(&self.shared.state)
            .links
            .iter()
            .filter(|(k, e)| k.0 == b && e.peer.0 == a)
            .map(|(k, _)| *k)
            .max_by_key(|k| k.1);
        if let Some(k) = key {
            close_key(
                &self.shared,
                k,
                CloseReason::LocalClose,
                CloseReason::PeerClosed,
            );
        }
    }

    /// Whether the upgrade guard is on for `link` at `node`.
    #[must_use]
    pub fn upgrade_guard(&self, node: [u8; 16], link: LinkHandle) -> bool {
        lock(&self.shared.direct).guard_on(&(node, link.0))
    }

    /// The escalation decision last set for `link` at `node`.
    #[must_use]
    pub fn escalation(&self, node: [u8; 16], link: LinkHandle) -> Option<bool> {
        lock(&self.shared.direct).escalation(&(node, link.0))
    }

    /// Fail the next `n` sends from `node` with `PathChanged`, as a send
    /// that meets a path move does.
    pub fn fail_sends_with_path_changed(&self, node: [u8; 16], n: u64) {
        lock(&self.shared.direct).fail_sends_with_path_changed(node, n);
    }

    /// What `node` has seen of datagrams: the sends (and losses) counted at
    /// the sender's receiver, and its own deliveries.
    #[must_use]
    pub fn datagram_stats(&self, node: [u8; 16]) -> DatagramStats {
        lock(&self.shared.state)
            .nodes
            .get(&node)
            .map(|n| n.dg.stats())
            .unwrap_or_default()
    }

    /// Close the links between `a` and `b`. Both ends get `Closed`.
    pub fn set_drop_link(&self, a: [u8; 16], b: [u8; 16]) {
        let keys: Vec<Key> = {
            let st = lock(&self.shared.state);
            st.links
                .iter()
                .filter(|(k, e)| (k.0 == a && e.peer.0 == b) || (k.0 == b && e.peer.0 == a))
                .map(|(k, _)| *k)
                .collect()
        };
        for k in keys {
            // Forced from outside: nobody here closed it.
            close_key(&self.shared, k, CloseReason::Unknown, CloseReason::Unknown);
        }
    }

    /// Cut or restore the route between `a` and `b`. While cut, a dial fails
    /// with [`LinkError::Partitioned`] and announces do not cross. Cutting
    /// also closes the links that exist between them.
    pub fn partition(&self, a: [u8; 16], b: [u8; 16], cut: bool) {
        {
            let mut st = lock(&self.shared.state);
            if cut {
                st.partitions.insert(pair(a, b));
            } else {
                st.partitions.remove(&pair(a, b));
            }
        }
        if cut {
            self.set_drop_link(a, b);
        }
    }

    /// Delay every delivery by a random time in this range, in milliseconds.
    pub fn delay_ms(&self, range: RangeInclusive<u64>) {
        *lock(&self.shared.delay) = (*range.start(), *range.end());
    }

    /// How many link ends `destination` holds now, raw or keyed: a link
    /// counts from the dial that made it until either end closes it, so a
    /// link still in its handshake is counted where a node's keyed table
    /// does not yet hold it.
    #[must_use]
    pub fn link_ends(&self, destination: [u8; 16]) -> usize {
        lock(&self.shared.state)
            .links
            .keys()
            .filter(|(d, _)| *d == destination)
            .count()
    }

    /// Take `destination` off the network as a power cut does: its link ends
    /// are cut from it, nothing is closed and no far end is told, and what a
    /// far end sends there is lost. Whatever the old node still does with
    /// its handles reaches nothing. A node made again at `destination` is a
    /// new node with no links.
    pub fn vanish(&self, destination: [u8; 16]) {
        let mut st = lock(&self.shared.state);
        st.nodes.remove(&destination);
        let ends: Vec<Key> = st
            .links
            .keys()
            .filter(|(d, _)| *d == destination)
            .copied()
            .collect();
        for k in ends {
            let _ = cut_end(&mut st, k);
        }
    }

    /// The device of `destination` moves to another network: what its links
    /// carry is lost from here on, both ways, and neither end is told. It
    /// reaches nobody until its [`LinkLayer::network_changed`].
    pub fn roam(&self, destination: [u8; 16]) {
        let ends: Vec<Key> = {
            let mut st = lock(&self.shared.state);
            st.roaming.insert(destination);
            st.links
                .iter()
                .filter(|(k, _)| k.0 == destination)
                .flat_map(|(k, e)| [*k, e.peer])
                .collect()
        };
        lock(&self.shared.direct).darken(&ends);
    }

    /// The rank that each of the newest streams `destination` opened has now,
    /// in the order they were opened. Rank changes nothing in this network;
    /// a test reads here what the layer above asked for, and that a change of
    /// rank reached a stream that was open.
    #[must_use]
    pub fn stream_ranks(&self, destination: [u8; 16]) -> Vec<u8> {
        lock(&self.shared.state)
            .stream_ranks
            .get(&destination)
            .map(|r| {
                r.iter()
                    .map(|a| a.load(std::sync::atomic::Ordering::Acquire))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The streams `destination` has opened, whatever became of them.
    #[must_use]
    pub fn streams_opened(&self, destination: [u8; 16]) -> u64 {
        lock(&self.shared.state)
            .streams_opened
            .get(&destination)
            .copied()
            .unwrap_or(0)
    }

    /// The dials `destination`'s node has run to their end, made or refused:
    /// a dial the node started that is not counted here is a link still to
    /// come.
    #[must_use]
    pub fn dials_done(&self, destination: [u8; 16]) -> u64 {
        lock(&self.shared.state)
            .dials_done
            .get(&destination)
            .copied()
            .unwrap_or(0)
    }
}

/// The destination a vanished node's link ends live on: no node holds it.
const GHOST: Dest = [0xff; 16];

/// Cut the end `k` from its node without telling the far end. The end lives on
/// under a destination no node holds (the link number is unique on the net),
/// swallowing what reaches it.
fn cut_end(st: &mut State, k: Key) -> Option<Endpoint> {
    let e = st.links.remove(&k)?;
    let ghost = (GHOST, k.1);
    let (tx, mut rx) = mpsc::unbounded_channel::<Item>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    if let Some(far) = st.links.get_mut(&e.peer) {
        far.peer = ghost;
    }
    st.links.insert(
        ghost,
        Endpoint {
            peer: e.peer,
            inbox: tx,
            stream_key: e.stream_key,
            streams_opened: e.streams_opened,
        },
    );
    Some(e)
}

/// Create one endpoint and the task that delivers its events in order.
fn make_endpoint(shared: &Arc<Shared>, st: &mut State, dest: Dest, peer: Key) -> Key {
    st.next += 1;
    let key = (dest, st.next);
    let (tx, mut rx) = mpsc::unbounded_channel::<Item>();
    st.links.insert(
        key,
        Endpoint {
            peer,
            inbox: tx,
            stream_key: None,
            streams_opened: 0,
        },
    );
    let Some(events) = st.nodes.get(&dest).map(|n| n.events.clone()) else {
        return key;
    };
    let shared = shared.clone();
    tokio::spawn(async move {
        let handle = LinkHandle(key.1);
        while let Some(item) = rx.recv().await {
            let (lo, hi) = *lock(&shared.delay);
            if hi > 0 {
                let ms = lock(&shared.rng).gen_range(lo..=hi);
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            }
            let (ev, last) = match item {
                Item::Up { initiator, peer } => (
                    LinkEvent::Up {
                        link: handle,
                        initiator,
                        peer_destination: Some(peer),
                    },
                    false,
                ),
                Item::Data(bytes) => (
                    LinkEvent::Data {
                        link: handle,
                        bytes,
                    },
                    false,
                ),
                Item::Direct(d) => (d.into_event(handle), false),
                Item::Closed(reason) => (
                    LinkEvent::Closed {
                        link: handle,
                        reason,
                    },
                    true,
                ),
            };
            if events.send(ev).await.is_err() || last {
                break;
            }
        }
    });
    key
}

/// Remove both ends of the link `k` and tell both nodes: `k`'s end why it was
/// closed (`mine`), the other end why (`theirs`).
fn close_key(shared: &Shared, k: Key, mine: CloseReason, theirs: CloseReason) {
    let mut gone = vec![k];
    {
        let mut st = lock(&shared.state);
        let Some(e) = st.links.remove(&k) else {
            return;
        };
        let _ = e.inbox.send(Item::Closed(mine));
        if let Some(p) = st.links.remove(&e.peer) {
            let _ = p.inbox.send(Item::Closed(theirs));
            gone.push(e.peer);
        }
    }
    for g in &gone {
        lock(&shared.dg).forget(g);
        lock(&shared.direct).closed(*g);
    }
}

/// Drop both ends of a link whose far node is gone, telling nobody: the far
/// node cannot hear it, and this end has just been answered `Closed`.
fn forget_gone(shared: &Shared, mine: Key, far: Key) {
    {
        let mut st = lock(&shared.state);
        st.links.remove(&mine);
        st.links.remove(&far);
    }
    let mut dg = lock(&shared.dg);
    dg.forget(&mine);
    dg.forget(&far);
}

/// One node of a [`MemNet`].
pub struct MemLink {
    shared: Arc<Shared>,
    dest: Dest,
    events: Mutex<Option<mpsc::Receiver<LinkEvent>>>,
    datagrams: Mutex<Option<mpsc::Receiver<Datagram>>>,
    streams: Mutex<Option<mpsc::Receiver<Box<dyn StreamIn>>>>,
    /// The egress age a test forces ([`NO_FORCED_AGE`]: none).
    forced_egress_age: AtomicU64,
    /// Round trip and queue delay a test sets for a link.
    link_gauges: Mutex<LinkGauges>,
}

/// A link's round trip and queue delay, by link handle.
type LinkGauges = HashMap<u64, (Option<u32>, Option<u32>)>;

/// How long a message is tried on a direct path before the path is given up.
const PATH_TRIES: std::time::Duration = std::time::Duration::from_millis(1_500);

/// [`MemLink::force_egress_age`] has been given nothing.
const NO_FORCED_AGE: u64 = u64::MAX;

impl MemLink {
    /// One dial, run to its end at once (the endpoints are made here).
    fn dial_now(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        let shared = &self.shared;
        let mut st = lock(&shared.state);
        if st.paused.contains(&self.dest) {
            return Err(LinkError::Suspended);
        }
        if !st.nodes.contains_key(&to.hash) || to.hash == self.dest || st.paused.contains(&to.hash)
        {
            return Err(LinkError::Unreachable);
        }
        if st.roaming.contains(&self.dest) || st.roaming.contains(&to.hash) {
            return Err(LinkError::Unreachable);
        }
        if st.partitions.contains(&pair(self.dest, to.hash)) {
            return Err(LinkError::Partitioned);
        }
        // Create both endpoints, each pointing at the other.
        let a_key_placeholder = (self.dest, 0);
        let a = make_endpoint(shared, &mut st, self.dest, a_key_placeholder);
        let b = make_endpoint(shared, &mut st, to.hash, a);
        if let Some(e) = st.links.get_mut(&a) {
            e.peer = b;
        }
        let me = st.links.get(&a).map(|e| e.inbox.clone());
        let them = st.links.get(&b).map(|e| e.inbox.clone());
        drop(st);
        lock(&shared.direct).dialled(a, b);
        if let (Some(me), Some(them)) = (me, them) {
            // Both at once, for a send takes this lock too: an end that hears of the link
            // first would write on it before the other end knows it, and what comes before
            // the link itself is thrown away (#1173).
            let _st = lock(&shared.state);
            let _ = me.send(Item::Up {
                initiator: true,
                peer: to.hash,
            });
            let _ = them.send(Item::Up {
                initiator: false,
                peer: self.dest,
            });
        }
        Ok(LinkHandle(a.1))
    }

    /// Make [`LinkLayer::egress_age_ms`] read `age_ms` (the oldest queued
    /// unit's age) whatever is queued; `None` un-forces it. For tests of what
    /// reads the egress backlog.
    pub fn force_egress_age(&self, age_ms: Option<u64>) {
        self.forced_egress_age
            .store(age_ms.unwrap_or(NO_FORCED_AGE), AtomicOrdering::Relaxed);
    }

    /// Make [`LinkLayer::rtt_ms`] and [`LinkLayer::queue_age_ms`] read these
    /// for `link`. For tests of what reads a link's gauges.
    pub fn set_link_gauges(
        &self,
        link: LinkHandle,
        rtt_ms: Option<u32>,
        queue_age_ms: Option<u32>,
    ) {
        lock(&self.link_gauges).insert(link.0, (rtt_ms, queue_age_ms));
    }
}

#[async_trait::async_trait]
impl LinkLayer for MemLink {
    fn egress_age_ms(&self) -> Option<u64> {
        match self.forced_egress_age.load(AtomicOrdering::Relaxed) {
            NO_FORCED_AGE => None,
            a => Some(a),
        }
    }

    fn rtt_ms(&self, link: LinkHandle) -> Option<u32> {
        lock(&self.link_gauges).get(&link.0).and_then(|g| g.0)
    }

    fn queue_age_ms(&self, link: LinkHandle) -> Option<u32> {
        lock(&self.link_gauges).get(&link.0).and_then(|g| g.1)
    }

    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        let r = self.dial_now(to);
        *lock(&self.shared.state)
            .dials_done
            .entry(self.dest)
            .or_default() += 1;
        r
    }
    fn destination_for(&self, keys: &PeerKeys) -> Option<Destination> {
        lock(&self.shared.state)
            .nodes
            .iter()
            .find(|(_, n)| n.keys == *keys)
            .map(|(hash, _)| Destination { hash: *hash })
    }

    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        // Nothing is sent for keys that are not the destination's.
        let known = lock(&self.shared.state).nodes.get(&to.hash).map(|n| n.keys);
        let refused = match known {
            None => LinkError::Unreachable,
            Some(k) if k != *keys => LinkError::IdentityMismatch,
            Some(_) => return self.dial(to).await,
        };
        *lock(&self.shared.state)
            .dials_done
            .entry(self.dest)
            .or_default() += 1;
        Err(refused)
    }

    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if bytes.len() > MAX_MESSAGE {
            return Err(LinkError::MessageTooLarge);
        }
        if lock(&self.shared.state).paused.contains(&self.dest) {
            return Err(LinkError::Suspended);
        }
        if lock(&self.shared.direct).take_path_changed(self.dest) {
            return Err(LinkError::PathChanged);
        }
        let mine = (self.dest, link.0);
        if lock(&self.shared.direct).is_dark(&mine) {
            return Ok(());
        }
        let st = lock(&self.shared.state);
        let peer = st
            .links
            .get(&mine)
            .map(|e| e.peer)
            .ok_or(LinkError::Closed)?;
        let inbox = st.links.get(&peer).map(|e| e.inbox.clone());
        drop(st);
        if lock(&self.shared.direct).will_notice(mine, peer.0) {
            let shared = Arc::clone(&self.shared);
            tokio::spawn(async move {
                tokio::time::sleep(PATH_TRIES).await;
                let _ = direct::retire(&shared, mine);
                if let Some(i) = inbox {
                    let _ = i.send(Item::Data(bytes));
                }
            });
            return Ok(());
        }
        if let Some(Ok(())) = inbox.map(|i| i.send(Item::Data(bytes))) {
            return Ok(());
        }
        // The far end's node is gone. A link layer that answers `Closed`
        // holds no record of the link after it (rns.rs `send`), so neither
        // end stays in the table.
        forget_gone(&self.shared, mine, peer);
        Err(LinkError::Closed)
    }

    async fn close(&self, link: LinkHandle) {
        // This end asked; the other end was closed by its peer.
        close_key(
            &self.shared,
            (self.dest, link.0),
            CloseReason::LocalClose,
            CloseReason::PeerClosed,
        );
    }

    fn part_size(&self, link: LinkHandle) -> usize {
        let peer = lock(&self.shared.state)
            .links
            .get(&(self.dest, link.0))
            .map(|e| e.peer.0);
        peer.and_then(|p| lock(&self.shared.direct).part_size(self.dest, p))
            .unwrap_or(MEM_PART_SIZE)
    }

    async fn propose_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        direct::propose(&self.shared, (self.dest, link.0))
    }

    async fn answer_direct(&self, link: LinkHandle, answer: DirectAnswer) -> Result<(), LinkError> {
        direct::answer(&self.shared, (self.dest, link.0), answer)
    }

    async fn retire_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        direct::retire(&self.shared, (self.dest, link.0))
    }

    fn set_escalation(&self, link: LinkHandle, allowed: bool) {
        lock(&self.shared.direct).set_escalation((self.dest, link.0), allowed);
    }

    fn set_upgrade_guard(&self, link: LinkHandle, on: bool) {
        lock(&self.shared.direct).set_guard((self.dest, link.0), on);
    }

    fn path_of(&self, link: LinkHandle, peer: [u8; 16]) -> PathKind {
        let known = lock(&self.shared.state)
            .links
            .contains_key(&(self.dest, link.0));
        if !known {
            return PathKind::Unknown;
        }
        lock(&self.shared.direct).path((self.dest, link.0), peer)
    }

    fn dials_direct(&self, destination: [u8; 16]) -> bool {
        lock(&self.shared.direct).is_direct(self.dest, destination)
    }

    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        let targets: Vec<mpsc::Sender<LinkEvent>> = {
            let st = lock(&self.shared.state);
            if st.paused.contains(&self.dest) {
                return Err(LinkError::Suspended);
            }
            if st.roaming.contains(&self.dest) {
                return Ok(());
            }
            st.nodes
                .iter()
                .filter(|(d, _)| {
                    **d != self.dest
                        && !st.partitions.contains(&pair(self.dest, **d))
                        && !st.paused.contains(*d)
                        && !st.roaming.contains(*d)
                })
                .map(|(_, n)| n.events.clone())
                .collect()
        };
        for t in targets {
            let _ = t
                .send(LinkEvent::Announce {
                    destination: self.dest,
                    app_data: app_data.clone(),
                })
                .await;
        }
        Ok(())
    }

    fn own_destination(&self) -> [u8; 16] {
        self.dest
    }

    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        lock(&self.events).take()
    }

    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> {
        let peer = lock(&self.shared.state)
            .links
            .get(&(self.dest, link.0))
            .map(|e| e.peer)?;
        Some(lock(&self.shared.dg).mtu(self.dest, peer.0))
    }

    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        if lock(&self.shared.direct).is_dark(&(self.dest, link.0)) {
            // Handed to a path that is gone: nothing says so.
            return Ok(0);
        }
        let (peer, rx, tx) = {
            let st = lock(&self.shared.state);
            let peer = st
                .links
                .get(&(self.dest, link.0))
                .map(|e| e.peer)
                .ok_or(DatagramError::Closed)?;
            let rx = st
                .nodes
                .get(&peer.0)
                .map(|n| Arc::clone(&n.dg))
                .ok_or(DatagramError::Closed)?;
            let tx = st
                .nodes
                .get(&self.dest)
                .map(|n| Arc::clone(&n.dg))
                .ok_or(DatagramError::Closed)?;
            (peer, rx, tx)
        };
        datagram::send(&self.shared, (self.dest, link.0), peer, &tx, &rx, bytes)
    }

    fn try_send_datagram_as(
        &self,
        link: LinkHandle,
        bytes: &[u8],
        kind: super::DatagramKind,
    ) -> Result<u32, DatagramError> {
        let seq = self.try_send_datagram(link, bytes)?;
        if kind == super::DatagramKind::Sound {
            let node = lock(&self.shared.state)
                .nodes
                .get(&self.dest)
                .map(|n| Arc::clone(&n.dg));
            if let Some(node) = node {
                node.note_sound();
            }
        }
        Ok(seq)
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        lock(&self.datagrams).take()
    }

    async fn open_stream(
        &self,
        link: LinkHandle,
        options: StreamOptions,
        meta: StreamMeta,
    ) -> Result<Box<dyn StreamOut>, StreamError> {
        stream::open(&self.shared, (self.dest, link.0), options, meta).await
    }

    fn set_stream_key(&self, link: LinkHandle, key: &[u8; 32]) -> Result<(), StreamError> {
        stream::set_key(&self.shared, (self.dest, link.0), key)
    }

    fn take_streams(&self) -> Option<mpsc::Receiver<Box<dyn StreamIn>>> {
        lock(&self.streams).take()
    }

    async fn suspend_transport(&self) {
        // A stopped transport has no socket: every link of this node closes
        // (the ones still in bring-up included), at both ends.
        let keys: Vec<Key> = {
            let mut st = lock(&self.shared.state);
            st.paused.insert(self.dest);
            st.links
                .keys()
                .filter(|k| k.0 == self.dest)
                .copied()
                .collect()
        };
        for k in keys {
            close_key(
                &self.shared,
                k,
                CloseReason::LocalClose,
                CloseReason::PeerClosed,
            );
        }
    }

    async fn resume_transport(&self) {
        lock(&self.shared.state).paused.remove(&self.dest);
    }

    async fn network_changed(&self) -> Vec<LinkHandle> {
        // Every link ran over a connection that is dropped now. Its far end
        // hears nothing: the close has no way to it.
        let cut: Vec<(Key, Endpoint)> = {
            let mut st = lock(&self.shared.state);
            st.roaming.insert(self.dest);
            let keys: Vec<Key> = st
                .links
                .keys()
                .filter(|k| k.0 == self.dest)
                .copied()
                .collect();
            keys.into_iter()
                .filter_map(|k| Some((k, cut_end(&mut st, k)?)))
                .collect()
        };
        let mut closed = Vec::new();
        for (k, e) in cut {
            lock(&self.shared.dg).forget(&k);
            {
                let mut d = lock(&self.shared.direct);
                d.closed(k);
                d.darken(&[e.peer]);
            }
            let _ = e.inbox.send(Item::Closed(CloseReason::LocalClose));
            closed.push(LinkHandle(k.1));
        }
        tokio::time::sleep(MEM_RECONNECT).await;
        lock(&self.shared.state).roaming.remove(&self.dest);
        closed
    }
}

#[cfg(test)]
mod dgram_tests;

#[cfg(test)]
mod direct_tests;

#[cfg(test)]
mod stream_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    async fn next(rx: &mut mpsc::Receiver<LinkEvent>) -> LinkEvent {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("an event within the deadline")
            .expect("the stream is open")
    }

    struct Pair {
        net: MemNet,
        a: Arc<MemLink>,
        b: Arc<MemLink>,
        ea: mpsc::Receiver<LinkEvent>,
        eb: mpsc::Receiver<LinkEvent>,
    }

    fn pair_of_nodes() -> Pair {
        let net = MemNet::new(1);
        let a = net.node([1; 16]);
        let b = net.node([2; 16]);
        let ea = a.take_events().unwrap();
        let eb = b.take_events().unwrap();
        Pair { net, a, b, ea, eb }
    }

    async fn linked() -> (Pair, LinkHandle, LinkHandle) {
        let mut p = pair_of_nodes();
        let la = p.a.dial(&Destination { hash: [2; 16] }).await.unwrap();
        let LinkEvent::Up { link: lb, .. } = next(&mut p.eb).await else {
            panic!("Up expected at b");
        };
        let LinkEvent::Up { link, .. } = next(&mut p.ea).await else {
            panic!("Up expected at a");
        };
        assert_eq!(link, la);
        (p, la, lb)
    }

    /// Catches an Up that is missing at one end or has the wrong role.
    #[tokio::test]
    async fn a_dial_gives_up_at_both_ends_with_opposite_roles() {
        let mut p = pair_of_nodes();
        let la = p.a.dial(&Destination { hash: [2; 16] }).await.unwrap();
        assert_eq!(
            next(&mut p.ea).await,
            LinkEvent::Up {
                link: la,
                initiator: true,
                peer_destination: Some([2; 16])
            }
        );
        let LinkEvent::Up {
            initiator,
            peer_destination,
            ..
        } = next(&mut p.eb).await
        else {
            panic!("Up expected");
        };
        assert!(!initiator);
        assert_eq!(peer_destination, Some([1; 16]));
    }

    /// Catches a message split, merged or reordered, at three sizes.
    #[tokio::test]
    async fn data_arrives_whole_and_in_order() {
        let (mut p, la, lb) = linked().await;
        let sizes = [1usize, 65_536, MAX_MESSAGE];
        for (i, n) in sizes.iter().enumerate() {
            let fill = u8::try_from(i + 1).unwrap();
            p.a.send(la, vec![fill; *n]).await.unwrap();
        }
        for (i, n) in sizes.iter().enumerate() {
            let fill = u8::try_from(i + 1).unwrap();
            assert_eq!(
                next(&mut p.eb).await,
                LinkEvent::Data {
                    link: lb,
                    bytes: vec![fill; *n]
                }
            );
        }
        // And back.
        p.b.send(lb, b"reply".to_vec()).await.unwrap();
        assert_eq!(
            next(&mut p.ea).await,
            LinkEvent::Data {
                link: la,
                bytes: b"reply".to_vec()
            }
        );
    }

    /// Catches order lost under random delay.
    #[tokio::test]
    async fn order_holds_under_delay() {
        let (mut p, la, lb) = linked().await;
        p.net.delay_ms(0..=5);
        for i in 0..40u8 {
            p.a.send(la, vec![i]).await.unwrap();
        }
        for i in 0..40u8 {
            assert_eq!(
                next(&mut p.eb).await,
                LinkEvent::Data {
                    link: lb,
                    bytes: vec![i]
                }
            );
        }
    }

    /// Catches a size bound that is not enforced.
    #[tokio::test]
    async fn a_message_over_the_bound_is_refused() {
        let (p, la, _) = linked().await;
        let e = p.a.send(la, vec![0; MAX_MESSAGE + 1]).await.unwrap_err();
        assert_eq!(e.token(), "link_message_too_large");
    }

    /// Catches a close that reaches one end only, and a send after close.
    #[tokio::test]
    async fn close_gives_closed_at_both_ends() {
        let (mut p, la, lb) = linked().await;
        p.a.close(la).await;
        assert_eq!(
            next(&mut p.ea).await,
            LinkEvent::Closed {
                link: la,
                reason: CloseReason::LocalClose
            }
        );
        assert_eq!(
            next(&mut p.eb).await,
            LinkEvent::Closed {
                link: lb,
                reason: CloseReason::PeerClosed
            }
        );
        assert_eq!(p.a.send(la, vec![1]).await.unwrap_err(), LinkError::Closed);
        assert_eq!(p.b.send(lb, vec![1]).await.unwrap_err(), LinkError::Closed);
    }

    /// Catches a keyed dial that ignores the key: the right keys connect, any
    /// other keys are `IdentityMismatch` and nothing is sent, an unknown node
    /// is `Unreachable`.
    #[tokio::test]
    async fn a_keyed_dial_checks_the_keys_against_the_registered_node() {
        let mut p = pair_of_nodes();
        let to = Destination { hash: [2; 16] };
        let mut bad = default_keys([2; 16]);
        bad.reticulum_ed25519[0] ^= 1;
        assert_eq!(
            p.a.dial_with_identity(&to, &bad).await.unwrap_err(),
            LinkError::IdentityMismatch
        );
        assert_eq!(
            p.a.dial_with_identity(&to, &default_keys([1; 16]))
                .await
                .unwrap_err(),
            LinkError::IdentityMismatch
        );
        assert!(p.eb.try_recv().is_err(), "nothing reached b");
        let nobody = Destination { hash: [9; 16] };
        assert_eq!(
            p.a.dial_with_identity(&nobody, &default_keys([9; 16]))
                .await
                .unwrap_err(),
            LinkError::Unreachable
        );
        let la =
            p.a.dial_with_identity(&to, &default_keys([2; 16]))
                .await
                .unwrap();
        assert!(matches!(next(&mut p.ea).await, LinkEvent::Up { link, .. } if link == la));
    }

    /// Catches a drop control that leaves the link alive.
    #[tokio::test]
    async fn a_dropped_link_closes_both_ends() {
        let (mut p, la, lb) = linked().await;
        p.net.set_drop_link([1; 16], [2; 16]);
        for (rx, link) in [(&mut p.ea, la), (&mut p.eb, lb)] {
            assert_eq!(
                next(rx).await,
                LinkEvent::Closed {
                    link,
                    reason: CloseReason::Unknown
                }
            );
        }
    }

    /// Catches a double that keeps a link after answering `Closed` (the real
    /// layer holds no record of it then): once the far node is gone and a
    /// send says so, neither end is counted.
    #[tokio::test]
    async fn a_send_answered_closed_leaves_no_link_end() {
        let (p, la, _lb) = linked().await;
        let Pair { net, a, b, ea, eb } = p;
        drop((b, eb));
        let mut answered = None;
        for _ in 0..8 {
            if let Err(e) = a.send(la, b"x".to_vec()).await {
                answered = Some(e);
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(matches!(answered, Some(LinkError::Closed)), "{answered:?}");
        assert_eq!((net.link_ends([1; 16]), net.link_ends([2; 16])), (0, 0));
        drop(ea);
    }

    /// Catches a power cut that closes anything or tells the far end: the
    /// survivor's end stays, its sends are accepted and lost, and a node
    /// made again at the destination starts with no link.
    #[tokio::test]
    async fn a_vanished_node_leaves_the_far_end_open_and_deaf() {
        let (mut p, la, _lb) = linked().await;
        p.net.vanish([2; 16]);
        for _ in 0..4 {
            p.a.send(la, b"lost".to_vec()).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert_eq!(p.net.link_ends([1; 16]), 1);
        assert_eq!(p.net.link_ends([2; 16]), 0);
        let again = p.net.node([2; 16]);
        let mut e2 = again.take_events().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), next(&mut e2))
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), next(&mut p.ea))
                .await
                .is_err(),
            "the survivor is told nothing"
        );
    }

    /// Catches a partition that still lets a dial through, and one that never lifts.
    #[tokio::test]
    async fn a_partition_makes_dial_fail_by_name_until_lifted() {
        let p = pair_of_nodes();
        p.net.partition([1; 16], [2; 16], true);
        let e = p.a.dial(&Destination { hash: [2; 16] }).await.unwrap_err();
        assert_eq!(e.token(), "link_partitioned");
        let e = p.a.dial(&Destination { hash: [9; 16] }).await.unwrap_err();
        assert_eq!(e.token(), "link_unreachable");
        p.net.partition([1; 16], [2; 16], false);
        assert!(p.a.dial(&Destination { hash: [2; 16] }).await.is_ok());
    }

    /// Catches an announce that misses a node, reaches its sender, or crosses a partition.
    #[tokio::test]
    async fn an_announce_reaches_the_others_not_the_partitioned() {
        let net = MemNet::new(2);
        let a = net.node([1; 16]);
        let b = net.node([2; 16]);
        let c = net.node([3; 16]);
        let mut ea = a.take_events().unwrap();
        let mut eb = b.take_events().unwrap();
        let mut ec = c.take_events().unwrap();
        net.partition([1; 16], [3; 16], true);
        a.announce(b"hello".to_vec()).await.unwrap();
        assert_eq!(
            next(&mut eb).await,
            LinkEvent::Announce {
                destination: [1; 16],
                app_data: b"hello".to_vec()
            }
        );
        assert!(ec.try_recv().is_err());
        assert!(ea.try_recv().is_err());
        assert!(a.take_events().is_none(), "the stream is taken once");
    }
}
