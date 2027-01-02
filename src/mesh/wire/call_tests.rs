//! Room witnesses for the call on the runtime's own components: the in-memory
//! network with its datagram model, the real media endpoint and link seal, the
//! real pacer, and the call core. Two and three members.
//!
//! What stands in for the runtime: control frames (`Frame::Call`) go from one
//! wire to the other through an in-process bridge of the link's frame channel
//! (reliable, ordered), the gate of each media port is opened by the test, the
//! membership answer is a table the test edits, and the call groups are a table
//! the nodes share ([`GroupHub`]). Media is not bridged: every
//! chunk crosses `MemNet`'s datagram path, sealed by the link seal, with its own
//! hop seal inside.
//!
//! Each test is named for the property it witnesses.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::sync::atomic::{AtomicBool, Ordering};

use ciris_crypto::composite::CompositeSigningKey;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::*;
use crate::call::api::TokioClock;
use crate::call::auth::CodecToken;
use crate::call::core::RosterMember;
use crate::call::group::doubles::GroupHub;
use crate::call::group::{CallReach, CallSaid};
use crate::call::keeper::mem::{pair as kept_pair, MemKept};
use crate::call::keeper::{Keep, Keeper, QUEUE_ITEMS};
use crate::call::kept::{KEEPING_FORBIDDEN, KEEPING_ROOM_UNREAD};
use crate::call::keys::CallKeys;
use crate::call::port::{HopLink, HopSent};
use crate::call::replay::{read_kept, Reader};
use crate::call::send::{OwnStream, Sender};
use crate::call::types::{CodecClass, Layer};
use crate::mesh::handshake::{
    InitiatorHandshake, InitiatorStep, LinkId as HsLinkId, ResponderHandshake, ResponderStep, Role,
    SoftStatic, StaticDecap,
};
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::{Destination, LinkEvent as NetEvent, LinkLayer};
use crate::mesh::media::{media_endpoint, GateState, MediaSink};
use crate::mesh::pace::{EgressPort, Pacer, PacerTask};
use crate::mesh::seal::LinkSeal;

const ROOM: &str = "room-wire";
const BASE_MS: u64 = 1_000_000_000;

fn seed_of(name: &str) -> u8 {
    name.bytes()
        .fold(7u8, |a, b| a.wrapping_mul(31).wrapping_add(b))
        | 1
}

fn composite(name: &str) -> CompositeSigningKey {
    let s = seed_of(name);
    CompositeSigningKey::from_seeds(&[s ^ 0x55; 32], &[s; 32])
}

fn room() -> RoomRef {
    Arc::from(ROOM)
}

/// The call id [`World::spec`] names.
const CALL: CallId = CallId([7; 32]);

/// The store's membership answers, edited by the test.
struct TestMembers {
    verdicts: Mutex<HashMap<PeerRef, MemberVerdict>>,
    unavailable: AtomicBool,
    /// What the room says of keeping; `None`: the store cannot say.
    keeping: Mutex<Option<RoomKeeping>>,
    /// How long the store takes to say it, one ask after the other; at once
    /// when there is none left.
    keeping_waits: Mutex<std::collections::VecDeque<Duration>>,
}

#[async_trait]
impl RoomMembers for TestMembers {
    async fn room_member(
        &self,
        _room: &RoomRef,
        peer: &PeerRef,
    ) -> Result<MemberVerdict, PortError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable("test store".into()));
        }
        Ok(lock(&self.verdicts)
            .get(peer)
            .cloned()
            .unwrap_or(MemberVerdict::NotMember))
    }

    async fn stream_keeping(&self, _room: &RoomRef) -> Result<RoomKeeping, PortError> {
        let waits = lock(&self.keeping_waits).pop_front();
        if let Some(waits) = waits {
            tokio::time::sleep(waits).await;
        }
        (*lock(&self.keeping)).ok_or_else(|| PortError::Unavailable("test store".into()))
    }
}

/// The call's clock, for the pacer: a reading is aged on one clock.
#[derive(Debug)]
struct NodeClock(Arc<TokioClock>);
impl crate::mesh::driver::Clock for NodeClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
    fn wall_ms(&self) -> i64 {
        i64::try_from(self.0.now_ms()).unwrap()
    }
}

/// The pacer reads the queue on the line, as the node's does; or nothing, in a test
/// whose encoder does not do as it is told.
struct LineEgress(CallWire, Arc<AtomicBool>);
impl EgressPort for LineEgress {
    fn line(&self) -> Option<crate::mesh::budget::LineReading> {
        let deaf = self.1.load(Ordering::Relaxed);
        self.0.line().filter(|_| !deaf)
    }
}

struct Node {
    name: &'static str,
    hash: [u8; 16],
    mem: Arc<MemLink>,
    events: mpsc::Receiver<NetEvent>,
    sinks: Arc<Mutex<HashMap<LinkHandle, MediaSink>>>,
    wire: CallWire,
    clock: Arc<TokioClock>,
    budget: tokio::sync::watch::Receiver<crate::mesh::pace::BudgetReading>,
    /// Where this node's keeper puts its own kept streams; a node with no
    /// keeper ([`World::keeping`] gives one) leaves it empty.
    kept: Arc<MemKept>,
}

/// One end of a link.
#[derive(Clone)]
struct End {
    port: MediaPort,
    seal: SharedSeal,
    link: LinkHandle,
    link_id: [u8; 16],
}

struct World {
    net: MemNet,
    nodes: Vec<Node>,
    ends: HashMap<(usize, usize), End>,
    roster: Roster,
    members: Arc<TestMembers>,
    hub: GroupHub,
    /// The nodes are of 47.8.0 for what they say they take: nothing.
    older: Arc<AtomicBool>,
    /// The pacers don't hear how the line is ([`LineEgress`]).
    deaf: Arc<AtomicBool>,
    /// The nodes that have stopped ([`World::stop`]).
    stopped: Arc<Mutex<HashSet<usize>>>,
}

impl World {
    /// Members `names`, each with a wire and a pacer, in call groups that hold
    /// them all from the start.
    async fn new(names: &[&'static str]) -> Self {
        Self::with_hub(names, GroupHub::founded_with(names))
    }

    /// [`Self::new`] over the call groups of `hub`.
    fn with_hub(names: &[&'static str], hub: GroupHub) -> Self {
        Self::with_clocks(names, hub, &[])
    }

    /// [`Self::with_hub`] where each node's clock is ahead by so many ms.
    fn with_clocks(names: &[&'static str], hub: GroupHub, ahead: &[u64]) -> Self {
        Self::build(names, hub, ahead, false)
    }

    /// [`Self::new`] where each node has a keeper. The others have none, as
    /// a release node has none: what they measure is a node that hashes
    /// nothing of what it sends.
    fn keeping(names: &[&'static str]) -> Self {
        Self::build(names, GroupHub::founded_with(names), &[], true)
    }

    fn build(names: &[&'static str], hub: GroupHub, ahead: &[u64], keeps: bool) -> Self {
        // The line's losses are drawn from this number: the same one loses
        // the same datagrams in every run, so a red test means the code
        // changed and not the dice. Whoever runs a test many times to see
        // how a call fares on a line that loses sets NET_SEED to another
        // number each time, or every run is the one pattern again.
        let seed = std::env::var("NET_SEED").ok().and_then(|s| s.parse().ok());
        let net = MemNet::new(seed.unwrap_or(1));
        let members = Arc::new(TestMembers {
            verdicts: Mutex::new(HashMap::new()),
            unavailable: AtomicBool::new(false),
            keeping: Mutex::new(Some(RoomKeeping::Allowed)),
            keeping_waits: Mutex::default(),
        });
        let mut roster = Roster {
            version: 1,
            members: Vec::new(),
        };
        for (i, n) in names.iter().enumerate() {
            let key = composite(n).public_key().clone();
            lock(&members.verdicts).insert(
                PeerRef::new(n),
                MemberVerdict::Member {
                    key: key.as_bytes().to_vec(),
                    roster_version: 1,
                },
            );
            roster.members.push(RosterMember {
                peer: PeerRef::new(n),
                thumbprint: [u8::try_from(i + 1).unwrap(); 32],
                key: Box::new(key),
                device: Arc::from(*n),
                member: Arc::from(*n),
            });
        }
        let deaf = Arc::new(AtomicBool::new(false));
        let mut nodes = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let hash = [u8::try_from(i + 1).unwrap(); 16];
            let mem = net.node(hash);
            let events = mem.take_events().unwrap();
            let mut datagrams = mem.take_datagrams().unwrap();
            let sinks: Arc<Mutex<HashMap<LinkHandle, MediaSink>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let demux = Arc::clone(&sinks);
            tokio::spawn(async move {
                while let Some(d) = datagrams.recv().await {
                    let sink = lock(&demux).get(&d.link).cloned();
                    if let Some(s) = sink {
                        s.on_datagram(&d);
                    }
                }
            });
            let ahead = ahead.get(i).copied().unwrap_or(0);
            let clock = Arc::new(TokioClock::new(BASE_MS + ahead));
            let (kept, head_signer) = kept_pair();
            let keeper: Option<Arc<dyn Keep>> = keeps.then(|| {
                let (keeper, _) = Keeper::start(kept.clone(), head_signer, QUEUE_ITEMS);
                Arc::new(keeper) as Arc<dyn Keep>
            });
            let wire = CallWire::new(CallWireConfig {
                me: PeerRef::new(name),
                members: members.clone(),
                signer: Arc::new(composite(name)),
                clock: clock.clone(),
                seed: Some(u64::try_from(i).unwrap() + 1),
                groups: Some(hub.node(name)),
                keeper,
            });
            let egress = Arc::new(LineEgress(wire.clone(), Arc::clone(&deaf)));
            let (pacer, handle) = PacerTask::new(egress, wire.pace_sink());
            let pacer = pacer.with_clock(Arc::new(NodeClock(clock.clone())));
            let budget = pacer.budget_watch();
            tokio::spawn(pacer.run());
            wire.set_pacer(handle);
            nodes.push(Node {
                name,
                hash,
                mem,
                events,
                sinks,
                wire,
                clock,
                budget,
                kept,
            });
        }
        Self {
            net,
            nodes,
            ends: HashMap::new(),
            roster,
            members,
            hub,
            older: Arc::new(AtomicBool::new(false)),
            deaf,
            stopped: Arc::default(),
        }
    }

    /// `node` stops as a device does that loses its power or its network:
    /// nothing it sends arrives, nothing sent to it does, its links stay up
    /// and nobody is told. The control messages cross in this world beside
    /// the network, so they are dropped here; the network loses the rest.
    fn stop(&self, node: usize) {
        lock(&self.stopped).insert(node);
        self.net.roam(self.nodes[node].hash);
    }

    fn holds(&self, node: usize, epoch: u64) -> bool {
        self.hub.seed(CALL, self.nodes[node].name, epoch).is_some()
    }

    /// A link between `a` and `b`: the real handshake keys, the real media
    /// endpoints with their gates open, and the control bridge.
    async fn connect(&mut self, a: usize, b: usize) {
        self.connect_as(a, b, PathKind::Unknown, None).await;
    }

    /// [`Self::connect`] over real layers and a link that stands between them.
    #[cfg(feature = "transport-reticulum")]
    async fn connect_over(
        &mut self,
        a: usize,
        b: usize,
        layers: [Arc<crate::mesh::rns::RnsLink>; 2],
        links: [LinkHandle; 2],
    ) {
        self.connect(a, b).await;
        let (la, lb) = (self.ends[&(a, b)].link, self.ends[&(b, a)].link);
        self.nodes[a].wire.on_link_closed(la);
        self.nodes[b].wire.on_link_closed(lb);
        for l in &layers {
            let mut d = l.take_datagrams().unwrap();
            let sinks =
                Arc::clone(&self.nodes[if Arc::ptr_eq(l, &layers[0]) { a } else { b }].sinks);
            tokio::spawn(async move {
                while let Some(d) = d.recv().await {
                    let sink = lock(&sinks).get(&d.link).cloned();
                    if let Some(s) = sink {
                        s.on_datagram(&d);
                    }
                }
            });
        }
        let dyns: [Arc<dyn LinkLayer>; 2] = [layers[0].clone(), layers[1].clone()];
        self.bind(a, b, links, dyns, PathKind::Neighbour, None);
    }

    /// [`Self::connect`], the link on `path` and its media dial `dial_ms` old.
    async fn connect_as(&mut self, a: usize, b: usize, path: PathKind, dial_ms: Option<u64>) {
        let la = self.nodes[a]
            .mem
            .dial(&Destination {
                hash: self.nodes[b].hash,
            })
            .await
            .unwrap();
        let lb = match self.nodes[b].events.recv().await.unwrap() {
            NetEvent::Up { link, .. } => link,
            other => panic!("expected Up at the responder, got {other:?}"),
        };
        match self.nodes[a].events.recv().await.unwrap() {
            NetEvent::Up { .. } => {}
            other => panic!("expected Up at the initiator, got {other:?}"),
        }
        let layers: [Arc<dyn LinkLayer>; 2] =
            [self.nodes[a].mem.clone(), self.nodes[b].mem.clone()];
        self.bind(a, b, [la, lb], layers, path, dial_ms);
    }

    /// Key the link `[la, lb]` over `layers` and hand it to both calls.
    fn bind(
        &mut self,
        a: usize,
        b: usize,
        [la, lb]: [LinkHandle; 2],
        [layer_a, layer_b]: [Arc<dyn LinkLayer>; 2],
        path: PathKind,
        dial_ms: Option<u64>,
    ) {
        // A small world names a link by one byte, as it always did; a large
        // one has more links than a byte names.
        let (hs, dice) = if self.nodes.len() <= 16 {
            let id = u8::try_from(a * 8 + b + 3).unwrap();
            (HsLinkId([id; 16]), 11 + u64::from(id))
        } else {
            let (a, b) = (u64::try_from(a).unwrap(), u64::try_from(b).unwrap());
            let mut id = [0xA5u8; 16];
            id[..8].copy_from_slice(&((a << 16) | b).to_be_bytes());
            (HsLinkId(id), 1_000 + (a << 16) + b)
        };
        // The keys: a first-contact handshake.
        let resp: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&[1; 32]));
        let init = Arc::new(SoftStatic::from_seed(&[2; 32]));
        let mut rng = StdRng::seed_from_u64(dice);
        let (mut ih, parts) =
            InitiatorHandshake::start(hs, "i", "r", &resp.public(), Some(init), 402, &mut rng)
                .unwrap();
        let ResponderStep::Answer {
            parts_to_send,
            keys: rk0,
            state: mut rh,
            ..
        } = ResponderHandshake::accept(hs, "r", &resp, |_, _| None, &parts, 402, &mut rng).unwrap()
        else {
            panic!("the responder answers");
        };
        let (mut ik0, mut confirm) = (None, vec![]);
        for p in &parts_to_send {
            if let InitiatorStep::Keyed {
                keys,
                confirm_frame_plaintext,
                ..
            } = ih.on_parts(p).unwrap()
            {
                ik0 = Some(keys);
                confirm = confirm_frame_plaintext;
            }
        }
        rh.confirm(&confirm).unwrap();
        let seal_a = SharedSeal::new(LinkSeal::new(&ik0.unwrap(), Role::Initiator, hs));
        let seal_b = SharedSeal::new(LinkSeal::new(&rk0, Role::Responder, hs));
        let (port_a, sink_a, media_a) = media_endpoint(la, layer_a, seal_a.clone());
        let (port_b, sink_b, media_b) = media_endpoint(lb, layer_b, seal_b.clone());
        port_a.gate().set(GateState::Open);
        port_b.gate().set(GateState::Open);
        lock(&self.nodes[a].sinks).insert(la, sink_a);
        lock(&self.nodes[b].sinks).insert(lb, sink_b);
        // The control bridge: what one wire sends on its frame channel arrives
        // as `Frame::Call` at the other.
        let (tx_a, mut rx_a) = mpsc::channel::<Frame>(CONTROL_BACKLOG);
        let (tx_b, mut rx_b) = mpsc::channel::<Frame>(CONTROL_BACKLOG);
        let (wire_a, wire_b) = (self.nodes[a].wire.clone(), self.nodes[b].wire.clone());
        let into_b = wire_b.clone();
        // A node of 47.8.0 drops this message unread, and says none.
        let unsaid = |old: &AtomicBool, bytes: &[u8]| {
            old.load(Ordering::Relaxed) && crate::call::wire::Carries::decode(bytes).is_some()
        };
        let (old_a, old_b) = (Arc::clone(&self.older), Arc::clone(&self.older));
        // Nothing crosses to or from a node that has stopped.
        let (gone_a, gone_b) = (Arc::clone(&self.stopped), Arc::clone(&self.stopped));
        let cut = move |gone: &Mutex<HashSet<usize>>| {
            let gone = lock(gone);
            gone.contains(&a) || gone.contains(&b)
        };
        tokio::spawn(async move {
            while let Some(f) = rx_a.recv().await {
                if let Frame::Call { bytes } = f {
                    if !unsaid(&old_a, &bytes) && !cut(&gone_a) {
                        into_b.on_call_frame(lb, &bytes);
                    }
                }
            }
        });
        let into_a = wire_a.clone();
        tokio::spawn(async move {
            while let Some(f) = rx_b.recv().await {
                if let Frame::Call { bytes } = f {
                    if !unsaid(&old_b, &bytes) && !cut(&gone_b) {
                        into_a.on_call_frame(la, &bytes);
                    }
                }
            }
        });
        self.ends.insert(
            (a, b),
            End {
                port: port_a.clone(),
                seal: seal_a.clone(),
                link: la,
                link_id: hs.0,
            },
        );
        self.ends.insert(
            (b, a),
            End {
                port: port_b.clone(),
                seal: seal_b.clone(),
                link: lb,
                link_id: hs.0,
            },
        );
        wire_a.on_link_attributed(CallLinkInput {
            link: la,
            peer: PeerRef::new(self.nodes[b].name),
            link_id: hs.0,
            frames_out: tx_a,
            media: port_a,
            media_in: media_a,
            seal: seal_a,
            shaped: false,
            streams: None,
            path,
            dial_ms,
        });
        wire_b.on_link_attributed(CallLinkInput {
            link: lb,
            peer: PeerRef::new(self.nodes[a].name),
            link_id: hs.0,
            frames_out: tx_b,
            media: port_b,
            media_in: media_b,
            seal: seal_b,
            shaped: false,
            streams: None,
            path,
            dial_ms,
        });
    }

    fn spec(&self, node: usize) -> JoinSpec {
        JoinSpec {
            room: room(),
            call_id: CALL,
            opened: node == 0,
            signer: None,
            roster: self.roster.clone(),
            attendees: self.nodes.iter().map(|n| PeerRef::new(n.name)).collect(),
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        }
    }

    /// Each call reads its node's budget, and tells its host the target.
    fn hear_the_line(&self) {
        for n in &self.nodes {
            let gauges = crate::mesh::budget::MeshCallGauges::new(
                n.budget.clone(),
                n.mem.clone(),
                Arc::new(NodeClock(n.clock.clone())),
            );
            n.wire.set_gauges(Arc::new(gauges));
        }
    }

    async fn join_all(&self) {
        for i in 0..self.nodes.len() {
            let out = self.nodes[i].wire.join(self.spec(i)).await.unwrap();
            assert_eq!(out, JoinOutcome::Started);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    async fn publish(&self, node: usize) -> StreamId {
        self.nodes[node]
            .wire
            .publish_track(
                CodecMap::new([CodecToken::Opus]).unwrap(),
                Framing::None,
                StreamKind::Media,
            )
            .await
            .unwrap()
    }

    fn say(&self, node: usize, stream: StreamId, text: &str) {
        self.nodes[node]
            .wire
            .push_media(
                stream,
                MediaFrame {
                    codec: CodecClass::Opaque,
                    layer: Layer::BASE,
                    bytes: text.as_bytes().to_vec(),
                    capture_ms: self.nodes[node].clock.now_ms(),
                },
            )
            .unwrap();
    }

    /// Say `n` things 40 ms apart, `prefix-0`, `prefix-1`, ...
    async fn talk(&self, node: usize, stream: StreamId, prefix: &str, n: usize) {
        for i in 0..n {
            self.say(node, stream, &format!("{prefix}-{i}"));
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }
}

async fn drain(w: &CallWire) -> Vec<ReceivedFrame> {
    let mut v = Vec::new();
    while let Ok(Some(f)) =
        tokio::time::timeout(Duration::from_millis(60), w.next_call_frame()).await
    {
        v.push(f);
    }
    v
}

fn texts(v: &[ReceivedFrame]) -> Vec<String> {
    v.iter()
        .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
        .collect()
}

fn series(prefix: &str, range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("{prefix}-{i}")).collect()
}

// =================================================================== the tests

/// Two members hear each other over real links: the chunks are sealed for the
/// hop, ride the link seal's datagram lane across `MemNet`, and arrive in order.
#[tokio::test(start_paused = true)]
async fn two_members_hear_each_other_over_real_links() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let (sa, sb) = (w.publish(0).await, w.publish(1).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 8).await;
    w.talk(1, sb, "b", 8).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..8));
    assert_eq!(texts(&drain(&w.nodes[0].wire).await), series("b", 0..8));
    assert_eq!(w.nodes[1].wire.count("av_chunk_trailer_invalid"), 0);
    assert_eq!(w.nodes[1].wire.count("call_key_not_held"), 0);
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")]
    );
}

/// A lost datagram comes again, the first of a call too. With a node of 47.8.0 it
/// never does, and the hop resyncs past it: the next chunk opens, and the window
/// gives up on the lost one by its deadline.
#[tokio::test(start_paused = true)]
async fn a_lost_datagram_comes_again_and_from_an_older_node_never_does() {
    for older in [false, true] {
        let mut w = World::new(&["alice", "bob"]).await;
        w.older.store(older, Ordering::Relaxed);
        w.connect(0, 1).await;
        w.join_all().await;
        let sa = w.publish(0).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
        w.net.lose_next_datagrams(a, b, 1);
        w.talk(0, sa, "m", 6).await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        let heard = texts(&drain(&w.nodes[1].wire).await);
        assert_eq!(
            heard,
            series("m", usize::from(older)..6),
            "older {older}: the first chunk was lost, the rest opened"
        );
        assert_eq!(w.nodes[1].wire.count("av_hop_open_failed"), 0);
    }
}

/// A member cannot forge another member's stream through a relay: carol holds
/// the room's keys and alice's stream id, signs with a chunk key of her own, and
/// seals the hop correctly on her link to bob. Bob drops it at the first hop,
/// by name, and nothing is delivered.
#[tokio::test(start_paused = true)]
async fn a_member_cannot_forge_another_members_stream_through_a_relay() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        w.connect(a, b).await;
    }
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.say(0, sa, "real");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        texts(&drain(&w.nodes[1].wire).await),
        vec!["real".to_owned()]
    );
    // Carol builds a chunk of alice's stream under its own key, signed by herself.
    let seed = w.hub.seed(CALL, "carol", 1).unwrap().seed;
    let dek = crate::call::keys::FixedKeys::new()
        .with_key(1, **seed)
        .stream_dek(1, &sa)
        .unwrap();
    let mut forger = Sender::new();
    forger
        .add_stream(OwnStream::new(
            sa,
            1,
            crate::call::auth::ChunkSigner::from_seed(sa, 1, &[0x66; 32]).unwrap(),
            dek,
            Framing::None,
        ))
        .unwrap();
    let now = w.nodes[2].clock.now_ms();
    let units = forger
        .push(
            now,
            sa,
            &MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: b"forged".to_vec(),
                capture_ms: now,
            },
            false,
        )
        .unwrap();
    // Sealed for the hop with carol's real hop key on her link to bob, and sent
    // through her real media port.
    let end = w.ends[&(2, 1)].clone();
    let hop_key = CallHopKey::from_bytes(*end.seal.hop_keys().seal.as_bytes());
    let mut hop = HopLink::new(hop_key, end.link_id, 0);
    let unit = PaceUnit {
        class: CallClass::Audio,
        link: CallLinkId(end.link.0),
        bytes: Arc::clone(&units[0].bytes),
        wire_bytes: units[0].wire_bytes(),
        deadline_ms: Some(units[0].deadline_ms),
        lane: CallLane::Datagram,
        picture: None,
    };
    let sent = hop
        .send(now, &unit, &MediaAdapter(end.port.clone()))
        .unwrap();
    assert_eq!(sent, HopSent::Sent);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        w.nodes[1].wire.count("call_chunk_unsolicited"),
        1,
        "dropped at the first hop"
    );
    assert!(
        drain(&w.nodes[1].wire).await.is_empty(),
        "nothing was delivered"
    );
    assert_eq!(w.nodes[1].wire.count("call_chunk_forwarded"), 0);
    // Alice is still heard.
    w.say(0, sa, "still real");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        texts(&drain(&w.nodes[1].wire).await),
        vec!["still real".to_owned()]
    );
}

/// A member removed mid-call. The call group's next epoch is made without it:
/// it holds no key of it, its leg goes down, its own call ends, and it still
/// holds what it heard. `Receive.NoDeliveryPastRevocation`.
#[tokio::test(start_paused = true)]
async fn a_removed_member_hears_nothing_after_the_removal() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        w.connect(a, b).await;
    }
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.talk(0, sa, "before", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for i in [1, 2] {
        assert_eq!(
            texts(&drain(&w.nodes[i].wire).await),
            series("before", 0..4)
        );
    }
    let _ = events(&w.nodes[0].wire).await;
    w.hub.remove(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        leg_downs(&events(&w.nodes[0].wire).await),
        vec![("carol".to_owned(), "left_group")]
    );
    assert!(matches!(
        events(&w.nodes[2].wire).await.last(),
        Some(WireEvent::Ended(s)) if s.cause == token::GROUP_LEFT
    ));
    w.talk(0, sa, "after", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("after", 0..4));
    assert!(heard.iter().all(|f| f.epoch == 2), "at the new epoch");
    assert!(w.holds(2, 1) && !w.holds(2, 2), "carol's keys stop there");
}

/// While a removal is held and no Commit realises it: the removed member's leg
/// goes down at once, the others are still spoken to at the old epoch for two
/// seconds, then nothing is sealed, and the Commit ends the silence.
#[tokio::test(start_paused = true)]
async fn a_removal_without_a_commit_silences_own_media_after_two_seconds() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        w.connect(a, b).await;
    }
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = events(&w.nodes[0].wire).await;
    w.hub.hold_removal(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        leg_downs(&events(&w.nodes[0].wire).await),
        vec![("carol".to_owned(), "member_removed")]
    );
    w.talk(0, sa, "grace", 3).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    w.talk(0, sa, "held", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("grace", 0..3));
    assert_eq!(w.nodes[0].wire.count("call_own_media_held_for_removal"), 3);
    w.hub.remove(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.talk(0, sa, "on", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("on", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 2));
    assert!(drain(&w.nodes[2].wire).await.is_empty());
    w.nodes[0].wire.end_call().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let Some(WireEvent::Ended(s)) = events(&w.nodes[0].wire).await.pop() else {
        panic!("the call ended");
    };
    assert!((600..1_500).contains(&s.paused_ms), "{}", s.paused_ms);
}

/// Alice is heard by carol by way of bob, whose clock is three seconds ahead of hers
/// or behind. Would catch: a relay that takes the speaker's time for its own, and
/// throws away all it should pass on, or sends what is long too old.
#[tokio::test(start_paused = true)]
async fn a_relay_whose_clock_is_off_passes_on_all_the_same() {
    for ahead in [[0, 3_000, 0], [3_000, 0, 3_000]] {
        let names = ["alice", "bob", "carol"];
        let mut w = World::with_clocks(&names, GroupHub::founded_with(&names), &ahead);
        w.connect(0, 1).await;
        w.connect(1, 2).await;
        w.join_all().await;
        let sa = w.publish(0).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        for node in &w.nodes {
            drain(&node.wire).await;
        }
        w.talk(0, sa, "through", 20).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let heard = drain(&w.nodes[2].wire).await;
        let bob = w.nodes[1].wire.call_counters();
        assert_eq!(texts(&heard), series("through", 0..20), "{ahead:?} {bob:?}");
    }
}

/// A fork of the call's group: nothing is sealed at the undecided epoch. Where
/// nobody is being removed the call goes on at the epoch before it; with a removal
/// held it falls silent after two seconds, until a branch stands.
///
/// Would catch: an epoch used because the group moved to it, with no key of a
/// branch that stands; a fork that buys a removed member more than two seconds.
#[tokio::test(start_paused = true)]
async fn a_forked_group_gives_the_call_no_key_until_a_branch_stands() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.hub.fork(CALL);
    tokio::time::sleep(Duration::from_secs(5)).await;
    w.talk(0, sa, "before", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("before", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 1));
    w.hub.hold_removal(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    w.talk(0, sa, "held", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(drain(&w.nodes[1].wire).await.is_empty());
    assert_eq!(w.nodes[0].wire.count("call_own_media_held_for_removal"), 3);
    w.hub.remove(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.talk(0, sa, "on", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("on", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 2));
}

/// A device let in on the branch that was decided against is told so by a name of
/// its own, once, and its call is not ended: rows any member can write must not end
/// it.
///
/// Would catch: a participant who hears nobody and is never told why; a name for
/// every look at the group; a call ended on such a row.
#[tokio::test(start_paused = true)]
async fn a_device_on_the_losing_branch_is_told_that_the_call_went_on() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.hub.went_on_without(CALL, "bob");
    tokio::time::sleep(Duration::from_secs(10)).await;
    for (i, want) in [(0, 0), (1, 1)] {
        let seen = events(&w.nodes[i].wire).await;
        let told = |f: fn(&WireEvent) -> bool| seen.iter().filter(|e| f(e)).count();
        assert_eq!(
            told(|e| matches!(e, WireEvent::GroupWentOn { .. })),
            want,
            "{seen:?}"
        );
        assert_eq!(told(|e| matches!(e, WireEvent::Ended(_))), 0, "{seen:?}");
    }
    assert_eq!(w.nodes[1].wire.count(token::GROUP_WENT_ON), 1);
}

/// Two removals, the second held before the first one's Commit. Each has its own
/// two seconds: the Commit that realises the first does not end the second's, nor
/// is the second cut short by the first.
#[tokio::test(start_paused = true)]
async fn each_removal_has_its_own_two_seconds() {
    let mut w = World::new(&["alice", "bob", "carol", "dave"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.hub.hold_removal(CALL, "carol");
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    w.hub.hold_removal(CALL, "dave");
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.hub.remove(CALL, "carol");
    // Two seconds after carol's removal, half a second before dave's are over.
    tokio::time::sleep(Duration::from_millis(1_400)).await;
    w.talk(0, sa, "still", 3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.talk(0, sa, "held", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("still", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 2), "carol's epoch is over");
    assert_eq!(w.nodes[0].wire.count("call_own_media_held_for_removal"), 3);
    w.hub.remove(CALL, "dave");
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.talk(0, sa, "on", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("on", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 3));
}

/// An attendee who left no KeyPackage is told by a name of its own, once, and the
/// call goes on without it.
///
/// Would catch: an older app that reads as merely not reachable; a name for
/// every look at the group.
#[tokio::test(start_paused = true)]
async fn an_attendee_without_a_key_package_is_told_as_one_that_must_update() {
    let hub = GroupHub::new();
    hub.without_package("carol");
    let mut w = World::with_hub(&["alice", "bob", "carol"], hub);
    w.connect(0, 1).await;
    let spec = JoinSpec {
        opened: true,
        ..w.spec(0)
    };
    w.nodes[0].wire.join(spec).await.unwrap();
    let spec = JoinSpec {
        opened: false,
        ..w.spec(1)
    };
    w.nodes[1].wire.join(spec).await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    for n in &w.nodes[..2] {
        let told: Vec<String> = events(&n.wire)
            .await
            .iter()
            .filter_map(|e| match e {
                WireEvent::Call {
                    event: CallEvent::PeerMustUpdate { peer },
                    ..
                } => Some(peer.0.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(told, vec!["carol".to_owned()], "{}", n.name);
        assert_eq!(n.wire.count(token::NO_KEY_PACKAGE), 1);
    }
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")]
    );
}

/// Counts what the call asks of the runtime's media links.
#[derive(Default)]
struct Asked(Mutex<Vec<(&'static str, String)>>);
impl MediaLinks for Asked {
    fn want(&self, peer: &PeerRef, _room: &RoomRef) {
        lock(&self.0).push(("want", peer.0.to_string()));
    }
    fn release(&self, peer: &PeerRef) {
        lock(&self.0).push(("release", peer.0.to_string()));
    }
}

/// A call of one cell asks for a link to every attendee, as every call up to
/// 47.11.2 does. A larger one asks for links to its cell and its contacts: a
/// link is wanted at both of its ends, nobody wants more than a node holds, and
/// the whole is less than every pair. The host's list may name this node or not.
///
/// Would catch: a call of 50 in which everybody dials everybody (1,225 links,
/// 49 a node); a cut that the two ends of a link do not agree on; a small call
/// that lost a link it had.
#[test]
fn a_large_call_asks_for_links_to_its_cell_and_its_contacts() {
    let name = |i: usize| PeerRef::new(format!("node-{i:03}").as_str());
    let me = name(0);
    for n in [1usize, 2, 16] {
        let all: Vec<PeerRef> = (0..n).map(name).collect();
        let want: HashSet<PeerRef> = all[1..].iter().cloned().collect();
        assert_eq!(planned_links(&me, &all), want, "{n}");
    }
    for n in [17usize, 50, 101] {
        let all: Vec<PeerRef> = (0..n).map(name).collect();
        let plan: Vec<HashSet<PeerRef>> = all.iter().map(|p| planned_links(p, &all)).collect();
        for (i, links) in plan.iter().enumerate() {
            assert!(!links.contains(&all[i]), "{n}: {i} links to itself");
            assert!(links.len() <= crate::call::recv::MAX_LINKS, "{n}: {i}");
            for l in links {
                let j = all.iter().position(|p| p == l).unwrap();
                assert!(plan[j].contains(&all[i]), "{n}: {i} wants {j} alone");
            }
        }
        let wanted: usize = plan.iter().map(HashSet::len).sum();
        assert!(wanted < n * (n - 1), "{n}: every pair is linked");
        assert_eq!(
            planned_links(&me, &all[1..]),
            plan[0],
            "{n}: not named itself"
        );
    }
}

/// The host names 49 others: the node asks for the links of its cut and no
/// others. The host names three: it asks for those three, and gives back the
/// rest.
///
/// Would catch: the cut computed and not used where links are asked for.
#[tokio::test(start_paused = true)]
async fn a_call_of_fifty_asks_for_the_links_of_its_cut() {
    let w = World::with_hub(&["alice", "bob"], GroupHub::new());
    let asked: Arc<Asked> = Arc::default();
    w.nodes[0].wire.set_media_links(asked.clone());
    assert_eq!(
        w.nodes[0].wire.join(w.spec(0)).await.unwrap(),
        JoinOutcome::Started
    );
    let name = |i: usize| PeerRef::new(format!("node-{i:03}").as_str());
    let me = PeerRef::new("alice");
    let fifty: Vec<PeerRef> = (0..49).map(name).chain([me.clone()]).collect();
    lock(&asked.0).clear();
    w.nodes[0].wire.set_call_attendees(fifty.clone()).unwrap();
    let plan = planned_links(&me, &fifty);
    assert!(plan.len() < 30, "alice links to {} of 49", plan.len());
    let wants = |a: &Asked, what: &str| -> HashSet<String> {
        lock(&a.0)
            .iter()
            .filter(|(w, _)| *w == what)
            .map(|(_, p)| p.clone())
            .collect()
    };
    let names =
        |s: &HashSet<PeerRef>| -> HashSet<String> { s.iter().map(|p| p.0.to_string()).collect() };
    assert_eq!(wants(&asked, "want"), names(&plan));
    // The call is small again.
    lock(&asked.0).clear();
    let few: Vec<PeerRef> = (0..3).map(name).collect();
    w.nodes[0].wire.set_call_attendees(few.clone()).unwrap();
    assert_eq!(wants(&asked, "want"), names(&few.iter().cloned().collect()));
    let kept: HashSet<PeerRef> = few.iter().cloned().collect();
    let gone: HashSet<PeerRef> = plan.difference(&kept).cloned().collect();
    assert_eq!(wants(&asked, "release"), names(&gone));
}

/// A list of more attendees than a call takes is refused by name, and nothing
/// moves: no link is asked for or given back on its account, and the list
/// before it stands.
///
/// Would catch: a list that the call drops with a count after the node has
/// asked for the links of its cut, so that the host believes it stands.
#[tokio::test(start_paused = true)]
async fn a_list_of_too_many_attendees_is_refused_and_changes_nothing() {
    let w = World::with_hub(&["alice", "bob"], GroupHub::new());
    let asked: Arc<Asked> = Arc::default();
    let wire = &w.nodes[0].wire;
    wire.set_media_links(asked.clone());
    assert_eq!(wire.join(w.spec(0)).await.unwrap(), JoinOutcome::Started);
    let name = |i: usize| PeerRef::new(format!("node-{i:03}").as_str());
    let fifty: Vec<PeerRef> = (0..50).map(name).collect();
    wire.set_call_attendees(fifty).unwrap();
    let before = lock(&wire.shared.wanted).clone();
    lock(&asked.0).clear();
    let many: Vec<PeerRef> = (0..=MAX_ATTENDEES).map(name).collect();
    let e = wire.set_call_attendees(many).unwrap_err();
    assert_eq!(e.token(), "call_attendees_full");
    assert!(
        lock(&asked.0).is_empty(),
        "no link was asked for or given back"
    );
    assert_eq!(*lock(&wire.shared.wanted), before);
    assert_eq!(wire.counts().get("call_attendees_full").copied(), Some(1));
}

/// **A link the call asks for beyond its plan.** In a call of 50 the call says
/// that nobody offers it a stream its viewer shows, and asks for a link to the
/// publisher, a member the plan gives this node no link to. The runtime is
/// asked for that link once, however often the call says it. The link is kept
/// when the attendees change and its end still attends, and given back when
/// its end attends no longer. A link to somebody who does not attend is not
/// asked for, nor one the plan has already. In a call of 100 the node asks
/// for no more links than a call holds, and counts the rest by name.
///
/// Would catch: a link asked for by the call and given back by the next change
/// of attendees, which recomputes the plan; and a viewer of a large call that
/// ends up dialling every member.
#[tokio::test(start_paused = true)]
async fn a_link_asked_for_beyond_the_plan_is_kept_while_its_end_attends() {
    let w = World::with_hub(&["alice", "bob"], GroupHub::new());
    let asked: Arc<Asked> = Arc::default();
    let wire = &w.nodes[0].wire;
    wire.set_media_links(asked.clone());
    assert_eq!(wire.join(w.spec(0)).await.unwrap(), JoinOutcome::Started);
    let name = |i: usize| PeerRef::new(format!("node-{i:03}").as_str());
    let me = PeerRef::new("alice");
    let fifty: Vec<PeerRef> = (0..49).map(name).chain([me.clone()]).collect();
    wire.set_call_attendees(fifty.clone()).unwrap();
    let plan = planned_links(&me, &fifty);
    let beyond: Vec<PeerRef> = fifty
        .iter()
        .filter(|p| **p != me && !plan.contains(*p))
        .cloned()
        .collect();
    assert!(beyond.len() >= 19, "alice has no link to {}", beyond.len());
    let far = beyond[0].clone();
    let count = |a: &Asked, what: &str, who: &PeerRef| {
        lock(&a.0)
            .iter()
            .filter(|(w, p)| *w == what && **p == *who.0)
            .count()
    };
    let on_demand = |t: &str| wire.counts().get(t).copied().unwrap_or(0);

    lock(&asked.0).clear();
    let links = OnDemandLinks(Arc::downgrade(&wire.shared));
    links.want(&far);
    links.want(&far);
    links.want(&PeerRef::new("stranger"));
    links.want(plan.iter().next().unwrap());
    assert_eq!(
        *lock(&asked.0),
        vec![("want", far.0.to_string())],
        "asked of the runtime once, and for that link alone"
    );
    assert_eq!(on_demand(token::LINK_ON_DEMAND), 1);

    // Another member goes: the plan is cut again, and the link stays.
    lock(&asked.0).clear();
    let gone = beyond[1].clone();
    let fewer: Vec<PeerRef> = fifty.iter().filter(|p| **p != gone).cloned().collect();
    wire.set_call_attendees(fewer.clone()).unwrap();
    assert_eq!(count(&asked, "release", &far), 0, "its end still attends");
    assert!(lock(&wire.shared.wanted).contains(&far));
    // Its end goes: the link is given back, and is not asked for again.
    lock(&asked.0).clear();
    let without: Vec<PeerRef> = fewer.iter().filter(|p| **p != far).cloned().collect();
    wire.set_call_attendees(without).unwrap();
    assert_eq!(count(&asked, "release", &far), 1);
    assert!(lock(&wire.shared.on_demand).is_empty());
    links.want(&far);
    assert_eq!(count(&asked, "want", &far), 0, "it attends no longer");

    // A call of 100: no more links are wanted than a call holds.
    let hundred: Vec<PeerRef> = (0..99).map(name).chain([me.clone()]).collect();
    wire.set_call_attendees(hundred.clone()).unwrap();
    for p in &hundred {
        if *p != me {
            links.want(p);
        }
    }
    assert_eq!(
        lock(&wire.shared.wanted).len(),
        crate::call::recv::MAX_LINKS
    );
    assert!(on_demand(token::LINKS_ON_DEMAND_FULL) > 0);
}

/// `n` names for a large call, each with a key of its own: [`seed_of`] gives a
/// name one of 128 keys, and two members of one key are one member to every
/// check of a signature.
fn many(n: usize) -> Vec<&'static str> {
    let mut seen = HashSet::new();
    let mut names: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while names.len() < n {
        let name = format!("m{i:04}");
        i += 1;
        if seen.insert(seed_of(&name)) {
            names.push(Box::leak(name.into_boxed_str()));
        }
    }
    names
}

/// What the hosts of a large call were handed: frames by node, stream and
/// layer cell.
type Handed = Arc<Mutex<HashMap<(usize, StreamId, (u8, u8, u8)), u64>>>;

/// What the hosts of a stream's viewers were handed: for each node how many
/// pictures, and when the first of them was sent.
type Heard = Arc<Mutex<Vec<(u64, Option<u64>)>>>;

/// The layer above the base one, which a whole picture has and a small one
/// has not.
const UPPER: Layer = Layer {
    spatial: 1,
    temporal: 0,
    quality: 0,
};

/// The nodes of a large call, linked as the call's cut says and no further.
/// They are not in the call yet ([`World::join_all`]).
async fn large_world(n: usize) -> (World, usize) {
    let names = many(n);
    let mut w = World::new(&names).await;
    let all: Vec<PeerRef> = names.iter().map(|n| PeerRef::new(n)).collect();
    let mut links = 0;
    for (a, me) in all.iter().enumerate() {
        // In the order of the members: a set has none, and the order the
        // links come up in is part of the run.
        let mut to: Vec<usize> = planned_links(me, &all)
            .iter()
            .map(|l| all.iter().position(|p| p == l).unwrap())
            .filter(|b| a < *b)
            .collect();
        to.sort_unstable();
        for b in to {
            w.connect(a, b).await;
            links += 1;
        }
    }
    (w, links)
}

/// The refusals the nodes of a large call counted, summed by name.
fn refused(w: &World) -> BTreeMap<&'static str, u64> {
    let mut all: BTreeMap<&'static str, u64> = BTreeMap::new();
    for n in &w.nodes {
        for (name, c) in n.wire.call_counters() {
            if c > 0 && crate::call::api::is_refusal(name) {
                *all.entry(name).or_insert(0) += c;
            }
        }
    }
    all
}

/// What the calls of a large world asked of the runtime's media links: the
/// node and the peer of each link wanted.
type Dials = Arc<Mutex<Vec<(usize, String)>>>;

/// One node's media links in a large world. What its call asks for is written
/// down, and the run brings up the links that are not there yet.
struct Dialled(usize, Dials);
impl MediaLinks for Dialled {
    fn want(&self, peer: &PeerRef, _room: &RoomRef) {
        lock(&self.1).push((self.0, peer.0.to_string()));
    }
    fn release(&self, _peer: &PeerRef) {}
}

/// What a run of a class found in the five seconds it counted.
struct Class {
    /// Pictures each member sent.
    sent: u64,
    /// The students the teacher's host is short of, with what it was handed.
    short: Vec<(usize, u64)>,
    /// The students whose host is short of the teacher: small, whole.
    blind: Vec<(usize, u64, u64)>,
    /// Pictures of other students the students' hosts were handed.
    unasked: u64,
    /// Words of a host that were refused.
    failed: usize,
    /// The links that came up because a call asked for them: the node that
    /// asked, and the peer.
    dialled: Vec<(usize, usize)>,
    /// Each voice of the class, and who was short of it.
    deaf: Vec<Voice>,
}

/// One voice of a class: who speaks, the sound frames sent in the seconds
/// counted, and the listeners that were handed fewer than nine in ten of
/// them, with what they were handed.
type Voice = (usize, u64, Vec<(usize, u64)>);

/// What a run of a class is given.
#[derive(Clone, Copy)]
struct ClassRun {
    /// Whether the devices pass on a stream that is not their own.
    relay: bool,
    /// A student that speaks beside the teacher. Every other student takes
    /// that student's sound alone.
    speaker: Option<usize>,
}

/// Whoever speaks in a class sends a sound frame of 60 bytes so often (ms), as
/// the hosts do.
const CLASS_SOUND_MS: u64 = 20;

/// The teacher of a class is its first member.
const TEACHER: usize = 0;

/// `rounds` pictures from every member of a class, five a second: 200 bytes
/// small, and from the teacher 600 more. After each, the links the calls asked
/// the runtime for and that are not up come up, and are written to `dialled`.
async fn class_pictures(
    w: &mut World,
    streams: &[StreamId],
    dials: &Dials,
    dialled: &mut Vec<(usize, usize)>,
    rounds: u64,
) {
    for _ in 0..rounds {
        for (i, node) in w.nodes.iter().enumerate() {
            let push = |layer: Layer, len: usize| {
                node.wire
                    .push_media(
                        streams[i],
                        MediaFrame {
                            codec: CodecClass::Svc,
                            layer,
                            bytes: vec![0xAB; len],
                            capture_ms: node.clock.now_ms(),
                        },
                    )
                    .unwrap();
            };
            push(Layer::BASE, 200);
            if i == TEACHER {
                push(UPPER, 600);
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let asked: Vec<(usize, String)> = std::mem::take(&mut *lock(dials));
        for (a, name) in asked {
            let Some(b) = w.nodes.iter().position(|x| x.name == name) else {
                continue;
            };
            if a != b && !w.ends.contains_key(&(a, b)) {
                w.connect(a.min(b), a.max(b)).await;
                dialled.push((a, b));
            }
        }
    }
}

/// A class with whole call nodes: the nodes of `w`, linked and not yet in the
/// call. Every student sends a small picture five times a second and shows
/// the teacher alone; the teacher sends a whole picture and shows every
/// student small. The teacher speaks: its stream carries sound as well, one
/// stream with both, as a host publishes a camera with a microphone. After
/// twenty seconds, five are counted. A link that a call asks the runtime for
/// comes up.
async fn class_over_the_wire(w: &mut World, run: ClassRun) -> Class {
    let ClassRun { relay, speaker } = run;
    let n = w.nodes.len();
    let names: Vec<PeerRef> = w.nodes.iter().map(|n| PeerRef::new(n.name)).collect();
    let dials: Dials = Arc::default();
    for (i, node) in w.nodes.iter().enumerate() {
        node.wire
            .set_media_links(Arc::new(Dialled(i, Arc::clone(&dials))));
    }
    w.join_all().await;
    if !relay {
        for node in &w.nodes {
            node.wire.set_call_relay(false).unwrap();
        }
    }

    // Each node's host: it counts the frames it is handed, and says what it
    // shows of each stream as the stream is bound.
    let handed: Handed = Arc::default();
    let sound_ms = CLASS_SOUND_MS;
    let voices: Vec<usize> = std::iter::once(TEACHER).chain(speaker).collect();
    // The sound frames each host is handed of each stream, and those each
    // voice sent.
    let heard: Arc<Mutex<HashMap<(usize, StreamId), u64>>> = Arc::default();
    let spoken: Arc<Mutex<HashMap<usize, u64>>> = Arc::default();
    let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for (i, node) in w.nodes.iter().enumerate() {
        let (wire, handed, heard) = (node.wire.clone(), Arc::clone(&handed), Arc::clone(&heard));
        tokio::spawn(async move {
            while let Some(f) = wire.next_call_frame().await {
                if f.codec == CodecClass::Opaque {
                    *lock(&heard).entry((i, f.stream)).or_insert(0) += 1;
                    continue;
                }
                let cell = (f.layer.spatial, f.layer.temporal, f.layer.quality);
                *lock(&handed).entry((i, f.stream, cell)).or_insert(0) += 1;
            }
        });
        let (wire, failed) = (node.wire.clone(), Arc::clone(&failed));
        let teacher = names[TEACHER].clone();
        let speaks = speaker.map(|s| names[s].clone());
        tokio::spawn(async move {
            while let Some(e) = wire.next_call_event().await {
                let WireEvent::Call {
                    event:
                        CallEvent::TrackBound {
                            stream, publisher, ..
                        },
                    ..
                } = e
                else {
                    continue;
                };
                let said = if i == TEACHER {
                    wire.subscribe_track(stream, Some(LayerPolicy::BLINKING_DOT))
                } else if publisher == teacher {
                    Ok(())
                } else if Some(&publisher) == speaks.as_ref() {
                    wire.subscribe_track(stream, Some(LayerPolicy::SOUND_ONLY))
                } else {
                    wire.unsubscribe_track(stream)
                };
                if said.is_err() {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    let mut streams = Vec::new();
    for (i, node) in w.nodes.iter().enumerate() {
        let codecs = if voices.contains(&i) {
            CodecMap::new([CodecToken::Av1, CodecToken::Opus])
        } else {
            CodecMap::new([CodecToken::Av1])
        };
        let s = node
            .wire
            .publish_track(codecs.unwrap(), Framing::Fragments, StreamKind::Media)
            .await
            .unwrap();
        streams.push(s);
    }
    for v in &voices {
        let (v, stream, spoken) = (*v, streams[*v], Arc::clone(&spoken));
        let (wire, clock) = (w.nodes[v].wire.clone(), Arc::clone(&w.nodes[v].clock));
        tokio::spawn(async move {
            loop {
                let frame = MediaFrame {
                    codec: CodecClass::Opaque,
                    layer: Layer::BASE,
                    bytes: vec![0x5A; usize::try_from(3 * sound_ms).unwrap_or(60)],
                    capture_ms: clock.now_ms(),
                };
                if wire.push_media(stream, frame).is_ok() {
                    *lock(&spoken).entry(v).or_insert(0) += 1;
                }
                tokio::time::sleep(Duration::from_millis(sound_ms)).await;
            }
        });
    }
    let mut dialled = Vec::new();
    class_pictures(w, &streams, &dials, &mut dialled, 100).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = lock(&handed).clone();
    let (heard_before, spoken_before) = (lock(&heard).clone(), lock(&spoken).clone());
    let sent = 25;
    class_pictures(w, &streams, &dials, &mut dialled, sent).await;
    let spoken_after = lock(&spoken).clone();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = lock(&handed).clone();
    let heard_after = lock(&heard).clone();
    // Each voice: what it sent in the seconds counted, and who was handed
    // fewer than nine in ten of that. The second after them lets the last
    // frames arrive, and more come in it, so a listener may hold more.
    let deaf: Vec<Voice> = voices
        .iter()
        .map(|v| {
            let of = |m: &HashMap<usize, u64>| m.get(v).copied().unwrap_or(0);
            let said = of(&spoken_after) - of(&spoken_before);
            let got = |i: usize| {
                let k = (i, streams[*v]);
                let of = |m: &HashMap<(usize, StreamId), u64>| m.get(&k).copied().unwrap_or(0);
                of(&heard_after) - of(&heard_before)
            };
            let short = (0..n)
                .filter(|i| i != v)
                .map(|i| (i, got(i)))
                .filter(|(_, c)| *c * 10 < said * 9)
                .collect();
            (*v, said, short)
        })
        .collect();
    let got = |node: usize, stream: usize, layer: Layer| {
        let k = (
            node,
            streams[stream],
            (layer.spatial, layer.temporal, layer.quality),
        );
        after.get(&k).copied().unwrap_or(0) - before.get(&k).copied().unwrap_or(0)
    };
    let students = || (0..n).filter(|i| *i != TEACHER);
    Class {
        sent,
        short: students()
            .map(|s| (s, got(TEACHER, s, Layer::BASE)))
            .filter(|(_, c)| *c != sent)
            .collect(),
        blind: students()
            .map(|s| (s, got(s, TEACHER, Layer::BASE), got(s, TEACHER, UPPER)))
            .filter(|(_, b, u)| *b != sent || *u != sent)
            .collect(),
        unasked: students()
            .flat_map(|s| students().filter(move |t| *t != s).map(move |t| (s, t)))
            .map(|(s, t)| got(s, t, Layer::BASE))
            .sum(),
        failed: failed.load(Ordering::Relaxed),
        dialled,
        deaf,
    }
}

/// What every run of a class has to show: the teacher's host is handed every
/// picture of every student, every student's host every picture of the
/// teacher, whole, no student's host a picture of another student, everybody
/// at least nine in ten of the sound of whoever speaks, and no word of a host
/// is refused.
fn assert_class(c: &Class, w: &World) {
    let sent = c.sent;
    println!(
        "voices (who, sound frames sent in 5 s, listeners handed fewer than nine in ten): {:?}",
        c.deaf
    );
    for (who, said, short) in &c.deaf {
        assert!(*said > 0, "member {who} said nothing");
        assert!(
            short.is_empty(),
            "of {said} sound frames of member {who} (listener, frames handed): {short:?}\n{:?}",
            refused(w)
        );
    }
    assert!(
        c.short.is_empty(),
        "of {sent} pictures the teacher was handed (student, pictures): {:?}\n{:?}",
        c.short,
        refused(w)
    );
    assert!(
        c.blind.is_empty(),
        "of {sent} pictures of the teacher (student, small, whole): {:?}\n{:?}",
        c.blind,
        refused(w)
    );
    assert_eq!(
        c.unasked, 0,
        "a student's host was handed another student's pictures"
    );
    assert_eq!(c.failed, 0, "a host's word was refused");
}

/// **A class of 50 over the nodes' own wire: the teacher shows every student,
/// and every student the teacher.** The same call as
/// `call::core::tests::big::a_class_of_fifty_the_teacher_shows_every_student`,
/// with what that run leaves out: each member is a whole call of a node, with
/// its keys, its group, its sender and its pacer; each link is keyed by the
/// real handshake and sealed; a picture is cut into chunks, signed, sealed for
/// the hop, opened and put together again. The links are those of the call's
/// cut, 16 to 21 a member, so most students have no link to the teacher.
///
/// Every student sends a small picture five times a second and shows the
/// teacher alone; the teacher sends a whole picture with sound, a frame
/// every 20 ms, and shows every student small. After the call has settled, in
/// five seconds the teacher's host is handed every picture of every student,
/// every student's host every picture of the teacher, whole, and at least
/// nine in ten of the teacher's sound, and no student's host a picture of
/// another student. No call asks the runtime for a link beyond those of its
/// plan.
///
/// Would catch, beside what the run of the cores catches: a bound of the
/// node's wire sized for 16 members (a link's queue of control messages, the
/// frames a host has not read); a binding or an ask lost on a full queue and
/// not said again; and a relay that cannot seal 49 streams for a hop.
#[tokio::test(start_paused = true)]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
async fn a_class_of_fifty_over_the_nodes_wire_the_teacher_shows_every_student() {
    let (mut w, links) = large_world(50).await;
    let run = ClassRun {
        relay: true,
        speaker: None,
    };
    let c = class_over_the_wire(&mut w, run).await;
    println!(
        "class of 50 over the wire: {links} links; {} pictures each in 5 s; the teacher is short of {} \
         students; {} students are short of the teacher; links asked for beyond the plan: {}; refusals \
         counted: {:?}",
        c.sent,
        c.short.len(),
        c.blind.len(),
        c.dialled.len(),
        refused(&w),
    );
    assert_class(&c, &w);
    assert!(
        c.dialled.is_empty(),
        "where the devices relay no link is asked for beyond the plan (node, peer): {:?}",
        c.dialled
    );
}

/// **A student speaks in a class of 50, over the nodes' own wire.** The class
/// above, and student 7 speaks beside the teacher: its stream carries sound
/// too. Every other student takes that student's sound alone, and the
/// teacher shows it small as before.
///
/// Everybody is handed at least nine in ten of both voices, and no student's
/// host a picture of another student: not the students either whose devices
/// pass the speaker's picture on to the teacher.
///
/// Would catch: a node that hands its own host the layers it takes of a
/// stream for others, 175 pictures of the speaker in five seconds to hosts
/// that had asked for the sound alone (CIRISEdge#1334); and a relay that
/// passes on the picture and not the sound.
#[tokio::test(start_paused = true)]
#[ignore = "the class with a student who speaks (CIRISEdge#1334): slow, run with --ignored"]
async fn a_class_of_fifty_over_the_nodes_wire_hears_a_student_who_speaks() {
    const SPEAKER: usize = 7;
    let (mut w, links) = large_world(50).await;
    let run = ClassRun {
        relay: true,
        speaker: Some(SPEAKER),
    };
    let c = class_over_the_wire(&mut w, run).await;
    println!(
        "class of 50 over the wire, student {SPEAKER} speaks: {links} links; {} pictures each in 5 s; links \
         asked for beyond the plan: {:?}; refusals counted: {:?}",
        c.sent,
        c.dialled,
        refused(&w),
    );
    assert_eq!(c.deaf.len(), 2, "the teacher and the student speak");
    assert_class(&c, &w);
}

/// **A class of 50 whose devices pass nothing on, over the nodes' own wire.**
/// The class above with every device's relaying off, as phones have it today.
/// No ask finds a way: nobody takes a stream for a neighbour. After five
/// seconds a call that shows a stream nobody offers asks its node for a link
/// to the stream's publisher, the node asks the runtime's media links, and
/// the link comes up. The teacher ends with a link to every student, shows
/// all 49, and all 49 show the teacher. No student asks for a link to another
/// student.
///
/// Would catch, beside what the run of the cores catches: the ask for a link
/// that the call makes and the node does not pass to the runtime; and a link
/// that comes up outside the call's plan and is given no leg.
#[tokio::test(start_paused = true)]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
async fn a_class_of_fifty_whose_devices_pass_nothing_on_over_the_nodes_wire() {
    const N: usize = 50;
    let (mut w, links) = large_world(N).await;
    let planned = (1..N)
        .filter(|b| w.ends.contains_key(&(TEACHER, *b)))
        .count();
    let run = ClassRun {
        relay: false,
        speaker: None,
    };
    let c = class_over_the_wire(&mut w, run).await;
    let of_teacher = (1..N)
        .filter(|b| w.ends.contains_key(&(TEACHER, *b)))
        .count();
    println!(
        "class of {N} over the wire, nobody relays: {links} links by the plan, {planned} of them the teacher's; \
         {} more came up because a call asked; {} pictures each in 5 s; the teacher is short of {} students; {} \
         students are short of the teacher; refusals counted: {:?}",
        c.dialled.len(),
        c.sent,
        c.short.len(),
        c.blind.len(),
        refused(&w),
    );
    assert_class(&c, &w);
    let between: Vec<&(usize, usize)> = c
        .dialled
        .iter()
        .filter(|(a, b)| *a != TEACHER && *b != TEACHER)
        .collect();
    assert!(
        between.is_empty(),
        "a student asked for a link to another student (node, peer): {between:?}"
    );
    assert_eq!(of_teacher, N - 1, "the teacher's links");
}

/// **One slow phone's stream over the nodes' own wire: 100 viewers, and the
/// phone sends one copy.** The same call as
/// `call::core::tests::big::one_phones_stream_reaches_a_hundred_viewers_over_one_copy`
/// with whole calls of nodes, real keys and sealed links. Everything the phone
/// sends, to anybody, goes through an uplink of 300 kbit/s, which one copy of
/// the stream fits in and two do not. Nobody tells the phone so: its pacer
/// reads the line as a node's does, and its call reads the pacer's budget
/// through the node's own gauges. Its encoder does as the call tells it: a
/// picture is no larger than the target leaves room for, and the run holds
/// that it is never told to make one smaller. The links are those of the
/// call's cut, so most viewers have no link to the phone and none to the
/// member it sends to.
///
/// The camera's best is the least the call names while a camera is on,
/// 100 kbit/s (`fair::LEAST_TARGET_BPS`): 892 bytes 14 times a second, 213
/// kbit/s on the line. Up to 2027-01-02 it made 700 bytes, and of that
/// picture two copies fit the line, so the run did not have the phone it
/// names. `PICTURE=700` is that run still, as a measurement: the phone sends
/// to two, and after two clean seconds lets two more in as standbys, which
/// are sent a picture of one layer whole; the line fills and it gives three
/// up within the second.
///
/// Why 300 and not less: a line that leaves sound and picture less than
/// 100 kbit/s is told after 12 seconds to switch its camera off
/// (`fair::VOICE_ALONE_BPS`), in a call of any size, and 220 kbit/s is such
/// a line here: of what it carries, datagram framing takes about a fifth,
/// control a twelfth, and seals, signatures and chunk headers about two
/// fifths of the rest.
///
/// One thing the run says for the world it runs in: how old the oldest
/// unproved control message on each of the phone's links is. On a real line
/// control messages wait in the same queue as the pictures, and that age is
/// how a node's call learns its uplink is full; here they go beside the
/// modelled line, so the run sets the age to the length of the uplink's queue.
///
/// Would catch, beside what the run of the cores catches: a node whose call
/// does not hear what its pacer found, so that the phone sends a copy to
/// every link that asks; and a relay that passes the stream on slower than it
/// comes.
#[tokio::test(start_paused = true)]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
async fn one_phones_stream_over_the_nodes_wire_reaches_a_hundred_viewers_over_one_copy() {
    phones_stream(PhoneRun::default()).await;
}

/// **The phone's one relay stops, and the stream comes back.** The same call
/// as the run above. At the twelfth second the one member the phone sends to
/// stops as a device does that loses its power: nothing of it arrives any
/// more, nothing reaches it, its links stay up and nobody is told
/// ([`World::stop`]). Every path to the stream ran through it.
///
/// The phone's sender reads the far end of that leg as silent five seconds
/// on and tells the call, which gives the member up and lets the next one
/// in. The viewers that took the stream from it ask it again, get no answer,
/// and look for another way. The run holds that the phone gave one member up
/// as silent, that it sends to nobody for two seconds at most, and that
/// every viewer that lives is handed a picture in every second from
/// [`BACK_AFTER_S`] seconds after the stop.
///
/// Would catch: a member that leaves a sender's books only when it
/// unsubscribes, its link closes or the uplink is short, so that a phone
/// went on sending its one copy to a relay that had stopped and refused
/// everybody else; a viewer that reads a relay that stopped as a stream with
/// nothing to say; and a viewer that asks a standby that stopped to take
/// over, for good (CIRISEdge#1332). Before these, nobody was handed a
/// picture again for as long as the relay's links stayed up.
#[tokio::test(start_paused = true)]
#[ignore = "the phone's stream with its relay stopped (CIRISEdge#1332): slow, run with --ignored"]
async fn one_phones_stream_over_the_nodes_wire_comes_back_when_its_relay_stops() {
    let stop = Some(12);
    phones_stream(PhoneRun {
        stop,
        ..PhoneRun::default()
    })
    .await;
}

/// The phone's stream with the sound a live stream has: one stream with a
/// picture and a sound frame of 60 bytes every 20 ms, as a host publishes a
/// camera with a microphone, and the encoder leaves the sound's 24 kbit/s out
/// of what it is told when it sizes a picture. The phone's line is 400 kbit/s.
///
/// The run holds what the run without sound holds, and that the phone is
/// never told less than the least target with a picture in it, and that from
/// the sixth second every viewer is handed at least nine in ten of each
/// second's sound.
///
/// On the 300 kbit/s line of the run without sound this one does not hold:
/// a sound frame is a chunk of its own, 60 bytes of sound go out as 313 on
/// the line, and the phone is told the voice alone for seven of its thirty
/// seconds (CIRISEdge#1333). `LINE=300` shows it.
#[tokio::test(start_paused = true)]
#[ignore = "the phone's stream with sound (CIRISEdge#1333): slow, run with --ignored"]
async fn one_phones_stream_with_sound_over_the_nodes_wire_reaches_a_hundred_viewers() {
    let run = PhoneRun {
        sound_ms: 20,
        line_kbps: 400,
        ..PhoneRun::default()
    };
    phones_stream(run).await;
}

/// What a run of the phone's stream is given.
#[derive(Clone, Copy, Default)]
struct PhoneRun {
    /// The second at which the member the phone sends the most to stops.
    stop: Option<u32>,
    /// A sound frame on the phone's stream every so many ms, 3 bytes for each
    /// (24 kbit/s); 0 is a picture and no sound.
    sound_ms: u64,
    /// The phone's line in kbit/s; 0 is the 300 of the release's run.
    line_kbps: u64,
}

/// How long after the relay stopped every viewer that lives is handed a
/// picture in every second again.
const BACK_AFTER_S: usize = 12;

/// The phone's stream with whole nodes.
async fn phones_stream(run: PhoneRun) {
    // When, what it had counted, the legs it sent to, what stood on its line
    // (for good, and now), and what its budget left media (kbit/s).
    type Change = (u64, Vec<u64>, Vec<usize>, Option<(u64, u64)>, Option<u64>);
    // The pacer's rate and what it leaves media (kbit/s), the pictures'
    // chunks that wait in it, and those thrown away as old and as too many.
    type Paced = (Option<u64>, Option<u64>, u32, u64, u64);
    const N: usize = 101;
    const PHONE: usize = 0;
    // 14 pictures a second of 892 bytes: 100 kbit/s of media, some 170 on the
    // wire and 213 on the line with each datagram's framing.
    const LINE_BPS: u64 = 300_000;
    const BEST: u64 = crate::call::fair::LEAST_TARGET_BPS / 8 / 14;
    const LAST: u32 = 42;
    // The sound of a stream that has one, bit/s.
    const SOUND_BPS: u64 = 24_000;
    // `LOG=ciris_edge::alm_decision=debug` writes every tree's decisions.
    if let Ok(filter) = std::env::var("LOG") {
        let log = tracing_subscriber::fmt().with_env_filter(filter);
        let _ = log.with_ansi(false).try_init();
    }
    // Another phone, for a measurement: `LINE=220` is its line in kbit/s and
    // `PICTURE=700` the largest picture its camera makes, in bytes. What the
    // release has to hold is the run with neither set.
    let from_env = |name: &str, or: u64| {
        let v = std::env::var(name).ok();
        v.and_then(|v| v.parse::<u64>().ok()).unwrap_or(or)
    };
    let line = if run.line_kbps == 0 {
        LINE_BPS / 1_000
    } else {
        run.line_kbps
    };
    let line_bps = 1_000 * from_env("LINE", line);
    let largest = from_env("PICTURE", BEST);
    // `STOP=20` stops the member the phone sends the most to at another
    // second, for a measurement. The member that stopped is not counted as a
    // viewer.
    let stop_at = u32::try_from(from_env("STOP", u64::MAX)).ok().or(run.stop);
    // `SECONDS=45` makes the run longer, for a measurement.
    let pictures = 14 * u32::try_from(from_env("SECONDS", 30)).unwrap_or(30);
    // `SOUND=60`: a sound frame every 60 ms on the phone's stream, for a
    // measurement; it is 24 kbit/s of sound whatever the frame. It is one
    // stream with picture and sound, as a host publishes a camera with a
    // microphone.
    let sound_ms = from_env("SOUND", run.sound_ms);
    let with_sound = sound_ms > 0;
    // What the least target with a picture in it leaves a picture beside the
    // sound, in bytes.
    let least = (crate::call::fair::LEAST_TARGET_BPS - SOUND_BPS) / 8 / 14;
    let mut stopped: Option<usize> = None;
    let (w, links) = large_world(N).await;
    for to in w.nodes.iter().skip(1) {
        let model = crate::mesh::link::mem::DatagramModel {
            rate_bps: Some(line_bps),
            uplink: true,
            overhead: 97,
            max_age_ms: 8_000,
            ..Default::default()
        };
        w.net
            .set_datagram_model(w.nodes[PHONE].hash, to.hash, model);
    }
    w.hear_the_line();
    w.join_all().await;
    // Each host counts the pictures it is handed, and keeps when the first
    // of them was sent.
    let heard: Heard = Arc::new(Mutex::new(vec![(0, None); N]));
    // The sound frames each host is handed.
    let sounds: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![0; N]));
    for (i, n) in w.nodes.iter().enumerate() {
        let (wire, heard, sounds) = (n.wire.clone(), Arc::clone(&heard), Arc::clone(&sounds));
        tokio::spawn(async move {
            while let Some(f) = wire.next_call_frame().await {
                if f.codec == CodecClass::Opaque {
                    lock(&sounds)[i] += 1;
                    continue;
                }
                let mut h = lock(&heard);
                h[i].0 += 1;
                h[i].1.get_or_insert(f.source_ms);
            }
        });
    }
    let phone = &w.nodes[PHONE];
    tokio::time::sleep(Duration::from_millis(300)).await;
    let codecs = if with_sound {
        CodecMap::new([CodecToken::Av1, CodecToken::Opus])
    } else {
        CodecMap::new([CodecToken::Av1])
    };
    let stream = phone
        .wire
        .publish_track(codecs.unwrap(), Framing::Fragments, StreamKind::Media)
        .await
        .unwrap();
    if with_sound {
        let (wire, clock) = (phone.wire.clone(), Arc::clone(&phone.clock));
        tokio::spawn(async move {
            loop {
                let frame = MediaFrame {
                    codec: CodecClass::Opaque,
                    layer: Layer::BASE,
                    bytes: vec![0x5A; usize::try_from(3 * sound_ms).unwrap_or(60)],
                    capture_ms: clock.now_ms(),
                };
                let _ = wire.push_media(stream, frame);
                tokio::time::sleep(Duration::from_millis(sound_ms)).await;
            }
        });
    }
    // The phone's encoder does as it is told, as a phone's does: a picture is
    // as large as the target the call names leaves for 14 of them a second, and
    // never larger than its camera's best.
    let target = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    {
        let (wire, target) = (phone.wire.clone(), Arc::clone(&target));
        tokio::spawn(async move {
            while let Some(e) = wire.next_call_event().await {
                if let WireEvent::Call {
                    event: CallEvent::TargetBitrate { bps },
                    ..
                } = e
                {
                    target.store(bps, Ordering::Relaxed);
                }
            }
        });
    }
    // What the phone's link layer would read on such a line. A control message
    // goes through the same uplink as the pictures and is proved when it is
    // through, so the oldest unproved one on every link is as old as the queue
    // on the uplink is long. In this world the control messages go beside the
    // modelled line, so the run says it for them.
    {
        let (net, mem, hash) = (w.net.clone(), phone.mem.clone(), phone.hash);
        let links: Vec<LinkHandle> = (1..N)
            .filter_map(|b| w.ends.get(&(PHONE, b)).map(|e| e.link))
            .collect();
        tokio::spawn(async move {
            loop {
                let queue = u32::try_from(net.uplink_wait_ms(hash)).unwrap_or(u32::MAX);
                for l in &links {
                    mem.set_link_gauges(*l, Some(1), (queue >= 50).then_some(queue));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
    }
    let began = phone.clock.now_ms();
    let counts = || -> Vec<u64> { lock(&heard).iter().map(|h| h.0).collect() };
    // For each second: to how many members the phone sent media, the bytes of
    // a picture, how many viewers were handed a picture in it, how long the
    // queue on the uplink was, and what the far ends said of the line.
    let mut queued: Vec<u64> = Vec::new();
    let mut far_ends: Vec<Option<(u64, u64)>> = Vec::new();
    // What the phone's pacer held to: the rate in force and what it leaves
    // media (kbit/s), the pictures' chunks that wait in it, and those it has
    // thrown away as too old and as too many.
    let mut paced: Vec<Paced> = Vec::new();
    let mut copies: Vec<usize> = Vec::new();
    let mut sizes: Vec<usize> = Vec::new();
    // The target the call named, kbit/s: none before the first.
    let mut targets: Vec<Option<u64>> = Vec::new();
    let mut seeing: Vec<usize> = Vec::new();
    // Of the sound: how many viewers were handed at least nine in ten of a
    // second's frames, and how many any.
    let most_of = 900 / sound_ms.max(1);
    let mut hearing: Vec<(usize, usize)> = Vec::new();
    let mut sound_second = lock(&sounds).clone();
    let mut before = counts();
    let mut second = counts();
    // Each change at the phone's tree, and of the legs it sent to in the
    // second before.
    let watched = [
        "alm_admit",
        "alm_shed",
        "alm_line_bound",
        "alm_no_room",
        "alm_uplink_stall",
        "alm_child_silent",
    ];
    let mut changes: Vec<Change> = Vec::new();
    for t in 0..pictures {
        if t == pictures - LAST {
            before = counts();
        }
        if stop_at == Some(t / 14) && stopped.is_none() {
            let legs = phone.wire.call_leg_stats();
            let most = legs.iter().max_by_key(|l| l.send_bps);
            let named = |l: &LegStats| w.nodes.iter().position(|n| *n.name == *l.member.0);
            if let Some(i) = most.and_then(named) {
                w.stop(i);
                stopped = Some(i);
            }
        }
        let all = phone.wire.call_counters();
        let now: Vec<u64> = watched
            .iter()
            .map(|k| all.get(k).copied().unwrap_or(0))
            .collect();
        let to: Vec<usize> = phone
            .wire
            .call_leg_stats()
            .iter()
            .enumerate()
            .filter(|(_, l)| l.send_bps > 10_000)
            .map(|(i, _)| i)
            .collect();
        if changes
            .last()
            .is_none_or(|(_, was, legs, _, _)| *was != now || *legs != to)
        {
            changes.push((
                phone.clock.now_ms().saturating_sub(began),
                now,
                to,
                phone.wire.line().map(|l| (l.queue_ms, l.now_ms)),
                phone.budget.borrow().media_bps.map(|b| b / 1_000),
            ));
        }
        let told = target.load(Ordering::Relaxed);
        // The target is for sound and picture together: what the sound takes
        // is not the picture's.
        let left = told.saturating_sub(if with_sound { SOUND_BPS } else { 0 });
        let len = usize::try_from((left / 8 / 14).clamp(100, largest)).unwrap();
        phone
            .wire
            .push_media(
                stream,
                MediaFrame {
                    codec: CodecClass::Svc,
                    layer: Layer::BASE,
                    bytes: vec![0xAB; len],
                    capture_ms: phone.clock.now_ms(),
                },
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(70)).await;
        if t % 14 == 13 {
            let legs = phone.wire.call_leg_stats();
            copies.push(legs.iter().filter(|l| l.send_bps > 10_000).count());
            sizes.push(len);
            targets.push((told != u64::MAX).then_some(told / 1_000));
            let now = counts();
            seeing.push((1..N).filter(|i| now[*i] > second[*i]).count());
            second = now;
            let now = lock(&sounds).clone();
            let got = |i: usize| now[i] - sound_second[i];
            hearing.push((
                (1..N).filter(|i| got(*i) >= most_of).count(),
                (1..N).filter(|i| got(*i) > 0).count(),
            ));
            sound_second = now;
            queued.push(w.net.uplink_wait_ms(phone.hash));
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s
            far_ends.push(phone.wire.line().map(|l| {
                (
                    l.queue_ms,
                    l.through_bps.map_or(0, |b| b.round() as u64 / 1_000),
                )
            }));
            let b = *phone.budget.borrow();
            paced.push((
                b.rate_bps.map(|r| r / 1_000),
                b.media_bps.map(|r| r / 1_000),
                b.queued[2],
                b.stale[2],
                b.overflow[2],
            ));
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = counts();

    let without: Vec<(usize, u64)> = (1..N)
        .filter(|i| Some(*i) != stopped)
        .map(|i| (i, after[i] - before[i]))
        .filter(|(_, c)| *c < 25)
        .collect();
    let most = copies.iter().copied().max().unwrap_or(0);
    let twice = copies.iter().filter(|c| **c > 1).count();
    let never = copies.iter().filter(|c| **c == 0).count();
    let first = lock(&heard)
        .iter()
        .skip(1)
        .filter_map(|h| h.1)
        .max()
        .unwrap_or(0);
    let said: BTreeMap<&'static str, u64> = phone
        .wire
        .call_counters()
        .into_iter()
        .filter(|(_, c)| *c > 0)
        .collect();
    let node_said = phone.wire.counts();
    println!(
        "the phone's tree at each change (ms from the start, {watched:?}, the legs it sent to, what stood on its \
         line for good and now, what its budget left media): {changes:?}"
    );
    if with_sound {
        println!(
            "with sound, a frame every {sound_ms} ms: in each second (viewers handed at least {most_of} sound \
             frames, viewers handed any) {hearing:?}"
        );
    }
    println!(
        "the phone's pacer, each second (rate and media kbit/s, chunks of pictures waiting, thrown away as old, \
         as too many): {paced:?}; the phone's node counted {node_said:?}; its datagrams: {:?}",
        w.net.datagram_stats(phone.hash),
    );
    println!(
        "stream to {} viewers over the wire, the phone's line {} kbit/s, stopped {stopped:?}: {links} links; in each second the phone \
         sent media to {copies:?} \
         members, a picture was {sizes:?} bytes (told {targets:?} kbit/s), {seeing:?} viewers were handed one, {queued:?} ms stood on the \
         uplink, and the far ends said of the line (queue ms, kbit/s through) {far_ends:?}; the last viewer's first \
         picture was sent {} ms after the start; refusals counted: {:?}; the phone counted {said:?}",
        N - 1,
        line_bps / 1_000,
        first.saturating_sub(began),
        refused(&w),
    );
    assert!(
        without.is_empty(),
        "{} of 100 viewers are without the stream (viewer, pictures of the last {LAST}): {without:?}\n{:?}",
        without.len(),
        refused(&w)
    );
    assert!(
        most <= 2 && twice <= 3,
        "the phone sent to {most} members in one second, and to more than one in {twice} seconds: {copies:?}"
    );
    assert!(
        never <= 2,
        "the phone sent to nobody in {never} seconds: {copies:?}"
    );
    if with_sound {
        // The encoder leaves the sound out of what it is told, so a picture
        // is smaller than the camera's best at the least target. Smaller than
        // that is less than the least target: the voice alone.
        let floor = least.min(largest);
        assert!(
            sizes
                .iter()
                .all(|s| u64::try_from(*s).is_ok_and(|s| s >= floor)),
            "the phone was told less than the least target with a picture in it: {sizes:?}"
        );
        let thin: Vec<(usize, (usize, usize))> = hearing
            .iter()
            .copied()
            .enumerate()
            .skip(5)
            .filter(|(_, (most, _))| *most < N - 1)
            .collect();
        assert!(
            thin.is_empty(),
            "from the sixth second not every viewer was handed {most_of} sound frames in every second \
             (second, (viewers that were, viewers handed any)): {thin:?}"
        );
    } else {
        assert!(
            sizes
                .iter()
                .all(|s| u64::try_from(*s).ok() == Some(largest)),
            "the phone was told to make its picture smaller: {sizes:?}"
        );
    }
    let Some(at) = stop_at.and_then(|s| usize::try_from(s).ok()) else {
        return;
    };
    assert!(stopped.is_some(), "nobody was stopped");
    assert_eq!(
        said.get("alm_child_silent"),
        Some(&1),
        "the phone gave one member up as silent: {said:?}"
    );
    let back = seeing.iter().skip(at + BACK_AFTER_S);
    assert!(
        back.clone().all(|n| *n == N - 2),
        "{BACK_AFTER_S} s after the stop not every viewer that lives is handed a picture in every second: {seeing:?}"
    );
    assert!(back.count() >= 3, "the run ends too soon after the stop");
}

/// Two members each in a call of its own, each naming the other as an attendee:
/// no leg comes up, each host is told once, and no link is asked for again.
#[tokio::test(start_paused = true)]
async fn members_of_two_calls_get_no_leg_and_no_redial() {
    let mut w = World::with_hub(&["alice", "bob"], GroupHub::new());
    let asked: Vec<Arc<Asked>> = (0..2).map(|_| Arc::default()).collect();
    for (i, links) in asked.iter().enumerate() {
        w.nodes[i].wire.set_media_links(links.clone());
        let spec = JoinSpec {
            call_id: CallId([u8::try_from(i).unwrap() + 1; 32]),
            opened: true,
            ..w.spec(i)
        };
        assert_eq!(
            w.nodes[i].wire.join(spec).await.unwrap(),
            JoinOutcome::Started
        );
    }
    w.connect(0, 1).await;
    tokio::time::sleep(Duration::from_mins(1)).await;
    for (i, links) in asked.iter().enumerate() {
        let other = w.nodes[1 - i].name;
        let ev = events(&w.nodes[i].wire).await;
        assert!(leg_ups(&ev).is_empty(), "{ev:?}");
        let told = ev
            .iter()
            .filter(|e| matches!(e, WireEvent::Call { event: CallEvent::PeerInOtherCall { peer }, .. } if *peer == PeerRef::new(other)))
            .count();
        assert_eq!(told, 1);
        assert_eq!(w.nodes[i].wire.count(token::LEG_OTHER_CALL), 1);
        assert_eq!(
            *lock(&links.0),
            vec![("want", other.to_owned()), ("release", other.to_owned())]
        );
        assert!(w.nodes[i].wire.call_reach().await.unwrap().is_empty());
    }
    // Bob moves to alice's call: she let him in when she opened it, for he attends, and the
    // one link is a leg.
    w.nodes[1].wire.end_call().unwrap();
    let spec = JoinSpec {
        call_id: CallId([1; 32]),
        opened: false,
        ..w.spec(1)
    };
    assert_eq!(
        w.nodes[1].wire.join(spec).await.unwrap(),
        JoinOutcome::Started
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    for i in 0..2 {
        assert_eq!(leg_ups(&events(&w.nodes[i].wire).await).len(), 1);
    }
}

/// Two members of one call: one leg, checked, named by the call.
#[tokio::test(start_paused = true)]
async fn members_of_one_call_get_one_checked_leg() {
    let mut w = World::with_hub(&["alice", "bob"], GroupHub::new());
    w.nodes[0].wire.join(w.spec(0)).await.unwrap();
    w.nodes[1].wire.join(w.spec(1)).await.unwrap();
    w.connect(0, 1).await;
    tokio::time::sleep(Duration::from_mins(1)).await;
    for i in 0..2 {
        let ev = events(&w.nodes[i].wire).await;
        assert!(matches!(
            leg_ups(&ev)[..],
            [CallEvent::LegUp {
                call_id: CALL,
                call_checked: true,
                ..
            }]
        ));
        assert!(leg_downs(&ev).is_empty());
        assert_eq!(w.nodes[i].wire.count(token::LEG_OTHER_CALL), 0);
    }
}

/// A member that did not open the call asks over the link, is let in, and both
/// hear each other. What the host is told: waiting, started, the first sound
/// with its steps in order.
#[tokio::test(start_paused = true)]
async fn a_joiner_asks_is_let_in_and_hears() {
    let mut w = World::with_hub(&["alice", "bob"], GroupHub::new());
    // Her host has not heard of him: he asks.
    let alone = JoinSpec {
        attendees: vec![PeerRef::new("alice")],
        ..w.spec(0)
    };
    w.nodes[0].wire.join(alone).await.unwrap();
    let sa = w.publish(0).await;
    assert_eq!(
        w.nodes[1].wire.join(w.spec(1)).await.unwrap(),
        JoinOutcome::Waiting {
            cause: token::WAITING_LET_IN
        }
    );
    assert!(matches!(
        w.nodes[1]
            .wire
            .publish_track(
                CodecMap::new([CodecToken::Opus]).unwrap(),
                Framing::None,
                StreamKind::Media
            )
            .await,
        Err(CallWireError::Call(CallError::PublishRefused(
            "call_key_not_held"
        )))
    ));
    w.connect(0, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sb = w.publish(1).await;
    let both = w.spec(0).attendees;
    w.nodes[0].wire.set_call_attendees(both).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 3).await;
    w.talk(1, sb, "b", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..3));
    assert_eq!(texts(&drain(&w.nodes[0].wire).await), series("b", 0..3));
    let ev = events(&w.nodes[1].wire).await;
    assert!(matches!(ev[0], WireEvent::Waiting { .. }));
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(e, WireEvent::Started { .. }))
            .count(),
        1
    );
    let steps: Vec<FirstSound> = ev
        .iter()
        .filter_map(|e| match e {
            WireEvent::FirstSound { steps, .. } => Some(*steps),
            _ => None,
        })
        .collect();
    let [FirstSound {
        knocked_ms: Some(k),
        member_ms: Some(m),
        heard_ms: Some(h),
    }] = steps[..]
    else {
        panic!("{steps:?}");
    };
    assert!(k <= m && m < h, "{k} {m} {h}");
}

/// Nobody is there to let a member in: the join ends by name and the host opens
/// a call of its own.
#[tokio::test(start_paused = true)]
async fn a_join_nobody_answers_ends_by_name_and_a_new_call_opens() {
    let w = World::with_hub(&["alice", "bob"], GroupHub::new());
    w.nodes[1].wire.join(w.spec(1)).await.unwrap();
    tokio::time::sleep(LET_IN_WITHIN.checked_sub(Duration::from_secs(1)).unwrap()).await;
    let ev = events(&w.nodes[1].wire).await;
    assert!(
        matches!(
            ev[..],
            [
                WireEvent::Waiting { .. },
                WireEvent::Call {
                    event: CallEvent::RoomKeeping { .. },
                    ..
                },
                WireEvent::Call {
                    event: CallEvent::Stranded,
                    ..
                }
            ]
        ),
        "still waiting, told what the room says and that nobody is reached: {ev:?}"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(matches!(
        events(&w.nodes[1].wire).await.last(),
        Some(WireEvent::Ended(s)) if s.cause == token::NOT_LET_IN
    ));
    let spec = JoinSpec {
        call_id: CallId([9; 32]),
        opened: true,
        ..w.spec(1)
    };
    assert_eq!(
        w.nodes[1].wire.join(spec).await.unwrap(),
        JoinOutcome::Started
    );
}

/// One opens the call and the other, who attends, is not let in for a while. Would catch: the
/// first told after five seconds that nobody is reached, who then gives the call up for a new
/// one just before the other is in.
#[tokio::test(start_paused = true)]
async fn who_opens_a_call_waits_for_the_other_to_be_let_in() {
    let w = World::with_hub(&["alice", "bob"], GroupHub::new());
    let spec = JoinSpec {
        opened: true,
        ..w.spec(0)
    };
    w.nodes[0].wire.join(spec).await.unwrap();
    tokio::time::sleep(Duration::from_secs(40)).await;
    let stranded = |ev: &[WireEvent]| {
        ev.iter().any(|e| {
            matches!(
                e,
                WireEvent::Call {
                    event: CallEvent::Stranded,
                    ..
                }
            )
        })
    };
    let ev = events(&w.nodes[0].wire).await;
    assert!(!stranded(&ev), "{ev:?}");
    tokio::time::sleep(Duration::from_secs(25)).await;
    let ev = events(&w.nodes[0].wire).await;
    assert!(stranded(&ev), "not for ever: {ev:?}");
}

async fn events(w: &CallWire) -> Vec<WireEvent> {
    let mut v = Vec::new();
    while let Some(e) = w.try_call_event().await {
        v.push(e);
    }
    v
}

fn leg_ups(v: &[WireEvent]) -> Vec<CallEvent> {
    v.iter()
        .filter_map(|e| match e {
            WireEvent::Call {
                event: e @ CallEvent::LegUp { .. },
                ..
            } => Some(e.clone()),
            _ => None,
        })
        .collect()
}

fn leg_downs(v: &[WireEvent]) -> Vec<(String, &'static str)> {
    v.iter()
        .filter_map(|e| match e {
            WireEvent::Call {
                event: CallEvent::LegDown { peer, cause, .. },
                ..
            } => Some((peer.0.to_string(), *cause)),
            _ => None,
        })
        .collect()
}

/// A host that reads nothing stalls nothing: the publisher never waits, the
/// receiver keeps its newest 512 frames and counts what it dropped.
/// `Receive.LoopNeverBlocks`.
#[tokio::test(start_paused = true)]
async fn a_member_whose_host_never_reads_frames_keeps_its_place() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for i in 0..700 {
        w.say(0, sa, &format!("f-{i}"));
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (waiting, dropped) = w.nodes[1].wire.call_frames_waiting();
    assert_eq!(waiting, 512);
    assert!(dropped > 0);
    // And bob can still be heard by alice meanwhile.
    let sb = w.publish(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.say(1, sb, "still here");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(texts(&drain(&w.nodes[0].wire).await).contains(&"still here".to_owned()));
}

/// A member unreachable directly is heard through another member that asked for
/// no frames of the stream: bob opens nothing of alice's and still carries her
/// media to carol. (That a relay needs no key is the core's own witness.)
/// `EnvelopeCost.NoUnverifiedForward`.
#[tokio::test(start_paused = true)]
async fn a_member_unreachable_directly_is_heard_through_a_relay() {
    // Alice and carol have no link.
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.connect(1, 2).await;
    w.join_all().await;
    let sa = w.publish(0).await;
    // Bob asks for no frames of it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.nodes[1].wire.unsubscribe_track(sa).unwrap();
    // Carol learns of the stream through bob, then picks him as her parent.
    tokio::time::sleep(Duration::from_secs(8)).await;
    w.talk(0, sa, "relayed", 10).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let heard = texts(&drain(&w.nodes[2].wire).await);
    assert_eq!(
        heard,
        series("relayed", 0..10),
        "carol opened what bob carried"
    );
    assert!(
        drain(&w.nodes[1].wire).await.is_empty(),
        "bob delivered nothing"
    );
}

/// A call start waits for a store that cannot say yet, by name, and is never
/// refused; it starts when the store answers. A store that says no refuses by
/// name, and a second call is refused while one runs.
#[tokio::test(start_paused = true)]
async fn a_call_start_waits_for_the_store_and_is_never_refused_for_waiting() {
    let w = World::new(&["alice", "bob"]).await;
    w.members.unavailable.store(true, Ordering::SeqCst);
    let out = w.nodes[0].wire.join(w.spec(0)).await.unwrap();
    assert_eq!(
        out,
        JoinOutcome::Waiting {
            cause: "call_store_unavailable"
        }
    );
    assert!(w.nodes[0].wire.start_pending());
    assert!(matches!(
        w.nodes[0].wire.try_call_event().await,
        Some(WireEvent::Waiting { .. })
    ));
    assert!(w.nodes[0].wire.call_reach().await.is_err(), "no call yet");
    // Still waiting, still not refused.
    w.nodes[0].wire.retry_pending().await;
    assert!(w.nodes[0].wire.start_pending());
    // A second start while one waits is refused by name.
    assert_eq!(
        w.nodes[0].wire.join(w.spec(0)).await.unwrap_err(),
        CallWireError::AlreadyInACall
    );
    // The store answers.
    w.members.unavailable.store(false, Ordering::SeqCst);
    w.nodes[0].wire.retry_pending().await;
    assert!(!w.nodes[0].wire.start_pending());
    assert!(matches!(
        w.nodes[0].wire.try_call_event().await,
        Some(WireEvent::Started { .. })
    ));
    assert!(w.nodes[0].wire.call_reach().await.unwrap().is_empty());
    // Not a member: refused by name.
    lock(&w.members.verdicts).insert(PeerRef::new("bob"), MemberVerdict::NotMember);
    let e = w.nodes[1].wire.join(w.spec(1)).await.unwrap_err();
    assert_eq!(e, CallWireError::NotAMember);
    assert_eq!(e.token(), "call_not_a_member");
    // A store that is waiting (a row still held) waits, it does not refuse.
    lock(&w.members.verdicts).insert(PeerRef::new("bob"), MemberVerdict::Waiting);
    assert_eq!(
        w.nodes[1].wire.join(w.spec(1)).await.unwrap(),
        JoinOutcome::Waiting {
            cause: "call_store_waiting"
        }
    );
}

/// Calls ride unshaped links only: a shaped link is ignored and counted, and
/// carries nothing.
#[tokio::test(start_paused = true)]
async fn a_call_rides_unshaped_links_only() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    // Take the link back out of the wire, then offer it again as shaped.
    let end = w.ends[&(0, 1)].clone();
    w.nodes[0].wire.on_link_closed(end.link);
    let (tx, _rx) = mpsc::channel::<Frame>(4);
    let layer: Arc<dyn LinkLayer> = w.nodes[0].mem.clone();
    let (port, _sink, media_in) = media_endpoint(end.link, layer, end.seal.clone());
    w.nodes[0].wire.on_link_attributed(CallLinkInput {
        link: end.link,
        peer: PeerRef::new("bob"),
        link_id: end.link_id,
        frames_out: tx,
        media: port,
        media_in,
        seal: end.seal,
        shaped: true,
        streams: None,
        path: PathKind::Unknown,
        dial_ms: None,
    });
    assert_eq!(w.nodes[0].wire.count(token::LINK_SHAPED), 1);
    w.join_all().await;
    assert!(w.nodes[0].wire.call_reach().await.unwrap().is_empty());
}

/// A link attributed after the call started comes into it, and a link whose
/// peer is not on the roster does not.
#[tokio::test(start_paused = true)]
async fn a_link_attributed_after_the_start_joins_the_call_and_a_stranger_does_not() {
    let mut w = World::new(&["alice", "bob", "dave"]).await;
    // Dave is a node on the network but not on the call's roster.
    let mut small = w.spec(0);
    small.roster.members.truncate(2);
    assert_eq!(
        w.nodes[0].wire.join(small).await.unwrap(),
        JoinOutcome::Started
    );
    w.nodes[1].wire.join(w.spec(1)).await.unwrap();
    w.connect(0, 1).await;
    w.connect(0, 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")]
    );
    assert_eq!(w.nodes[0].wire.count(token::LINK_NOT_ON_ROSTER), 1);
    // A control frame on a link the wire never knew is counted, not heard.
    w.nodes[0].wire.on_call_frame(LinkHandle(9_999), &[1, 2, 3]);
    assert_eq!(w.nodes[0].wire.count(token::FRAME_UNKNOWN_LINK), 1);
    // Ending the call ends it once.
    w.nodes[0].wire.end_call().unwrap();
    assert_eq!(
        w.nodes[0].wire.end_call().unwrap_err(),
        CallWireError::NoCall
    );
}

/// A joiner waits a minute to be let in, whether it reaches a member, reached one, or
/// has no link of the call yet: its Commit comes over the mesh. Nobody is waited for
/// without end.
///
/// Would catch: a joiner that gives up twenty seconds after it asked, a second
/// before it is let in (CIRISServer#1121), and one that does so because the call's own
/// link is only being dialled.
#[tokio::test(start_paused = true)]
async fn a_joiner_waits_a_minute_to_be_let_in() {
    let ended = |ev: &[WireEvent]| {
        ev.iter()
            .any(|e| matches!(e, WireEvent::Ended(s) if s.cause == token::NOT_LET_IN))
    };
    for (gone_at, let_in_at) in [(None, Some(45)), (None, None), (Some(15), None)] {
        let mut w = World::with_hub(&["alice", "bob"], GroupHub::new());
        w.hub.shut(true);
        w.nodes[0].wire.join(w.spec(0)).await.unwrap();
        w.nodes[1].wire.join(w.spec(1)).await.unwrap();
        w.connect(0, 1).await;
        let mut over = None;
        for s in 1..=70u64 {
            if gone_at == Some(s) {
                let (a, b) = (w.ends[&(0, 1)].link, w.ends[&(1, 0)].link);
                w.nodes[0].wire.on_link_closed(a);
                w.nodes[1].wire.on_link_closed(b);
            }
            if let_in_at == Some(s) {
                w.hub.shut(false);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            if over.is_none() && ended(&events(&w.nodes[1].wire).await) {
                over = Some(s);
            }
        }
        match let_in_at {
            Some(_) => assert_eq!(over, None, "let in late, and in the call"),
            None => assert!(matches!(over, Some(59..=61)), "{over:?}"),
        }
    }
}

/// One opened the call and the other attends, and no link of the call is up yet: he is let
/// in all the same, and they hear each other's keys the moment there is one. A third is not:
/// two could let her in at the same time, so she asks one of them over a link.
///
/// Would catch: an opener who lets nobody in before they asked over the call's own link,
/// which on slow devices takes as long as all the rest.
#[tokio::test(start_paused = true)]
async fn who_opened_a_call_lets_the_first_in_before_there_is_a_link() {
    let started = |ev: &[WireEvent]| ev.iter().any(|e| matches!(e, WireEvent::Started { .. }));
    let mut w = World::with_hub(&["alice", "bob", "carol"], GroupHub::new());
    let named = |w: &World, n: usize, who: &[&str]| JoinSpec {
        opened: n == 0,
        attendees: who.iter().map(|p| PeerRef::new(p)).collect(),
        ..w.spec(n)
    };
    let two = ["alice", "bob"];
    w.nodes[1].wire.join(named(&w, 1, &two)).await.unwrap();
    w.nodes[0].wire.join(named(&w, 0, &two)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(started(&events(&w.nodes[1].wire).await), "bob is in");
    let all = ["alice", "bob", "carol"];
    w.nodes[2].wire.join(named(&w, 2, &all)).await.unwrap();
    for n in 0..2 {
        let peers = all.iter().map(|p| PeerRef::new(p)).collect();
        w.nodes[n].wire.set_call_attendees(peers).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!started(&events(&w.nodes[2].wire).await), "carol asks");
    w.connect(0, 1).await;
    w.connect(1, 2).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(started(&events(&w.nodes[2].wire).await), "and is in");
    let reach = w.nodes[0].wire.call_reach().await.unwrap();
    assert_eq!(reach, vec![PeerRef::new("bob")]);
}

/// The call tells its group whom it reaches, how far each of them is, and which
/// attendee has had no link yet: whose turn it is to commit is read from that
/// (CIRISEdge#1245).
///
/// Would catch: a member that never learns that another is a Commit ahead and
/// makes its own; somebody whose link was lost waited for as one on the way.
#[tokio::test(start_paused = true)]
async fn the_group_is_told_who_is_ahead_and_who_is_still_coming() {
    let says = |linked: &[(&str, u64)], coming: &[&str]| {
        let said = |epoch| CallSaid {
            epoch,
            making: false,
        };
        Some(CallReach {
            at: 0,
            linked: linked
                .iter()
                .map(|(d, e)| ((*d).to_owned(), said(*e)))
                .collect(),
            coming: coming.iter().map(|d| (*d).to_owned()).collect(),
        })
    };
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    assert_eq!(w.hub.reached("bob"), says(&[("alice", 1)], &["carol"]));
    // Alice made a Commit, and bob has not its row: her hello says so.
    w.hub.advance(CALL, Some("bob"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.hub.reached("bob"), says(&[("alice", 2)], &["carol"]));
    w.connect(1, 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w.hub.reached("bob"),
        says(&[("alice", 2), ("carol", 2)], &[])
    );
    // She begins the next one, and says so before it is made.
    w.hub.making(CALL, "alice", true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut now = says(&[("alice", 2), ("carol", 2)], &[]).unwrap();
    now.linked.get_mut("alice").unwrap().making = true;
    assert_eq!(w.hub.reached("bob"), Some(now));
    w.hub.making(CALL, "alice", false);
    // Carol's link is lost: she is gone, not on her way.
    let link = w.ends[&(1, 2)].link;
    w.nodes[1].wire.on_link_closed(link);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.hub.reached("bob"), says(&[("alice", 2)], &[]));
}

// ---------------------------------------------- a member holding two links

/// Would catch a member dropped from the call when its OLDER link closes while a
/// newer one carries the call: the member stays, and still hears.
#[tokio::test(start_paused = true)]
async fn closing_the_older_of_two_links_to_a_member_keeps_the_member_in_the_call() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    let first = (w.ends[&(0, 1)].link, w.ends[&(1, 0)].link);
    w.join_all().await;
    w.connect(0, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.nodes[0].wire.on_link_closed(first.0);
    w.nodes[1].wire.on_link_closed(first.1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")],
        "bob is still linked"
    );
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 6).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..6));
}

/// A call that moves to a second link: the leg is replaced, the member stays one
/// member of the group, and a later epoch does not wait for the older link.
///
/// Would catch: a second link refused, or let in as a second device; a leg told
/// up before the first one is told down.
#[tokio::test(start_paused = true)]
async fn a_second_link_to_a_member_replaces_the_leg_and_adds_nobody() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = events(&w.nodes[0].wire).await;
    w.connect(0, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ev = events(&w.nodes[0].wire).await;
    assert_eq!(leg_downs(&ev), vec![("bob".to_owned(), "replaced")]);
    assert_eq!(leg_words(&ev, "bob"), vec![false, true], "down, then up");
    assert_eq!(w.hub.epoch(CALL), 1, "nobody was added");
    w.hub.advance(CALL, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let heard = drain(&w.nodes[1].wire).await;
    assert_eq!(texts(&heard), series("a", 0..3));
    assert!(heard.iter().all(|f| f.epoch == 2), "moved at once");
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")]
    );
}

/// Would catch a member dropped for good when the link the call is using
/// closes first while an older link to it is still held: the older link is
/// announced in its place and the member keeps hearing.
#[tokio::test(start_paused = true)]
async fn closing_the_link_in_use_hands_the_member_to_its_other_link() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    w.connect(0, 1).await;
    let second = (w.ends[&(0, 1)].link, w.ends[&(1, 0)].link);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.nodes[0].wire.on_link_closed(second.0);
    w.nodes[1].wire.on_link_closed(second.1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        w.nodes[0].wire.call_reach().await.unwrap(),
        vec![PeerRef::new("bob")],
        "bob is still linked, over the older link"
    );
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 6).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..6));
}

/// Would catch a call that mis-attributes a member after the roster shifts its
/// index: the member with the lowest index leaves, the other two shift down,
/// and what one of them publishes is still heard by the other, attributed to it.
#[tokio::test(start_paused = true)]
async fn a_member_whose_index_shifted_is_still_attributed_to_it() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.connect(0, 2).await;
    w.connect(1, 2).await;
    w.join_all().await;
    // The member at index 0 (the lowest thumbprint) leaves the roster.
    let low = w
        .roster
        .members
        .iter()
        .min_by_key(|m| m.thumbprint)
        .unwrap()
        .peer
        .clone();
    let rest: Vec<usize> = (0..3)
        .filter(|i| PeerRef::new(w.nodes[*i].name) != low)
        .collect();
    let v2 = Roster {
        version: 2,
        members: w
            .roster
            .members
            .iter()
            .filter(|m| m.peer != low)
            .cloned()
            .collect(),
    };
    for &i in &rest {
        w.nodes[i].wire.call_roster_changed(v2.clone()).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (x, y) = (rest[0], rest[1]);
    let sy = w.publish(y).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    w.talk(y, sy, "y", 6).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let got = drain(&w.nodes[x].wire).await;
    assert!(
        got.len() >= 6,
        "{} frames; reach {:?}; counts {:?}",
        got.len(),
        w.nodes[x].wire.call_reach().await,
        (
            w.nodes[x].wire.call_counters(),
            w.nodes[y].wire.call_counters()
        )
    );
    assert!(got
        .iter()
        .all(|f| f.publisher == PeerRef::new(w.nodes[y].name)));
}

// ====================================================== stats, budget, summary

/// Everything the wire has for the host now, in order.
async fn events_of(w: &CallWire) -> Vec<WireEvent> {
    let mut v = Vec::new();
    while let Some(e) = w.try_call_event().await {
        v.push(e);
    }
    v
}

fn call_events(v: &[WireEvent]) -> Vec<&CallEvent> {
    v.iter()
        .filter_map(|e| match e {
            WireEvent::Call { event, .. } => Some(event),
            _ => None,
        })
        .collect()
}

/// The node's gauges, with the budget read from the real pacer core: the age
/// the test sets is what the link layer's egress age would read, and the rate
/// and the media share are what `Pacer::observe` makes of it.
struct PacerGauges {
    pacer: Mutex<Pacer>,
    t0: tokio::time::Instant,
    age: Mutex<Option<u64>>,
    rtt: Mutex<Option<f64>>,
    queue: Mutex<Option<f64>>,
}

impl PacerGauges {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pacer: Mutex::new(Pacer::new()),
            t0: tokio::time::Instant::now(),
            age: Mutex::new(None),
            rtt: Mutex::new(None),
            queue: Mutex::new(None),
        })
    }

    fn set_age(&self, age: Option<u64>) {
        *lock(&self.age) = age;
    }
}

impl CallGauges for PacerGauges {
    fn budget(&self) -> Option<CallBudget> {
        let now = u64::try_from(self.t0.elapsed().as_millis()).unwrap();
        let age = *lock(&self.age);
        let mut p = lock(&self.pacer);
        p.observe(now, age);
        Some(CallBudget {
            rate_bps: p.rate_bps(),
            media_bps: p.media_bps(),
            stall: false,
            backlog_ms: age,
            age_ms: 0,
        })
    }

    fn rtt_ms(&self, _link: LinkHandle) -> Option<f64> {
        *lock(&self.rtt)
    }

    fn queue_age_ms(&self, _link: LinkHandle) -> Option<f64> {
        *lock(&self.queue)
    }
}

fn target_of(v: &[WireEvent]) -> Option<u64> {
    call_events(v).iter().rev().find_map(|e| match e {
        CallEvent::TargetBitrate { bps } => Some(*bps),
        _ => None,
    })
}

/// F1. Nothing in production fed the call its budget: the encoder's target
/// never fired and the relay tree's shed and drain never saw a backlog. A
/// running call reads the node's budget through its gauges, and the host hears
/// the encoder's target; a call with no gauges hears none.
#[tokio::test(start_paused = true)]
async fn a_running_call_hears_the_budget_and_emits_target_bitrate() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    let g = PacerGauges::new();
    g.set_age(Some(600));
    w.nodes[0].wire.set_gauges(g.clone());
    w.join_all().await;
    // Longer than a small picture is still tried for.
    tokio::time::sleep(Duration::from_secs(14)).await;
    let alice = events_of(&w.nodes[0].wire).await;
    let bps = target_of(&alice).expect("alice's encoder is told a target");
    assert!(
        bps > 0 && bps <= 64_000,
        "the budget's media share under its first cut: {bps}"
    );
    let c = w.nodes[0].wire.call_counters();
    assert!(
        c.get("alm_drain_entered").copied().unwrap_or(0) >= 1,
        "the tree saw the backlog: {c:?}"
    );
    assert!(
        c.get("alm_uplink_stall").copied().unwrap_or(0) >= 1,
        "and held a stall verdict: {c:?}"
    );
    // The control: bob has no gauges and hears no target.
    let bob = events_of(&w.nodes[1].wire).await;
    assert_eq!(target_of(&bob), None);
    assert_eq!(
        w.nodes[1].wire.call_counters().get("alm_drain_entered"),
        None
    );
}

/// A backlogged uplink sheds, and drains once the backlog clears: the drain
/// is entered again by a second backlog, which it can only be after it left.
#[tokio::test(start_paused = true)]
async fn a_backlogged_uplink_sheds_and_then_drains() {
    let mut w = World::new(&["alice", "bob", "carol"]).await;
    w.connect(0, 1).await;
    w.connect(0, 2).await;
    w.connect(1, 2).await;
    let g = PacerGauges::new();
    w.nodes[0].wire.set_gauges(g.clone());
    w.join_all().await;
    let sa = w.nodes[0]
        .wire
        .publish_track(
            CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap(),
            Framing::None,
            StreamKind::Media,
        )
        .await
        .unwrap();
    let video = |i: u8| MediaFrame {
        codec: CodecClass::TemporalLayered,
        layer: Layer::BASE,
        bytes: vec![i; 200],
        capture_ms: 0,
    };
    let send = |w: &World, n: usize, from: u8| {
        for i in 0..n {
            let mut f = video(from.wrapping_add(u8::try_from(i % 200).unwrap()));
            f.capture_ms = w.nodes[0].clock.now_ms();
            let _ = w.nodes[0].wire.push_media(sa, f);
        }
    };
    // Healthy: nothing is shed or held.
    for _ in 0..40 {
        send(&w, 1, 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c0 = w.nodes[0].wire.call_counters();
    assert_eq!(c0.get("alm_drain_entered"), None, "{c0:?}");
    assert_eq!(c0.get("alm_uplink_stall"), None, "{c0:?}");
    // The uplink backs up: every leg's oldest unproved message is old.
    g.set_age(Some(600));
    *lock(&g.queue) = Some(450.0);
    for _ in 0..120 {
        send(&w, 1, 50);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c1 = w.nodes[0].wire.call_counters();
    assert_eq!(c1.get("alm_drain_entered").copied(), Some(1), "{c1:?}");
    assert!(
        c1.get("alm_uplink_stall").copied().unwrap_or(0) >= 1,
        "{c1:?}"
    );
    assert!(
        c1.get("alm_shed").copied().unwrap_or(0) >= 1,
        "shed: {c1:?}"
    );
    // It clears: past the drain's clear time and the stall's latch.
    g.set_age(None);
    *lock(&g.queue) = Some(0.0);
    for _ in 0..160 {
        send(&w, 1, 100);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c2 = w.nodes[0].wire.call_counters();
    assert_eq!(
        c2.get("alm_drain_entered").copied(),
        Some(1),
        "no second drain while clear: {c2:?}"
    );
    // A second backlog enters the drain again, which it could not from inside it.
    g.set_age(Some(600));
    *lock(&g.queue) = Some(450.0);
    for _ in 0..60 {
        send(&w, 1, 150);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c3 = w.nodes[0].wire.call_counters();
    assert_eq!(
        c3.get("alm_drain_entered").copied(),
        Some(2),
        "the first drain ended: {c3:?}"
    );
}

/// The call hears each leg's round trip from the link layer, once a second.
#[tokio::test(start_paused = true)]
async fn call_core_hears_rtt_from_the_link_layer() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    let g = PacerGauges::new();
    *lock(&g.rtt) = Some(42.0);
    w.nodes[0].wire.set_gauges(g.clone());
    w.join_all().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let rows = w.nodes[0].wire.call_leg_stats();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].member, PeerRef::new("bob"));
    assert_eq!(rows[0].rtt_ms, Some(42.0));
    *lock(&g.rtt) = Some(55.5);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.nodes[0].wire.call_leg_stats()[0].rtt_ms, Some(55.5));
    assert_eq!(
        w.nodes[1].wire.call_leg_stats()[0].rtt_ms,
        None,
        "a call with no gauges reads none"
    );
}

#[tokio::test(start_paused = true)]
async fn call_wire_leg_stats_is_empty_with_no_call() {
    let w = World::new(&["alice", "bob"]).await;
    assert!(w.nodes[0].wire.call_leg_stats().is_empty());
    assert!(w.nodes[0].wire.call_stream_stats().is_empty());
}

/// Every event the host hears carries the time it happened on the node clock.
#[tokio::test(start_paused = true)]
async fn every_wire_event_carries_the_call_clock_time() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.members.unavailable.store(true, Ordering::SeqCst);
    w.connect(0, 1).await;
    let t0 = w.nodes[0].clock.now_ms();
    assert_eq!(
        w.nodes[0].wire.join(w.spec(0)).await.unwrap(),
        JoinOutcome::Waiting {
            cause: "call_store_unavailable"
        }
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    w.members.unavailable.store(false, Ordering::SeqCst);
    w.nodes[0].wire.retry_pending().await;
    w.nodes[1].wire.join(w.spec(1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sa = w.publish(0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "t", 4).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let now = w.nodes[0].clock.now_ms();
    for node in 0..2 {
        let evs = events_of(&w.nodes[node].wire).await;
        assert!(!evs.is_empty());
        let mut last = 0;
        for e in &evs {
            let at = e.at_ms();
            assert!(at >= t0 && at <= now, "{e:?} at {at}, window {t0}..{now}");
            assert!(at >= last, "in order: {e:?}");
            last = at;
        }
        if node == 0 {
            assert!(matches!(
                evs[0],
                WireEvent::Waiting { at_ms, .. } if at_ms == t0
            ));
            assert!(evs
                .iter()
                .any(|e| matches!(e, WireEvent::Started { at_ms } if *at_ms >= t0 + 3_000)));
            assert!(!call_events(&evs).is_empty());
        }
    }
}

/// The runtime's path and dial time reach the leg, and a path change reaches
/// the call.
#[tokio::test(start_paused = true)]
async fn the_wire_hands_the_leg_its_path_and_dial_time_and_a_path_change_reaches_the_call() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect_as(0, 1, PathKind::Forwarded { hops: 2 }, Some(250))
        .await;
    w.join_all().await;
    let evs = events_of(&w.nodes[0].wire).await;
    let up: Vec<&CallEvent> = call_events(&evs)
        .into_iter()
        .filter(|e| matches!(e, CallEvent::LegUp { .. }))
        .collect();
    assert_eq!(up.len(), 1);
    assert!(matches!(
        up[0],
        CallEvent::LegUp {
            path: LegPath::Forwarded { hops: 2 },
            opened_ms: Some(250),
            ..
        }
    ));
    let link = w.ends[&(0, 1)].link;
    w.nodes[0].wire.on_path_changed(link, PathKind::Direct);
    // A link the call does not hold is ignored.
    w.nodes[0]
        .wire
        .on_path_changed(LinkHandle(9_999), PathKind::Direct);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let evs = events_of(&w.nodes[0].wire).await;
    let moves: Vec<(LegPath, LegPath)> = call_events(&evs)
        .into_iter()
        .filter_map(|e| match e {
            CallEvent::LegPathChanged { from, to, .. } => Some((*from, *to)),
            _ => None,
        })
        .collect();
    assert_eq!(moves, [(LegPath::Forwarded { hops: 2 }, LegPath::Direct)]);
    assert_eq!(w.nodes[0].wire.call_leg_stats()[0].path, LegPath::Direct);
    assert_eq!(w.nodes[0].wire.call_leg_stats()[0].opened_ms, Some(250));
}

/// The host's `Ended` carries what the call came to, with the counts after the
/// drain, and it comes after the call's own last events.
#[tokio::test(start_paused = true)]
async fn ended_event_carries_a_summary_with_the_final_counts_after_the_drain() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let (sa, sb) = (w.publish(0).await, w.publish(1).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "a", 8).await;
    w.talk(1, sb, "b", 8).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let started = w.nodes[0].clock.now_ms();
    w.nodes[0].wire.end_call().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let evs = events_of(&w.nodes[0].wire).await;
    let Some(WireEvent::Ended(s)) = evs.last() else {
        panic!("Ended comes last: {evs:?}");
    };
    assert_eq!(s.cause, "call_end_host");
    assert_eq!(s.call_id, CallId([7; 32]));
    assert_eq!(s.room, room());
    assert!(s.started_at_ms < started && s.ended_at_ms >= started);
    assert_eq!((s.members_seen, s.legs_up, s.legs_down), (1, 1, 1));
    assert!(
        call_events(&evs).iter().any(|e| matches!(
            e,
            CallEvent::LegDown {
                cause: "call_ended",
                ..
            }
        )),
        "the drain's own events come before Ended: {evs:?}"
    );
    assert_eq!(s.own.len(), 1);
    assert_eq!((s.own[0].chunks, s.own[0].frames), (8, 8));
    assert_eq!(s.received.len(), 1);
    assert_eq!((s.received[0].chunks, s.received[0].frames), (8, 8));
    assert_eq!(s.counts.get("call_frames_delivered"), Some(&8));
    assert_eq!(s.key_rolls, 0);
    assert_eq!(s.path_changes, 0);
    assert_eq!(s.last_epoch, 1);
    assert!(
        s.leg_ms_by_path.unknown >= 2_000,
        "the leg's time: {:?}",
        s.leg_ms_by_path
    );
    assert_eq!(
        (s.leg_ms_by_path.direct, s.leg_ms_by_path.forwarded),
        (0, 0)
    );
    assert!(w.nodes[0].wire.call_leg_stats().is_empty(), "no call now");
}

/// A call that was left says so: backgrounded, then ended.
#[tokio::test(start_paused = true)]
async fn the_summary_names_why_the_call_ended() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    w.nodes[0].wire.leave_call(true).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.nodes[0].wire.end_call().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let evs = events_of(&w.nodes[0].wire).await;
    let Some(WireEvent::Ended(s)) = evs.last() else {
        panic!("{evs:?}");
    };
    assert_eq!(s.cause, "call_end_backgrounded");
}

/// A start that waited and then found this node is not a member ends with a
/// summary that names it, and no legs.
#[tokio::test(start_paused = true)]
async fn a_start_that_waited_and_was_refused_ends_with_a_summary_that_says_so() {
    let w = World::new(&["alice", "bob"]).await;
    w.members.unavailable.store(true, Ordering::SeqCst);
    w.nodes[1].wire.join(w.spec(1)).await.unwrap();
    lock(&w.members.verdicts).insert(PeerRef::new("bob"), MemberVerdict::NotMember);
    w.members.unavailable.store(false, Ordering::SeqCst);
    w.nodes[1].wire.retry_pending().await;
    let evs = events_of(&w.nodes[1].wire).await;
    let Some(WireEvent::Ended(s)) = evs.last() else {
        panic!("{evs:?}");
    };
    assert_eq!(s.cause, token::NOT_A_MEMBER);
    assert_eq!((s.legs_up, s.legs_down), (0, 0));
}

/// The call's refusals reach a timestamped feed and its waits do not.
#[tokio::test(start_paused = true)]
async fn call_refusals_reach_a_timestamped_feed_and_waits_do_not() {
    let w = World::new(&["alice", "bob"]).await;
    let mut feed = w.nodes[0].wire.refusals().expect("the reading end, once");
    assert!(w.nodes[0].wire.refusals().is_none());
    w.members.unavailable.store(true, Ordering::SeqCst);
    let t0 = w.nodes[0].clock.now_ms();
    w.nodes[0].wire.join(w.spec(0)).await.unwrap();
    assert_eq!(w.nodes[0].wire.count(token::START_WAITING), 1);
    assert!(feed.try_recv().is_err(), "a wait is not a refusal");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        w.nodes[0].wire.join(w.spec(0)).await.unwrap_err(),
        CallWireError::AlreadyInACall
    );
    w.nodes[0].wire.on_call_frame(LinkHandle(777), b"x");
    let a = feed.try_recv().expect("the refusal");
    let b = feed.try_recv().expect("the second refusal");
    assert_eq!(
        (a.token, b.token),
        (token::ALREADY_IN_A_CALL, token::FRAME_UNKNOWN_LINK)
    );
    assert!(a.at_ms >= t0 + 2_000 && b.at_ms >= a.at_ms, "{a:?} {b:?}");
    assert!(feed.try_recv().is_err());
    assert_eq!(w.nodes[0].wire.count(token::ALREADY_IN_A_CALL), 1);
}

/// Gauges that count how often the call reads the budget.
struct CountingGauges {
    reads: std::sync::atomic::AtomicU64,
}

impl CallGauges for CountingGauges {
    fn budget(&self) -> Option<CallBudget> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    }

    fn rtt_ms(&self, _link: LinkHandle) -> Option<f64> {
        None
    }

    fn queue_age_ms(&self, _link: LinkHandle) -> Option<f64> {
        None
    }
}

/// A suspended node owns no timers: while the node is quiet the running call's
/// gauge feed reads nothing, in an hour of virtual time; when the node wakes it
/// reads again at its own period. (The node ends a running call when it
/// suspends; this is the wire's own guard that its feed has no timer on a quiet
/// node whatever else runs.)
#[tokio::test(start_paused = true)]
async fn the_gauge_feed_has_no_timer_while_the_node_is_suspended() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    let g = Arc::new(CountingGauges {
        reads: std::sync::atomic::AtomicU64::new(0),
    });
    let reads = || g.reads.load(std::sync::atomic::Ordering::SeqCst);
    let quiet = tokio::sync::watch::Sender::new(false);
    w.nodes[0].wire.set_quiet(quiet.subscribe());
    w.nodes[0].wire.set_gauges(g.clone());
    w.join_all().await;
    tokio::time::sleep(GAUGE_EVERY * 4).await;
    assert!(reads() >= 3, "awake, the feed reads each period");
    quiet.send_replace(true);
    tokio::time::sleep(GAUGE_EVERY).await;
    let parked = reads();
    tokio::time::sleep(Duration::from_hours(1)).await;
    assert_eq!(
        reads(),
        parked,
        "the feed read while the node was suspended"
    );
    quiet.send_replace(false);
    tokio::time::sleep(GAUGE_EVERY * 4 + Duration::from_millis(10)).await;
    assert_eq!(reads(), parked + 4, "one read each period once awake");
}

// ------------------------------------------------- a rejoin over a held link

/// What a node's host heard of its leg to `peer`, in order: up is `true`.
fn leg_words(v: &[WireEvent], of: &str) -> Vec<bool> {
    call_events(v)
        .into_iter()
        .filter_map(|e| match e {
            CallEvent::LegUp { peer, .. } if *peer == PeerRef::new(of) => Some(true),
            CallEvent::LegDown { peer, .. } if *peer == PeerRef::new(of) => Some(false),
            _ => None,
        })
        .collect()
}

/// Every member but the speaker hears `n` things said on `stream`, in order.
async fn all_hear(w: &World, who: usize, stream: StreamId, prefix: &str) {
    for n in &w.nodes {
        drain(&n.wire).await;
    }
    w.talk(who, stream, prefix, 6).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    for (i, n) in w.nodes.iter().enumerate() {
        if i != who {
            assert_eq!(
                texts(&drain(&n.wire).await),
                series(prefix, 0..6),
                "{} hears {}: {:?}",
                n.name,
                w.nodes[who].name,
                n.wire.call_counters()
            );
        }
    }
}

/// `leavers` end the call, each in turn, and join the same call again while
/// every link stays up. `straight`: the join comes before the end of the
/// old call has been processed. Each leaver hears its legs go down once and come
/// up once, in that order, and every member hears every other, both before and
/// after.
async fn rejoin_over_held_links(names: &[&'static str], leavers: &[usize], straight: bool) {
    let mut links = Vec::new();
    for a in 0..names.len() {
        for b in a + 1..names.len() {
            links.push((a, b));
        }
    }
    rejoin_over(names, &links, leavers, straight).await;
}

/// [`rejoin_over_held_links`] with only `links` standing.
async fn rejoin_over(
    names: &[&'static str],
    links: &[(usize, usize)],
    leavers: &[usize],
    straight: bool,
) {
    let mut w = World::new(names).await;
    for &(a, b) in links {
        w.connect(a, b).await;
    }
    w.join_all().await;
    let mut streams = Vec::new();
    for i in 0..names.len() {
        streams.push(w.publish(i).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Enough on every link that a counter that started over is far behind.
    for (i, s) in streams.iter().enumerate() {
        w.talk(i, *s, "warm", 40).await;
        all_hear(&w, i, *s, &format!("before-{i}")).await;
    }
    for n in &w.nodes {
        events_of(&n.wire).await;
    }
    for &l in leavers {
        let wire = w.nodes[l].wire.clone();
        wire.end_call().unwrap();
        if !straight {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(wire.join(w.spec(l)).await.unwrap(), JoinOutcome::Started);
        if !straight {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for &l in leavers {
        let evs = events_of(&w.nodes[l].wire).await;
        for (i, n) in w.nodes.iter().enumerate() {
            if links.contains(&(i, l)) || links.contains(&(l, i)) {
                assert_eq!(
                    leg_words(&evs, n.name),
                    vec![false, true],
                    "{}'s leg to {}: {evs:?}",
                    w.nodes[l].name,
                    n.name
                );
            }
        }
        let ended = evs.iter().position(|e| matches!(e, WireEvent::Ended(_)));
        let up = evs.iter().position(|e| {
            matches!(
                e,
                WireEvent::Call {
                    event: CallEvent::LegUp { .. },
                    ..
                }
            )
        });
        assert!(
            ended.is_some() && ended < up,
            "the old call ends before the new call speaks: {evs:?}"
        );
        streams[l] = w.publish(l).await;
    }
    // Behind a relay a member first picks its parent, at a first join as here.
    let meshed = links.len() == names.len() * (names.len() - 1) / 2;
    tokio::time::sleep(Duration::from_millis(if meshed { 300 } else { 8_000 })).await;
    for (i, s) in streams.iter().enumerate() {
        all_hear(&w, i, *s, &format!("after-{i}")).await;
    }
    for n in &w.nodes {
        assert_eq!(n.wire.call_counters().get("av_hop_open_failed"), None);
    }
}

/// Would catch a link that stays bound to the call that was left: the member
/// who joins again gets no leg and no media (CIRISEdge#1148).
#[tokio::test(start_paused = true)]
async fn a_rejoin_over_a_held_link_hears_and_is_heard() {
    rejoin_over_held_links(&["alice", "bob"], &[0], false).await;
}

/// The same from the link's other end.
#[tokio::test(start_paused = true)]
async fn a_rejoin_by_the_links_other_end_hears_and_is_heard() {
    rejoin_over_held_links(&["alice", "bob"], &[1], false).await;
}

/// Would catch a join that comes before the old call's end is processed and
/// finds the links still the old call's.
#[tokio::test(start_paused = true)]
async fn a_rejoin_before_the_old_call_is_gone_hears_and_is_heard() {
    rejoin_over_held_links(&["alice", "bob"], &[0], true).await;
    rejoin_over_held_links(&["alice", "bob"], &[1], true).await;
}

/// Both members move, in either order.
#[tokio::test(start_paused = true)]
async fn both_members_rejoin_in_either_order_and_hear_each_other() {
    for straight in [false, true] {
        rejoin_over_held_links(&["alice", "bob"], &[0, 1], straight).await;
        rejoin_over_held_links(&["alice", "bob"], &[1, 0], straight).await;
    }
}

/// Three members, one of them rejoins: every leg of it comes up again.
#[tokio::test(start_paused = true)]
async fn one_of_three_members_rejoins_and_all_hear_all() {
    for straight in [false, true] {
        rejoin_over_held_links(&["alice", "bob", "carol"], &[1], straight).await;
    }
}

/// Three members, all of them rejoin, one after the other.
#[tokio::test(start_paused = true)]
async fn three_members_rejoin_in_turn_and_all_hear_all() {
    for straight in [false, true] {
        rejoin_over_held_links(&["alice", "bob", "carol"], &[2, 0, 1], straight).await;
    }
}

/// Would catch a member who comes back behind a relay and is never told again
/// of the far member's stream: the relay holds that binding, and its publisher
/// has no leg to the one who came back.
#[tokio::test(start_paused = true)]
async fn a_member_behind_a_relay_rejoins_and_hears_the_far_member() {
    for straight in [false, true] {
        for who in [0, 2] {
            rejoin_over(
                &["alice", "bob", "carol"],
                &[(0, 1), (1, 2)],
                &[who],
                straight,
            )
            .await;
        }
    }
}

/// A member who comes back and only listens gives the others nothing to answer:
/// it hears them once they say their bindings again, which each does every
/// [`BINDING_REANNOUNCE_MS`](crate::call::auth::BINDING_REANNOUNCE_MS).
#[tokio::test(start_paused = true)]
async fn a_rejoiner_who_only_listens_hears_within_one_reannounce() {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    w.join_all().await;
    let sb = w.publish(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    all_hear(&w, 1, sb, "before").await;
    w.nodes[0].wire.end_call().unwrap();
    w.nodes[0].wire.join(w.spec(0)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(
        crate::call::auth::BINDING_REANNOUNCE_MS + 300,
    ))
    .await;
    all_hear(&w, 1, sb, "after").await;
}

/// The hop counter goes on from call to call on one link, and the far end keeps
/// hearing. With a node of 47.8.0 it is one for each datagram the link carried, for
/// that one works it out from their numbers.
#[tokio::test(start_paused = true)]
async fn the_hop_counter_is_the_links_and_outlives_a_call() {
    for older in [false, true] {
        let mut w = World::new(&["alice", "bob"]).await;
        w.older.store(older, Ordering::Relaxed);
        w.connect(0, 1).await;
        w.join_all().await;
        let sent = |w: &World| {
            let g = lock(&w.nodes[0].wire.shared.state);
            let rec = g.links.values().next().unwrap();
            let key = CallHopKey::from_bytes([0; 32]);
            let hop = HopLink::on_counter(key, [0; 16], rec.hop.clone());
            (hop.next_seq(), rec.media.counters().sent)
        };
        let mut before = 0;
        for round in 0..3 {
            let sa = w.publish(0).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            all_hear(&w, 0, sa, &format!("round-{round}")).await;
            let (hop, link) = sent(&w);
            assert!(hop >= before + 6, "round {round}: {hop} after {before}");
            assert!(hop == link || !older, "{hop} counters for {link} datagrams");
            before = hop;
            w.nodes[0].wire.end_call().unwrap();
            w.nodes[0].wire.join(w.spec(0)).await.unwrap();
        }
    }
}

/// Two real link layers on this machine and a link between them: over TCP, or,
/// with `direct`, over a UDP path of their own that they punched beside a server
/// both are connected to, as two devices in a home do.
#[cfg(feature = "transport-reticulum")]
async fn real_link(
    direct: bool,
) -> (
    [Arc<crate::mesh::rns::RnsLink>; 2],
    [LinkHandle; 2],
    Box<dyn std::any::Any + Send>,
) {
    use crate::mesh::link::DirectAnswer;
    use crate::mesh::rns::{RnsConfig, RnsDirectConfig, RnsIdentity, RnsLink};
    let free = |udp: bool| {
        if udp {
            std::net::UdpSocket::bind(("127.0.0.1", 0)).and_then(|s| s.local_addr())
        } else {
            std::net::TcpListener::bind(("127.0.0.1", 0)).and_then(|s| s.local_addr())
        }
        .unwrap()
    };
    let (port, probes) = (free(false), free(true));
    let mut dirs = Vec::new();
    let mut up = Vec::new();
    // Who listens comes first: the server, or the one of the two.
    for listens in [true, false, false]
        .into_iter()
        .take(if direct { 3 } else { 2 })
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity");
        let mut c = RnsConfig::new(RnsIdentity::File { path }, "ciris", &["edge", "measure"]);
        if listens {
            c.listen = vec![port];
            c.enable_transport = direct;
        } else {
            c.bootstrap = vec![port];
        }
        c.direct = direct.then(|| RnsDirectConfig {
            serve_facilitator: listens.then(|| probes.port()),
            facilitator: (!listens).then(|| probes.to_string()),
            ..RnsDirectConfig::default()
        });
        up.push(Arc::new(RnsLink::new(c).await.unwrap()));
        dirs.push(dir);
    }
    let (a, b) = (up.pop().unwrap(), up.pop().unwrap());
    let to = Destination {
        hash: b.own_destination(),
    };
    let la = loop {
        b.announce(b"measure".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        if let Ok(l) = a.dial_with_identity(&to, &b.own_keys()).await {
            break l;
        }
    };
    // Both ends say when their link is up, and when it is on its own path.
    let mut told = Vec::new();
    for layer in [&a, &b] {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (layer, mut events) = (Arc::clone(layer), layer.take_events().unwrap());
        tokio::spawn(async move {
            while let Some(e) = events.recv().await {
                match e {
                    NetEvent::Up { link, .. } => drop(tx.send((link, false))),
                    NetEvent::DirectUp { link, .. } => drop(tx.send((link, true))),
                    NetEvent::DirectAddressDue { link } => {
                        layer.show_address(link).await.unwrap();
                    }
                    NetEvent::DirectRequested { link, .. } => {
                        layer
                            .answer_direct(link, DirectAnswer::Accept)
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
            }
        });
        told.push(rx);
    }
    let mut lb = la;
    for (rx, link) in told.iter_mut().zip([&mut la.clone(), &mut lb]) {
        *link = rx.recv().await.unwrap().0;
    }
    if direct {
        a.propose_direct(la).await.unwrap();
        for rx in &mut told {
            let up = tokio::time::timeout(Duration::from_secs(20), rx.recv()).await;
            assert!(matches!(up, Ok(Some((_, true)))), "no path of their own");
        }
        assert_eq!(a.datagram_mtu(la), Some(1_323), "its packets are 1,400");
    }
    ([a, b], [la, lb], Box::new((up, dirs)))
}

/// What one end had of the other's sound and picture.
#[derive(Debug, Default)]
struct Came {
    large: usize,
    small: usize,
    sounds: usize,
    /// The latest of each, from capture to here (ms).
    large_ms: u64,
    small_ms: u64,
    sound_ms: u64,
}

/// Both ends send `seconds` of 30 pictures a second, the first of each second
/// `large` bytes and the others `small`, and a sound with each.
async fn both_ways(w: &World, large: usize, small: usize, seconds: u32) -> [Came; 2] {
    both_ways_and(w, large, small, seconds, &|_| ()).await
}

/// [`both_ways`]; `before` is called before each picture goes, with its number.
async fn both_ways_and(
    w: &World,
    large: usize,
    small: usize,
    seconds: u32,
    before: &(dyn Fn(u32) + Sync),
) -> [Came; 2] {
    let mut tracks = Vec::new();
    for n in 0..2 {
        let sound = w.publish(n).await;
        let codecs = CodecMap::new([CodecToken::H264]).unwrap();
        let video = w.nodes[n]
            .wire
            .publish_track(codecs, Framing::Fragments, StreamKind::Media)
            .await
            .unwrap();
        tracks.push((sound, video));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut hears = Vec::new();
    for n in 0..2 {
        let (wire, clock) = (w.nodes[n].wire.clone(), w.nodes[n].clock.clone());
        let sound = tracks[1 - n].0;
        hears.push(tokio::spawn(async move {
            let mut c = Came::default();
            while let Ok(Some(f)) =
                tokio::time::timeout(Duration::from_secs(2), wire.next_call_frame()).await
            {
                let ms = clock.now_ms().saturating_sub(f.source_ms);
                let (n, latest) = if f.stream == sound {
                    (&mut c.sounds, &mut c.sound_ms)
                } else {
                    assert!(f.bytes.iter().all(|b| *b == 7), "whole and unchanged");
                    if f.bytes.len() == large {
                        (&mut c.large, &mut c.large_ms)
                    } else {
                        assert_eq!(f.bytes.len(), small);
                        (&mut c.small, &mut c.small_ms)
                    }
                };
                *n += 1;
                *latest = ms.max(*latest);
            }
            c
        }));
    }
    let t0 = std::time::Instant::now();
    for i in 0..30 * seconds {
        before(i);
        for (n, (sound, video)) in tracks.iter().enumerate() {
            let frame = |codec, bytes| MediaFrame {
                codec,
                layer: Layer::BASE,
                bytes: vec![7; bytes],
                capture_ms: w.nodes[n].clock.now_ms(),
            };
            let bytes = if i % 30 == 0 { large } else { small };
            let wire = &w.nodes[n].wire;
            let _ = wire.push_media(*video, frame(CodecClass::TemporalLayered, bytes));
            let _ = wire.push_media(*sound, frame(CodecClass::Opaque, 100));
        }
        let next = Duration::from_millis(u64::from(i + 1) * 33);
        tokio::time::sleep(next.saturating_sub(t0.elapsed())).await;
    }
    let mut came = Vec::new();
    for h in hears {
        came.push(h.await.unwrap());
    }
    came.try_into().unwrap()
}

/// Two in a call whose line takes datagrams of `mtu`, is `delay_ms` long and
/// loses `loss_ppm`.
async fn two_on(mtu: usize, delay_ms: std::ops::RangeInclusive<u64>, loss_ppm: u32) -> World {
    let mut w = World::new(&["alice", "bob"]).await;
    w.connect(0, 1).await;
    let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
    for (from, to) in [(a, b), (b, a)] {
        let model = crate::mesh::link::mem::DatagramModel {
            mtu,
            delay_ms: delay_ms.clone(),
            loss_ppm,
            ..Default::default()
        };
        w.net.set_datagram_model(from, to, model);
    }
    w
}

/// A direct path of the usual size that loses one datagram in fifty, as Wi-Fi
/// does. Would catch: a lost piece that is not asked for, or whose repeat comes
/// too late, for then hardly one large picture is whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_pictures_come_whole_over_a_line_that_loses() {
    let w = two_on(1_323, 1..=4, 20_000).await;
    w.deaf.store(true, Ordering::Relaxed);
    w.join_all().await;
    let came = both_ways(&w, 300_000, 20_000, 2).await;
    for (n, c) in came.iter().enumerate() {
        let counts = w.nodes[n].wire.call_counters();
        // The latest of each, for whoever reads a run that passed.
        eprintln!("node {n}: {c:?}");
        assert_eq!(
            (c.large, c.small, c.sounds),
            (2, 58, 60),
            "{c:?} {counts:?}"
        );
        assert!(counts["call_datagram_repaired"] > 0, "{counts:?}");
    }
}

/// A line with 3 ms of jitter that loses nothing, into a machine whose timer wakes
/// every 15 ms, as Windows' does. What is due just after a wake-up is handed out a
/// whole wake-up behind what was sent after it. Would catch: an end that takes
/// what is late for lost and asks for it after 5 ms. The sender then sends again
/// what is on its way, out of the share it has for what was really lost.
///
/// The pictures are of two whole chunks, seven datagrams each: a last chunk of
/// four or fewer could be a sound for all the far end knows, and is asked for
/// at once (`what_may_be_a_sound_is_asked_for_at_once_on_a_line_that_disorders`).
/// And none is large: unsealing 300 kB at once keeps this machine busy for
/// longer than the 5 ms an end allows on top of what it has seen, and what is
/// counted then is the machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_coarse_timer_hands_out_late_is_not_asked_for() {
    let w = two_on(1_323, 1..=4, 0).await;
    let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
    for (from, to) in [(a, b), (b, a)] {
        let model = crate::mesh::link::mem::DatagramModel {
            mtu: 1_323,
            delay_ms: 1..=4,
            wakes_ms: 15,
            ..Default::default()
        };
        w.net.set_datagram_model(from, to, model);
    }
    w.deaf.store(true, Ordering::Relaxed);
    w.join_all().await;
    let again = |n: usize| {
        let counts = w.nodes[n].wire.call_counters();
        counts.get("call_datagram_sent_again").copied().unwrap_or(0)
    };
    // What each end had sent again when the second second began: by then the
    // other has seen how late this line is.
    let first = std::sync::Mutex::new([0; 2]);
    let chunk = crate::call::wire::LARGE_FRAME_BUDGET;
    let came = both_ways_and(&w, 2 * chunk, 2 * chunk, 4, &|i| {
        if i == 30 {
            *first.lock().unwrap() = [again(0), again(1)];
        }
    })
    .await;
    let first = first.into_inner().unwrap();
    for (n, c) in came.iter().enumerate() {
        let counts = w.nodes[n].wire.call_counters();
        assert_eq!((c.large, c.sounds), (120, 120), "{c:?} {counts:?}");
        // Nothing was lost, so all that is sent again is sent for nothing. In
        // the first second that is what comes late before the far end has
        // seen how late the line is. In the three after it, by the old rule,
        // 77 to 167 datagrams a node; now 2 to 28, once 51: the sounds that
        // came late, which are asked for at once all the same.
        let known = again(n) - first[n];
        eprintln!("sent again for nothing: {} and then {known}", first[n]);
        assert!(
            known <= 65,
            "sent again for nothing, the line known: {known} {counts:?}"
        );
    }
}

/// A picture that can't be had any more: whoever sent it hears of it and is asked
/// for a keyframe. Would catch: a receiver that says nothing, for then the picture
/// stays broken until the encoder happens to make one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_picture_that_never_came_is_said_to_its_publisher() {
    let w = two_on(1_323, 0..=0, 0).await;
    w.join_all().await;
    let codecs = CodecMap::new([CodecToken::H264]).unwrap();
    let alice = &w.nodes[0];
    let video = alice
        .wire
        .publish_track(codecs, Framing::Fragments, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut asked = [0, 0];
    for i in 0..60 {
        // The line is dead for longer than anybody keeps what was sent: for a
        // quarter of a second all of it came again.
        let model = crate::mesh::link::mem::DatagramModel {
            mtu: 1_323,
            loss_ppm: if (10..40).contains(&i) { 1_000_000 } else { 0 },
            ..Default::default()
        };
        w.net.set_datagram_model(alice.hash, w.nodes[1].hash, model);
        let frame = MediaFrame {
            codec: CodecClass::TemporalLayered,
            layer: Layer::BASE,
            bytes: vec![7; 20_000],
            capture_ms: alice.clock.now_ms(),
        };
        alice.wire.push_media(video, frame).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let heard = events_of(&alice.wire).await;
        let wanted = call_events(&heard)
            .into_iter()
            .filter(|e| matches!(e, CallEvent::KeyframeWanted { stream } if *stream == video));
        asked[usize::from(i >= 10)] += wanted.count();
    }
    assert_eq!(asked[0], 0, "nothing was missing");
    assert!(asked[1] >= 1, "{:?}", w.nodes[1].wire.call_counters());
}

/// An uplink of 10 Mbit/s, a picture that would like 21, and an encoder that does
/// as it is told (CIRISServer#1130). Would catch: an encoder that is never told, for
/// the queue stands where this node can't see it, and the sound behind the picture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_fits_itself_to_a_narrow_line() {
    let w = two_on(1_323, 5..=5, 0).await;
    let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
    for (from, to) in [(a, b), (b, a)] {
        let model = crate::mesh::link::mem::DatagramModel {
            mtu: 1_323,
            delay_ms: 5..=5,
            rate_bps: Some(10_000_000),
            // What a kernel and a router hold: seconds of it.
            max_age_ms: 5_000,
            ..Default::default()
        };
        w.net.set_datagram_model(from, to, model);
    }
    w.hear_the_line();
    w.join_all().await;
    let alice = &w.nodes[0];
    let sound = w.publish(0).await;
    let codecs = CodecMap::new([CodecToken::H264]).unwrap();
    let video = alice
        .wire
        .publish_track(codecs, Framing::Fragments, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (wire, clock) = (w.nodes[1].wire.clone(), w.nodes[1].clock.clone());
    let hears = tokio::spawn(async move {
        let mut came = Vec::new();
        while let Ok(Some(f)) =
            tokio::time::timeout(Duration::from_secs(2), wire.next_call_frame()).await
        {
            let late = clock.now_ms().saturating_sub(f.source_ms);
            came.push((f.stream == sound, f.source_ms, late));
        }
        came
    });
    let mut bps = 21_000_000;
    let mut told = Vec::new();
    let start = alice.clock.now_ms();
    for i in 0..300u64 {
        for e in call_events(&events_of(&alice.wire).await) {
            if let CallEvent::TargetBitrate { bps: t } = e {
                bps = (*t).min(21_000_000);
                told.push((alice.clock.now_ms() - start, *t));
            }
        }
        let frame = |codec, bytes: u64| MediaFrame {
            codec,
            layer: Layer::BASE,
            bytes: vec![7; usize::try_from(bytes).unwrap()],
            capture_ms: alice.clock.now_ms(),
        };
        let _ = alice
            .wire
            .push_media(video, frame(CodecClass::TemporalLayered, bps / 8 / 30));
        let _ = alice.wire.push_media(sound, frame(CodecClass::Opaque, 100));
        let next = start + (i + 1) * 33;
        let wait = next.saturating_sub(alice.clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let came = hears.await.unwrap();
    let of = |sound: bool, from: u64, to: u64| -> Vec<u64> {
        let (from, to) = (start + from, start + to);
        let is = |c: &&(bool, u64, u64)| c.0 == sound && (from..to).contains(&c.1);
        let mut late: Vec<u64> = came.iter().filter(is).map(|c| c.2).collect();
        late.sort_unstable();
        late
    };
    let gaps: Vec<u64> = (0..100)
        .map(|k| of(true, k * 100, k * 100 + 100).len() as u64)
        .collect();
    let all = format!(
        "told {told:?}; sounds in each 100 ms {gaps:?}; {:?}; {:?}",
        alice.wire.call_counters(),
        w.nodes[1].wire.call_counters()
    );
    // Twice what the line carries, from one moment to the next, and not a sound is lost.
    assert!(told.first().is_some_and(|(at, _)| *at < 1_500), "{all}");
    let (sounds, pictures) = (of(true, 0, 9_800), of(false, 3_000, 9_800));
    assert!(sounds.len() >= 295, "{} of 297 sounds; {all}", sounds.len());
    let p95 = sounds[sounds.len() * 95 / 100];
    assert!(p95 <= 250, "the sound is {p95} ms late; {all}");
    // An encoder that follows the target is a little over the line at each climb.
    assert!(
        pictures.len() >= 165,
        "{} of 206 pictures; {all}",
        pictures.len()
    );
    println!(
        "sound p95 {p95} ms, {} of 206 pictures; {all}",
        pictures.len()
    );
}

/// A line of 10 Mbit/s that carries next to nothing for two seconds, and an encoder
/// that then sends a small picture. Would catch: a pacer that pays for all that has
/// grown too old in the jam, out of what the jam has left it: 25 s without a picture on
/// a free line, and the sound 320 ms late for as long (CIRISServer#1130).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_jam_the_picture_is_back_as_soon_as_the_line_is() {
    let w = two_on(1_323, 5..=5, 0).await;
    let line = |bps: u64| {
        let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
        for (from, to) in [(a, b), (b, a)] {
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: 5..=5,
                rate_bps: Some(bps),
                max_age_ms: 1_000,
                ..Default::default()
            };
            w.net.set_datagram_model(from, to, model);
        }
    };
    line(10_000_000);
    w.hear_the_line();
    w.join_all().await;
    let alice = &w.nodes[0];
    // Both on one stream, as a host may do it: they share their numbers.
    let codecs = CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap();
    let stream = alice
        .wire
        .publish_track(codecs, Framing::Fragments, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (wire, clock) = (w.nodes[1].wire.clone(), w.nodes[1].clock.clone());
    let hears = tokio::spawn(async move {
        let mut came = Vec::new();
        while let Ok(Some(f)) =
            tokio::time::timeout(Duration::from_secs(5), wire.next_call_frame()).await
        {
            let late = clock.now_ms().saturating_sub(f.source_ms);
            came.push((f.codec == CodecClass::Opaque, f.source_ms, late));
        }
        came
    });
    let start = alice.clock.now_ms();
    let mut told = Vec::new();
    for i in 0..300u64 {
        let at = alice.clock.now_ms() - start;
        for e in call_events(&events_of(&alice.wire).await) {
            if let CallEvent::TargetBitrate { bps } = e {
                told.push((at, *bps));
            }
        }
        if i == 60 {
            line(100_000);
        } else if i == 120 {
            line(10_000_000);
        }
        // The encoder is told and goes down to 400 kbit/s for the rest.
        let bytes = if at < 2_800 { 30_000 } else { 1_700 };
        for (codec, bytes) in [
            (CodecClass::TemporalLayered, bytes),
            (CodecClass::Opaque, 100),
        ] {
            let frame = MediaFrame {
                codec,
                layer: Layer::BASE,
                bytes: vec![7; bytes],
                capture_ms: alice.clock.now_ms(),
            };
            alice.wire.push_media(stream, frame).unwrap();
        }
        let wait = (start + (i + 1) * 33).saturating_sub(alice.clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let came = hears.await.unwrap();
    let of = |sound: bool| -> Vec<u64> {
        let from = start + 7_000;
        let is = |c: &&(bool, u64, u64)| c.0 == sound && (from..from + 2_800).contains(&c.1);
        came.iter().filter(is).map(|c| c.2).collect()
    };
    let each: Vec<usize> = (0..18)
        .map(|k| {
            let from = start + k * 500;
            let is = |c: &&(bool, u64, u64)| !c.0 && (from..from + 500).contains(&c.1);
            came.iter().filter(is).count()
        })
        .collect();
    let all = format!(
        "told {told:?}; pictures each half second {each:?}; {:?}; {:?}",
        (alice.wire.call_counters(), alice.wire.counts()),
        w.nodes[1].wire.call_counters()
    );
    // The line is there again after 4 s, and free after 5: what the jam took in has to
    // go out first. Two seconds after that.
    let (sounds, pictures) = (of(true), of(false));
    assert!(
        sounds.len() >= 83 && pictures.len() >= 80,
        "{} {}; {all}",
        sounds.len(),
        pictures.len()
    );
    let late = sounds.iter().filter(|ms| **ms > 60).count();
    assert!(
        late <= 4,
        "{late} sounds over 60 ms late: {sounds:?}; {all}"
    );
}

/// What one end heard, second by second.
struct Second {
    sounds: usize,
    /// How late the latest was, in milliseconds.
    latest: u64,
    pictures: usize,
}

/// Both ends send sound and a picture that would like `wants` bits/s, and do as they
/// are told, for `secs` seconds. The line both ways carries what `rates` says from a second
/// on, and holds seconds of what is too much, as the kernel's buffers do for TCP: what
/// either end says of the other's picture stands behind its own.
async fn fill_both_ways(
    wants: u64,
    secs: usize,
    rates: &[(usize, u64)],
) -> (Vec<Vec<Second>>, String) {
    let w = two_on(1_323, 10..=10, 0).await;
    let line = |bps: u64| {
        let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
        for (from, to) in [(a, b), (b, a)] {
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: 10..=10,
                rate_bps: Some(bps),
                max_age_ms: 6_700,
                ..Default::default()
            };
            w.net.set_datagram_model(from, to, model);
        }
    };
    line(rates[0].1);
    w.hear_the_line();
    w.join_all().await;
    let codecs = || CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap();
    let mut streams = Vec::new();
    for n in &w.nodes {
        let made = n
            .wire
            .publish_track(codecs(), Framing::Fragments, StreamKind::Media)
            .await;
        streams.push(made.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let listeners = w.nodes.iter().map(|n| {
        let (wire, clock) = (n.wire.clone(), n.clock.clone());
        tokio::spawn(async move {
            let mut came = Vec::new();
            while let Ok(Some(f)) =
                tokio::time::timeout(Duration::from_secs(5), wire.next_call_frame()).await
            {
                let late = clock.now_ms().saturating_sub(f.source_ms);
                came.push((f.codec == CodecClass::Opaque, f.source_ms, late));
            }
            came
        })
    });
    let listeners: Vec<_> = listeners.collect();
    let start = w.nodes[0].clock.now_ms();
    let mut told = [Vec::new(), Vec::new()];
    let mut bps = [wants; 2];
    for i in 0..30 * secs {
        if let Some((_, bps)) = rates.iter().find(|(s, _)| s * 30 == i && i > 0) {
            line(*bps);
        }
        for (n, node) in w.nodes.iter().enumerate() {
            let at = node.clock.now_ms();
            for e in call_events(&events_of(&node.wire).await) {
                if let CallEvent::TargetBitrate { bps: t } = e {
                    bps[n] = (*t).min(wants);
                    told[n].push((at - start, *t));
                }
            }
            for (codec, bytes) in [
                (CodecClass::TemporalLayered, bps[n] / 8 / 30),
                (CodecClass::Opaque, 100),
            ] {
                let frame = MediaFrame {
                    codec,
                    layer: Layer::BASE,
                    bytes: vec![7; usize::try_from(bytes).unwrap()],
                    capture_ms: at,
                };
                let _ = node.wire.push_media(streams[n], frame);
            }
        }
        let next = start + (i as u64 + 1) * 100 / 3;
        let wait = next.saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let mut heard = Vec::new();
    let mut all = String::new();
    for (n, h) in listeners.into_iter().enumerate() {
        let came = h.await.unwrap();
        let seconds = (0..secs as u64).map(|k| {
            let from = start + k * 1_000;
            let of = |sound| {
                let is = move |c: &&(bool, u64, u64)| {
                    c.0 == sound && (from..from + 1_000).contains(&c.1)
                };
                came.iter().filter(is).map(|c| c.2)
            };
            Second {
                sounds: of(true).count(),
                latest: of(true).max().unwrap_or(0),
                pictures: of(false).count(),
            }
        });
        let seconds: Vec<Second> = seconds.collect();
        let each: Vec<_> = seconds
            .iter()
            .map(|s| (s.sounds, s.latest, s.pictures))
            .collect();
        let _ = std::fmt::Write::write_fmt(
            &mut all,
            format_args!(
                "each second (sounds, the latest, pictures) {each:?}; told {:?}; {:?}; {:?}\n",
                told[1 - n],
                w.nodes[1 - n].wire.call_counters(),
                w.nodes[n].wire.call_counters()
            ),
        );
        heard.push(seconds);
    }
    println!("{all}");
    (heard, all)
}

/// Would catch: a target that rises while nothing comes through, for what is heard of
/// the line is seconds old; no sound for 30 s on a line of 5 Mbit/s (CIRISServer#1130).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_that_fill_one_line_both_ways_are_heard_all_the_same() {
    let (heard, all) = fill_both_ways(21_000_000, 10, &[(0, 5_000_000)]).await;
    for heard in heard {
        let sounds: usize = heard.iter().map(|s| s.sounds).sum();
        assert!(sounds >= 295, "{sounds} of 300 sounds; {all}");
        // The first picture is four times what the line takes.
        assert!(heard.iter().all(|s| s.latest <= 400), "{all}");
        let pictures: usize = heard.iter().skip(2).map(|s| s.pictures).sum();
        assert!(pictures >= 220, "{pictures} of 240 pictures; {all}");
    }
}

/// A voice for twelve seconds over an uplink that carries `rates`, each from a step of
/// 20 ms on, and does with what is too much as `queue` says; the way back is wide. How
/// many sounds of each second came, and how late the latest was.
async fn a_voice_over(
    rates: &[(u64, u64)],
    queue: crate::mesh::link::mem::DatagramModel,
) -> (Vec<(usize, u64)>, String) {
    let w = two_on(1_323, 10..=10, 0).await;
    let line = |bps: u64| {
        let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
        for (from, to, bps) in [(a, b, bps), (b, a, 10_000_000)] {
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: 10..=10,
                rate_bps: Some(bps),
                overhead: 97,
                ..queue.clone()
            };
            w.net.set_datagram_model(from, to, model);
        }
    };
    line(rates[0].1);
    w.hear_the_line();
    w.join_all().await;
    let voices = [w.publish(0).await, w.publish(1).await];
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (wire, clock) = (w.nodes[1].wire.clone(), w.nodes[1].clock.clone());
    let hears = tokio::spawn(async move {
        let mut came = Vec::new();
        while let Ok(Some(f)) =
            tokio::time::timeout(Duration::from_secs(3), wire.next_call_frame()).await
        {
            came.push((f.source_ms, clock.now_ms().saturating_sub(f.source_ms)));
        }
        came
    });
    let start = w.nodes[0].clock.now_ms();
    // Fifty sounds a second of 32 kbit/s.
    for i in 0..600u64 {
        if let Some((_, bps)) = rates.iter().find(|(at, _)| *at == i && i > 0) {
            line(*bps);
        }
        for (node, voice) in w.nodes.iter().zip(voices) {
            let frame = MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: vec![7; 80],
                capture_ms: node.clock.now_ms(),
            };
            node.wire.push_media(voice, frame).unwrap();
        }
        let wait = (start + (i + 1) * 20).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let came = hears.await.unwrap();
    let each: Vec<(usize, u64)> = (0..12)
        .map(|k| {
            let from = start + k * 1_000;
            let of = || {
                let is = |c: &&(u64, u64)| (from..from + 1_000).contains(&c.0);
                came.iter().filter(is).map(|c| c.1)
            };
            (of().count(), of().max().unwrap_or(0))
        })
        .collect();
    let counts = w.nodes.iter().map(|n| n.wire.call_counters());
    let all = format!("{each:?}; {:?}", counts.collect::<Vec<_>>());
    println!("{all}");
    (each, all)
}

/// A voice over an uplink of 200 kbit/s, half as much again as it needs, and for one
/// second there is hardly any room; the way back is wide. Would catch: what the full line
/// dropped sent again and again, so that it stays full long after (CIRISServer#1130).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voice_is_not_drowned_by_what_is_sent_again() {
    let queue = crate::mesh::link::mem::DatagramModel {
        // A router's queue of a few packets.
        max_age_ms: 200,
        drops: true,
        ..Default::default()
    };
    let rates = [(0, 200_000), (150, 60_000), (200, 200_000)];
    let (each, all) = a_voice_over(&rates, queue).await;
    // What stood on the line at the end of that second is gone two seconds later.
    let later = &each[6..];
    let sounds: usize = later.iter().map(|(n, _)| n).sum();
    assert!(sounds >= 298, "{sounds} of 300 sounds; {all}");
    assert!(later.iter().all(|(_, late)| *late <= 100), "{all}");
}

/// Two thirds of what a voice needs, and a queue that holds seconds, as the kernel's
/// does for TCP. Would catch: sound that piles up there and comes seconds late, all of
/// it, where every third left out leaves the rest in time (CIRISServer#1130).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn where_not_even_the_sound_fits_what_comes_is_in_time() {
    let queue = crate::mesh::link::mem::DatagramModel {
        max_age_ms: 8_000,
        ..Default::default()
    };
    let (each, all) = a_voice_over(&[(0, 95_000)], queue).await;
    let sounds: usize = each[2..].iter().map(|(n, _)| n).sum();
    assert!(sounds >= 290, "{sounds} of some 330 that fit; {all}");
    assert!(each[2..].iter().all(|(n, _)| *n >= 20), "{all}");
    assert!(each[2..].iter().all(|(_, late)| *late <= 400), "{all}");
}

/// Four who talk, all linked to each other, over lines on which not every sound fits. Each
/// line has a width and a delay of its own, and each speaker their own beat, by `seed`.
/// Answers, for each listener and speaker, how many sounds came of each three seconds.
async fn four_over_narrow_lines(seed: u64) -> (Vec<Vec<[u32; 6]>>, String) {
    const STEPS: u64 = 3_600;
    let mut draw = StdRng::seed_from_u64(seed);
    let names = ["alice", "bob", "carol", "dave"];
    let mut w = World::new(&names).await;
    for a in 0..4 {
        for b in a + 1..4 {
            w.connect(a, b).await;
        }
    }
    for a in &w.nodes {
        for b in w.nodes.iter().filter(|b| b.hash != a.hash) {
            let delay = draw.gen_range(5..=60);
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: delay..=delay + draw.gen_range(0..=10),
                rate_bps: Some(draw.gen_range(150_000..=200_000)),
                overhead: 97,
                max_age_ms: 8_000,
                ..Default::default()
            };
            w.net.set_datagram_model(a.hash, b.hash, model);
        }
    }
    w.hear_the_line();
    w.join_all().await;
    let mut voices = Vec::new();
    for n in 0..4 {
        voices.push(w.publish(n).await);
    }
    let beats: Vec<u64> = (0..4).map(|_| draw.gen_range(0..4)).collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = w.nodes[0].clock.now_ms();
    let hears: Vec<_> = w
        .nodes
        .iter()
        .map(|n| {
            let (wire, voices) = (n.wire.clone(), voices.clone());
            tokio::spawn(async move {
                let mut came = vec![[0u32; 6]; 4];
                while let Ok(Some(f)) =
                    tokio::time::timeout(Duration::from_secs(3), wire.next_call_frame()).await
                {
                    let of = voices.iter().position(|v| *v == f.stream).unwrap();
                    let at = f.source_ms.saturating_sub(start) / 3_000;
                    if let Some(n) = came[of].get_mut(usize::try_from(at).unwrap()) {
                        *n += 1;
                    }
                }
                came
            })
        })
        .collect();
    // A beat of 5 ms, of which every fourth is a speaker's own.
    for i in 0..STEPS {
        for ((node, voice), beat) in w.nodes.iter().zip(&voices).zip(&beats) {
            if i % 4 != *beat {
                continue;
            }
            let frame = MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: vec![7; 80],
                capture_ms: node.clock.now_ms(),
            };
            node.wire.push_media(*voice, frame).unwrap();
        }
        let wait = (start + (i + 1) * 5).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let mut came = Vec::new();
    for h in hears {
        came.push(h.await.unwrap());
    }
    let counts: Vec<_> = w.nodes.iter().map(|n| n.wire.call_counters()).collect();
    (came.clone(), format!("{came:?}; {counts:?}"))
}

/// Would catch: a listener who is thrown out for want of room and hears nothing more of
/// one speaker to the end of the call, where all could be a little thinner
/// (CIRISServer#1130); a voice that takes the loss of two full lines whole; and signs of life
/// that make what comes after them late (#1271). `SEEDS` sets others, as `100..200`.
#[tokio::test(start_paused = true)]
async fn where_not_every_sound_fits_nobody_loses_a_speaker() {
    let seeds = std::env::var("SEEDS").unwrap_or_else(|_| "0..8".to_owned());
    let (from, to) = seeds.split_once("..").unwrap();
    let mut lost = Vec::new();
    for seed in from.parse::<u64>().unwrap()..to.parse().unwrap() {
        let (came, all) = Box::pin(four_over_narrow_lines(seed)).await;
        println!("{seed}: {all}");
        assert!(all.contains("call_sound_over"), "all fits: {seed}: {all}");
        for (listener, came) in came.iter().enumerate() {
            for (speaker, came) in came.iter().enumerate().filter(|(s, _)| *s != listener) {
                // Of 150 in each three seconds, and of 750 in all of them.
                let all_of = came[1..].iter().sum::<u32>();
                if came[1..].iter().any(|n| *n < 30) || all_of < 250 {
                    lost.push((seed, listener, speaker, *came));
                }
            }
        }
    }
    assert!(lost.is_empty(), "seed, listener, speaker: {lost:?}");
}

/// Four with a voice and a picture each, all linked to each other, each with one uplink
/// for all it sends, on which the pictures do not all fit.
///
/// Would catch: a listener who is thrown out of a stream, or refused it, for want of room
/// for its picture, and with it loses the sound of that speaker to the end of the call
/// (CIRISEdge#1256). `UP`, `WANTS` (bit/s) and `SECONDS` set other lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn where_not_every_picture_fits_nobody_loses_a_voice() {
    let from_env = |name: &str, or: u64| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let seconds = from_env("SECONDS", 24);
    // Three copies of a picture of 2.4 Mbit/s and of a voice are some 9.
    let (up, wants) = (from_env("UP", 5_000_000), from_env("WANTS", 2_400_000));
    let names = ["alice", "bob", "carol", "dave"];
    let mut w = World::new(&names).await;
    for a in 0..4 {
        for b in a + 1..4 {
            w.connect(a, b).await;
        }
    }
    for a in &w.nodes {
        for b in &w.nodes {
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: 10..=10,
                rate_bps: Some(up),
                uplink: true,
                overhead: 97,
                max_age_ms: 8_000,
                ..Default::default()
            };
            if a.hash != b.hash {
                w.net.set_datagram_model(a.hash, b.hash, model);
            }
        }
    }
    w.hear_the_line();
    w.join_all().await;
    let mut streams = Vec::new();
    for n in &w.nodes {
        let codecs = CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap();
        let made = n
            .wire
            .publish_track(codecs, Framing::Fragments, StreamKind::Media)
            .await;
        streams.push(made.unwrap());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = w.nodes[0].clock.now_ms();
    let hears: Vec<_> = w
        .nodes
        .iter()
        .map(|n| {
            let (wire, streams) = (n.wire.clone(), streams.clone());
            tokio::spawn(async move {
                // Of each speaker, in each four seconds: sounds and pictures.
                let mut came = vec![vec![(0u32, 0u32); usize::try_from(seconds / 4).unwrap()]; 4];
                while let Ok(Some(f)) =
                    tokio::time::timeout(Duration::from_secs(3), wire.next_call_frame()).await
                {
                    let of = streams.iter().position(|v| *v == f.stream).unwrap();
                    let at = f.source_ms.saturating_sub(start) / 4_000;
                    if let Some(n) = came[of].get_mut(usize::try_from(at).unwrap()) {
                        if f.codec == CodecClass::Opaque {
                            n.0 += 1;
                        } else {
                            n.1 += 1;
                        }
                    }
                }
                came
            })
        })
        .collect();
    // Each picture would like 2.4 Mbit/s, and is made as large as its node is told.
    let mut bps = [wants; 4];
    for i in 0..seconds * 30 {
        for (n, node) in w.nodes.iter().enumerate() {
            for e in call_events(&events_of(&node.wire).await) {
                if let CallEvent::TargetBitrate { bps: t } = e {
                    bps[n] = (*t).min(wants);
                }
            }
            for (codec, bytes) in [
                (CodecClass::TemporalLayered, bps[n] / 8 / 30),
                (CodecClass::Opaque, 80),
            ] {
                let frame = MediaFrame {
                    codec,
                    layer: Layer::BASE,
                    bytes: vec![7; usize::try_from(bytes).unwrap()],
                    capture_ms: node.clock.now_ms(),
                };
                let _ = node.wire.push_media(streams[n], frame);
            }
        }
        let wait = (start + (i + 1) * 100 / 3).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let mut came = Vec::new();
    for h in hears {
        came.push(h.await.unwrap());
    }
    let counts: Vec<_> = w.nodes.iter().map(|n| n.wire.call_counters()).collect();
    let mut all = String::new();
    for (l, came) in came.iter().enumerate() {
        for (s, came) in came.iter().enumerate().filter(|(s, _)| *s != l) {
            let line = format!("{} of {}: {came:?}\n", names[l], names[s]);
            all.push_str(&line);
        }
    }
    let all = format!("{all}{counts:?}");
    println!("{all}");
    for (l, came) in came.iter().enumerate() {
        for (s, came) in came.iter().enumerate().filter(|(s, _)| *s != l) {
            // Of 120 sounds in each four seconds.
            assert!(
                came[1..].iter().all(|(sounds, _)| *sounds >= 100),
                "{} of {}; {all}",
                names[l],
                names[s]
            );
        }
    }
}

/// A line at home that somebody else takes most of for a while. Would catch: a call
/// that has seconds of its picture on the way when that happens, and one that stays
/// small afterwards (CIRISServer#1130).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_that_is_narrow_for_a_while_costs_no_sound() {
    let rates = [(0, 100_000_000), (4, 2_000_000), (10, 100_000_000)];
    let (heard, all) = fill_both_ways(8_000_000, 18, &rates).await;
    for heard in heard {
        let sounds: usize = heard.iter().map(|s| s.sounds).sum();
        assert!(sounds >= 530, "{sounds} of 540 sounds; {all}");
        assert!(heard.iter().all(|s| s.latest <= 500), "{all}");
        // On the narrow line after three seconds to get used to it, and on the free one.
        let of = |k: std::ops::Range<usize>| heard[k].iter().map(|s| s.pictures).sum::<usize>();
        let (narrow, free) = (of(7..10), of(0..4) + of(11..18));
        assert!(narrow >= 87, "{narrow} of 90 pictures; {all}");
        assert!(free >= 325, "{free} of 330 pictures; {all}");
    }
}

/// With a node of 47.8.0 in the call everything is as it was. Would catch: a
/// large piece, or a divided one, sent to somebody who can't read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_an_older_node_the_pieces_stay_small() {
    let w = two_on(1_323, 0..=0, 0).await;
    w.older.store(true, Ordering::Relaxed);
    w.deaf.store(true, Ordering::Relaxed);
    w.join_all().await;
    let came = both_ways(&w, 60_000, 5_000, 1).await;
    for (n, c) in came.iter().enumerate() {
        let counts = w.nodes[n].wire.call_counters();
        assert_eq!(
            (c.large, c.small, c.sounds),
            (1, 29, 30),
            "{c:?} {counts:?}"
        );
        let sent = w.net.datagram_stats(w.nodes[n].hash).sent;
        assert!(sent > 800, "pieces of 245 bytes: {sent}");
    }
}

/// A 4K call as it is over real links and over a line that loses. A measurement,
/// run by name; `KB=2000 SMALL_KB=160` for another picture.
#[cfg(feature = "transport-reticulum")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn measure_a_4k_call() {
    if let Ok(filter) = std::env::var("LOG") {
        let log = tracing_subscriber::fmt().with_env_filter(filter);
        let _ = log.with_ansi(false).try_init();
    }
    let from_env = |name: &str, or: usize| {
        let v = std::env::var(name).ok();
        1_000 * v.and_then(|v| v.parse::<usize>().ok()).unwrap_or(or)
    };
    let (large, small) = (from_env("KB", 2_000), from_env("SMALL_KB", 160));
    let only = std::env::var("LINE").unwrap_or_default();
    for line in ["TCP", "UDP", "1 ms", "1 to 4 ms, 5 of 1,000 lost"] {
        if !line.starts_with(&only) {
            continue;
        }
        let mut keep = None;
        let w = match line {
            "TCP" | "UDP" => {
                let mut w = World::new(&["alice", "bob"]).await;
                let (layers, links, k) = real_link(line == "UDP").await;
                keep = Some(k);
                w.connect_over(0, 1, layers, links).await;
                w
            }
            "1 ms" => two_on(1_323, 1..=1, 0).await,
            _ => two_on(1_323, 1..=4, 5_000).await,
        };
        w.join_all().await;
        let came = both_ways(&w, large, small, 5).await;
        for (n, c) in came.iter().enumerate() {
            println!("MEASURE {line}: {large}/{small} at {n}: {c:?}");
            println!("MEASURE    counts {:?}", w.nodes[n].wire.call_counters());
            println!(
                "MEASURE    line {:?}",
                w.net.datagram_stats(w.nodes[n].hash)
            );
        }
        drop(keep);
    }
}

/// What a viewer makes of the pictures that come: one can be shown if it stands alone, or
/// if the one before it was.
#[derive(Default, Clone)]
struct Viewer {
    last: Option<u32>,
    came: u32,
    shown: u32,
    keys: u32,
}

impl Viewer {
    fn see(&mut self, bytes: &[u8]) {
        let n = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
        let key = bytes[0] == 1;
        self.came += 1;
        self.keys += u32::from(key);
        if key || (n > 0 && self.last == Some(n - 1)) {
            self.last = Some(n);
            self.shown += 1;
        }
    }
}

/// Four, of whom one alone has a link to each of the others and passes everything on: its
/// line carries nine copies. What the others see must be what that line carries: smaller
/// pictures that can be shown, not large ones of which some get through.
///
/// Would catch: a publisher who never hears that the one who passes its picture on has no
/// room for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_passes_on_for_all_says_how_large_a_picture_may_be() {
    all_over_the_first(false, 500_000).await;
}

/// The same four, and the others have links to each other as well, which run through the
/// first one's node: its line carries the nine copies all the same, and it knows only of
/// its own three. The queue on a line is a router's, short, and drops what is too much.
///
/// Would catch: a limit that goes because nobody needs it, on a camera that is as small as
/// it is because of that limit. It jumps back to its size, fills the line, is told again,
/// and so on, every twelve seconds. And one who has no limit on a line that others share,
/// takes what always stands on it for the line's own length, and leaves them no room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_line_that_others_share_a_limit_stays_and_nobody_takes_it_all() {
    all_over_the_first(true, 300_000).await;
}

/// A camera as an app has it that goes by its target, sound and picture together, 32
/// kbit/s of it sound. Counted in steps of 20 ms.
struct Camera {
    /// An older app: it is off below 100 kbit/s, and jumps to what it may.
    jumps: bool,
    wants: u64,
    may: u64,
    on: bool,
    bps: u64,
    key: bool,
    grew: u64,
    low: Option<u64>,
    air: Option<u64>,
}

impl Camera {
    fn new(jumps: bool, wants: u64) -> Self {
        Self {
            jumps,
            wants,
            may: u64::MAX,
            on: true,
            bps: wants,
            key: true,
            grew: 0,
            low: None,
            air: None,
        }
    }

    fn step(&mut self, i: u64) {
        let may = self.may.saturating_sub(32_000).min(self.wants);
        let (was, low, air) = (self.on, self.may < 100_000, self.may >= 130_000);
        self.low = low.then(|| self.low.unwrap_or(i));
        self.air = air.then(|| self.air.unwrap_or(i));
        let since = |at: Option<u64>, ms: u64| at.is_some_and(|at| (i - at) * 20 >= ms);
        self.on = if self.jumps {
            !low
        } else if was {
            !since(self.low, 1_500)
        } else {
            // Back only with some air.
            since(self.air, 10_000)
        };
        self.key |= self.on && !was;
        if self.on && !was {
            (self.bps, self.grew) = (68_000, i);
        }
        if self.jumps {
            self.bps = may;
        } else if self.bps < may && (i - self.grew) * 20 >= 3_500 {
            (self.bps, self.grew) = (self.bps * 3 / 2, i);
        }
        self.bps = if self.on { self.bps.min(may) } else { 0 };
    }
}

/// Two on a direct line of ten Mbit/s that stands still for a moment now and then, as Wi-Fi
/// does, with a small picture and with a large one. `STILL` and `EVERY` (ms), `WANTS` and
/// `SECONDS` set another.
///
/// Would catch: a limit made of what the app sent, for a line that has room for many times
/// as much, and that takes half a minute to go (#1273).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_that_stands_still_for_a_moment_keeps_no_picture_small() {
    let set = |name: &str| std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap());
    let (up, seconds) = (
        set("UP").unwrap_or(10_000_000),
        set("SECONDS").unwrap_or(28),
    );
    let run = async |still, wants| {
        let w = two_on_one_that_stands_still(up, still).await;
        (still, wants, low_for(&w, wants, seconds).await)
    };
    let runs = if let (Some(still), Some(wants)) = (set("STILL"), set("WANTS")) {
        vec![run(still, wants).await]
    } else {
        let all = tokio::join!(
            run(230, 2_400_000),
            run(430, 140_000),
            run(430, 2_400_000),
            run(900, 140_000)
        );
        vec![all.0, all.1, all.2, all.3]
    };
    for (still, wants, (low, falls, counts)) in runs {
        println!("STILL {still} ms, {up} bit/s, wants {wants}: low for {low:?} ms in {falls:?} falls; {counts:?}");
        // Where it is still for longer than a line is ever silent it is told less, and soon
        // that there is no limit again.
        for (low, falls) in low.into_iter().zip(falls) {
            let most = if still > 600 { falls * 3_500 } else { 0 };
            assert!(
                low <= most,
                "{still} {wants}: {low} ms in {falls} falls; {counts:?}"
            );
        }
    }
}

/// The same on a line that is full: it stays one, pause or not. Would catch: a limit that
/// goes with the pause, and pictures that fill the line anew each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_line_that_stands_still_is_full_all_the_same() {
    let run = async |still| {
        let w = two_on_one_that_stands_still(3_200_000, still).await;
        low_for(&w, 2_400_000, 28).await
    };
    let (short, long) = tokio::join!(run(430), run(900));
    for (still, (low, falls, counts)) in [(430, short), (900, long)] {
        println!("FULL, still {still} ms: low for {low:?} ms in {falls:?} falls; {counts:?}");
        assert!(
            low.iter().all(|ms| *ms >= 22_000),
            "{still}: {low:?} {counts:?}"
        );
    }
}

/// Two in a call on a direct line of `up` bit/s each way, 2 ms long, that stands still for
/// the last `still` ms of every twelve seconds (`EVERY`).
async fn two_on_one_that_stands_still(up: u64, still: u64) -> World {
    let every = std::env::var("EVERY").map_or(12_000, |v| v.parse().unwrap());
    let w = two_on(1_323, 2..=2, 0).await;
    let (a, b) = (w.nodes[0].hash, w.nodes[1].hash);
    for (from, to) in [(a, b), (b, a)] {
        let model = crate::mesh::link::mem::DatagramModel {
            mtu: 1_323,
            delay_ms: 2..=2,
            rate_bps: Some(up),
            uplink: true,
            overhead: 97,
            max_age_ms: 8_000,
            still: Some((every, still)),
            ..Default::default()
        };
        w.net.set_datagram_model(from, to, model);
    }
    w.hear_the_line();
    w.join_all().await;
    w
}

/// Both send sound and a picture that would be of `wants` bit/s, for `seconds`: how long each
/// was told of a limit (ms), and how often anew.
async fn low_for(
    w: &World,
    wants: u64,
    seconds: u64,
) -> ([u64; 2], [u64; 2], Vec<BTreeMap<&'static str, u64>>) {
    let mut streams = Vec::new();
    for n in &w.nodes {
        let codecs = CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap();
        let made = n
            .wire
            .publish_track(codecs, Framing::Fragments, StreamKind::Media)
            .await;
        streams.push(made.unwrap());
    }
    let mut cameras = [(); 2].map(|()| Camera::new(false, wants));
    let (mut low, mut falls, mut since) = ([0; 2], [0; 2], [None; 2]);
    let start = w.nodes[0].clock.now_ms();
    for i in 0..seconds * 50 {
        let now = w.nodes[0].clock.now_ms();
        for (n, node) in w.nodes.iter().enumerate() {
            for e in call_events(&events_of(&node.wire).await) {
                match e {
                    CallEvent::TargetBitrate { bps } => {
                        cameras[n].may = *bps;
                        if *bps < u64::MAX && since[n].is_none() {
                            (since[n], falls[n]) = (Some(now), falls[n] + 1);
                        } else if *bps == u64::MAX {
                            low[n] += since[n].take().map_or(0, |at| now - at);
                        }
                    }
                    CallEvent::KeyframeWanted { .. } => cameras[n].key = true,
                    _ => {}
                }
            }
            let camera = &mut cameras[n];
            camera.step(i);
            let mut media = vec![(CodecClass::Opaque, vec![7; 80])];
            // Fifteen pictures a second; one that stands alone is six times as large.
            if camera.bps > 0 && i * 15 / 50 != (i + 1) * 15 / 50 {
                let alone = std::mem::take(&mut camera.key) || i % 500 == 0;
                let size = (camera.bps / 8 / 15).max(8) * if alone { 6 } else { 1 };
                let picture = vec![7; usize::try_from(size).unwrap()];
                media.push((CodecClass::TemporalLayered, picture));
            }
            for (codec, bytes) in media {
                let frame = MediaFrame {
                    codec,
                    layer: Layer::BASE,
                    bytes,
                    capture_ms: node.clock.now_ms(),
                };
                let _ = node.wire.push_media(streams[n], frame);
            }
        }
        let wait = (start + (i + 1) * 20).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let now = w.nodes[0].clock.now_ms();
    for n in 0..2 {
        low[n] += since[n].map_or(0, |at| now - at);
    }
    let counts = w.nodes.iter().map(|n| n.wire.call_counters()).collect();
    (low, falls, counts)
}

/// Four in a call where the first has a line of `up` bit/s. Where it goes `through`, the
/// others' links to each other run over that line as well.
async fn four_over_the_first(names: &[&'static str; 4], through: bool, up: u64) -> World {
    let mut w = World::new(names).await;
    for a in 0..4 {
        for b in (a + 1..4).filter(|_| a == 0 || through) {
            let path = if a == 0 {
                PathKind::Neighbour
            } else {
                PathKind::Forwarded { hops: 2 }
            };
            w.connect_as(a, b, path, None).await;
        }
    }
    let first = w.nodes[0].hash;
    for a in &w.nodes {
        for b in &w.nodes {
            let model = crate::mesh::link::mem::DatagramModel {
                mtu: 1_323,
                delay_ms: 10..=10,
                rate_bps: Some(up),
                uplink: true,
                overhead: 97,
                max_age_ms: 8_000,
                holds: through.then_some(80),
                through: (through && a.hash != first && b.hash != first).then_some(first),
                ..Default::default()
            };
            if a.hash != b.hash {
                w.net.set_datagram_model(a.hash, b.hash, model);
            }
        }
    }
    w.hear_the_line();
    w
}

/// Four who talk, without a picture, all over the line of one of them, which does not carry
/// every sound: it takes some from each voice a listener hears, and first the copies that are
/// sent in reserve. `UP` sets another line, `SECONDS` another length.
///
/// Would catch: a listener who has one speaker at half and the others whole, for half a
/// minute, because in the common beat of 20 ms the same one always comes when the line is
/// full (#1271).
#[tokio::test(start_paused = true)]
async fn where_not_every_voice_fits_none_is_lost_for_the_others() {
    const STEP_S: u64 = 5;
    let from_env = |name: &str, or: u64| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let (up, seconds) = (from_env("UP", 2_000_000), from_env("SECONDS", 40));
    let names = ["alice", "bob", "carol", "dave"];
    let w = four_over_the_first(&names, true, up).await;
    w.join_all().await;
    let mut voices = Vec::new();
    for n in 0..4 {
        voices.push(w.publish(n).await);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = w.nodes[0].clock.now_ms();
    let steps = usize::try_from(seconds / STEP_S).unwrap();
    let hears: Vec<_> = w
        .nodes
        .iter()
        .map(|n| {
            let (wire, voices) = (n.wire.clone(), voices.clone());
            tokio::spawn(async move {
                let mut came = vec![vec![0u32; steps]; 4];
                while let Ok(Some(f)) =
                    tokio::time::timeout(Duration::from_secs(3), wire.next_call_frame()).await
                {
                    let of = voices.iter().position(|v| *v == f.stream).unwrap();
                    let at = f.source_ms.saturating_sub(start) / 1_000 / STEP_S;
                    if let Some(n) = came[of].get_mut(usize::try_from(at).unwrap()) {
                        *n += 1;
                    }
                }
                came
            })
        })
        .collect();
    for i in 0..seconds * 50 {
        for (node, voice) in w.nodes.iter().zip(&voices) {
            let frame = MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: vec![7; 80],
                capture_ms: node.clock.now_ms(),
            };
            node.wire.push_media(*voice, frame).unwrap();
        }
        let wait = (start + (i + 1) * 20).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let mut table = String::new();
    // The first ten seconds are for finding out what fits.
    let (mut all, mut of, mut alone, mut worst) = (0, 0, 0, 100);
    for (l, h) in hears.into_iter().enumerate() {
        let came = h.await.unwrap();
        let others: Vec<usize> = (0..4).filter(|s| *s != l).collect();
        let per = u32::try_from(STEP_S * 50).unwrap();
        for s in &others {
            let pct: Vec<u32> = came[*s].iter().map(|n| n * 100 / per).collect();
            let line = format!("{} of {}: {pct:?}\n", names[l], names[*s]);
            table.push_str(&line);
            let later = &pct[2..];
            let mean = later.iter().sum::<u32>() / u32::try_from(later.len()).unwrap();
            worst = worst.min(mean);
            (all, of) = (all + mean, of + 1);
        }
        for step in 2..steps {
            let in_it = |s: &usize| came[*s].get(step).map_or(0, |n| n * 100 / per);
            let mut three: Vec<u32> = others.iter().map(in_it).collect();
            three.sort_unstable();
            alone += u32::from(three[0] < 80 && three[1] >= 90);
        }
    }
    let counts: Vec<_> = w.nodes.iter().map(|n| n.wire.call_counters()).collect();
    println!(
        "{table}VOICES mean {} worst {worst} one alone {alone}\n{counts:?}",
        all / of
    );
    assert!(
        alone == 0 && worst >= 80,
        "{table}{alone} {worst} {counts:?}"
    );
}

/// `UP`, `WANTS` (bit/s) and `SECONDS` set other lines, `APP=jumps` an older app.
async fn all_over_the_first(through: bool, wants: u64) {
    let from_env = |name: &str, or: u64| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let seconds = from_env("SECONDS", 40);
    let (up, wants) = (from_env("UP", 5_000_000), from_env("WANTS", wants));
    let jumps = std::env::var("APP").is_ok_and(|v| v == "jumps");
    // As a phone sends: a sound every 20 ms, and 15 pictures a second.
    let per_s = from_env("PICTURES", 15);
    let names = ["alice", "bob", "carol", "dave"];
    let w = four_over_the_first(&names, through, up).await;
    w.join_all().await;
    let mut streams = Vec::new();
    for n in &w.nodes {
        let codecs = CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap();
        let made = n
            .wire
            .publish_track(codecs, Framing::Fragments, StreamKind::Media)
            .await;
        streams.push(made.unwrap());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = w.nodes[0].clock.now_ms();
    let hears: Vec<_> = w
        .nodes
        .iter()
        .map(|n| {
            let (wire, streams) = (n.wire.clone(), streams.clone());
            tokio::spawn(async move {
                let (mut views, mut sounds) = (vec![Viewer::default(); 4], [0u32; 4]);
                while let Ok(Some(f)) =
                    tokio::time::timeout(Duration::from_secs(3), wire.next_call_frame()).await
                {
                    let of = streams.iter().position(|v| *v == f.stream).unwrap();
                    // The first ten seconds are for finding out what fits.
                    if f.source_ms < start + 10_000 {
                        if f.codec != CodecClass::Opaque {
                            views[of].see(&f.bytes);
                            views[of].came = 0;
                            views[of].shown = 0;
                        }
                    } else if f.codec == CodecClass::Opaque {
                        sounds[of] += 1;
                    } else {
                        views[of].see(&f.bytes);
                    }
                }
                (views, sounds)
            })
        })
        .collect();
    let mut cameras = [(); 4].map(|()| Camera::new(jumps, wants));
    let mut made = [0u64; 4];
    let mut told: [Vec<(u64, u64)>; 4] = Default::default();
    let mut off = [0u64; 4];
    for i in 0..seconds * 50 {
        let picture_due = i == 0 || i * per_s / 50 != (i - 1) * per_s / 50;
        let nth = i * per_s / 50;
        for (n, node) in w.nodes.iter().enumerate() {
            for e in call_events(&events_of(&node.wire).await) {
                match e {
                    CallEvent::TargetBitrate { bps: t } => {
                        cameras[n].may = *t;
                        told[n].push((i / 50, *t / 1_000));
                    }
                    CallEvent::KeyframeWanted { .. } => cameras[n].key = true,
                    _ => {}
                }
            }
            let camera = &mut cameras[n];
            camera.step(i);
            off[n] += u64::from(!camera.on);
            let mut media = vec![(CodecClass::Opaque, vec![7; 80])];
            if picture_due && camera.bps > 0 {
                // A picture that stands alone is six times as large, and comes every ten
                // seconds and when it is asked for.
                let alone = std::mem::take(&mut camera.key) || nth % (per_s * 10) == 0;
                let size = (camera.bps / 8 / per_s).max(8) * if alone { 6 } else { 1 };
                made[n] += size * 8;
                let mut picture = vec![u8::from(alone)];
                picture.extend_from_slice(&u32::try_from(nth).unwrap().to_be_bytes());
                picture.resize(usize::try_from(size).unwrap(), 7);
                media.push((CodecClass::TemporalLayered, picture));
            }
            for (codec, bytes) in media {
                let frame = MediaFrame {
                    codec,
                    layer: Layer::BASE,
                    bytes,
                    capture_ms: node.clock.now_ms(),
                };
                let _ = node.wire.push_media(streams[n], frame);
            }
        }
        let wait = (start + (i + 1) * 20).saturating_sub(w.nodes[0].clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let mut seen = Vec::new();
    for h in hears {
        seen.push(h.await.unwrap());
    }
    let counts: Vec<_> = w.nodes.iter().map(|n| n.wire.call_counters()).collect();
    let whole = |per_s: u64| u32::try_from((seconds - 10) * per_s).unwrap();
    let mut table = String::new();
    let mut least = (100, 100);
    for (l, (views, sounds)) in seen.iter().enumerate() {
        for s in (0..4).filter(|s| *s != l) {
            let (v, of) = (&views[s], |n: u32| n * 100 / whole(per_s));
            let sound = sounds[s] * 100 / whole(50);
            let line = format!(
                "{} of {}: sound {sound}, came {}, shown {}, alone {}\n",
                names[l],
                names[s],
                of(v.came),
                of(v.shown),
                v.keys
            );
            table.push_str(&line);
            least = (least.0.min(sound), least.1.min(of(v.shown)));
        }
    }
    let sizes = made.map(|b| b / seconds / 1_000);
    let off = off.map(|n| n * 2 / seconds);
    println!("{table}camera off, of a hundred: {off:?}\nkbit/s made: {sizes:?}\ntold, second and kbit/s: {told:?}\n{counts:?}");
    if through {
        // Its camera may be off for a moment, and nobody's limit goes on a full line.
        assert!(
            least.0 >= 97 && least.1 >= 60 && off.iter().all(|n| *n <= 25),
            "{table}{off:?} {sizes:?} {counts:?}"
        );
        let lifted = |t: &&(u64, u64)| t.1 >= u64::MAX / 1_000;
        assert_eq!(told.iter().flatten().filter(lifted).count(), 0, "{told:?}");
    } else {
        assert!(
            least.0 >= 98 && least.1 >= 90,
            "{table}{sizes:?} {counts:?}"
        );
    }
}

// ------------------------------------------------------------ kept streams

/// What a wire was told of keeping, in order.
fn keeping_told(v: &[WireEvent]) -> Vec<CallEvent> {
    v.iter()
        .filter_map(|e| match e {
            WireEvent::Call {
                event:
                    e @ (CallEvent::Keeping { .. }
                    | CallEvent::KeepingStopped { .. }
                    | CallEvent::RoomKeeping { .. }),
                ..
            } => Some(e.clone()),
            _ => None,
        })
        .collect()
}

impl World {
    async fn publish_kept(&self, node: usize) -> StreamId {
        self.nodes[node]
            .wire
            .publish_track_kept(
                CodecMap::new([CodecToken::Opus]).unwrap(),
                Framing::None,
                StreamKind::Media,
            )
            .await
            .unwrap()
    }

    /// Read back what `node` kept of its own `stream`.
    async fn read_back(&self, node: usize, stream: StreamId) -> (Vec<ReceivedFrame>, u64, u64) {
        let name = self.nodes[node].name;
        let reader = Reader::new(
            room(),
            stream,
            PeerRef::new(name),
            composite(name).public_key(),
        );
        let mut frames = Vec::new();
        let sum = read_kept(&*self.nodes[node].kept, reader, |f| frames.push(f))
            .await
            .unwrap();
        (frames, sum.heads, sum.sealed.unwrap_or(0))
    }
}

/// Would catch a node whose kept stream does not come back as the other
/// member heard it over real links and through the call group's epochs: an
/// epoch's key that is not the group's, a keeping that stops at an epoch
/// change, a node that never reads what the room says.
#[tokio::test(start_paused = true)]
async fn a_track_kept_through_three_epoch_changes_reads_back_as_it_was_heard() {
    let mut w = World::keeping(&["alice", "bob"]);
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish_kept(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut heard = Vec::new();
    for epoch in 1..=4u64 {
        if epoch > 1 {
            w.hub.advance(CALL, None);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        w.talk(0, sa, &format!("e{epoch}"), 4).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let got = drain(&w.nodes[1].wire).await;
        assert_eq!(texts(&got), series(&format!("e{epoch}"), 0..4));
        assert!(got.iter().all(|f| f.epoch == epoch), "epoch {epoch}");
        heard.extend(got);
    }
    w.nodes[0].wire.unpublish_track(sa).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (frames, heads, sealed) = w.read_back(0, sa).await;
    assert!(frames == heard, "read back as bob heard it, every field");
    // A head where each of three epochs ended, and the one that seals.
    assert_eq!((heads, sealed), (4, 16));
    let held = w.nodes[0].kept.stream(&sa).unwrap();
    assert_eq!(
        held.epochs
            .iter()
            .map(|(e, x)| (*e, x.0))
            .collect::<Vec<_>>(),
        vec![(1, 0), (2, 4), (3, 8), (4, 12)]
    );
    assert_eq!(
        keeping_told(&events(&w.nodes[0].wire).await),
        vec![
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Allowed
            },
            CallEvent::Keeping {
                stream: sa,
                on: true
            },
        ]
    );
    // Bob kept nothing: nobody asked him to.
    assert!(w.nodes[1].kept.streams().is_empty());
}

/// Would catch a node that keeps in a room that forbids it: at the start, or
/// after the room came to forbid it and an epoch began.
#[tokio::test(start_paused = true)]
async fn a_room_that_forbids_keeping_is_obeyed_at_the_start_and_from_the_next_epoch() {
    // Forbidden from the start.
    let mut w = World::keeping(&["alice", "bob"]);
    *lock(&w.members.keeping) = Some(RoomKeeping::Forbidden);
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish_kept(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.talk(0, sa, "a", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..4));
    assert!(w.nodes[0].kept.streams().is_empty());
    assert_eq!(
        keeping_told(&events(&w.nodes[0].wire).await),
        vec![
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Forbidden
            },
            CallEvent::KeepingStopped {
                stream: sa,
                reason: KEEPING_FORBIDDEN
            },
        ]
    );

    // Allowed at the start; the room comes to forbid it.
    let mut w = World::keeping(&["alice", "bob"]);
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish_kept(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.talk(0, sa, "a", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    *lock(&w.members.keeping) = Some(RoomKeeping::Forbidden);
    w.hub.advance(CALL, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.talk(0, sa, "b", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        texts(&drain(&w.nodes[1].wire).await),
        [series("a", 0..4), series("b", 0..4)].concat()
    );
    let (frames, heads, _) = w.read_back(0, sa).await;
    assert_eq!(
        texts(&frames),
        series("a", 0..4),
        "nothing of the epoch after"
    );
    assert_eq!(heads, 1, "what was kept ends at a head");
    assert_eq!(
        keeping_told(&events(&w.nodes[0].wire).await),
        vec![
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Allowed
            },
            CallEvent::Keeping {
                stream: sa,
                on: true
            },
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Forbidden
            },
            CallEvent::KeepingStopped {
                stream: sa,
                reason: KEEPING_FORBIDDEN
            },
        ]
    );
}

/// Would catch a node that keeps where its store could not say what the room
/// says, and one whose call does not start for it.
#[tokio::test(start_paused = true)]
async fn a_store_that_cannot_say_what_the_room_says_keeps_nothing_and_holds_up_nothing() {
    let mut w = World::keeping(&["alice", "bob"]);
    *lock(&w.members.keeping) = None;
    w.connect(0, 1).await;
    w.join_all().await;
    let sa = w.publish_kept(0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.talk(0, sa, "a", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(texts(&drain(&w.nodes[1].wire).await), series("a", 0..4));
    assert!(w.nodes[0].kept.streams().is_empty());
    assert_eq!(
        keeping_told(&events(&w.nodes[0].wire).await),
        vec![
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Unread
            },
            CallEvent::KeepingStopped {
                stream: sa,
                reason: KEEPING_ROOM_UNREAD
            },
        ]
    );
    // An epoch at which it still cannot say: nothing changes, and nothing
    // is counted, because no answer of this call stands.
    w.hub.advance(CALL, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.nodes[0].wire.count(token::KEEPING_NOT_READ), 0);
    // The store says it at the next epoch: the host is told, and may ask.
    *lock(&w.members.keeping) = Some(RoomKeeping::Allowed);
    w.hub.advance(CALL, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.nodes[0].wire.keep_track(sa, true).unwrap();
    w.talk(0, sa, "b", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The store cannot say again: the last answer stands, counted once.
    *lock(&w.members.keeping) = None;
    w.hub.advance(CALL, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.nodes[0].wire.count(token::KEEPING_NOT_READ), 1);
    w.talk(0, sa, "c", 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.nodes[0].wire.unpublish_track(sa).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (frames, _, sealed) = w.read_back(0, sa).await;
    assert_eq!(
        texts(&frames),
        [series("b", 0..4), series("c", 0..4)].concat()
    );
    assert_eq!(
        sealed, 12,
        "the head covers the four that were not kept too"
    );
    assert_eq!(
        keeping_told(&events(&w.nodes[0].wire).await),
        vec![
            CallEvent::RoomKeeping {
                keeping: RoomKeeping::Allowed
            },
            CallEvent::Keeping {
                stream: sa,
                on: true
            },
        ]
    );
}

/// Would catch a wire that asks the store what the room says of keeping
/// before it does the rest of what an epoch's beginning asks of it: who can be
/// let in is then looked at, and the group told whom this node reaches, only
/// when the store has answered.
#[tokio::test(start_paused = true)]
async fn a_store_slow_to_say_what_the_room_says_holds_up_no_look_at_who_can_be_let_in() {
    let hub = GroupHub::new();
    hub.without_package("carol");
    let w = World::with_hub(&["alice", "bob", "carol"], hub);
    // At once as the call starts; a minute as its first epoch begins.
    *lock(&w.members.keeping_waits) = [Duration::ZERO, Duration::from_mins(1)].into();
    let spec = JoinSpec {
        opened: true,
        ..w.spec(0)
    };
    w.nodes[0].wire.join(spec).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        lock(&w.members.keeping_waits).is_empty(),
        "the store was asked as the epoch began, and has not answered yet"
    );
    assert_eq!(w.nodes[0].wire.count(token::NO_KEY_PACKAGE), 1);
    // The answer comes all the same.
    *lock(&w.members.keeping) = Some(RoomKeeping::Forbidden);
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert!(events(&w.nodes[0].wire).await.iter().any(|e| matches!(
        e,
        WireEvent::Call {
            event: CallEvent::RoomKeeping {
                keeping: RoomKeeping::Forbidden
            },
            ..
        }
    )));
}
