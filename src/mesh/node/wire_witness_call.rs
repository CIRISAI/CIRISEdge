//! Node-level witnesses for the call, through `Mesh::start` and `MeshHandle`
//! (never through the wire file directly): members on `MemNet` and `MemStore`,
//! call groups that are a table the nodes share (`GroupHub`), the real media
//! endpoints and link seals, the node's one pacer, and the runtime's own
//! routing of `Frame::Call` and its two-second retry of a waiting start.
//!
//! Time is virtual. Every test runs on paused tokio time (`test-util` is in the
//! dev-dependencies already), so the runtime's 2 s retry, the call driver's
//! ticks and the tree controller's timers advance the moment every task is
//! idle, deterministically. The mesh runtime's own clock and the call's clock
//! are both read off tokio's clock (`PausedClock`, `TokioClock`): the stock
//! `driver::SystemClock` reads `std::time::Instant` and would not move.
//! Waits are on events (a link known, a reach, a frame handed over, a counter
//! at a value), each bounded in virtual time with the arithmetic beside it.
//!
//! This is a child of `node::tests` (see the `mod` line in the report), so it
//! uses that file's `Spec`, `spec`, `learn`, `config_scaled` and `AttributedLink`
//! as they are. Each test is named for the property it witnesses.
//!
//! What stands in for the store: a table of membership answers the test edits.
//! The real adapter's `room_member` is not served at this pin
//! (`PersistStore::room_member_impl` answers `PortError::Unavailable`), and
//! that adapter cannot be built without an engine, so the "no verb" witness
//! uses a table that answers with that same error.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use async_trait::async_trait;
use ciris_crypto::composite::CompositeSigningKey;

use super::{
    ckt_urn, learn, sha, AttributedLink, IdRule, LinkOut, MemStore, NodeRoute, PeerKeys, RowId,
    SoftStatic, Spec, Statement,
};
use crate::call::api::{Clock as _, TokioClock};
use crate::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
use crate::call::core::{Roster, RosterMember};
use crate::call::group::doubles::GroupHub;
use crate::call::send::MediaFrame;
use crate::call::types::{CallId, CodecClass, Layer, LayerPolicy, ReceivedFrame, StreamId};
use crate::mesh::frame::Frame;
use crate::mesh::handshake::StaticDecap as _;
use crate::mesh::node::{Mesh, MeshHandle};
use crate::mesh::wire::call::{
    token as call_token, CallWireConfig, CallWireError, JoinOutcome, JoinSpec, MemberVerdict,
    RoomMembers, WireEvent,
};
use crate::store_port::Audience;
use crate::store_port::{PeerRef, PortError};
use std::collections::BTreeSet;

/// A group id text, so the store port's `room_member` can be asked about it.
const ROOM: &str = "group-QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
/// The 32 bytes it decodes to.
const ROOM_GROUP: [u8; 32] = [0x42; 32];

/// The membership answers of one node's store, edited by the test.
struct Table {
    verdicts: StdMutex<HashMap<PeerRef, MemberVerdict>>,
    /// The store has no `room_member` read: every ask is `Unavailable`.
    no_read: AtomicBool,
}

impl Table {
    fn set(&self, peer: &PeerRef, v: MemberVerdict) {
        self.verdicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer.clone(), v);
    }
}

#[async_trait]
impl RoomMembers for Table {
    async fn room_member(
        &self,
        _room: &crate::call::types::RoomRef,
        peer: &PeerRef,
    ) -> Result<MemberVerdict, PortError> {
        if self.no_read.load(Ordering::SeqCst) {
            // The real adapter's answer at this pin.
            return Err(PortError::Unavailable(
                "store_port: room_member is not built in the engine at this pin".to_owned(),
            ));
        }
        Ok(self
            .verdicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .cloned()
            .unwrap_or(MemberVerdict::NotMember))
    }

    /// The rooms of these witnesses name no policy: keeping is allowed.
    async fn stream_keeping(
        &self,
        _room: &crate::call::types::RoomRef,
    ) -> Result<crate::call::kept::RoomKeeping, PortError> {
        Ok(crate::call::kept::RoomKeeping::Allowed)
    }
}

/// Each node's own Reticulum keys: the stock helper gives every node the same
/// ones, so a call delivered to the wrong member could pass by accident.
fn keys_of(n: u8) -> PeerKeys {
    PeerKeys {
        reticulum_x25519: [n; 32],
        reticulum_ed25519: [n ^ 0x80; 32],
    }
}

/// `tests.rs`'s `spec` with the node's Reticulum keys as a parameter.
fn own_spec(
    net: &crate::mesh::link::mem::MemNet,
    name: &'static str,
    dest_byte: u8,
    keys: PeerKeys,
) -> Spec {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    store.audience_when(Arc::new(|b: &[u8]| {
        b.starts_with(b"route:")
            .then(|| Audience::Keys(BTreeSet::new()))
    }));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = [dest_byte; 16];
    let me = PeerRef::new(&ckt_urn(&sha(format!("id:{name}").as_bytes())));
    let statements = [format!("key:{name}"), format!("route:{name}")]
        .iter()
        .map(|s| {
            let (statement_id, row_id) = store.ids_for(s.as_bytes()).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(s.as_bytes()),
            }
        })
        .collect();
    let route = NodeRoute {
        reticulum_x25519_pubkey: keys.reticulum_x25519,
        reticulum_ed25519_pubkey: keys.reticulum_ed25519,
        destination_hash: dest,
        app_name: "test".to_owned(),
        aspects: vec![],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements,
    };
    store.set_node_route(me.clone(), route.clone());
    Spec {
        name,
        me,
        // As in production: the thumbprint the identity reference names.
        kid: sha(format!("id:{name}").as_bytes()),
        dest,
        seed,
        store,
        layer: net.node_with_keys(dest, keys),
        route,
    }
}

fn composite(name: &str) -> CompositeSigningKey {
    let s = sha(name.as_bytes())[0] | 1;
    CompositeSigningKey::from_seeds(&[s ^ 0x55; 32], &[s; 32])
}

fn thumb(name: &str) -> [u8; 32] {
    sha(format!("id:{name}").as_bytes())
}

/// One person: a node's spec, its room-key store and its store's answers.
struct Person {
    s: Spec,
    table: Arc<Table>,
}

/// The mesh runtime's clock, read off tokio's clock so a paused runtime has a
/// paused (and exactly advancing) mesh clock.
#[derive(Debug)]
struct PausedClock {
    start: Instant,
}

impl crate::mesh::driver::Clock for PausedClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> i64 {
        1_700_000_000_000_i64
            .saturating_add(i64::try_from(self.start.elapsed().as_millis()).unwrap_or(i64::MAX))
    }
}

pub(crate) struct Cast {
    /// The call's clock, one for the whole cast so source times agree.
    pub(crate) clock: Arc<TokioClock>,
    people: Vec<Person>,
    /// The call groups the nodes share.
    hub: GroupHub,
    pub(crate) meshes: Vec<MeshHandle>,
    pub(crate) net: crate::mesh::link::mem::MemNet,
}

impl Cast {
    /// A cast of nodes someone else built (real stores): only the meshes and
    /// the call clock, no people.
    pub(crate) fn of_meshes(
        clock: Arc<TokioClock>,
        meshes: Vec<MeshHandle>,
        net: crate::mesh::link::mem::MemNet,
    ) -> Self {
        Self {
            clock,
            people: Vec::new(),
            hub: GroupHub::new(),
            meshes,
            net,
        }
    }
}

fn roster(people: &[Person], who: &[usize]) -> Roster {
    Roster {
        version: 1,
        members: who
            .iter()
            .map(|&i| RosterMember {
                peer: people[i].s.me.clone(),
                thumbprint: thumb(people[i].s.name),
                key: Box::new(composite(people[i].s.name).public_key().clone()),
                device: Arc::from(&*people[i].s.me.0),
                member: Arc::from(&*people[i].s.me.0),
            })
            .collect(),
    }
}

/// Build and start the nodes. `names` are all nodes; `prefer[i]` is the index
/// node `i` dials; `apart` are pairs that cannot reach each other; `members`
/// are the indices on the room's roster and in every call group from its first
/// epoch on; `with_call[i]` gives node `i` a
/// call wire.
async fn cast(
    names: &[&'static str],
    prefer: &[Option<usize>],
    apart: &[(usize, usize)],
    members: &[usize],
    with_call: &[bool],
) -> Cast {
    cast_with(names, prefer, apart, members, with_call, false, &[], &[]).await
}

#[allow(clippy::too_many_arguments)] // a test fixture's knobs
async fn cast_with(
    names: &[&'static str],
    prefer: &[Option<usize>],
    apart: &[(usize, usize)],
    members: &[usize],
    with_call: &[bool],
    shaping: bool,
    media_off: &[usize],
    shaped_only: &[usize],
) -> Cast {
    cast_full(
        names,
        prefer,
        apart,
        members,
        with_call,
        shaping,
        media_off,
        shaped_only,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // a test fixture's knobs
/// [`cast`], with shaping on at every node when `shaping` (each node's layer
/// then reports one hop, as the shaping book needs).
async fn cast_full(
    names: &[&'static str],
    prefer: &[Option<usize>],
    apart: &[(usize, usize)],
    members: &[usize],
    with_call: &[bool],
    shaping: bool,
    media_off: &[usize],
    shaped_only: &[usize],
    provisional_max: Option<usize>,
) -> Cast {
    cast_build(
        names,
        prefer,
        apart,
        members,
        with_call,
        shaping,
        media_off,
        shaped_only,
        provisional_max,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // a test fixture's knobs
/// [`cast_full`] with, when `bulk`, replication on the bulk link and the plane
/// rule on at every node.
async fn cast_build(
    names: &[&'static str],
    prefer: &[Option<usize>],
    apart: &[(usize, usize)],
    members: &[usize],
    with_call: &[bool],
    shaping: bool,
    media_off: &[usize],
    shaped_only: &[usize],
    provisional_max: Option<usize>,
    bulk: bool,
) -> Cast {
    cast_tuned(
        names,
        prefer,
        apart,
        members,
        with_call,
        shaping,
        media_off,
        shaped_only,
        provisional_max,
        bulk,
        |_, _, _| {},
    )
    .await
}

#[allow(clippy::too_many_arguments)] // a test fixture's knobs
/// [`cast_build`], with `tune` run on each node's configuration before any
/// node starts.
async fn cast_tuned(
    names: &[&'static str],
    prefer: &[Option<usize>],
    apart: &[(usize, usize)],
    members: &[usize],
    with_call: &[bool],
    shaping: bool,
    media_off: &[usize],
    shaped_only: &[usize],
    provisional_max: Option<usize>,
    bulk: bool,
    tune: impl Fn(&crate::mesh::link::mem::MemNet, &[Person], &mut crate::mesh::node::MeshConfig),
) -> Cast {
    let net = crate::mesh::link::mem::MemNet::new(61);
    let mut people = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let s = own_spec(
            &net,
            name,
            0x90 + u8::try_from(i).unwrap(),
            keys_of(0x11 * (u8::try_from(i).unwrap() + 1)),
        );
        let table = Arc::new(Table {
            verdicts: StdMutex::new(HashMap::new()),
            no_read: AtomicBool::new(false),
        });
        people.push(Person { s, table });
    }
    for i in 0..people.len() {
        for j in 0..people.len() {
            if i != j {
                learn(&people[i].s, &people[j].s);
            }
        }
    }
    // Every node shares a room with every other: the store's standing read.
    for p in &people {
        for q in &people {
            if p.s.me != q.s.me {
                p.s.store
                    .set_may_show(q.s.me.clone(), crate::store_port::MayShow::Yes);
            }
        }
    }
    for &(a, b) in apart {
        net_partition(&net, &people[a].s, &people[b].s);
    }
    // Every store answers for the members; a node answers `NotMember` for
    // itself when it is not on the roster.
    for p in &people {
        for &m in members {
            p.table.set(
                &people[m].s.me,
                MemberVerdict::Member {
                    key: composite(people[m].s.name)
                        .public_key()
                        .as_bytes()
                        .as_slice()
                        .to_vec(),
                    roster_version: 1,
                },
            );
        }
    }
    let devices: Vec<&str> = members.iter().map(|&m| &*people[m].s.me.0).collect();
    let hub = GroupHub::founded_with(&devices);
    let clock = Arc::new(TokioClock::new(1_700_000_000_000));
    let mut meshes = Vec::new();
    for (i, p) in people.iter().enumerate() {
        let dial = prefer[i].map(|j| people[j].s.dest).into_iter().collect();
        let layer: Arc<dyn crate::mesh::link::LinkLayer> = if shaping {
            Arc::new(super::OneHop {
                inner: p.s.layer.clone(),
            })
        } else {
            p.s.layer.clone()
        };
        let mut cfg = super::config_scaled(&p.s, layer, dial, 1);
        if shaping {
            cfg.shaping = super::shaping_on();
        }
        if let (true, Some(p)) = (shaped_only.contains(&i), cfg.shaping.as_mut()) {
            p.shaped_only = true;
        }
        cfg.wire.media_plane = !media_off.contains(&i);
        if bulk {
            cfg.own_kid = crate::store_port::peer_thumbprint(&p.s.me).unwrap();
            cfg.wire.bulk_repl = true;
            cfg.wire.row_facts = true;
        }
        if let Some(m) = provisional_max {
            cfg.wire.media_provisional_max = m;
        }
        cfg.clock = Arc::new(PausedClock {
            start: Instant::now(),
        });
        if with_call[i] {
            cfg.wire.call = Some(CallWireConfig {
                me: p.s.me.clone(),
                members: p.table.clone(),
                signer: Arc::new(composite(p.s.name)),
                clock: clock.clone(),
                // A fixed seed: the tree controller's choices do not depend on the OS.
                seed: Some(u64::try_from(i).unwrap() + 1),
                groups: Some(hub.node(&p.s.me.0)),
                keeper: None,
            });
        }
        tune(&net, &people, &mut cfg);
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    Cast {
        clock,
        people,
        hub,
        meshes,
        net,
    }
}

fn net_partition(net: &crate::mesh::link::mem::MemNet, a: &Spec, b: &Spec) {
    net.partition(a.dest, b.dest, true);
}

const CALL: CallId = CallId([7; 32]);

fn join_spec(people: &[Person], i: usize, who: &[usize]) -> JoinSpec {
    let r = roster(people, who);
    JoinSpec {
        room: Arc::from(ROOM),
        call_id: CALL,
        opened: who.first() == Some(&i),
        signer: None,
        attendees: r.members.iter().map(|m| m.peer.clone()).collect(),
        roster: r,
        relay: true,
        layers: LayerPolicy::UNCAPPED,
    }
}

async fn until<F, Fut>(what: &str, secs: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if f().await {
            return;
        }
        assert!(Instant::now() < end, "never true: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `until`, and a failure prints every mesh's counters.
async fn until_counted<F, Fut>(what: &str, secs: u64, meshes: &[&MeshHandle], mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if f().await {
            return;
        }
        if Instant::now() >= end {
            let mut dump = String::new();
            for (i, m) in meshes.iter().enumerate() {
                let _ = write!(dump, "\nmesh {i}: {:?}", m.metrics_totals());
            }
            panic!("never true: {what}{dump}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn count(m: &MeshHandle, token: &str) -> u64 {
    m.call().unwrap().count(token)
}

/// Every node in `pairs` knows the other.
async fn attributed(c: &Cast, pairs: &[(usize, usize)]) {
    for &(a, b) in pairs {
        // The dialer redials every 50 to 200 ms (`config_scaled`) and the
        // handshake is a few in-memory hops: 30 s is at least 150 redials.
        until("attributed", 30, || async {
            c.meshes[a].knows_peer(&c.people[b].s.me) && c.meshes[b].knows_peer(&c.people[a].s.me)
        })
        .await;
    }
}

async fn reaches(c: &Cast, from: usize, to: usize) {
    // A link comes into the call at the next driver tick (at most 250 ms) and
    // the reach read answers at once: 30 s is 120 ticks.
    let all: Vec<&MeshHandle> = c.meshes.iter().collect();
    until_counted("the call reaches", 30, &all, || async {
        c.meshes[from]
            .call()
            .unwrap()
            .call_reach()
            .await
            .is_ok_and(|r| r.contains(&c.people[to].s.me))
    })
    .await;
}

pub(crate) async fn publish(c: &Cast, i: usize) -> StreamId {
    c.meshes[i]
        .call()
        .unwrap()
        .publish_track(
            CodecMap::new([CodecToken::Opus]).unwrap(),
            Framing::None,
            StreamKind::Media,
        )
        .await
        .unwrap()
}

pub(crate) fn say(c: &Cast, i: usize, stream: StreamId, text: &str) {
    c.meshes[i]
        .call()
        .unwrap()
        .push_media(
            stream,
            MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: text.as_bytes().to_vec(),
                capture_ms: c.clock.now_ms(),
            },
        )
        .unwrap();
}

/// Everything the host of `i` is handed within `wait`.
pub(crate) async fn heard(c: &Cast, i: usize, wait: Duration) -> Vec<ReceivedFrame> {
    let mut v = Vec::new();
    let end = Instant::now() + wait;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(left, c.meshes[i].call().unwrap().next_call_frame()).await {
            Ok(Some(f)) => v.push(f),
            _ => break,
        }
    }
    v
}

/// Say `tick-N` every 40 ms until `i` has been handed `want` frames that
/// satisfy `keep`, or `secs` pass. Returns what was kept.
pub(crate) async fn talk_until(
    c: &Cast,
    from: usize,
    stream: StreamId,
    to: usize,
    want: usize,
    secs: u64,
    keep: impl Fn(&ReceivedFrame) -> bool,
) -> Vec<ReceivedFrame> {
    let end = Instant::now() + Duration::from_secs(secs);
    let mut got = Vec::new();
    let mut n = 0u32;
    while got.len() < want && Instant::now() < end {
        say(c, from, stream, &format!("tick-{n}"));
        n += 1;
        got.extend(
            heard(c, to, Duration::from_millis(40))
                .await
                .into_iter()
                .filter(|f| keep(f)),
        );
    }
    got
}

/// Every close the runtime counted on any node, by its token, for a failure
/// message.
fn closes(c: &Cast) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (i, m) in c.meshes.iter().enumerate() {
        for t in [
            "mesh_dial_duplicate_link",
            "mesh_dial_evicted",
            "mesh_dial_full",
            "mesh_admit_unattributed_ttl",
        ] {
            let _ = write!(out, "[node {i} {t} {:?}]", super::scoped(m, t));
        }
    }
    out
}

/// The one live link on `lx` to `to` once the dials have settled. Two nodes that can
/// each dial the other cross, and the dial policy closes the loser
/// (`mesh_dial_duplicate_link`, dialer.rs:660-665), so the first `Up` may be
/// the loser. This follows every `Up` and `Down` and returns when exactly one
/// link is live and a half second of virtual time brought no event. Bound:
/// 30 s of virtual time; a crossing settles in a few in-memory round trips.
async fn surviving_link(
    lx: &mut mpsc::Receiver<LinkOut>,
    c: &Cast,
    to: &PeerRef,
) -> AttributedLink {
    let mut live: Vec<AttributedLink> = Vec::new();
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        match tokio::time::timeout(Duration::from_millis(500), lx.recv()).await {
            // Every node knows every route, so the stranger also links to
            // bob; only the links to `to` are followed.
            Ok(Some(LinkOut::Up(u))) => {
                if u.peer == *to {
                    live.push(*u);
                }
            }
            Ok(Some(LinkOut::Down { link, .. })) => live.retain(|l| l.link != link),
            Ok(None) => panic!("the link stream closed"),
            Err(_) => {
                if live.len() == 1 {
                    return live.pop().unwrap();
                }
            }
        }
        assert!(
            Instant::now() < end,
            "{} live links after 30 s: {}",
            live.len(),
            closes(c)
        );
    }
}

async fn stop(c: Cast) {
    for m in c.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

// =================================================================== the tests

/// Would catch a runtime that does not carry a call end to end: A starts, B
/// joins, A publishes, and B is handed A's frames in order, each sealed under
/// A's own epoch key and none under B's. When A rolls to epoch 2 and grants it,
/// B is handed epoch 2; when A rolls to an epoch it never grants, B is handed
/// nothing new and counts the missing key by name.
#[tokio::test(start_paused = true)]
async fn node_two_members_a_call_carries_the_publishers_chunks_under_the_publishers_own_epoch_key()
{
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let (a, b) = (&c.people[0], &c.people[1]);
    // A starts, then B joins.
    assert_eq!(
        c.meshes[0]
            .call()
            .unwrap()
            .join(join_spec(&c.people, 0, &[0, 1]))
            .await
            .unwrap(),
        JoinOutcome::Started
    );
    assert_eq!(
        c.meshes[1]
            .call()
            .unwrap()
            .join(join_spec(&c.people, 1, &[0, 1]))
            .await
            .unwrap(),
        JoinOutcome::Started
    );
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let sa = publish(&c, 0).await;
    // 40 s of virtual time is 1,000 frames at 40 ms; the first needs the
    // binding (one control tick, 250 ms) and a subscription (another).
    let got = talk_until(&c, 0, sa, 1, 6, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 6, "B was handed A's frames");
    for f in &got {
        assert_eq!(f.publisher, a.s.me);
        assert_eq!(f.epoch, 1, "sealed under the publisher's epoch key");
        assert!(f.bytes.starts_with(b"tick-"));
    }
    let n: Vec<u32> = got
        .iter()
        .map(|f| {
            String::from_utf8_lossy(&f.bytes[5..])
                .parse::<u32>()
                .unwrap()
        })
        .collect();
    assert!(
        n.windows(2).all(|w| w[1] == w[0] + 1),
        "in order, none lost: {n:?}"
    );
    assert_eq!(count(&c.meshes[1], "call_key_not_held"), 0);

    // The group's next epoch, which both hold.
    c.hub.advance(CALL, None);
    let got = talk_until(&c, 0, sa, 1, 3, 40, |f| f.epoch == 2).await;
    assert!(got.len() >= 3, "B opens epoch 2");
    assert!(got.iter().all(|f| f.publisher == a.s.me));

    // The one after, whose Commit does not reach B: A stays at the one before for five
    // seconds, and B hears all of it. Then B waits, by name, and is handed nothing at
    // epoch 3.
    c.hub.advance(CALL, Some(&b.s.me.0));
    let got = talk_until(&c, 0, sa, 1, 95, 4, |f| f.epoch == 2).await;
    assert!(got.len() >= 95, "{} of 100 while B is slow", got.len());
    let before = count(&c.meshes[1], "call_key_not_held");
    // A negative: 6 s of virtual time (150 frames) in which nothing may
    // arrive, far past the 250 ms a granted epoch took above.
    let got = talk_until(&c, 0, sa, 1, 1, 6, |f| f.epoch == 3).await;
    assert!(got.is_empty(), "no frame at an epoch B holds no key for");
    assert!(count(&c.meshes[1], "call_key_not_held") > before);
    assert!(c.hub.seed(CALL, &b.s.me.0, 3).is_none());
    stop(c).await;
}

/// Would catch a call that listens to a stranger: a node that is not on the
/// roster is refused where it starts (the store says not a member, by name),
/// and what it sends on its link to a member is counted and never handed to
/// the host.
#[tokio::test(start_paused = true)]
async fn node_a_non_members_frames_are_refused_and_its_start_is_refused_by_name() {
    let c = cast(
        &["alice", "bob", "xavier"],
        &[Some(1), None, Some(0)],
        &[],
        &[0, 1],
        &[true, true, true],
    )
    .await;
    attributed(&c, &[(0, 1), (0, 2)]).await;
    let mut lx = c.meshes[2].links().unwrap();
    // The stranger's one link to alice, once crossing dials have settled.
    let ux = surviving_link(&mut lx, &c, &c.people[0].s.me).await;
    for i in 0..2 {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1]))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    // The stranger's own start, on a roster that lists it, is refused by its
    // store.
    c.people[2]
        .table
        .set(&c.people[2].s.me, MemberVerdict::NotMember);
    let e = c.meshes[2]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 2, &[0, 1, 2]))
        .await
        .unwrap_err();
    assert_eq!(e, CallWireError::NotAMember);
    assert_eq!(e.token(), call_token::NOT_A_MEMBER);
    // Its frames on its link to alice are counted there and heard by no one.
    // The send is well inside a link's lifetime: the case has used the dial,
    // the joins and at most the 30 s `surviving_link` bound (plus its 50 ms
    // polls) of virtual time, against the 120 s an unattributed link may live
    // (`AdmitConfig::unattributed_ttl_ms`, admit.rs:86); this link is
    // attributed at both ends in any case.
    assert!(
        !ux.frames_out.is_closed(),
        "the stranger's link was closed before it sent: {}",
        closes(&c)
    );
    ux.frames_out
        .send(Frame::Call {
            bytes: vec![0xC1; 48],
        })
        .await
        .expect("the stranger's one live link takes its frame");
    until("alice refuses the stranger's frame", 30, || async {
        // The stranger's link is an identity link: the call never takes it, so
        // its call frame is for a link the call does not know.
        count(&c.meshes[0], call_token::FRAME_UNKNOWN_LINK) >= 1
    })
    .await;
    assert_eq!(c.meshes[0].call().unwrap().call_frames_waiting(), (0, 0));
    // The members still hear each other.
    reaches(&c, 0, 1).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 3, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 3);
    stop(c).await;
}

/// Would catch a call start that is refused because the store cannot say yet:
/// with no `room_member` read the start is a named wait, not a refusal; the
/// runtime asks again on its own timer, and when the store can answer the call
/// starts.
#[tokio::test(start_paused = true)]
async fn node_on_the_real_adapters_answer_a_call_start_is_the_named_wait() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    c.people[0].table.no_read.store(true, Ordering::SeqCst);
    let a = c.meshes[0].call().unwrap();
    assert_eq!(
        a.join(join_spec(&c.people, 0, &[0, 1])).await.unwrap(),
        JoinOutcome::Waiting {
            cause: "call_store_unavailable"
        }
    );
    assert!(a.start_pending());
    assert!(matches!(
        a.try_call_event().await,
        Some(WireEvent::Waiting {
            cause: "call_store_unavailable",
            ..
        })
    ));
    // Two of the runtime's retries pass: still a wait, never a refusal.
    // Two retries of the runtime's 2 s timer, and a second more: a start that
    // waits must still be waiting, which no event can show.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(a.start_pending());
    assert_eq!(a.count(call_token::START_WAITING), 1);
    assert_eq!(a.count(call_token::NOT_A_MEMBER), 0);
    assert_eq!(a.count(call_token::STARTED), 0);
    assert_eq!(a.call_reach().await.unwrap_err(), CallWireError::NoCall);
    // The store can answer: the runtime's own retry starts the call.
    c.people[0].table.no_read.store(false, Ordering::SeqCst);
    // The runtime asks every 2 s: the next ask is at most 2 s away; 30 s is 15.
    until("the waiting start starts", 30, || async {
        !a.start_pending()
    })
    .await;
    assert!(matches!(
        a.try_call_event().await,
        Some(WireEvent::Started { .. })
    ));
    assert_eq!(a.count(call_token::STARTED), 1);
    assert!(a.call_reach().await.is_ok());
    stop(c).await;
}

/// Would catch a call that cannot cross a relay: A and C cannot reach each
/// other, B can reach both. C is handed A's frames through B, B hears them too
/// (whoever passes a call's frames on is in the call), and C has no link to A.
#[tokio::test(start_paused = true)]
async fn node_three_members_the_far_member_hears_through_the_one_between() {
    let c = cast(
        &["alice", "bob", "carol"],
        &[Some(1), None, Some(1)],
        &[(0, 2)],
        &[0, 1, 2],
        &[true, true, true],
    )
    .await;
    attributed(&c, &[(0, 1), (1, 2)]).await;
    for i in 0..3 {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1, 2]))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 2, 1).await;
    let sa = publish(&c, 0).await;
    // Carol has one reachable member (bob), so the controller has one choice.
    // Its timers: a publisher ask every 2 s, three asks, a 3 s request timeout
    // and a 1 s offer cadence give about 10 s; 90 s of virtual time is 9x that.
    let got = talk_until(&c, 0, sa, 2, 5, 90, |f| f.stream == sa).await;
    assert!(got.len() >= 5, "C was handed A's frames through B");
    assert!(got
        .iter()
        .all(|f| f.publisher == c.people[0].s.me && f.epoch == 1));
    assert_eq!(
        c.meshes[2].call().unwrap().call_reach().await.unwrap(),
        vec![c.people[1].s.me.clone()],
        "C has a link to B only"
    );
    let (waiting, dropped) = c.meshes[1].call().unwrap().call_frames_waiting();
    assert!(waiting >= 5 && dropped == 0, "B: {waiting} {dropped}");
    stop(c).await;
}

/// Would catch a call that cannot go in beside shaping: two nodes with
/// shaping ON hold a call (chunks under the publisher's key) over their media
/// link while a row crosses in shaped cells on the identity link, and a call
/// frame never rides the shaped identity link.
#[tokio::test(start_paused = true)]
async fn node_a_call_rides_its_own_media_link_beside_a_shaped_identity_link() {
    let c = cast_with(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        true,
        &[],
        &[],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let (a, b) = (&c.people[0], &c.people[1]);
    until("the identity links are shaped", 30, || async {
        c.meshes[0].shaped_links() == 1 && c.meshes[1].shaped_links() == 1
    })
    .await;
    for (i, who) in [(0usize, [0usize, 1usize]), (1, [0, 1])] {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &who))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    until("each end holds one media link", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 6, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 6, "B was handed A's frames");
    assert!(got.iter().all(|f| f.publisher == a.s.me && f.epoch == 1));
    // A row crosses in shaped cells on the identity link meanwhile.
    super::put(&a.s, &c.meshes[0], b"chat-row-beside-the-call").await;
    until("the row reaches b", 30, || async {
        super::holds(&b.s, b"chat-row-beside-the-call").await
    })
    .await;
    // The identity link is still shaped and still ONE link per node; no call
    // frame was ever refused by the shaper (none rode that link).
    assert_eq!(c.meshes[0].shaped_links(), 1);
    assert_eq!(c.meshes[0].peers().len(), 1);
    assert!(!c.meshes[0]
        .refusal_totals()
        .contains_key("mesh_wire_shape_never_shaped"));
    stop(c).await;
}

/// Would catch a media link left open after the call: it closes once no call
/// uses it, after the idle bound.
#[tokio::test(start_paused = true)]
async fn node_the_media_link_closes_after_the_call_ends() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    until("each end holds one media link", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    for i in 0..2usize {
        c.meshes[i].call().unwrap().end_call().unwrap();
    }
    // The idle bound is 15 s; the keeper looks every 500 ms.
    until("both media links close", 60, || async {
        c.meshes[0].media_links() == 0 && c.meshes[1].media_links() == 0
    })
    .await;
    // The identity link is untouched.
    assert_eq!(c.meshes[0].peers().len(), 1);
    stop(c).await;
}

/// Would catch a failed bulk dial that falls back onto shaped frames: bob
/// carries no media plane, so alice's bulk link to him is refused at open;
/// with the identity link shaped the call waits, by name, and no call frame
/// is ever put in cells.
#[tokio::test(start_paused = true)]
async fn node_a_failed_bulk_dial_never_falls_back_onto_shaped_frames() {
    let c = cast_with(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        true,
        &[1],
        &[],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    until("the identity links are shaped", 30, || async {
        c.meshes[0].shaped_links() == 1 && c.meshes[1].shaped_links() == 1
    })
    .await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    until("alice waits, by name", 120, || async {
        count_node(&c.meshes[0], "mesh_media_wait_peer_unsupported_shaped") >= 1
    })
    .await;
    assert!(count_node(&c.meshes[1], "mesh_media_refused_off") >= 1);
    assert_eq!(c.meshes[0].media_links(), 0);
    let reach = c.meshes[0].call().unwrap().call_reach().await.unwrap();
    assert!(!reach.contains(&c.people[1].s.me), "no call over cells");
    assert_eq!(count_node(&c.meshes[0], "mesh_wire_shape_never_shaped"), 0);
    stop(c).await;
}

/// Would catch a responder that REFUSES a bulk open while its read of the
/// dialler's agreement is still in flight: a wait taken as a refusal closes
/// the link, the dialler counts a failed dial, and two of them bar the peer
/// for ten minutes (the field failure under load: the probe's answer and the
/// dialler's open cross). The responder holds the open instead; when the
/// agreement lands the session starts, and no dial is counted failed.
#[tokio::test(start_paused = true)]
async fn node_a_bulk_open_before_the_agreement_is_held_not_refused() {
    let c = cast_build(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[false, false],
        true,
        &[],
        &[],
        None,
        true,
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    until_counted(
        "the bulk session runs at both ends",
        60,
        &[&c.meshes[0], &c.meshes[1]],
        || async {
            count_node(&c.meshes[0], "mesh_bulk_repl_started") >= 1
                && count_node(&c.meshes[1], "mesh_bulk_repl_started") >= 1
        },
    )
    .await;
    // The lower destination dials; the other is the responder.
    let (lo, hi) = if c.meshes[0].destination < c.meshes[1].destination {
        (0usize, 1usize)
    } else {
        (1, 0)
    };
    let lo_dest = c.meshes[lo].destination;
    let lo_peer = c.people[lo].s.me.clone();
    let hsh = &c.meshes[hi].sh;
    let link = hsh
        .media
        .lock()
        .unwrap()
        .link_to(&lo_dest)
        .expect("a bulk link");
    // The responder has not read the dialler's agreement yet, and its store
    // cannot yet say whether the dialler shares a room: a wait.
    hsh.bulk.forget(&lo_peer);
    c.people[hi].s.store.set_may_show(
        lo_peer.clone(),
        crate::store_port::MayShow::Waiting(crate::store_port::WaitKind::Other("room".into())),
    );
    let (rx, sh2, peer2) = (hsh.agreed_tx.subscribe(), Arc::clone(hsh), lo_peer.clone());
    // The agreement lands two seconds into the hold: the open goes through.
    let landing = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        super::super::note_bulk_agreed(&sh2, &peer2, lo_dest);
    });
    let verdict = super::super::media_open_held(hsh, link, false, &lo_peer, &rx).await;
    landing.await.unwrap();
    assert_eq!(
        verdict, None,
        "a wait is held until the agreement, not refused"
    );
    assert!(count_node(&c.meshes[hi], "mesh_media_open_held") >= 1);
    // The standing changes through the store, with no agreement: the held
    // open goes through at once, without a timer tick (the clock is paused, so
    // a missing wake would run the hold to its bound and answer the wait).
    hsh.bulk.forget(&lo_peer);
    let began = Instant::now();
    let held = {
        let (sh3, peer3, rx3) = (Arc::clone(hsh), lo_peer.clone(), rx.clone());
        tokio::spawn(
            async move { super::super::media_open_held(&sh3, link, false, &peer3, &rx3).await },
        )
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    c.people[hi]
        .s
        .store
        .set_may_show(lo_peer.clone(), crate::store_port::MayShow::Yes);
    c.meshes[hi].store_changed();
    assert_eq!(
        held.await.unwrap(),
        None,
        "the store's answer ends the hold"
    );
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "no timer ran: {:?}",
        began.elapsed()
    );
    // With no agreement ever, the hold runs out and the answer is the wait.
    c.people[hi].s.store.set_may_show(
        lo_peer.clone(),
        crate::store_port::MayShow::Waiting(crate::store_port::WaitKind::Other("room".into())),
    );
    // The two nodes are still running. If the dialler states its agreement
    // again inside a hold (a new link does), that open rightly goes through,
    // and that hold is not the one meant here: it is held again.
    let mut verdict = None;
    let mut agreed_inside = Vec::new();
    for _ in 0..5 {
        let before = count_node(&c.meshes[hi], "mesh_bulk_agreed");
        hsh.bulk.forget(&lo_peer);
        verdict = super::super::media_open_held(hsh, link, false, &lo_peer, &rx).await;
        agreed_inside.push(count_node(&c.meshes[hi], "mesh_bulk_agreed") - before);
        if agreed_inside.last() == Some(&0) {
            break;
        }
    }
    assert_eq!(
        verdict,
        Some("mesh_media_wait_standing"),
        "agreements recorded inside each hold: {agreed_inside:?}"
    );
    stop(c).await;
}

/// Would catch a busy moment read as a peer with no media plane (a
/// three-person call on a loaded host: two members' media dials to each other
/// failed twice, each barred the other for ten minutes, and neither heard the
/// other for the rest of the call). The first bar is ten seconds; it doubles
/// each time in a row up to ten minutes; and a media link that stays up
/// starts it over.
#[tokio::test(start_paused = true)]
async fn node_a_peer_barred_from_media_is_asked_again_in_seconds_and_the_bar_doubles() {
    use super::super::{MediaState, NO_MEDIA_FIRST, NO_MEDIA_FOR};
    let mut st = MediaState::default();
    let d = [7u8; 16];
    let now = tokio::time::Instant::now();
    assert_eq!(st.bar(d, now) - now, NO_MEDIA_FIRST);
    assert_eq!(NO_MEDIA_FIRST, Duration::from_secs(10));
    assert_eq!(st.bar(d, now) - now, Duration::from_secs(20));
    assert_eq!(st.bar(d, now) - now, Duration::from_secs(40));
    for _ in 0..10 {
        st.bar(d, now);
    }
    assert_eq!(st.bar(d, now) - now, NO_MEDIA_FOR, "capped at ten minutes");
    // Another peer's bar is its own.
    assert_eq!(st.bar([8u8; 16], now) - now, NO_MEDIA_FIRST);
    // A media link that stayed up: the next bar is the first again.
    st.stayed_up(&d);
    assert_eq!(st.bar(d, now) - now, NO_MEDIA_FIRST);
    assert!(st.no_media.contains_key(&d));
}

/// Would catch a peer with no media plane that cannot be called at all: with
/// the identity link unshaped the call rides it.
#[tokio::test(start_paused = true)]
async fn node_a_peer_with_no_media_plane_is_called_over_its_unshaped_identity_link() {
    let c = cast_with(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        false,
        &[1],
        &[],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    assert!(count_node(&c.meshes[0], "mesh_media_fallback_identity") >= 1);
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 3, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 3);
    stop(c).await;
}

/// Would catch a bulk link opened by a key that shares no room or contact
/// with this node: it is refused at open, by name.
#[tokio::test(start_paused = true)]
async fn node_a_bulk_open_from_a_stranger_is_refused_at_open() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    // Alice's store says bob shares nothing with her.
    c.people[0]
        .s
        .store
        .set_may_show(c.people[1].s.me.clone(), crate::store_port::MayShow::No);
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    until("alice refuses the stranger's bulk open", 60, || async {
        count_node(&c.meshes[0], "mesh_media_refused_stranger") >= 1
    })
    .await;
    stop(c).await;
}

/// Would catch a shaped-only node that holds a call.
#[tokio::test(start_paused = true)]
async fn node_a_shaped_only_node_holds_no_call() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, false],
    )
    .await;
    c.meshes[0]
        .call()
        .unwrap()
        .refuse_calls("call_refused_shaped_only");
    let e = c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0, 1]))
        .await
        .unwrap_err();
    assert_eq!(e.token(), "call_refused_shaped_only");
    stop(c).await;
}

fn count_node(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

fn standing_unavailable(c: &Cast) {
    for p in &c.people {
        for q in &c.people {
            if p.s.me != q.s.me {
                p.s.store.set_may_show_error(
                    q.s.me.clone(),
                    PortError::Unavailable("may_show_address not provided".to_owned()),
                );
            }
        }
    }
}

// A standing read that cannot answer no longer holds a running call back: the
// call's roster is the caller's standing (see `media_caller_standing`), so a
// wait is only for a media want made before any call runs.

/// Would catch a call dialled toward a peer that only shapes: bob is
/// shaped-only, so alice learns it from his offer, refuses the call toward
/// him by name and opens no media link.
#[tokio::test(start_paused = true)]
async fn node_a_call_toward_a_shaped_only_peer_is_refused_by_name_at_the_caller() {
    let c = cast_with(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        true,
        &[],
        &[1],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    until("the identity links are shaped", 30, || async {
        c.meshes[0].shaped_links() == 1 && c.meshes[1].shaped_links() == 1
    })
    .await;
    assert!(c.meshes[0].peer_shaped_only(&c.people[1].s.me));
    c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0, 1]))
        .await
        .unwrap();
    // Bob only shapes: he holds no call himself, by name.
    let e = c.meshes[1]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 1, &[0, 1]))
        .await
        .unwrap_err();
    assert_eq!(e.token(), "call_refused_shaped_only");
    until("alice refuses the call toward bob by name", 60, || async {
        count_node(&c.meshes[0], "call_refused_peer_shaped_only") >= 1
    })
    .await;
    assert_eq!(count_node(&c.meshes[0], "mesh_media_dial_started"), 0);
    assert_eq!(c.meshes[0].media_links(), 0);
    stop(c).await;
}

/// Would catch a membership answer that is not the store's: `StoreRoomMembers`
/// maps the store port's `room_member` onto the call's verdict, and a store
/// that cannot say, or a room that names no group, is a wait.
#[tokio::test]
async fn node_the_call_reads_membership_from_the_store_port() {
    use crate::store_port::RoomMember;
    let net = crate::mesh::link::mem::MemNet::new(63);
    let s = own_spec(&net, "carol", 0x9f, keys_of(0x55));
    let group = [3u8; 32];
    let text: crate::call::types::RoomRef = {
        use base64::Engine as _;
        Arc::from(format!(
            "group-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(group)
        ))
    };
    let peer = PeerRef::new(&ckt_urn(&[5u8; 32]));
    let members = crate::mesh::wire::call::StoreRoomMembers(s.store.clone());
    // Not programmed: a wait.
    assert!(members.room_member(&text, &peer).await.is_err());
    s.store.set_room_member(
        group,
        [5u8; 32],
        RoomMember::Member {
            identity: "x".into(),
            verifying_key: vec![1, 2, 3],
            over: [7u8; 32],
        },
    );
    assert!(matches!(
        members.room_member(&text, &peer).await.unwrap(),
        MemberVerdict::Member { key, .. } if key == vec![1, 2, 3]
    ));
    s.store
        .set_room_member(group, [5u8; 32], RoomMember::NotMember);
    assert_eq!(
        members.room_member(&text, &peer).await.unwrap(),
        MemberVerdict::NotMember
    );
    // A room that names no group is a wait, never a refusal.
    let bad: crate::call::types::RoomRef = Arc::from("room-node-witness");
    assert!(members.room_member(&bad, &peer).await.is_err());
}

fn members_programmed(c: &Cast, answer: impl Fn(&PeerRef) -> crate::store_port::RoomMember) {
    for p in &c.people {
        for q in &c.people {
            if p.s.me != q.s.me {
                let key = crate::store_port::peer_thumbprint(&q.s.me).unwrap();
                p.s.store.set_room_member(ROOM_GROUP, key, answer(&q.s.me));
            }
        }
    }
}

/// Would catch a media link that waits for a read the real store does not
/// serve: with `may_show_address` Unavailable and the store saying the peer is
/// a member of the call's room, the caller dials the media link, the responder
/// keeps it (the call's roster rules), and the call rides it, not the identity
/// link.
#[tokio::test(start_paused = true)]
async fn node_a_room_member_gets_the_media_link_while_the_standing_read_is_unavailable() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1],
        over: [1; 32],
    });
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    until("each end holds one media link", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    reaches(&c, 0, 1).await;
    assert_eq!(count_node(&c.meshes[0], "mesh_media_fallback_identity"), 0);
    assert!(count_node(&c.meshes[0], "mesh_media_standing_room_member") >= 1);
    stop(c).await;
}

/// Would catch a private-room call that never opens a media link: in a
/// private room the members are room keys, so the store answers NotMember for
/// the peer's NODE key. The call's roster names the peer, and the caller
/// dials on that, never on the store's answer for a node key.
#[tokio::test(start_paused = true)]
async fn node_a_peer_on_the_roster_is_dialled_though_the_store_says_its_node_key_is_not_a_member() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::NotMember);
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    until("each end holds one media link", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    reaches(&c, 0, 1).await;
    assert_eq!(count_node(&c.meshes[0], "mesh_media_no_standing"), 0);
    assert_eq!(count_node(&c.meshes[0], "mesh_media_fallback_identity"), 0);
    stop(c).await;
}

/// Would catch a peer off the call's roster getting a media link: alice
/// attends with bob and xavier named, but the roster lists only the two of
/// them; xavier is not dialled.
#[tokio::test(start_paused = true)]
async fn node_a_peer_not_on_the_roster_is_not_dialled() {
    let c = cast(
        &["alice", "bob", "xavier"],
        &[Some(1), None, Some(0)],
        &[],
        &[0, 1],
        &[true, true, true],
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1],
        over: [1; 32],
    });
    attributed(&c, &[(0, 1), (0, 2)]).await;
    let mut spec = join_spec(&c.people, 0, &[0, 1]);
    spec.attendees.push(c.people[2].s.me.clone());
    c.meshes[0].call().unwrap().join(spec).await.unwrap();
    c.meshes[1]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 1, &[0, 1]))
        .await
        .unwrap();
    until("alice does not dial the one off the roster", 30, || async {
        count_node(&c.meshes[0], "mesh_media_no_standing") >= 1
    })
    .await;
    until("alice holds the media link to bob", 30, || async {
        c.meshes[0].media_links() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(c.meshes[0].media_links(), 1, "only bob's link");
    assert_eq!(c.meshes[2].media_links(), 0, "xavier holds none");
    stop(c).await;
}

/// Would catch a media link opened by a peer that is not on the call: with the
/// standing read Unavailable the responder cannot ask the store which room the
/// stranger shares, so the running call's roster rules and the open is refused
/// at open, by name, with no link kept.
#[tokio::test(start_paused = true)]
async fn node_a_media_open_from_a_peer_not_on_the_call_is_refused_at_open() {
    let c = cast(
        &["alice", "bob", "xavier"],
        &[Some(1), None, Some(0)],
        &[],
        &[0, 1],
        &[true, true, true],
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1],
        over: [1; 32],
    });
    attributed(&c, &[(0, 1), (0, 2)]).await;
    // Alice and bob hold a call; xavier believes he is a member of his own.
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    // Xavier holds a key of his own for the call he believes he is in.
    c.people[2].table.set(
        &c.people[2].s.me,
        MemberVerdict::Member {
            key: composite("xavier").public_key().as_bytes().to_vec(),
            roster_version: 1,
        },
    );
    c.people[2].table.set(
        &c.people[0].s.me,
        MemberVerdict::Member {
            key: composite("alice").public_key().as_bytes().to_vec(),
            roster_version: 1,
        },
    );
    c.meshes[2]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 2, &[0, 2]))
        .await
        .unwrap();
    until("alice refuses xavier's open", 60, || async {
        count_node(&c.meshes[0], "mesh_media_refused_not_on_roster") >= 1
    })
    .await;
    // The open was held for a roster that never named xavier, and refused
    // by name when the hold ran out: the hold admits no one.
    assert!(count_node(&c.meshes[0], "mesh_media_open_held_roster") >= 1);
    // Alice holds her member's link, and never one to xavier.
    until("alice and bob hold their link", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    assert_eq!(c.meshes[0].media_links(), 1);
    stop(c).await;
}

/// Would catch a joiner whose roster lags refusing the media open at once
/// (CIRISEdge#1078): alice's roster names bob, bob's does not name alice yet.
/// Refused at once, alice's dial closes early and counts as failed, two of
/// them bar bob for ten minutes, and the call falls back to the identity link
/// bob's call wire refuses. Bob holds the open instead; when his host hands
/// the roster that names alice, inside the hold, the open goes through, the
/// call rides the media link and no dial is counted failed.
#[tokio::test(start_paused = true)]
async fn node_a_media_open_from_a_peer_the_lagging_roster_names_later_is_held_then_kept() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1],
        over: [1; 32],
    });
    attributed(&c, &[(0, 1)]).await;
    // Bob's host has not handed him a roster naming alice yet.
    c.meshes[1]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 1, &[1]))
        .await
        .unwrap();
    c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0, 1]))
        .await
        .unwrap();
    until_counted(
        "bob holds alice's open for his roster",
        60,
        &[&c.meshes[0], &c.meshes[1]],
        || async { count_node(&c.meshes[1], "mesh_media_open_held_roster") >= 1 },
    )
    .await;
    // Bob's roster arrives, inside the hold.
    c.meshes[1]
        .call()
        .unwrap()
        .call_roster_changed(roster(&c.people, &[0, 1]))
        .unwrap();
    c.meshes[1]
        .call()
        .unwrap()
        .set_call_attendees(vec![c.people[0].s.me.clone(), c.people[1].s.me.clone()])
        .unwrap();
    until_counted(
        "each end holds one media link",
        30,
        &[&c.meshes[0], &c.meshes[1]],
        || async { c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1 },
    )
    .await;
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 4, 40, |f| f.stream == sa).await;
    assert!(
        got.len() >= 4,
        "alice's media reaches bob over the media link"
    );
    for (i, m) in c.meshes.iter().enumerate() {
        for t in [
            "mesh_media_refused_not_on_roster",
            "mesh_media_dial_failed",
            "mesh_media_peer_unsupported",
            "mesh_media_fallback_identity",
        ] {
            assert_eq!(count_node(m, t), 0, "node {i} counted {t}");
        }
    }
    stop(c).await;
}

/// Would catch a call that ends without telling the others: A publishes, calls
/// `end_call` and nothing else (no `leave_call`, no wait), and B is told the
/// stream ended on its publisher's signed word, with every chunk up to the
/// signed final sequence in hand (`truncated: false`).
#[tokio::test(start_paused = true)]
async fn node_end_call_alone_delivers_the_signed_end_to_the_other_member() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 4, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 4);
    // Only end_call.
    c.meshes[0].call().unwrap().end_call().unwrap();
    let mut ended = None;
    for _ in 0..600 {
        match tokio::time::timeout(
            Duration::from_millis(100),
            c.meshes[1].call().unwrap().next_call_event(),
        )
        .await
        {
            Ok(Some(WireEvent::Call {
                event:
                    crate::call::core::CallEvent::TrackEnded {
                        stream, truncated, ..
                    },
                ..
            })) if stream == sa => {
                ended = Some(truncated);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(ended, Some(false), "b was told the stream ended, complete");
    stop(c).await;
}

/// Would catch a member who leaves a call and joins it again while its media link to the other is still held, and then hears nothing and is not
/// heard (CIRISEdge#1148): on the running node, with the real keeper, media goes
/// both ways again over the SAME link, and it outlives the keeper's idle bound.
#[tokio::test(start_paused = true)]
async fn node_a_rejoin_over_a_held_media_link_carries_media_both_ways() {
    for (who, straight) in [(0usize, false), (1, false), (0, true), (1, true)] {
        let c = cast(
            &["alice", "bob"],
            &[Some(1), None],
            &[],
            &[0, 1],
            &[true, true],
        )
        .await;
        attributed(&c, &[(0, 1)]).await;
        for i in 0..2usize {
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1]))
                .await
                .unwrap();
        }
        reaches(&c, 0, 1).await;
        reaches(&c, 1, 0).await;
        let stay = 1 - who;
        let (old, kept) = (publish(&c, who).await, publish(&c, stay).await);
        for (from, s) in [(who, old), (stay, kept)] {
            let got = talk_until(&c, from, s, 1 - from, 20, 40, |f| f.stream == s).await;
            assert!(got.len() >= 20, "before: {from} is heard");
        }
        let dials = |c: &Cast| -> u64 {
            c.meshes
                .iter()
                .map(|m| count_node(m, "mesh_media_dial_started"))
                .sum()
        };
        let dialled = dials(&c);
        let wire = c.meshes[who].call().unwrap().clone();
        wire.end_call().unwrap();
        if !straight {
            // Inside the keeper's idle bound (15 s): the link is still held.
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        wire.join(join_spec(&c.people, who, &[0, 1])).await.unwrap();
        reaches(&c, who, stay).await;
        let new = publish(&c, who).await;
        // Once at once, and once more past the idle bound.
        for past in [0, 20] {
            tokio::time::sleep(Duration::from_secs(past)).await;
            for (from, s) in [(who, new), (stay, kept)] {
                let got = talk_until(&c, from, s, 1 - from, 20, 5, |f| f.stream == s).await;
                assert!(
                    got.len() >= 20,
                    "{who} rejoined (straight: {straight}): {from} is heard {} times after {past} s",
                    got.len()
                );
            }
        }
        assert_eq!(dials(&c), dialled, "the held link is the one in use");
        stop(c).await;
    }
}

/// Would catch a link held before its peer was on the roster staying out of the
/// call: A starts the call with a roster of her own, the link to B is attributed
/// and refused for want of a seat; when the roster changes to name B, the held
/// link comes into the call and A's media reaches B.
#[tokio::test(start_paused = true)]
async fn node_a_link_held_before_its_peer_joined_the_roster_is_taken_in_when_the_roster_changes() {
    let c = cast_with(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        false,
        &[0, 1],
        &[],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    // Alice starts alone; bob joins the whole roster.
    c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0]))
        .await
        .unwrap();
    c.meshes[1]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 1, &[0, 1]))
        .await
        .unwrap();
    until(
        "alice's wire refused the link for want of a seat",
        30,
        || async { count(&c.meshes[0], call_token::LINK_NOT_ON_ROSTER) >= 1 },
    )
    .await;
    // The roster now names bob.
    c.meshes[0]
        .call()
        .unwrap()
        .call_roster_changed(roster(&c.people, &[0, 1]))
        .unwrap();
    c.meshes[0]
        .call()
        .unwrap()
        .set_call_attendees(vec![c.people[0].s.me.clone(), c.people[1].s.me.clone()])
        .unwrap();
    reaches(&c, 0, 1).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 4, 40, |f| f.stream == sa).await;
    assert!(
        got.len() >= 4,
        "the held link carries a's media after the roster change"
    );
    stop(c).await;
}

/// Would catch a call start in a room this device has no seat in (so no key)
/// that fails later, with a link already asked for: it is refused at the start
/// by one token.
#[tokio::test(start_paused = true)]
async fn node_a_call_start_in_a_room_without_a_seat_is_refused_by_name() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    c.hub.without_seat(&c.people[0].s.me.0);
    let spec = join_spec(&c.people, 0, &[0, 1]);
    let e = c.meshes[0].call().unwrap().join(spec).await.unwrap_err();
    assert_eq!(e.token(), "call_room_has_no_key");
    assert!(count(&c.meshes[0], "call_room_has_no_key") >= 1);
    assert_eq!(count_node(&c.meshes[0], "mesh_media_dial_started"), 0);
    stop(c).await;
}

/// Would catch an unbounded set of provisional media links: with no call
/// running, alice keeps one provisional link (her cap here is one) for a peer
/// who holds an attributed identity link to her; the second peer's open is
/// refused by a fixed token, counted.
#[tokio::test(start_paused = true)]
async fn node_provisional_media_links_are_capped_and_refused_over_the_cap() {
    let c = cast_full(
        &["alice", "bob", "xavier"],
        &[None, Some(0), Some(0)],
        &[],
        &[0, 1, 2],
        &[true, true, true],
        false,
        &[],
        &[],
        Some(1),
    )
    .await;
    standing_unavailable(&c);
    members_programmed(&c, |_| crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1],
        over: [1; 32],
    });
    attributed(&c, &[(0, 1), (0, 2)]).await;
    // Alice runs no call; bob and xavier each start theirs, naming alice.
    for i in 1..3usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, i]))
            .await
            .unwrap();
    }
    until("one open is refused over the cap", 60, || async {
        count_node(&c.meshes[0], "mesh_media_refused_provisional_full") >= 1
    })
    .await;
    assert!(count_node(&c.meshes[0], "mesh_media_open_provisional") >= 1);
    stop(c).await;
}

fn member_answer() -> crate::store_port::RoomMember {
    crate::store_port::RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1, 2, 3],
        over: [7; 32],
    }
}

/// Would catch a call's membership read that stays on the node's own key: the
/// verdict follows `node_member`, so a node seated through an in-room owner
/// binding is a member, a stranger is not, and a wait stays a wait.
#[tokio::test]
async fn node_the_call_reads_a_nodes_standing_through_node_member() {
    use crate::store_port::{NodeStanding, WaitKind};
    let net = crate::mesh::link::mem::MemNet::new(64);
    let s = own_spec(&net, "carol", 0x9e, keys_of(0x56));
    let group = [4u8; 32];
    let text: crate::call::types::RoomRef = {
        use base64::Engine as _;
        Arc::from(format!(
            "group-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(group)
        ))
    };
    let node = PeerRef::new(&ckt_urn(&[6u8; 32]));
    let members = crate::mesh::wire::call::StoreRoomMembers(s.store.clone());
    s.store
        .set_node_member(group, [6u8; 32], NodeStanding::Itself(member_answer()));
    assert!(matches!(
        members.room_member(&text, &node).await.unwrap(),
        MemberVerdict::Member { .. }
    ));
    s.store.set_node_member(
        group,
        [6u8; 32],
        NodeStanding::Through {
            binding: RowId([9; 32]),
            member: member_answer(),
            signing_key: None,
        },
    );
    assert!(
        matches!(
            members.room_member(&text, &node).await.unwrap(),
            MemberVerdict::Member { .. }
        ),
        "a node seated through its owner binding is a member"
    );
    s.store
        .set_node_member(group, [6u8; 32], NodeStanding::NotMember);
    assert_eq!(
        members.room_member(&text, &node).await.unwrap(),
        MemberVerdict::NotMember
    );
    s.store.set_node_member(
        group,
        [6u8; 32],
        NodeStanding::Waiting(vec![WaitKind::MissingRow(RowId([1; 32]))]),
    );
    assert_eq!(
        members.room_member(&text, &node).await.unwrap(),
        MemberVerdict::Waiting,
        "a wait is never a refusal"
    );
}

/// Would catch a recipient claim honoured on a guess (CIRISEdge#1089): the
/// link's node answers for its own key and for a key of the person who owns
/// it; for a room key when it stands in that key's room; for nobody else's.
/// A peer that is not a node key, and a store that cannot say, are Unknown.
#[tokio::test]
async fn node_the_mailbox_checks_a_claimed_recipient_id_against_the_store() {
    use crate::mesh::node::mail_claim;
    use crate::mesh::wire::mailbox::{Claim, ClaimAsk};
    use crate::store_port::{NodeStanding, WaitKind};
    let store = MemStore::new(IdRule::Sha256);
    let (node, owner, other, room_key, group) =
        ([3u8; 32], [4u8; 32], [5u8; 32], [1u8; 32], [2u8; 32]);
    let ask = |id: [u8; 32]| ClaimAsk {
        link: crate::mesh::link::LinkHandle(1),
        peer: PeerRef::new(&ckt_urn(&node)),
        id,
    };
    // Its own key: held. Its owner's key once the store says so; nobody else's.
    store.set_room_of_key(node, None);
    store.set_room_of_key(owner, None);
    store.set_room_of_key(other, None);
    assert_eq!(mail_claim(&store, &ask(node)).await, Claim::Holds);
    // A key the store holds nothing about is nobody's it can name.
    assert_eq!(mail_claim(&store, &ask(owner)).await, Claim::Unverifiable);
    // A known identity key that is not the node's owner's: refused.
    store.set_known_identity_key(owner);
    assert_eq!(mail_claim(&store, &ask(owner)).await, Claim::Refused);
    store.set_node_answers_for(node, owner);
    assert_eq!(mail_claim(&store, &ask(owner)).await, Claim::Holds);
    store.set_known_identity_key(other);
    assert_eq!(mail_claim(&store, &ask(other)).await, Claim::Refused);
    // A room key: by the node's standing in the key's room.
    store.set_room_of_key(room_key, Some(group));
    assert_eq!(mail_claim(&store, &ask(room_key)).await, Claim::Unknown);
    store.set_node_member(group, node, NodeStanding::NotMember);
    assert_eq!(mail_claim(&store, &ask(room_key)).await, Claim::Refused);
    store.set_node_member(
        group,
        node,
        NodeStanding::Through {
            binding: RowId([5; 32]),
            member: member_answer(),
            signing_key: None,
        },
    );
    assert_eq!(mail_claim(&store, &ask(room_key)).await, Claim::Holds);
    store.set_node_member(
        group,
        node,
        NodeStanding::Waiting(vec![WaitKind::MissingRow(RowId([1; 32]))]),
    );
    assert_eq!(mail_claim(&store, &ask(room_key)).await, Claim::Unknown);
    // A key the store has no room answer for: never held on a guess.
    assert_eq!(mail_claim(&store, &ask([9u8; 32])).await, Claim::Unknown);
    // A peer that is not a key reference cannot be checked.
    let odd = ClaimAsk {
        link: crate::mesh::link::LinkHandle(1),
        peer: PeerRef::new("not-a-key"),
        id: node,
    };
    assert_eq!(mail_claim(&store, &odd).await, Claim::Unknown);
}

/// Would catch a mailbox ask answered on a guess: a room key whose record
/// names a room, and a node standing in it, is a member; a node that does not
/// is not; a key naming no room, a wait and an unprogrammed store are Unknown.
#[tokio::test]
async fn node_the_mailbox_asks_the_store_through_room_of_key_and_node_member() {
    use crate::mesh::mailbox::Membership;
    use crate::mesh::node::mail_membership;
    use crate::mesh::wire::mailbox::MemberAsk;
    use crate::store_port::{NodeStanding, WaitKind};
    let store = MemStore::new(IdRule::Sha256);
    let (room_key, group, node) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let ask = MemberAsk {
        link: crate::mesh::link::LinkHandle(1),
        peer: PeerRef::new(&ckt_urn(&node)),
        room: room_key,
    };
    // Nothing programmed: Unknown, as before.
    assert_eq!(mail_membership(&store, &ask).await, Membership::Unknown);
    // A key that names no room: Unknown.
    store.set_room_of_key(room_key, None);
    assert_eq!(mail_membership(&store, &ask).await, Membership::Unknown);
    store.set_room_of_key(room_key, Some(group));
    // The room is named, the node's standing not yet programmed: Unknown.
    assert_eq!(mail_membership(&store, &ask).await, Membership::Unknown);
    store.set_node_member(group, node, NodeStanding::NotMember);
    assert_eq!(mail_membership(&store, &ask).await, Membership::NotMember);
    store.set_node_member(
        group,
        node,
        NodeStanding::Through {
            binding: RowId([5; 32]),
            member: member_answer(),
            signing_key: None,
        },
    );
    assert_eq!(mail_membership(&store, &ask).await, Membership::Member);
    store.set_node_member(group, node, NodeStanding::Itself(member_answer()));
    assert_eq!(mail_membership(&store, &ask).await, Membership::Member);
    store.set_node_member(
        group,
        node,
        NodeStanding::Waiting(vec![WaitKind::MissingRow(RowId([1; 32]))]),
    );
    assert_eq!(mail_membership(&store, &ask).await, Membership::Unknown);
}

/// Would catch a call and bulk replication that cannot share the one plane-1
/// link: a call holds its media over the link while file rows cross it on the
/// bulk session. Neither starves: the call hands B at least six frames and
/// every file row reaches B, with no row refused on either plane.
#[tokio::test(start_paused = true)]
async fn node_a_call_and_bulk_replication_share_the_plane_one_link() {
    let c = cast_build(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        true,
        &[],
        &[],
        None,
        true,
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let (a, b) = (&c.people[0], &c.people[1]);
    until("the identity links are shaped", 30, || async {
        c.meshes[0].shaped_links() == 1 && c.meshes[1].shaped_links() == 1
    })
    .await;
    until_counted(
        "the bulk session runs at both ends",
        60,
        &[&c.meshes[0], &c.meshes[1]],
        || async {
            count_node(&c.meshes[0], "mesh_bulk_repl_started") >= 1
                && count_node(&c.meshes[1], "mesh_bulk_repl_started") >= 1
        },
    )
    .await;
    for i in 0..2usize {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1]))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    until("one plane-1 link at each end", 30, || async {
        c.meshes[0].media_links() == 1 && c.meshes[1].media_links() == 1
    })
    .await;
    reaches(&c, 0, 1).await;
    // File rows cross the bulk session while the call talks over the same link.
    let rows: Vec<Vec<u8>> = (0..8)
        .map(|n| format!("file-beside-the-call-{n}-{}", "q".repeat(1_200)).into_bytes())
        .collect();
    for r in &rows {
        let (id, _) = a.s.store.ids_for(r).unwrap();
        a.s.store.set_family_of_statement(id, "file:v1");
        super::put(&a.s, &c.meshes[0], r).await;
    }
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 6, 60, |f| f.stream == sa).await;
    assert!(got.len() >= 6, "the call is not starved");
    for r in &rows {
        until("b holds the file row", 60, || async {
            super::holds(&b.s, r).await
        })
        .await;
    }
    for m in &c.meshes {
        assert_eq!(
            m.refusal_totals().get("mesh_plane_refused_no_bulk_link"),
            None
        );
        assert_eq!(m.shaped_links(), 1);
    }
    for m in c.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a call that waits for the records on its link: the link's task
/// hands on both, and it used to wait for room in the bulk session's queue,
/// taking up nothing else meanwhile. Here B's store needs a second for each
/// answer and more requests than the queue holds are ahead of the call's first
/// messages: the call must reach B in seconds, not when the requests are done.
#[tokio::test(start_paused = true)]
async fn node_a_calls_messages_do_not_wait_for_a_slow_bulk_session() {
    let c = cast_build(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        true,
        &[],
        &[],
        None,
        true,
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let both = [&c.meshes[0], &c.meshes[1]];
    until_counted("the bulk session runs at both ends", 60, &both, || async {
        both.iter()
            .all(|m| count_node(m, "mesh_bulk_repl_started") >= 1)
    })
    .await;
    c.people[1].s.store.set_get_delay_ms(1_000);
    let bulk = c.meshes[0]
        .sh
        .lock()
        .links
        .iter()
        .find(|(_, i)| i.plane == 1)
        .map(|(l, _)| *l)
        .expect("the bulk link");
    for n in 0..120u8 {
        super::send_on(
            &c.meshes[0].sh,
            bulk,
            Frame::Want {
                ids: vec![crate::mesh::frame::StatementId([n; 32])],
            },
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let asked = tokio::time::Instant::now();
    for i in 0..2usize {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1]))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(10), "the call waited {took:?}");
    // And the requests are not lost: B goes on answering them.
    until("B took up every request", 200, || async {
        count_node(&c.meshes[1], "mesh_want_ids_received") >= 120
    })
    .await;
    stop(c).await;
}

/// Would catch a bulk session that never starts at the end whose agreement
/// comes after its bulk link is already up: the dialling end agrees first
/// (its own statement was answered), dials, and the answering end's link comes
/// up with the far end not yet noted as carrying replication on the bulk link.
/// The answering end's book is held full so its agreement cannot come before
/// the link; the agreement arriving later must start the session on the link
/// that already stands.
#[tokio::test(start_paused = true)]
async fn node_a_bulk_agreement_after_the_link_is_up_starts_the_session() {
    let c = cast_build(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[],
        &[false, false],
        true,
        &[],
        &[],
        None,
        true,
    )
    .await;
    let a = &c.people[0];
    // B's book is full before any statement is asked.
    let full = crate::mesh::bulk::BULK_BOOK_MAX;
    for n in 0..full {
        assert!(c.meshes[1]
            .sh
            .bulk
            .agree(&PeerRef::new(&format!("filler-{n}"))));
    }
    let both = [&c.meshes[0], &c.meshes[1]];
    until_counted("the bulk link is up at both ends", 60, &both, || async {
        count_node(&c.meshes[0], "mesh_bulk_repl_started") >= 1
            && count_node(&c.meshes[1], "mesh_media_link_up") >= 1
    })
    .await;
    // The link stands at B, and B has not been told the far end carries it.
    assert_eq!(count_node(&c.meshes[1], "mesh_bulk_repl_started"), 0);
    assert!(!c.meshes[1].sh.bulk.agreed(&a.s.me));
    // The agreement comes now.
    c.meshes[1].sh.bulk.forget(&PeerRef::new("filler-0"));
    super::note_bulk_agreed(&c.meshes[1].sh, &a.s.me, a.s.dest);
    assert!(c.meshes[1].sh.bulk.agreed(&a.s.me));
    until_counted("the bulk session starts at B", 60, &both, || async {
        count_node(&c.meshes[1], "mesh_bulk_repl_started") >= 1
    })
    .await;
    for m in c.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

// ==================================================== telemetry witnesses (J2m)

/// Everything the host of mesh `i` has been handed on its call event stream so
/// far.
async fn call_events_of(c: &Cast, i: usize) -> Vec<WireEvent> {
    let mut v = Vec::new();
    while let Some(e) = c.meshes[i].call().unwrap().try_call_event().await {
        v.push(e);
    }
    v
}

/// The F1 roll gate, end to end on a real node: the pacer reads the link
/// layer's egress backlog, publishes its budget, the node's gauges hand it to
/// the running call, and the call's core tells the host the encoder's target
/// (less than a picture takes: the least one with a picture, and after three
/// seconds the voice alone) and counts the tree's drain and stall verdicts. A
/// node whose backlog is not forced hears none of it. Everything on the path is
/// production code: the `PacerTask`, `MeshCallGauges`, `CallWire`'s gauge task
/// and the call core.
#[tokio::test(start_paused = true)]
async fn node_a_running_call_hears_the_pacer_budget_and_emits_target_bitrate() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let mut path_feed = c.meshes[0].path_events().expect("the path feed, once");
    for i in 0..2 {
        assert_eq!(
            c.meshes[i]
                .call()
                .unwrap()
                .join(join_spec(&c.people, i, &[0, 1]))
                .await
                .unwrap(),
            JoinOutcome::Started
        );
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    // Healthy: the pacer publishes, with no budget in force and no backlog,
    // and the call is told nothing.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let healthy = *c.meshes[0].egress().expect("a pacer").borrow();
    assert_eq!(healthy.rate_bps, None);
    assert_eq!(healthy.backlog_ms, None);
    assert!(healthy.at_ms > 0, "the pacer is publishing");
    let before = call_events_of(&c, 0).await;
    assert!(
        !before.iter().any(|e| matches!(
            e,
            WireEvent::Call {
                event: crate::call::core::CallEvent::TargetBitrate { .. },
                ..
            }
        )),
        "no target without a budget"
    );
    assert_eq!(
        c.meshes[0]
            .call()
            .unwrap()
            .call_counters()
            .get("alm_drain_entered"),
        None
    );
    // The uplink backs up: the link layer's oldest queued unit is 600 ms old.
    c.people[0].s.layer.force_egress_age(Some(600));
    // Bounded wait (virtual time): the encoder's targets arrive within 20 s
    // or the gate fails by name, never hangs.
    let mut events = Vec::new();
    let mut targets = Vec::new();
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        events.extend(call_events_of(&c, 0).await);
        let of = |e: &WireEvent| match e {
            WireEvent::Call {
                event: crate::call::core::CallEvent::TargetBitrate { bps },
                ..
            } => Some(*bps),
            _ => None,
        };
        targets = events.iter().filter_map(of).collect();
        if targets.len() > 1 {
            break;
        }
    }
    let reading = *c.meshes[0].egress().unwrap().borrow();
    assert_eq!(reading.backlog_ms, Some(600));
    assert!(reading.stall && reading.rate_bps.is_some(), "{reading:?}");
    let least = crate::call::fair::LEAST_TARGET_BPS;
    assert!(
        reading.media_bps.is_some_and(|m| m < least),
        "no room for a picture: {reading:?}"
    );
    assert_eq!(
        targets,
        vec![least, crate::call::fair::VOICE_ALONE_BPS],
        "through the real pacer and adapter: {reading:?}, {:?}",
        c.meshes[0].call().unwrap().call_counters()
    );
    let counts = c.meshes[0].call().unwrap().call_counters();
    assert!(
        counts.get("alm_drain_entered").copied().unwrap_or(0) >= 1,
        "the tree saw the backlog: {counts:?}"
    );
    assert!(
        counts.get("alm_uplink_stall").copied().unwrap_or(0) >= 1
            || counts.get("alm_shed").copied().unwrap_or(0) >= 1,
        "and held a stall verdict or shed: {counts:?}"
    );
    // The same transition is on the host's path feed, counted once.
    let mut engaged = 0;
    while let Ok(e) = path_feed.try_recv() {
        if matches!(
            e.kind,
            crate::mesh::path_events::PathEventKind::BudgetEngaged { .. }
        ) {
            assert_eq!((e.peer, e.link), (None, None), "node-wide");
            engaged += 1;
        }
    }
    assert_eq!(engaged, 1);
    assert_eq!(count_node(&c.meshes[0], "mesh_budget_engaged"), 1);
    // The control: bob's backlog is not forced, and his call hears no target.
    let bob = call_events_of(&c, 1).await;
    assert!(!bob.iter().any(|e| matches!(
        e,
        WireEvent::Call {
            event: crate::call::core::CallEvent::TargetBitrate { .. },
            ..
        }
    )));
    assert_eq!(c.meshes[1].egress().unwrap().borrow().rate_bps, None);
    stop(c).await;
}

/// The load ladder's changes are readable from the handle, oldest first, each
/// with its cause, and each is on the path feed once as it happens.
#[tokio::test(start_paused = true)]
async fn tier_changes_are_readable_from_the_mesh_handle_with_cause() {
    use crate::load_ladder::{LoadPressure, ServiceTier};
    use crate::mesh::path_events::PathEventKind;
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[false, false],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    let m = &c.meshes[0];
    let mut feed = m.path_events().unwrap();
    assert!(m.tier_changes().is_empty(), "nothing has moved");
    let tier = m.set_load_pressure(LoadPressure::Critical);
    assert_ne!(
        tier,
        ServiceTier::FullOps,
        "critical pressure raises the tier"
    );
    let changes = m.tier_changes();
    assert!(!changes.is_empty(), "the change is in the log");
    assert_eq!(changes[0].from, ServiceTier::FullOps);
    assert_eq!(changes.last().unwrap().to, tier);
    assert_eq!(
        changes[0].cause, "host:critical",
        "the host's reading, by name"
    );
    // Read twice: the log is not drained by reading it.
    assert_eq!(m.tier_changes(), changes);
    let mut on_feed = Vec::new();
    while let Ok(e) = feed.try_recv() {
        if let PathEventKind::TierChanged(t) = e.kind {
            on_feed.push(t);
        }
    }
    assert_eq!(on_feed, changes, "each change on the feed, once");
    stop(c).await;
}

/// A media dial that outlived its window is counted when it is forgotten, so
/// the keeper's silent retry is a number: one count per expired dial, none for
/// a dial still inside its window.
#[tokio::test(start_paused = true)]
async fn a_media_dial_past_its_window_is_counted_before_the_retry() {
    let now = Instant::now();
    let mut dialling: HashMap<[u8; 16], Instant> = HashMap::new();
    dialling.insert([1; 16], now);
    tokio::time::sleep(Duration::from_secs(4)).await;
    dialling.insert([2; 16], Instant::now());
    tokio::time::sleep(Duration::from_secs(6)).await;
    // [1] is ten seconds old: expired. [2] is six: still in flight.
    assert_eq!(
        super::forget_expired_dials(&mut dialling, Instant::now()),
        1
    );
    assert!(!dialling.contains_key(&[1; 16]) && dialling.contains_key(&[2; 16]));
    assert_eq!(
        super::forget_expired_dials(&mut dialling, Instant::now()),
        0
    );
    assert_eq!(
        super::TOKEN_MEDIA_DIAL_WINDOW_EXPIRED,
        "mesh_media_dial_window_expired"
    );
}

/// Every event the wire has for the host now, until it is quiet for 100 ms.
async fn drain_events(m: &MeshHandle) -> Vec<WireEvent> {
    let mut v = Vec::new();
    while let Ok(Some(e)) = tokio::time::timeout(
        Duration::from_millis(100),
        m.call().unwrap().next_call_event(),
    )
    .await
    {
        v.push(e);
    }
    v
}

/// What a call is after the node sleeps: over. A suspended node owns no timers
/// and no link, so a call cannot go on; the node says so on the wire before it
/// closes anything (every own stream ends on a signed `Backgrounded` word, the
/// far end hears `TrackEnded { leave }`), the host hears `Ended` with the cause
/// `call_end_backgrounded`, and after the resume no call is running: the host joins again if it wants
/// one. For an hour of virtual time the sleeping node's call says nothing.
#[tokio::test(start_paused = true)]
async fn node_suspend_ends_a_running_call_with_a_backgrounded_word_and_it_stays_over() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let sa = publish(&c, 0).await;
    let got = talk_until(&c, 0, sa, 1, 4, 40, |f| f.stream == sa).await;
    assert!(got.len() >= 4);
    let _ = drain_events(&c.meshes[0]).await;
    let _ = drain_events(&c.meshes[1]).await;

    assert!(c.meshes[0].suspend(Duration::from_secs(10)).await);
    let alice = drain_events(&c.meshes[0]).await;
    let ended: Vec<&'static str> = alice
        .iter()
        .filter_map(|e| match e {
            WireEvent::Ended(s) => Some(s.cause),
            _ => None,
        })
        .collect();
    assert_eq!(ended, vec!["call_end_backgrounded"], "{alice:?}");
    assert!(
        matches!(
            c.meshes[0].call().unwrap().call_reach().await,
            Err(CallWireError::NoCall)
        ),
        "no call runs while the node sleeps"
    );
    tokio::time::sleep(Duration::from_hours(1)).await;
    assert!(
        drain_events(&c.meshes[0]).await.is_empty(),
        "the sleeping node's call spoke"
    );
    c.meshes[0].resume().await;
    assert!(
        matches!(
            c.meshes[0].call().unwrap().call_reach().await,
            Err(CallWireError::NoCall)
        ),
        "the call is over on resume"
    );

    // Bob heard the signed end.
    let bob = drain_events(&c.meshes[1]).await;
    let left = bob.iter().any(|e| {
        matches!(
            e,
            WireEvent::Call {
                event: crate::call::core::CallEvent::TrackEnded { stream, leave: true, .. },
                ..
            } if *stream == sa
        )
    });
    assert!(left, "bob was told alice left: {bob:?}");
    // He keeps the call open, and waits past the five seconds a lost attendee
    // or a stranding takes: a signed leave is neither.
    tokio::time::sleep(Duration::from_secs(15)).await;
    let bob_later = drain_events(&c.meshes[1]).await;
    assert!(
        !bob.iter().chain(bob_later.iter()).any(|e| matches!(
            e,
            WireEvent::Call {
                event: crate::call::core::CallEvent::AttendeeLost { .. }
                    | crate::call::core::CallEvent::Stranded,
                ..
            }
        )),
        "a signed leave is not a lost attendee or a stranding: {bob:?} {bob_later:?}"
    );
    stop(c).await;
}

/// A suspended node starts no call: its timers are not running, and its links
/// are closed. The start is refused by name, and counted.
#[tokio::test(start_paused = true)]
async fn node_a_call_start_while_suspended_is_refused_by_name() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    assert!(c.meshes[0].suspend(Duration::from_secs(10)).await);
    let r = c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0, 1]))
        .await;
    assert!(
        matches!(r, Err(CallWireError::Refused("call_refused_suspended"))),
        "{r:?}"
    );
    c.meshes[0].resume().await;
    assert!(c.meshes[0]
        .call()
        .unwrap()
        .join(join_spec(&c.people, 0, &[0, 1]))
        .await
        .is_ok());
    stop(c).await;
}

/// A call start that waits for the store when the node goes to sleep is
/// dropped, by name: it must not start an hour later, on resume, as a call
/// nobody is making any more. The host joins again if it still wants one.
#[tokio::test(start_paused = true)]
async fn node_a_start_waiting_for_the_store_is_dropped_by_suspend_and_not_started_on_resume() {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    c.people[0].table.no_read.store(true, Ordering::SeqCst);
    let a = c.meshes[0].call().unwrap();
    assert_eq!(
        a.join(join_spec(&c.people, 0, &[0, 1])).await.unwrap(),
        JoinOutcome::Waiting {
            cause: "call_store_unavailable"
        }
    );
    assert!(a.start_pending());
    assert!(c.meshes[0].suspend(Duration::from_secs(10)).await);
    assert!(!a.start_pending(), "the waiting start is dropped");
    assert_eq!(a.count(call_token::START_DROPPED_SUSPENDED), 1);
    // The store can answer again, an hour on, and the node wakes: no call.
    tokio::time::sleep(Duration::from_hours(1)).await;
    c.people[0].table.no_read.store(false, Ordering::SeqCst);
    c.meshes[0].resume().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(a.count(call_token::STARTED), 0, "it started on resume");
    assert_eq!(a.call_reach().await.unwrap_err(), CallWireError::NoCall);
    stop(c).await;
}

#[path = "wire_witness_call_move.rs"]
mod moves;

#[cfg(feature = "transport-reticulum")]
#[path = "wire_witness_call_measure.rs"]
mod measure;

#[path = "wire_witness_call_pictures.rs"]
mod pictures;

/// Whether `from` holds a media link to `to`.
fn media_up(c: &Cast, from: usize, to: usize) -> bool {
    let table = c.meshes[from].sh.media.lock().unwrap();
    table.link_to(&c.people[to].s.dest).is_some()
}

/// Alice runs a call that rings at bob: he is of the room and not in the call. The stores
/// say of an address what the real one does. With `refuses` bob's person refuses hers.
async fn rings_at_bob(refuses: bool) -> Cast {
    let c = cast(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
    )
    .await;
    standing_unavailable(&c);
    if refuses {
        let store = &c.people[1].s.store;
        store.set_refuses(c.people[0].s.me.clone(), crate::store_port::Refuses::Yes);
    }
    attributed(&c, &[(0, 1)]).await;
    let mut spec = join_spec(&c.people, 0, &[0, 1]);
    spec.attendees = vec![c.people[0].s.me.clone()];
    c.meshes[0].call().unwrap().join(spec).await.unwrap();
    c
}

fn rung(c: &Cast) -> (crate::call::types::RoomRef, Vec<PeerRef>) {
    (Arc::from(ROOM), vec![c.people[1].s.me.clone()])
}

/// A call that rings has its media link before anybody answers, and keeps it through a
/// long ring; it is let go when it is over.
///
/// Would catch: a callee that waits for a link on answering; a link either end closes
/// while it rings; one left open after a ring nobody answered; a caller told that the
/// callee can be reached.
#[tokio::test(start_paused = true)]
async fn node_a_call_that_rings_has_its_media_link_before_the_answer() {
    let c = rings_at_bob(false).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(count_node(&c.meshes[0], "mesh_media_dial_started"), 0);
    let (room, nodes) = rung(&c);
    c.meshes[0].expect_call(&room, CALL, &nodes).await;
    until("the link is up", 5, || async { media_up(&c, 0, 1) }).await;
    // Said again and late, for a ring of 45 s.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(15)).await;
        c.meshes[0].expect_call(&room, CALL, &nodes).await;
        assert!(media_up(&c, 0, 1), "held while it rings");
    }
    assert_eq!(count_node(&c.meshes[0], "mesh_media_dial_started"), 1);
    let reach = c.meshes[0].call().unwrap().call_reach().await.unwrap();
    assert!(
        !reach.contains(&c.people[1].s.me),
        "nobody learns that bob can be reached: {reach:?}"
    );
    // He answers: no further link is dialled.
    let who = vec![c.people[0].s.me.clone(), c.people[1].s.me.clone()];
    let spec = join_spec(&c.people, 1, &[0, 1]);
    c.meshes[1].call().unwrap().join(spec).await.unwrap();
    c.meshes[0].call().unwrap().set_call_attendees(who).unwrap();
    c.meshes[0].forget_expected(&CALL);
    reaches(&c, 0, 1).await;
    assert_eq!(count_node(&c.meshes[0], "mesh_media_dial_started"), 1);
    assert_eq!(count_node(&c.meshes[1], "mesh_media_dial_started"), 0);
    stop(c).await;

    // Nobody answers.
    let c = rings_at_bob(false).await;
    let (room, nodes) = rung(&c);
    c.meshes[0].expect_call(&room, CALL, &nodes).await;
    until("the link is up", 5, || async { media_up(&c, 0, 1) }).await;
    c.meshes[0].forget_expected(&CALL);
    c.meshes[0].forget_expected(&CALL);
    until("the link is let go", 20, || async {
        !media_up(&c, 0, 1) && !media_up(&c, 1, 0)
    })
    .await;
    stop(c).await;
}

/// A ring whose end nobody says lets go by itself, and so does one that is said again
/// and again.
#[tokio::test(start_paused = true)]
async fn node_a_ring_nobody_ends_does_not_hold_its_link_for_good() {
    let c = rings_at_bob(false).await;
    let (room, nodes) = rung(&c);
    c.meshes[0].expect_call(&room, CALL, &nodes).await;
    until("the link is up", 5, || async { media_up(&c, 0, 1) }).await;
    until("the link is let go", 120, || async {
        !media_up(&c, 0, 1) && !media_up(&c, 1, 0)
    })
    .await;
    // A call whose host never stops ringing.
    let call = CallId([0x55; 32]);
    let mut held = 0;
    for s in 0..400 {
        c.meshes[0].expect_call(&room, call, &nodes).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        held += u64::from(media_up(&c, 0, 1));
        assert!(s < 200 || !media_up(&c, 0, 1), "let go after {s} s");
    }
    assert!((170..=200).contains(&held), "held for {held} s");
    stop(c).await;
}

/// A ring tells the caller nothing of a refusal: the link comes up as with anybody. The
/// node of the one who refuses opens none to the one they refuse.
///
/// Would catch: a link closed at once by those alone who refuse the caller.
#[tokio::test(start_paused = true)]
async fn node_a_ring_does_not_tell_of_a_refusal() {
    let mut told = Vec::new();
    for refuses in [false, true] {
        let c = rings_at_bob(refuses).await;
        let (room, nodes) = rung(&c);
        let from = Instant::now();
        c.meshes[0].expect_call(&room, CALL, &nodes).await;
        until("the link is up", 5, || async { media_up(&c, 0, 1) }).await;
        let after = from.elapsed();
        tokio::time::sleep(Duration::from_secs(30)).await;
        told.push((after, media_up(&c, 0, 1), c.meshes[0].metrics_totals()));
        // The other way round.
        let back = vec![c.people[0].s.me.clone()];
        c.meshes[1].expect_call(&room, CALL, &back).await;
        let left_out = count_node(&c.meshes[1], "mesh_call_expected_refused");
        assert_eq!(left_out, u64::from(refuses));
        stop(c).await;
    }
    let media = |t: &(
        Duration,
        bool,
        std::collections::BTreeMap<&'static str, u64>,
    )| {
        let of: Vec<_> = t.2.iter().filter(|(k, _)| k.contains("media")).collect();
        format!("{:?} {} {of:?}", t.0, t.1)
    };
    assert_eq!(media(&told[0]), media(&told[1]));
}
