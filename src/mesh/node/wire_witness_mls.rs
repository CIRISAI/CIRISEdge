//! Node-level witnesses of the MLS runtime (J11), through `Mesh::start`: the
//! runtime opens over `room_state` and `WireConfig::mls`; its task runs a full
//! round on each store change or host verb and, between them, only the duties
//! whose time came; patience reads the awake clock and the world's time the
//! host's; it parks while the node is suspended.
//!
//! One node runs the runtime under test. Its store is a `MemStore` whose MLS
//! rows and readings go to the shared ledger of `wire::mls`'s tests, which the
//! other member (a bare runtime) writes to as well: a row one puts, the other
//! holds, as replication would deliver it (replication itself is witnessed
//! elsewhere). The node's clock is a frozen `ManualClock`: no window ends and
//! no term runs unless a test moves it.
//!
//! Each test says in its doc what it would catch.

#![allow(clippy::too_many_lines)]

use sha2::{Digest, Sha256};

use super::tests::{config, spec};
use super::*;
use crate::mesh::driver::ManualClock;
use crate::mesh::link::mem::MemNet;
use crate::mesh::wire::mls::tests::{
    break_group_state, room, roster, seated, world, Node, NodeDoor, Signer, World,
};
use crate::mesh::wire::mls::{
    MlsOut, MlsSeat, MlsWireConfig, MLS_GROUP_STATE_UNREADABLE, MLS_REMOVAL_COALESCED,
    MLS_VOUCH_RENEWED,
};
use crate::rooms::mls::leaf::LeafDoorPort;
use crate::rooms::mls::test_support::NOW;
use crate::rooms::mls::GroupRef;
use crate::rooms::store::MemoryRoomStateStore;
use crate::store_port::mls::{MlsRoomKind, MlsVoice, VOUCH_MAX_TERM_MS};
use ciris_crypto::xwing::XWingSecretKey;

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The node under test, the world it shares with the other member, and its
/// clock.
struct Lone {
    w: World,
    mesh: MeshHandle,
    clock: Arc<ManualClock>,
    ev: mpsc::Receiver<MlsOut>,
    _net: MemNet,
}

fn seat(name: &str) -> MlsSeat {
    MlsSeat {
        kind: MlsRoomKind::Community,
        voice: MlsVoice::Public,
        signer: Arc::new(Signer {
            name: name.to_owned(),
            kid: sha(name.as_bytes()),
        }),
        welcome_secret: Arc::new(XWingSecretKey::from_seed(sha(
            format!("welcome-{name}").as_bytes()
        ))),
    }
}

async fn lone(name: &'static str) -> Lone {
    lone_over(world(), name, Arc::new(MemoryRoomStateStore::new())).await
}

/// `name`'s node started over the sealed state `kv` it left.
async fn lone_over(w: World, name: &'static str, kv: Arc<MemoryRoomStateStore>) -> Lone {
    let net = MemNet::new(5);
    let s = spec(&net, name, 0xc1);
    s.store.mls_by(w.store());
    // The wall instant is the door's: a vouch minted now is in force there.
    let clock = Arc::new(ManualClock::with_wall(0, i64::try_from(NOW).unwrap()));
    let mut cfg = config(&s, s.layer.clone(), vec![]);
    cfg.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    cfg.wire.room_state = Some(kv);
    cfg.wire.mls = Some(MlsWireConfig::new(
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>
    ));
    let mesh = Mesh::start(cfg).await.unwrap();
    let ev = mesh.mls_events().expect("the MLS events, taken once");
    mesh.mls_install_seat(&room(), seat(name)).await.unwrap();
    Lone {
        w,
        mesh,
        clock,
        ev,
        _net: net,
    }
}

impl Lone {
    fn rounds(&self) -> (u64, u64) {
        self.mesh.mls().unwrap().rounds()
    }

    /// Wait until `n` more timer rounds than now have run (a failure bound,
    /// never a pass: the rounds run every `MLS_TIMER_MS`).
    async fn timer_rounds(&self, n: u64) {
        let t0 = self.rounds().1;
        self.until("timer rounds", || self.rounds().1 >= t0 + n)
            .await;
    }

    /// Wait until one more full round than now has run.
    async fn full_round(&self) {
        self.full_round_since(self.rounds().0).await;
    }

    /// Wait until a full round after the `f0`th has ended.
    async fn full_round_since(&self, f0: u64) {
        self.until("a full round", || self.rounds().0 > f0).await;
    }

    async fn until(&self, what: &str, f: impl Fn() -> bool) {
        for _ in 0..600 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(MLS_TIMER_MS / 2)).await;
        }
        panic!("never true: {what}");
    }

    /// The next event the host is told that `want` accepts.
    async fn next(&mut self, what: &str, want: impl Fn(&MlsOut) -> bool) -> MlsOut {
        loop {
            let e = tokio::time::timeout(Duration::from_secs(30), self.ev.recv())
                .await
                .unwrap_or_else(|_| panic!("never told: {what}"))
                .expect("the event queue is open");
            if want(&e) {
                return e;
            }
        }
    }

    async fn holds_chat(&self) -> bool {
        self.mesh
            .mls()
            .unwrap()
            .group(&GroupRef::Chat { room: room() })
            .await
            .unwrap()
            .is_some()
    }

    async fn done(self) {
        self.mesh.shutdown(Duration::from_secs(2)).await;
    }
}

/// `l` (the node, "bob") accepts; alice (a bare runtime) founds the room and
/// adds bob; the node joins on a store change.
async fn joined(l: &mut Lone) -> Node {
    let a = l.w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    l.mesh.mls_accept_invitation(&room()).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    l.mesh.store_changed();
    l.next("joined", |e| matches!(e, MlsOut::Joined { .. }))
        .await;
    a
}

/// Would catch: a node that never reads a Welcome put for it (no round on a
/// store change), or that reads only on a timer; or a join the host is not
/// told of.
#[tokio::test]
async fn node_mls_a_welcome_is_joined_on_a_store_change_and_the_host_is_told() {
    let mut l = lone("bob").await;
    let a = l.w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let f0 = l.rounds().0;
    l.mesh.mls_accept_invitation(&room()).await.unwrap();
    // The verb's own round ends before the Welcome exists.
    l.full_round_since(f0).await;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    // The Welcome is held, but no change was told: timer rounds read nothing.
    l.timer_rounds(3).await;
    assert!(!l.holds_chat().await, "a timer round reads no Welcome");
    l.mesh.store_changed();
    let e = l
        .next("joined", |e| matches!(e, MlsOut::Joined { .. }))
        .await;
    assert_eq!(
        e,
        MlsOut::Joined {
            group: GroupRef::Chat { room: room() },
            epoch: 1
        }
    );
    assert!(l.holds_chat().await);
    drop(a);
    l.done().await;
}

/// Would catch: a timer round that reads the store when nothing is due (a
/// poll); an idle node must cost the store nothing.
#[tokio::test]
async fn node_mls_an_idle_round_reads_nothing() {
    let mut l = lone("bob").await;
    let _a = joined(&mut l).await;
    // The round that joined has ended: its event is told after it returns.
    let r0 = l.w.reads();
    l.timer_rounds(4).await;
    assert_eq!(l.w.reads(), r0, "no store read in an idle round");
    // A change is read.
    l.mesh.store_changed();
    l.full_round().await;
    assert!(l.w.reads() > r0);
    l.done().await;
}

/// Would catch: the coalescing window read on the host's clock (it would end
/// when the world's time moves) or never ending on the awake clock.
#[tokio::test]
async fn node_mls_the_removal_window_ends_on_the_awake_clock() {
    let mut l = lone("alice").await;
    l.mesh.mls_start_chat_group(&room()).await.unwrap();
    let b = l.w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    l.mesh
        .mls_note_roster(&room(), roster("alice", &["bob"], &[]))
        .await
        .unwrap();
    l.next("the Add", |e| matches!(e, MlsOut::Epoch { epoch: 1, .. }))
        .await;
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(1));
    let before = l.w.commits().len();
    l.mesh
        .mls_note_roster(&room(), roster("alice", &[], &["bob"]))
        .await
        .unwrap();
    l.timer_rounds(3).await;
    assert_eq!(l.w.commits().len(), before, "the window has not ended");
    // The world's time moves; patience does not.
    l.clock.set_wall_ms(i64::try_from(NOW).unwrap() + 10_000);
    l.timer_rounds(3).await;
    assert_eq!(
        l.w.commits().len(),
        before,
        "the host's clock ends no window"
    );
    l.clock.advance(MLS_COALESCE_WINDOW_MS);
    l.next("the removal", |e| {
        matches!(e, MlsOut::Epoch { epoch: 2, .. })
    })
    .await;
    assert_eq!(l.w.commits().len(), before + 1);
    assert_eq!(l.mesh.mls().unwrap().counted(MLS_REMOVAL_COALESCED), 1);
    l.done().await;
}

const MLS_COALESCE_WINDOW_MS: u64 = crate::mesh::wire::mls::MLS_COALESCE_MS;

/// Would catch: a vouch term read on the awake clock (which a suspended node
/// does not run, so a leaf would outlive its term) instead of the host's.
#[tokio::test]
async fn node_mls_a_leaf_is_renewed_at_half_term_on_the_hosts_clock() {
    let mut l = lone("alice").await;
    l.mesh.mls_start_chat_group(&room()).await.unwrap();
    l.mesh
        .mls_note_roster(&room(), roster("alice", &[], &[]))
        .await
        .unwrap();
    l.timer_rounds(2).await;
    assert_eq!(l.mesh.mls().unwrap().counted(MLS_VOUCH_RENEWED), 0);
    let half = NOW + VOUCH_MAX_TERM_MS / 2;
    l.w.set_now(half);
    // Only the world's time moves.
    l.clock.set_wall_ms(i64::try_from(half).unwrap());
    l.next("the renewal", |e| {
        matches!(e, MlsOut::Epoch { epoch: 1, .. })
    })
    .await;
    assert_eq!(l.mesh.mls().unwrap().counted(MLS_VOUCH_RENEWED), 1);
    l.done().await;
}

/// Would catch: an MLS round run while the node is suspended (a timer or a
/// store change), or a change seen while suspended that is never read.
#[tokio::test]
async fn node_mls_parks_while_suspended_and_reads_the_change_on_resume() {
    let mut l = lone("bob").await;
    let _a = joined(&mut l).await;
    l.mesh.suspend(Duration::from_secs(5)).await;
    let (r0, rounds0) = (l.w.reads(), l.rounds());
    l.mesh.store_changed();
    // Four timer periods: a running node would have run four rounds.
    tokio::time::sleep(Duration::from_millis(4 * MLS_TIMER_MS)).await;
    assert_eq!(l.rounds(), rounds0, "no round while suspended");
    assert_eq!(l.w.reads(), r0);
    l.mesh.resume().await;
    l.full_round().await;
    assert!(l.w.reads() > r0, "the change is read on resume");
    l.done().await;
}

// ---- two running nodes ----------------------------------------------------

/// One member: its own node (store, link, clock, sealed room state) and the
/// events its host is told.
struct Member {
    s: super::tests::Spec,
    mesh: MeshHandle,
    clock: Arc<ManualClock>,
    room_state: Arc<MemoryRoomStateStore>,
    ev: mpsc::Receiver<MlsOut>,
    /// The dials the net had run for this destination before this node
    /// started (a restarted node's count starts again at zero).
    dial_base: u64,
}

/// The node's link keys, as `spec` makes them from the seed (a restarted node
/// takes its place on the net again under the same keys).
fn link_keys(s: &super::tests::Spec) -> crate::mesh::link::PeerKeys {
    crate::mesh::link::PeerKeys {
        reticulum_x25519: sha(&[s.seed.as_slice(), b"rns-x25519"].concat()),
        reticulum_ed25519: sha(&[s.seed.as_slice(), b"rns-ed25519"].concat()),
    }
}

/// Start (or restart) `s`'s node with the MLS runtime over `room_state`, and
/// install the member's seat, as a host does at start.
async fn run_member(
    w: &World,
    net: &MemNet,
    s: super::tests::Spec,
    prefer: Vec<[u8; 16]>,
    clock: Arc<ManualClock>,
    room_state: Arc<MemoryRoomStateStore>,
    name: &str,
) -> Member {
    let mut cfg = config(&s, s.layer.clone(), prefer);
    // No readvertise within the test: a row reaches the peer only because
    // its writer announced it (the runtime's own rows included).
    cfg.driver = super::tests::driver_cfg(
        5,
        crate::mesh::replicate::ReplicateConfig {
            readvertise_ms: 3_600_000,
            ..super::tests::fast()
        },
    );
    cfg.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    cfg.wire.room_state = Some(Arc::clone(&room_state) as _);
    // The door reads a vouch only where this member's own store holds its
    // row (replication brings it), as a node's door does.
    let own = Arc::downgrade(&s.store);
    cfg.wire.mls = Some(MlsWireConfig::new(Arc::new(NodeDoor {
        door: Arc::clone(&w.door),
        store: w.store_holding(Arc::new(move |r| {
            own.upgrade().is_some_and(|m| m.holds_row(r))
        })),
    }) as Arc<dyn LeafDoorPort>));
    let dial_base = net.dials_done(s.dest);
    let mesh = Mesh::start(cfg).await.unwrap();
    let ev = mesh.mls_events().expect("the MLS events, taken once");
    mesh.mls_install_seat(&room(), seat(name)).await.unwrap();
    Member {
        s,
        mesh,
        clock,
        room_state,
        ev,
        dial_base,
    }
}

/// Bring-up is behind both ends, as `ShapedPair::settled` reads it (less the
/// shaping, which these nodes do not run): each knows the other, each holds
/// one link end at the net (a link still in its handshake, or one to a
/// stopped node not yet reaped, is counted there), has run every dial it
/// started (a dial not yet made is a link still to come), and replicates on
/// that one link.
fn settled(a: &Member, b: &Member, net: &MemNet) -> bool {
    settled_now(a, b, net)
}

/// What each end reads of [`settled`] (for a failure's message).
fn settle_state(a: &Member, b: &Member, net: &MemNet) -> String {
    [(a, b), (b, a)]
        .iter()
        .map(|(m, other)| {
            let started = m
                .mesh
                .metrics_totals()
                .get("mesh_node_dial_started")
                .copied()
                .unwrap_or(0);
            // What closed, why a dial ran, and what the reaper did: the
            // tokens that say where bring-up waits.
            let trace: Vec<String> = m
                .mesh
                .metrics_totals()
                .iter()
                .filter(|(k, v)| {
                    **v > 0
                        && ["close", "closed", "dial", "verdict", "reap", "idle", "redial"]
                            .iter()
                            .any(|w| k.contains(w))
                })
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            format!(
                "{}: knows the other {}, link ends {}, dials started {started} run {}, replicates on one link {}, awake {} ms, tokens [{}]",
                m.s.me,
                m.mesh.knows_peer(&other.s.me),
                net.link_ends(m.s.dest),
                net.dials_done(m.s.dest) - m.dial_base,
                m.mesh.replicates_on_its_one_link(),
                m.clock.now_ms(),
                trace.join(" "),
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn settled_now(a: &Member, b: &Member, net: &MemNet) -> bool {
    a.mesh.knows_peer(&b.s.me)
        && b.mesh.knows_peer(&a.s.me)
        && [a, b].iter().all(|m| {
            let started = m
                .mesh
                .metrics_totals()
                .get("mesh_node_dial_started")
                .copied()
                .unwrap_or(0);
            net.link_ends(m.s.dest) == 1
                && started == net.dials_done(m.s.dest) - m.dial_base
                && m.mesh.replicates_on_its_one_link()
        })
}

/// A member's node on `net`: its store's MLS rows are judged by the shared
/// ledger (the Kernel's reading), and its readings see only the rows its own
/// store holds, which reach it by replication.
fn member_spec(w: &World, net: &MemNet, name: &'static str, byte: u8) -> super::tests::Spec {
    let s = spec(net, name, byte);
    let own = Arc::downgrade(&s.store);
    s.store.mls_by(w.store_holding(Arc::new(move |r| {
        own.upgrade().is_some_and(|m| m.holds_row(r))
    })));
    s
}

impl Member {
    async fn next(&mut self, what: &str, want: impl Fn(&MlsOut) -> bool) -> MlsOut {
        loop {
            let e = tokio::time::timeout(Duration::from_secs(30), self.ev.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{}: never told: {what}\ncounts: {:#?}",
                        self.s.me,
                        self.mesh.mls().unwrap().counts()
                    )
                })
                .expect("the event queue is open");
            if want(&e) {
                return e;
            }
        }
    }

    async fn chat(&self) -> Option<crate::rooms::mls::RoomGroup> {
        self.mesh
            .mls()
            .unwrap()
            .group(&GroupRef::Chat { room: room() })
            .await
            .unwrap()
    }

    fn counted(&self, token: &str) -> u64 {
        self.mesh.mls().unwrap().counted(token)
    }

    /// Stop the node; what it holds at rest (store, sealed room state) stays.
    async fn stop(
        self,
    ) -> (
        super::tests::Spec,
        Arc<ManualClock>,
        Arc<MemoryRoomStateStore>,
    ) {
        self.mesh.shutdown(Duration::from_secs(2)).await;
        (self.s, self.clock, self.room_state)
    }
}

/// Put a plain row in a member's store and announce it.
async fn put_and_announce(m: &Member, bytes: &[u8]) {
    m.s.store.put(Arc::from(bytes), None).await.unwrap();
    m.mesh.store_changed();
}

/// Whether a member's store holds the plain row `bytes`.
async fn holds_bytes(m: &Member, bytes: &[u8]) -> bool {
    let (id, _) = m.s.store.ids_for(bytes).unwrap();
    m.s.store.has(&id).await.unwrap()
}

/// [`until_true`] on [`settled`], saying what each end read if it never is.
/// While the pair comes up the fixture moves both nodes' clocks 50 ms per
/// poll (the dial and handshake retries run on them), as the person fixture
/// does; once settled, the clocks stay where they are and move only when the
/// test moves them.
async fn until_settled(w: &World, what: &str, a: &Member, b: &Member, net: &MemNet) {
    for _ in 0..600 {
        if settled(a, b, net) {
            // The world's time is the members' wall: the leaf door reads it
            // too (a vouch asserted after the door's now is not yet one).
            let wall = a.clock.wall_ms();
            assert_eq!(wall, b.clock.wall_ms(), "one world time");
            w.set_now(u64::try_from(wall).unwrap());
            return;
        }
        a.clock.advance(50);
        b.clock.advance(50);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}: {}", settle_state(a, b, net));
}

/// A failure bound on a real condition (never a pass by time).
async fn until_true<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

/// The exporter's stream DEK of the chat group a member holds, at its epoch.
async fn dek(
    m: &Member,
    stream: crate::call::types::StreamId,
) -> (u64, crate::call::inner::StreamDek) {
    let g = m.chat().await.expect("holds the chat group");
    let (epoch, seed) = g.stream_key_seed().await.unwrap();
    let d = crate::rooms::mls::stream_key::dek_of(seed.as_bytes(), stream, epoch).unwrap();
    (epoch, crate::call::inner::StreamDek::new(*d))
}

/// Would catch, end to end over replication between two running nodes (no
/// readvertise: a row travels because its writer announced it): an
/// invitation whose KeyPackage never reaches the founder; an Add, Commit or
/// Welcome that is placed but never announced or never applied; a Commit
/// recorded under a row that is not the store's (its successor then names a
/// `prev` no member holds); two members
/// that hold different keys at one epoch; a restart that loses the group, or
/// that re-reads its own Welcome and counts it unopened; a removal the removed
/// member never learns of.
#[tokio::test]
async fn node_mls_two_running_nodes_hold_one_chat_group_through_join_restart_and_removal() {
    use crate::call::inner::{open_inner, seal_inner};
    use crate::call::types::StreamId;
    use crate::mesh::wire::mls::{MLS_GROUP_LEFT, MLS_WELCOME_OPENED};
    use crate::rooms::mls::welcome_wrap::MLS_WELCOME_UNOPENED;

    let w = world();
    let net = MemNet::new(7);
    let (sa, sb) = (
        member_spec(&w, &net, "alice", 0xa1),
        member_spec(&w, &net, "bob", 0xb2),
    );
    super::tests::learn(&sa, &sb);
    super::tests::learn(&sb, &sa);
    let now = i64::try_from(NOW).unwrap();
    let b_dest = sb.dest;
    let mut a = run_member(
        &w,
        &net,
        sa,
        vec![b_dest],
        Arc::new(ManualClock::with_wall(0, now)),
        Arc::new(MemoryRoomStateStore::new()),
        "alice",
    )
    .await;
    let mut b = run_member(
        &w,
        &net,
        sb,
        vec![],
        Arc::new(ManualClock::with_wall(0, now)),
        Arc::new(MemoryRoomStateStore::new()),
        "bob",
    )
    .await;
    until_settled(&w, "the two nodes are settled", &a, &b, &net).await;

    // The invitation: alice founds the room; bob accepts, and his KeyPackage
    // row reaches alice's store by replication.
    a.mesh.mls_start_chat_group(&room()).await.unwrap();
    let kp = b.mesh.mls_accept_invitation(&room()).await.unwrap();
    until_true("bob's KeyPackage row reaches alice", || async {
        a.s.store.holds_row(&kp.row)
    })
    .await;

    // The Add, its Commit and the Welcome: alice reads the roster, commits;
    // the Welcome reaches bob, who joins at the same epoch.
    a.mesh
        .mls_note_roster(&room(), roster("alice", &["bob"], &[]))
        .await
        .unwrap();
    a.next("the Add", |e| matches!(e, MlsOut::Epoch { epoch: 1, .. }))
        .await;
    let joined = b
        .next("joined", |e| matches!(e, MlsOut::Joined { .. }))
        .await;
    assert_eq!(
        joined,
        MlsOut::Joined {
            group: GroupRef::Chat { room: room() },
            epoch: 1
        }
    );
    assert_eq!(b.counted(MLS_WELCOME_OPENED), 1);

    // One group, one key: what alice seals under her epoch-1 DEK, bob opens
    // under his.
    let stream = StreamId([7; 32]);
    let (ea, ka) = dek(&a, stream).await;
    let (eb, kb) = dek(&b, stream).await;
    assert_eq!((ea, eb), (1, 1));
    let sealed = seal_inner(&ka, stream, ea, 0, false, b"one group").unwrap();
    assert_eq!(
        open_inner(&kb, stream, eb, 0, &sealed).unwrap().plaintext,
        b"one group"
    );

    // A restart: bob's node stops and starts again over what it holds at
    // rest. The group is restored, not re-joined, and its own Welcome, read
    // again, is not a refusal.
    let (sb, clock_b, state_b) = b.stop().await;
    let mut sb = sb;
    sb.layer = net.node_with_keys(sb.dest, link_keys(&sb));
    // A restarted node dials the peer it knows (the frozen awake clock runs
    // no redial at alice).
    let mut b = run_member(&w, &net, sb, vec![a.s.dest], clock_b, state_b, "bob").await;
    // Settled again: alice's link to the stopped node is gone (`knows_peer`
    // alone would answer on it), bob's dial is made, and both replicate on
    // the one new link.
    until_settled(
        &w,
        "the two nodes are settled after the restart",
        &a,
        &b,
        &net,
    )
    .await;
    // And replication runs both ways on it: a row each writes reaches the
    // other.
    put_and_announce(&b, b"after-restart:bob").await;
    put_and_announce(&a, b"after-restart:alice").await;
    until_true("rows cross both ways after the restart", || async {
        holds_bytes(&a, b"after-restart:bob").await && holds_bytes(&b, b"after-restart:alice").await
    })
    .await;
    let f0 = b.mesh.mls().unwrap().rounds().0;
    b.mesh.store_changed();
    until_true("bob reads what he holds", || async {
        b.mesh.mls().unwrap().rounds().0 > f0
    })
    .await;
    let (eb, kb) = dek(&b, stream).await;
    assert_eq!(eb, 1, "the group is restored at its epoch");
    assert_eq!(
        open_inner(&kb, stream, eb, 0, &sealed).unwrap().plaintext,
        b"one group",
        "with its keys"
    );
    assert_eq!(b.counted(MLS_WELCOME_OPENED), 0, "restored, not re-joined");
    assert_eq!(
        b.counted(MLS_WELCOME_UNOPENED),
        0,
        "its own Welcome is not a refusal"
    );

    // The removal: alice reads bob removed; after the window on her awake
    // clock she commits; the Commit reaches bob, who has left.
    a.mesh
        .mls_note_roster(&room(), roster("alice", &[], &["bob"]))
        .await
        .unwrap();
    a.clock.advance(crate::mesh::wire::mls::MLS_COALESCE_MS);
    a.next("the removal", |e| {
        matches!(e, MlsOut::Epoch { epoch: 2, .. })
    })
    .await;
    if tokio::time::timeout(Duration::from_secs(20), async {
        while !matches!(b.ev.recv().await, Some(MlsOut::Left { .. }) | None) {}
    })
    .await
    .is_err()
    {
        let short = |r: &RowId| format!("{:02x}{:02x}", r.0[0], r.0[1]);
        let ledger: Vec<String> = w
            .commits()
            .iter()
            .map(|c| {
                format!(
                    "{} prev={:?} held_by_b={}",
                    short(&c.row),
                    c.prev.as_ref().map(short),
                    b.s.store.holds_row(&c.row)
                )
            })
            .collect();
        let g = b.chat().await.unwrap();
        let stated: Vec<String> = g
            .stated_trees()
            .await
            .keys()
            .map(|r| short(&RowId(*r)))
            .collect();
        let ga = a.chat().await.unwrap();
        let a_stated: Vec<String> = ga
            .stated_trees()
            .await
            .keys()
            .map(|r| short(&RowId(*r)))
            .collect();
        eprintln!(
            "alice stated: {a_stated:?} head: {:?} epoch: {} kp row {} counts {:#?}",
            ga.head_row().await.map(|r| short(&RowId(r))),
            ga.epoch().await,
            short(&kp.row),
            a.mesh.mls().unwrap().counts()
        );
        panic!(
            "bob never told: left\nledger commits: {ledger:#?}\nbob stated: {stated:?} head: {:?} epoch: {}\nbob counts: {:#?}",
            g.head_row().await.map(|r| short(&RowId(r))),
            g.epoch().await,
            b.mesh.mls().unwrap().counts()
        );
    }
    assert_eq!(b.counted(MLS_GROUP_LEFT), 1);
    let (ea2, _) = dek(&a, stream).await;
    assert_eq!(ea2, 2);
    // The removal happened: alice's group no longer holds bob, and bob's own
    // group says he is no longer a member (without it, he would have applied
    // the Commit as a member and still be one).
    assert!(
        !a.chat()
            .await
            .unwrap()
            .member_key_ids()
            .await
            .iter()
            .any(|m| m.as_str() == "bob"),
        "alice's group holds bob no longer"
    );
    assert!(
        !b.chat().await.unwrap().is_active().await,
        "bob's group says he was removed"
    );
    a.mesh.shutdown(Duration::from_secs(2)).await;
    b.mesh.shutdown(Duration::from_secs(2)).await;
}

/// Would catch: a node that does not start, or a seat that is not installed,
/// because the state it kept of a room's group no longer reads; a device that
/// then never comes back. Bob's node starts over such bytes, asks to be added
/// again, and alice's next Commit brings it back.
#[tokio::test]
async fn node_mls_starts_over_an_unreadable_group_state_and_is_added_back() {
    let town = world();
    let (alice, mut others) = seated(&town, &["bob"]).await;
    let bob = others.pop().unwrap();
    town.seat_devices(&["alice", "bob"]);
    break_group_state(&bob.kv).await;
    let kv = Arc::clone(&bob.kv);
    drop(bob);
    let mut l = lone_over(town, "bob", kv).await;
    l.next("the ask", |e| matches!(e, MlsOut::AskPlaced { .. }))
        .await;
    assert!(!l.holds_chat().await, "the broken state counts as none");
    assert_eq!(
        l.mesh.mls().unwrap().counted(MLS_GROUP_STATE_UNREADABLE),
        1,
        "told once"
    );
    alice.tick(0).await;
    l.mesh.store_changed();
    l.next("joined", |e| matches!(e, MlsOut::Joined { .. }))
        .await;
    assert_eq!(alice.members().await, ["alice", "bob"]);
    l.done().await;
}

/// Would catch a runtime that wakes on its own announce: a round that placed
/// rows bumps the node's change count once, and that bump alone runs no
/// further full round (it would read the store again for nothing).
#[tokio::test]
async fn node_mls_the_runtimes_own_announce_wakes_no_round() {
    let l = lone("alice").await;
    // The first round and the seat's round (its wake is a stored permit).
    l.until("the start-up rounds", || l.rounds().0 >= 2).await;
    l.timer_rounds(2).await;
    let (f0, placed0) = (l.rounds().0, l.mesh.mls().unwrap().rows_placed());
    let c0 = l.mesh.change_count();
    l.mesh.mls_start_chat_group(&room()).await.unwrap();
    l.full_round_since(f0).await;
    assert!(
        l.mesh.mls().unwrap().rows_placed() > placed0,
        "the round placed rows"
    );
    // The loop went back to waiting several times since.
    l.timer_rounds(4).await;
    assert_eq!(l.mesh.change_count(), c0 + 1, "announced once");
    assert_eq!(l.rounds().0, f0 + 1, "and its own announce ran no round");
    l.done().await;
}

/// Would catch (F14): an event told once (the host asked to re-add, packages
/// wanted, left) lost because the host's queue was full when it was told. It
/// is held and told, in order, once the queue takes it.
#[tokio::test]
async fn node_mls_an_event_told_once_waits_out_a_full_queue() {
    let (tx, mut rx) = mpsc::channel(1);
    let g = GroupRef::Chat { room: room() };
    let mut owed: VecDeque<MlsOut> = VecDeque::new();
    owed.push_back(MlsOut::Epoch {
        group: g.clone(),
        epoch: 1,
    });
    owed.push_back(MlsOut::RejoinRequested { group: g.clone() });
    assert_eq!(tell_owed(&tx, &mut owed), 0);
    assert_eq!(owed.len(), 1, "the queue took one");
    assert_eq!(
        rx.recv().await,
        Some(MlsOut::Epoch {
            group: g.clone(),
            epoch: 1
        })
    );
    assert_eq!(tell_owed(&tx, &mut owed), 0);
    assert!(owed.is_empty());
    assert_eq!(rx.recv().await, Some(MlsOut::RejoinRequested { group: g }));
}

/// Would catch (F14): the held events growing without bound, or a told-once
/// event dropped while an epoch could be. Past the bound the oldest epoch
/// goes first.
#[tokio::test]
async fn node_mls_held_events_are_bounded_and_drop_epochs_first() {
    let (tx, _rx) = mpsc::channel(1);
    let g = GroupRef::Chat { room: room() };
    let mut owed: VecDeque<MlsOut> = VecDeque::new();
    owed.push_back(MlsOut::Left { group: g.clone() });
    for e in 0..MLS_EVENTS_OWED_MAX as u64 {
        owed.push_back(MlsOut::Epoch {
            group: g.clone(),
            epoch: e,
        });
    }
    // Three past the bound: the three oldest epochs go, `Left` and the
    // request stay; then the queue takes `Left`.
    owed.push_back(MlsOut::RejoinRequested { group: g.clone() });
    owed.push_back(MlsOut::Epoch {
        group: g.clone(),
        epoch: u64::MAX,
    });
    assert_eq!(tell_owed(&tx, &mut owed), 3);
    assert_eq!(owed.len(), MLS_EVENTS_OWED_MAX - 1);
    assert!(owed
        .iter()
        .any(|e| matches!(e, MlsOut::RejoinRequested { .. })));
    assert!(!owed
        .iter()
        .any(|e| matches!(e, MlsOut::Epoch { epoch: 0..=2, .. })));
    assert!(owed
        .iter()
        .any(|e| matches!(e, MlsOut::Epoch { epoch: 3, .. })));
}

/// Would catch (F7): a read round run for every admitted row. Rows admitted
/// every 20 ms for a second are read by about one round per read gap, not
/// one each: at most the elapsed time over the gap, plus the round in flight
/// and the last.
#[tokio::test]
async fn node_mls_admissions_are_read_once_per_read_gap() {
    let mut l = lone("bob").await;
    let _a = joined(&mut l).await;
    let f0 = l.rounds().0;
    let t0 = tokio::time::Instant::now();
    // The count before the burst's last change: a full round ending after it
    // read the last change or runs while a later one is owed. Taken after the
    // burst instead, a loaded host could finish the last read round before
    // the count is taken, and no further round would ever come.
    let mut before_last = f0;
    for _ in 0..50 {
        before_last = l.rounds().0;
        l.mesh.store_changed();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    l.full_round_since(before_last).await;
    let elapsed = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let rounds = l.rounds().0 - f0;
    assert!(
        rounds <= elapsed / MLS_READ_GAP_MS + 2,
        "{rounds} read rounds in {elapsed} ms"
    );
    l.done().await;
}

#[path = "wire_witness_mls_call.rs"]
mod call;
