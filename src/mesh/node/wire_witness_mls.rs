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
use crate::mesh::wire::mls::tests::{room, roster, world, Node, Signer, World};
use crate::mesh::wire::mls::{
    MlsOut, MlsSeat, MlsWireConfig, MLS_REMOVAL_COALESCED, MLS_VOUCH_RENEWED,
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
    let w = world();
    let net = MemNet::new(5);
    let s = spec(&net, name, 0xc1);
    s.store.mls_by(w.store());
    // The wall instant is the door's: a vouch minted now is in force there.
    let clock = Arc::new(ManualClock::with_wall(0, i64::try_from(NOW).unwrap()));
    let mut cfg = config(&s, s.layer.clone(), vec![]);
    cfg.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    cfg.wire.room_state = Some(Arc::new(MemoryRoomStateStore::new()));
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
