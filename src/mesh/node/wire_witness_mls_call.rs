//! A call over the MLS runtime of running nodes: no table stands in for the
//! group. The rows travel by replication, the hellos and the media over the
//! nodes' own links.
//!
//! Times are read on the runtime's clock and printed, so a run says how long a
//! joiner waits for the first sound and where the time goes.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex as StdMutex;

use super::*;
use crate::call::api::SystemClock;
use crate::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
use crate::call::core::{CallEvent, FirstSound, Roster, RosterMember};
use crate::call::send::MediaFrame;
use crate::call::types::{CallId, CodecClass, Layer, LayerPolicy, RoomRef, StreamId};
use crate::mesh::wire::call::{
    CallWireConfig, JoinOutcome, JoinSpec, MemberVerdict, RoomMembers, WireEvent,
};
use crate::rooms::mls::test_support::member_of;
use crate::store_port::PortError;
use ciris_crypto::composite::CompositeSigningKey;

const CALL: CallId = CallId([0xCA; 32]);
const NAMES: [&str; 3] = ["alice", "bob", "carol"];

/// A clock that runs: patience from zero, the world's time from the test's now.
#[derive(Debug)]
struct Running(std::time::Instant);

impl Clock for Running {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap()
    }
    fn wall_ms(&self) -> i64 {
        i64::try_from(NOW + self.now_ms()).unwrap()
    }
}

/// Everybody named is a member of the room.
struct Members(HashMap<PeerRef, Vec<u8>>);

#[async_trait::async_trait]
impl RoomMembers for Members {
    async fn room_member(
        &self,
        _room: &RoomRef,
        peer: &PeerRef,
    ) -> Result<MemberVerdict, PortError> {
        Ok(self
            .0
            .get(peer)
            .map_or(MemberVerdict::NotMember, |key| MemberVerdict::Member {
                key: key.clone(),
                roster_version: 1,
            }))
    }
}

fn binding_key(name: &str) -> CompositeSigningKey {
    let s = sha(name.as_bytes());
    CompositeSigningKey::from_seeds(&sha(&s), &s)
}

struct Caller {
    s: super::tests::Spec,
    mesh: MeshHandle,
}

/// Three running nodes in one room, linked to each other, each with a call wire
/// and its KeyPackages at the others.
struct Trio {
    w: World,
    /// Rows the test put in the ledger by hand, which every node holds.
    given: Arc<StdMutex<HashSet<[u8; 32]>>>,
    nodes: Vec<Caller>,
    roster: Roster,
    _net: MemNet,
}

async fn trio() -> Trio {
    running(NAMES, MlsVoice::Public).await
}

/// A private room's seat: its KeyPackages state no key, so a Welcome is sealed to
/// the one in the device's room key record, which the store holds.
const PRIVATE: MlsVoice = MlsVoice::Private(RowId([0x77; 32]));

/// [`trio`] of these devices, seated by `voice`; `alice#2` is alice's second.
async fn running(names: [&'static str; 3], voice: MlsVoice) -> Trio {
    let w = world();
    w.seat_devices(&names);
    for n in names {
        w.key_record(n, &seat(n).welcome_secret);
    }
    // A vouch minted during the test is not from the door's future.
    w.set_now(NOW + 600_000);
    let net = MemNet::new(9);
    let specs: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, n)| spec(&net, n, 0xd1 + u8::try_from(i).unwrap()))
        .collect();
    let given: Arc<StdMutex<HashSet<[u8; 32]>>> = Arc::default();
    // A node reads the rows its own store holds, and those given to all.
    let holds = |s: &super::tests::Spec| -> crate::mesh::wire::mls::tests::Holds {
        let (own, given) = (Arc::downgrade(&s.store), Arc::clone(&given));
        Arc::new(move |r: &RowId| {
            given.lock().unwrap().contains(&r.0) || own.upgrade().is_some_and(|m| m.holds_row(r))
        })
    };
    for s in &specs {
        s.store.mls_by(w.store_holding(holds(s)));
    }
    for a in &specs {
        for b in specs.iter().filter(|b| b.me != a.me) {
            super::tests::learn(a, b);
            a.store
                .set_may_show(b.me.clone(), crate::store_port::MayShow::Yes);
        }
    }
    let roster = Roster {
        version: 1,
        members: specs
            .iter()
            .map(|s| RosterMember {
                peer: s.me.clone(),
                thumbprint: s.kid,
                key: Box::new(binding_key(s.name).public_key().clone()),
                device: Arc::from(s.name),
                member: Arc::from(member_of(s.name)),
            })
            .collect(),
    };
    let members = Arc::new(Members(
        roster
            .members
            .iter()
            .map(|m| (m.peer.clone(), m.key.as_bytes().to_vec()))
            .collect(),
    ));
    let dests: Vec<[u8; 16]> = specs.iter().map(|s| s.dest).collect();
    let mut nodes = Vec::new();
    for (i, s) in specs.into_iter().enumerate() {
        let mut cfg = config(&s, s.layer.clone(), dests[i + 1..].to_vec());
        cfg.clock = Arc::new(Running(std::time::Instant::now()));
        cfg.wire.room_state = Some(Arc::new(MemoryRoomStateStore::new()));
        cfg.wire.mls = Some(MlsWireConfig::new(Arc::new(NodeDoor {
            door: Arc::clone(&w.door),
            store: w.store_holding(holds(&s)),
        }) as Arc<dyn LeafDoorPort>));
        cfg.wire.call = Some(CallWireConfig {
            me: s.me.clone(),
            members: members.clone(),
            signer: Arc::new(binding_key(s.name)),
            clock: Arc::new(SystemClock),
            seed: Some(u64::try_from(i).unwrap() + 1),
            groups: None,
            keeper: None,
        });
        let mesh = Mesh::start(cfg).await.unwrap();
        let seat = MlsSeat {
            voice,
            ..seat(s.name)
        };
        mesh.mls_install_seat(&room(), seat).await.unwrap();
        mesh.mls_note_roster(&room(), super::roster("alice", &[], &[]))
            .await
            .unwrap();
        nodes.push(Caller { s, mesh });
    }
    let t = Trio {
        w,
        given,
        nodes,
        roster,
        _net: net,
    };
    until_true("every node knows the others", || async {
        t.nodes.iter().all(|a| {
            t.nodes
                .iter()
                .all(|b| a.s.me == b.s.me || a.mesh.knows_peer(&b.s.me))
        })
    })
    .await;
    // The hosts have only seated their devices and told the roster: the room has
    // no chat group. Whoever lets a device in reads its KeyPackage in its own
    // store.
    let told = std::time::Instant::now();
    until_true("the KeyPackages reached every node", || async {
        let packages = t.w.key_package_rows();
        packages.len() >= t.nodes.len()
            && t.nodes
                .iter()
                .all(|n| packages.iter().all(|r| n.s.store.holds_row(r)))
    })
    .await;
    println!(
        "every KeyPackage at every node {} ms after the nodes knew each other",
        told.elapsed().as_millis()
    );
    for n in &t.nodes {
        let chat = GroupRef::Chat { room: room() };
        assert!(n.mesh.mls().unwrap().group(&chat).await.unwrap().is_none());
    }
    t
}

impl Trio {
    fn spec(&self, call_id: CallId, opened: bool) -> JoinSpec {
        JoinSpec {
            room: Arc::from(room()),
            call_id,
            opened,
            signer: None,
            roster: self.roster.clone(),
            attendees: self.roster.members.iter().map(|m| m.peer.clone()).collect(),
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        }
    }

    fn wire(&self, i: usize) -> &crate::mesh::wire::call::CallWire {
        self.nodes[i].mesh.call().unwrap()
    }

    async fn publish(&self, i: usize) -> StreamId {
        self.wire(i)
            .publish_track(
                CodecMap::new([CodecToken::Opus]).unwrap(),
                Framing::None,
                StreamKind::Media,
            )
            .await
            .unwrap()
    }

    /// Say a word on `stream` every 20 ms, as a voice does, until told to stop.
    fn talk(&self, i: usize, stream: StreamId) -> tokio::task::JoinHandle<()> {
        let wire = self.wire(i).clone();
        tokio::spawn(async move {
            let clock = SystemClock;
            loop {
                let _ = wire.push_media(
                    stream,
                    MediaFrame {
                        codec: CodecClass::Opaque,
                        layer: Layer::BASE,
                        bytes: b"twenty ms of voice".to_vec(),
                        capture_ms: crate::call::api::Clock::now_ms(&clock),
                    },
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    /// Bob hears alice at an epoch after `before` in whose group carol has no
    /// leaf: that epoch, and the time since the last frame before it in ms.
    async fn heard_without_carol(&self, before: u64) -> (u64, u128) {
        let call = GroupRef::Call {
            room: room(),
            call: CALL,
        };
        let mut last = tokio::time::Instant::now();
        let heard = async {
            loop {
                let f = self.wire(1).next_call_frame().await.unwrap();
                let m = self.nodes[1].mesh.mls().unwrap();
                let leaves = m.group(&call).await.unwrap().unwrap().leaves().await;
                if f.epoch > before && !leaves.iter().any(|l| l.member == "carol") {
                    return (f.epoch, last.elapsed().as_millis());
                }
                last = tokio::time::Instant::now();
            }
        };
        let counts = || {
            self.nodes[..2]
                .iter()
                .map(|n| n.mesh.mls().unwrap().counts())
                .collect::<Vec<_>>()
        };
        tokio::time::timeout(Duration::from_secs(30), heard)
            .await
            .unwrap_or_else(|_| panic!("bob never hears alice without carol: {:#?}", counts()))
    }

    async fn done(self) {
        for n in self.nodes {
            n.mesh.shutdown(Duration::from_secs(2)).await;
        }
    }
}

/// Every event `wire` tells until `want` takes one, which is returned.
async fn told<T>(
    wire: &crate::mesh::wire::call::CallWire,
    what: &str,
    want: impl Fn(&WireEvent) -> Option<T>,
) -> T {
    let mut seen = Vec::new();
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    while let Ok(Some(e)) = tokio::time::timeout_at(end, wire.next_call_event()).await {
        if let Some(t) = want(&e) {
            return t;
        }
        seen.push(e);
    }
    panic!(
        "never told: {what}\nevents: {seen:#?}\ncounts: {:?} {:?}",
        wire.counts(),
        wire.call_counters()
    );
}

/// The call of three running nodes, in a room with no chat group: alice opens
/// it and speaks, bob and carol join at once, are let in over the rows and hear
/// her. Then carol is removed from the room: her leg goes down, the group's next
/// epoch is made without her, and bob hears alice at it.
///
/// Would catch: a hello that never reaches the MLS runtime; an add nobody
/// commits; a Welcome the joiner does not read at once; a removal the running
/// node never realises (nothing but a call of the test would have marked it);
/// media sealed at an epoch the removed member holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_mls_call_three_nodes_join_hear_and_lose_a_removed_member() {
    join_hear_and_lose(MlsVoice::Public).await;
}

/// The same call in a private room that was there before: the hosts report only
/// its roster head, nobody joined and no key.
///
/// Would catch: a joiner kept out for good because no host hands over the key its
/// Welcome is sealed to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_mls_call_three_nodes_of_an_existing_private_room_join_and_hear() {
    join_hear_and_lose(PRIVATE).await;
}

async fn join_hear_and_lose(voice: MlsVoice) {
    let t = running(NAMES, voice).await;
    assert_eq!(
        t.wire(0).join(t.spec(CALL, true)).await.unwrap(),
        JoinOutcome::Started,
        "whoever opens the call is in it"
    );
    let stream = t.publish(0).await;
    let voice = t.talk(0, stream);
    for i in [1, 2] {
        assert!(matches!(
            t.wire(i).join(t.spec(CALL, false)).await.unwrap(),
            JoinOutcome::Waiting { .. }
        ));
    }
    for i in [1, 2] {
        let steps: FirstSound = told(t.wire(i), "the first sound", |e| match e {
            WireEvent::FirstSound { steps, .. } => Some(*steps),
            _ => None,
        })
        .await;
        println!(
            "{}: asked {:?} ms, in the group {:?} ms, first sound {:?} ms after the join",
            NAMES[i], steps.knocked_ms, steps.member_ms, steps.heard_ms
        );
    }

    // Who is let in hears alice, and may still be dialling the other: only a leg that is up
    // can go down.
    for i in [0, 1] {
        let carol = &t.nodes[2].s.me;
        let all = async {
            while !t.wire(i).call_reach().await.unwrap().contains(carol) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let up = tokio::time::timeout(Duration::from_secs(30), all).await;
        assert!(up.is_ok(), "{} never reaches carol", NAMES[i]);
    }

    // Carol is removed from the room. Every host reports the roster it reads.
    let removed_at = tokio::time::Instant::now();
    let epoch_before = t.wire(1).next_call_frame().await.unwrap().epoch;
    for n in &t.nodes {
        n.mesh
            .mls_note_roster(&room(), super::roster("alice", &[], &["carol"]))
            .await
            .unwrap();
    }
    for i in [0, 1] {
        told(t.wire(i), "carol's leg down", |e| match e {
            WireEvent::Call {
                event: CallEvent::LegDown { peer, .. },
                ..
            } if *peer == t.nodes[2].s.me => Some(()),
            _ => None,
        })
        .await;
    }
    println!(
        "carol's legs down {} ms after the removal was held",
        removed_at.elapsed().as_millis()
    );
    let (new, gap) = t.heard_without_carol(epoch_before).await;
    println!(
        "epoch {new} without carol heard {} ms after the removal, {gap} ms after the last sound before it",
        removed_at.elapsed().as_millis(),
    );
    told(t.wire(2), "carol's call over", |e| match e {
        WireEvent::Ended(s) => Some(s.cause),
        _ => None,
    })
    .await;
    voice.abort();
    t.done().await;
}

/// Carol revokes her key while the call runs. Nobody reports a roster and her
/// seat stays, so only the end of her vouch takes her leaf out. Alice and bob go
/// on at the epoch without it, which they have a key of only because their
/// nodes read for themselves that its branch stands.
///
/// Would catch: an ended vouch that a running node never acts on; a Commit it
/// makes or applies whose standing nothing reads, which leaves the call at the
/// old epoch (or silent) for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_mls_call_an_ended_vouch_moves_the_running_call_to_an_epoch_without_it() {
    let t = trio().await;
    t.wire(0).join(t.spec(CALL, true)).await.unwrap();
    let stream = t.publish(0).await;
    let voice = t.talk(0, stream);
    for i in [1, 2] {
        t.wire(i).join(t.spec(CALL, false)).await.unwrap();
    }
    for i in [1, 2] {
        told(t.wire(i), "the first sound", |e| {
            matches!(e, WireEvent::FirstSound { .. }).then_some(())
        })
        .await;
    }
    let before = t.wire(1).next_call_frame().await.unwrap().epoch;
    let row = t.w.revoke("carol");
    t.given.lock().unwrap().insert(row.0);
    for n in &t.nodes {
        n.mesh.store_changed();
    }
    let (epoch, _) = t.heard_without_carol(before).await;
    assert!(epoch > before);
    for n in &t.nodes[..2] {
        let chat = GroupRef::Chat { room: room() };
        assert!(n.mesh.mls().unwrap().group(&chat).await.unwrap().is_none());
    }
    voice.abort();
    t.done().await;
}

/// Alice is in the call on her phone and joins it on her desktop as well. Each
/// device is its own peer and its own leaf, both hers; bob hears both. When the
/// desktop leaves, the phone's call goes on.
///
/// The Welcome to the desktop is read by the store double as Kernel 0.7.4 reads it.
/// On the real store that waits on the pin
/// (`mls_rows_a_welcome_to_a_persons_second_device_counts`).
///
/// Would catch: a device looked up by its person, which finds the phone and lets
/// nobody in; a second device taken for a second link of the first; a person's
/// call ended, or its leg lost, because one of two devices left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_mls_call_a_persons_second_device_joins_is_heard_and_leaves_alone() {
    second_device(MlsVoice::Public).await;
}

/// The same in a private room, where the desktop's Welcome is sealed to the key of
/// the desktop's own record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_mls_call_a_private_rooms_second_device_joins_and_is_heard() {
    second_device(PRIVATE).await;
}

async fn second_device(voice: MlsVoice) {
    let t = running(["alice", "bob", "alice#2"], voice).await;
    let (phone, bob, desktop) = (0, 1, 2);
    assert_ne!(t.nodes[phone].s.me, t.nodes[desktop].s.me);
    t.wire(phone).join(t.spec(CALL, true)).await.unwrap();
    let s_phone = t.publish(phone).await;
    let v_phone = t.talk(phone, s_phone);
    let first_sound = |e: &WireEvent| matches!(e, WireEvent::FirstSound { .. }).then_some(());
    t.wire(bob).join(t.spec(CALL, false)).await.unwrap();
    told(t.wire(bob), "bob's first sound", first_sound).await;
    t.wire(desktop).join(t.spec(CALL, false)).await.unwrap();
    told(t.wire(desktop), "the desktop's first sound", first_sound).await;
    let s_desktop = t.publish(desktop).await;
    let v_desktop = t.talk(desktop, s_desktop);

    let mut heard = HashSet::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        while heard.len() < 2 {
            let f = t.wire(bob).next_call_frame().await.unwrap();
            let by = if f.stream == s_desktop {
                desktop
            } else {
                phone
            };
            assert_eq!(f.publisher, t.nodes[by].s.me, "each stream is its device's");
            if by == desktop || f.stream == s_phone {
                heard.insert(f.stream);
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("bob hears both devices, not only {heard:?}"));
    let call = GroupRef::Call {
        room: room(),
        call: CALL,
    };
    let group = t.nodes[bob].mesh.mls().unwrap().group(&call).await.unwrap();
    let mut leaves: Vec<(String, String)> = group
        .unwrap()
        .leaves()
        .await
        .into_iter()
        .map(|l| (l.device, l.member))
        .collect();
    leaves.sort();
    let leaf = |d: &str, m: &str| (d.to_owned(), m.to_owned());
    assert_eq!(
        leaves,
        vec![
            leaf("alice", "alice"),
            leaf("alice#2", "alice"),
            leaf("bob", "bob")
        ]
    );

    v_desktop.abort();
    t.wire(desktop).leave_call(false).unwrap();
    told(t.wire(bob), "the desktop's leg down", |e| match e {
        WireEvent::Call {
            event: CallEvent::LegDown { peer, .. },
            ..
        } => {
            assert_eq!(*peer, t.nodes[desktop].s.me, "only the desktop's");
            Some(())
        }
        _ => None,
    })
    .await;
    let left_at = crate::call::api::Clock::now_ms(&SystemClock);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let f = t.wire(bob).next_call_frame().await.unwrap();
            if f.stream == s_phone && f.source_ms > left_at + 1_000 {
                break;
            }
        }
    })
    .await
    .expect("bob goes on hearing the phone");
    while let Some(e) = t.wire(phone).try_call_event().await {
        assert!(!matches!(e, WireEvent::Ended(_)), "the phone's call: {e:?}");
    }
    v_phone.abort();
    t.done().await;
}
