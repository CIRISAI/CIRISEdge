//! A call over the MLS runtime of running nodes: no table stands in for the
//! group. The rows travel by replication, the hellos and the media over the
//! nodes' own links.
//!
//! Times are read on the runtime's clock and printed, so a run says how long a
//! joiner waits for the first sound and where the time goes.

use std::collections::HashMap;

use super::*;
use crate::call::api::SystemClock;
use crate::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
use crate::call::core::{CallEvent, FirstSound, Roster, RosterMember};
use crate::call::send::MediaFrame;
use crate::call::types::{CallId, CodecClass, Layer, LayerPolicy, RoomRef, StreamId};
use crate::mesh::wire::call::{
    CallWireConfig, JoinOutcome, JoinSpec, MemberVerdict, RoomMembers, WireEvent,
};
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
    nodes: Vec<Caller>,
    roster: Roster,
    _net: MemNet,
}

async fn trio() -> Trio {
    let w = world();
    w.seat_devices(&NAMES);
    // A vouch minted during the test is not from the door's future.
    w.set_now(NOW + 600_000);
    let net = MemNet::new(9);
    let specs: Vec<_> = NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| member_spec(&w, &net, n, 0xd1 + u8::try_from(i).unwrap()))
        .collect();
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
                member: Arc::from(s.name),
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
        let own = Arc::downgrade(&s.store);
        cfg.wire.mls = Some(MlsWireConfig::new(Arc::new(NodeDoor {
            door: Arc::clone(&w.door),
            store: w.store_holding(Arc::new(move |r| {
                own.upgrade().is_some_and(|m| m.holds_row(r))
            })),
        }) as Arc<dyn LeafDoorPort>));
        cfg.wire.call = Some(CallWireConfig {
            me: s.me.clone(),
            members: members.clone(),
            signer: Arc::new(binding_key(s.name)),
            clock: Arc::new(SystemClock),
            seed: Some(u64::try_from(i).unwrap() + 1),
            groups: None,
        });
        let mesh = Mesh::start(cfg).await.unwrap();
        mesh.mls_install_seat(&room(), seat(s.name)).await.unwrap();
        mesh.mls_note_roster(&room(), super::roster("alice", &[], &[]))
            .await
            .unwrap();
        nodes.push(Caller { s, mesh });
    }
    let t = Trio {
        w,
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
        packages.len() >= NAMES.len()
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
    fn spec(&self, i: usize, call_id: CallId, opened: bool) -> JoinSpec {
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
    let t = trio().await;
    assert_eq!(
        t.wire(0).join(t.spec(0, CALL, true)).await.unwrap(),
        JoinOutcome::Started,
        "whoever opens the call is in it"
    );
    let stream = t.publish(0).await;
    let voice = t.talk(0, stream);
    for i in [1, 2] {
        assert!(matches!(
            t.wire(i).join(t.spec(i, CALL, false)).await.unwrap(),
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
    let mut last_old = removed_at;
    let new = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let f = t.wire(1).next_call_frame().await.unwrap();
            let leaves = t.nodes[1]
                .mesh
                .mls()
                .unwrap()
                .group(&GroupRef::Call {
                    room: room(),
                    call: CALL,
                })
                .await
                .unwrap()
                .unwrap()
                .leaves()
                .await;
            if f.epoch > epoch_before && !leaves.iter().any(|l| l.member == "carol") {
                break f.epoch;
            }
            last_old = tokio::time::Instant::now();
        }
    })
    .await
    .expect("bob hears alice at an epoch without carol");
    println!(
        "epoch {new} without carol heard {} ms after the removal, {} ms after the last sound at the old one",
        removed_at.elapsed().as_millis(),
        last_old.elapsed().as_millis()
    );
    told(t.wire(2), "carol's call over", |e| match e {
        WireEvent::Ended(s) => Some(s.cause),
        _ => None,
    })
    .await;
    voice.abort();
    t.done().await;
}
