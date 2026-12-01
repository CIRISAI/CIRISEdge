//! Calls and shaped chat on the REAL persist adapter: two nodes on real
//! engines, both members of one room, over `MemNet`.
//!
//! The room's founding row is written on one engine and handed to the other
//! through the port; membership is then read through the adapter's
//! `room_member` (persist's `ask::seats`), not a table.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::time::Duration;

use ciris_persist::federation::edition2::group::CommunityFounding;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::types::CommunityMember;

use super::live_tests::{real_node, RealNode};
use crate::store_port::{peer_thumbprint, room_group_id, PeerRef, RoomMember, RowId, StorePort};

/// Wait for a condition on counters or store state; never a fixed sleep.
async fn until<F, Fut>(what: &str, secs: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..secs * 20 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

/// Hand every statement of `row` from one store to another through the port.
async fn copy_row(from: &RealNode, to: &RealNode, row: &RowId) {
    let ids = from.store.statements_of(row).await.unwrap();
    assert!(!ids.is_empty(), "the row has statements");
    for id in ids {
        let bytes = from.store.get(&id).await.unwrap().expect("held").bytes;
        to.store.put(bytes, None).await.unwrap();
    }
}

/// The room `a` founds with both nodes as members, on both engines. Both key
/// records must be held at `a` first (they cross in the hello).
async fn found_room_for(a: &RealNode, b: &RealNode) -> (String, [u8; 32]) {
    let at = chrono::Utc::now() - chrono::Duration::minutes(5);
    let founded = a
        .store
        .engine
        .state_community_founding(CommunityFounding {
            name: "call room".into(),
            members: vec![
                CommunityMember {
                    key_id: a.key.clone(),
                    joined_at: at,
                    role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.into()),
                },
                CommunityMember {
                    key_id: b.key.clone(),
                    joined_at: at,
                    role: None,
                },
            ],
            founded_at: at,
            consensus_protocol: "majority".into(),
            policy_blob: None,
            charter_digest: String::new(),
        })
        .await
        .expect("the room is founded");
    let StatementOutcome::Row { row_id, .. } = founded.outcome else {
        panic!("the founding lands: {:?}", founded.outcome)
    };
    let row = RowId(row_id.0);
    copy_row(a, b, &row).await;
    // The second member voices the founding row (it lands only when every
    // listed member has signed), and the voice goes back to the founder.
    let hex: String = row.0.iter().map(|b| format!("{b:02x}")).collect();
    b.store
        .engine
        .voice_held_row(&hex, None)
        .await
        .expect("the member voices the founding row");
    copy_row(b, a, &row).await;
    let gid = room_group_id(&founded.group_id).expect("a group text");
    (founded.group_id, gid)
}

/// Would catch a room whose membership the real store cannot read on both
/// engines: after the founding row crosses, each engine answers Member for
/// each key, and a stranger key is NotMember.
#[tokio::test]
async fn persist_adapter_two_nodes_in_one_room_read_each_other_as_members() {
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::node::Mesh;
    let net = MemNet::new(91);
    let (a, b) = (real_node(0xe1).await, real_node(0xe2).await);
    let ma = Mesh::start(super::live_tests::mesh_config(
        &a,
        net.node(a.dest),
        vec![b.dest],
    ))
    .await
    .unwrap();
    let mb = Mesh::start(super::live_tests::mesh_config(&b, net.node(b.dest), vec![]))
        .await
        .unwrap();
    until("the key records crossed", 30, || async {
        ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key))
    })
    .await;
    let (_text, room) = found_room_for(&a, &b).await;
    for node in [&a, &b] {
        for key in [&a.kid, &b.kid] {
            let r = node.store.room_member(&room, key).await.unwrap();
            assert!(matches!(r, RoomMember::Member { .. }), "{r:?}");
        }
        assert_eq!(
            node.store.room_member(&room, &[9u8; 32]).await.unwrap(),
            RoomMember::NotMember
        );
    }
    let _ = peer_thumbprint(&PeerRef::new(&a.key)).unwrap();
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The call's binding signer over the engine's own composite signer.
struct LocalBinding(Arc<ciris_persist::signing::LocalSigner>);

impl crate::call::auth::BindingSigner for LocalBinding {
    fn sign_composite(&self, msg: &[u8]) -> Result<Vec<u8>, crate::call::auth::AuthError> {
        futures::executor::block_on(self.0.sign_composite(msg))
            .map_err(|e| crate::call::auth::AuthError::Crypto(e.to_string()))
    }
}

/// Would catch the offering pair that cannot call on the real store: two
/// nodes that agreed shaping, both members of one room read through persist's
/// own `room_member`, start a call; the media crosses on the unshaped media
/// link while the identity link stays shaped; the standing came from the
/// room, because the real store's `may_show_address` answers Unavailable.
#[tokio::test]
async fn persist_adapter_an_offering_pair_calls_over_a_media_link_beside_shaping() {
    use crate::call::api::TokioClock;
    use crate::call::core::{Roster, RosterMember};
    use crate::call::keys::RoomsKeys;
    use crate::call::types::{CallId, KeyName, LayerPolicy};
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::LinkLayer;
    use crate::mesh::node::tests::wire_witness_call::{publish, talk_until, Cast};
    use crate::mesh::node::tests::{shaping_on, OneHop};
    use crate::mesh::node::Mesh;
    use crate::mesh::wire::call::{CallWireConfig, JoinOutcome, JoinSpec, StoreRoomMembers};
    use crate::rooms::keys::{RecipientKey, RoomId, Rooms};
    use crate::rooms::store::MemoryRoomStateStore;
    use ciris_crypto::xwing::XWingSecretKey;

    let net = MemNet::new(92);
    let (a, b) = (real_node(0xe3).await, real_node(0xe4).await);
    let clock = Arc::new(TokioClock::new(
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    ));
    // Each node's own room-key store, before the nodes start.
    let mut rooms = Vec::new();
    for _ in 0..2 {
        let sk = XWingSecretKey::generate().unwrap();
        let pk = RecipientKey::of(&sk);
        let r = Arc::new(
            Rooms::open_store(Arc::new(MemoryRoomStateStore::new()))
                .await
                .unwrap(),
        );
        rooms.push((r, sk, pk));
    }
    // The members' composite keys, found from what the real store will say
    // (checked below against the store's own answer).
    let mut meshes = Vec::new();
    for (i, n) in [&a, &b].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            // The keys the node's route row states, so a keyed dial reaches it.
            inner: net.node_with_keys(
                n.dest,
                crate::mesh::link::PeerKeys {
                    reticulum_x25519: n.seed,
                    reticulum_ed25519: [n.seed[0].wrapping_add(1); 32],
                },
            ),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![b.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.call = Some(CallWireConfig {
            me: PeerRef::new(&n.key),
            keys: Arc::new(RoomsKeys(Arc::clone(&rooms[i].0))),
            members: Arc::new(StoreRoomMembers(n.store.clone())),
            signer: Arc::new(LocalBinding(n.signer.clone())),
            clock: clock.clone(),
            seed: Some(u64::try_from(i).unwrap() + 1),
        });
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    until(
        "both nodes know each other and the link is shaped",
        60,
        || async {
            meshes[0].knows_peer(&PeerRef::new(&b.key))
                && meshes[1].knows_peer(&PeerRef::new(&a.key))
                && meshes[0].shaped_links() == 1
                && meshes[1].shaped_links() == 1
        },
    )
    .await;
    let (text, group) = found_room_for(&a, &b).await;
    // The store's answer is the truth: both are members, and the keys match.
    let mut roster_members = Vec::new();
    for n in [&a, &b] {
        let RoomMember::Member { verifying_key, .. } =
            a.store.room_member(&group, &n.kid).await.unwrap()
        else {
            panic!("a member")
        };
        roster_members.push(RosterMember {
            peer: PeerRef::new(&n.key),
            thumbprint: n.kid,
            key: Box::new(
                ciris_crypto::composite::CompositePublicKey::from_bytes(&verifying_key)
                    .expect("the store's verifying key is a composite public key"),
            ),
        });
    }
    let roster = Roster {
        version: 1,
        members: roster_members,
    };
    // Each mints epoch 1 and grants it to the other.
    for (m, to) in [(0usize, 1usize), (1, 0)] {
        let who = if m == 0 { &a } else { &b };
        let (name, handle) = rooms[m]
            .0
            .mint(&RoomId(text.clone()), &who.key, 1, 0)
            .await
            .unwrap();
        let wrapped = rooms[m]
            .0
            .grant_to_room_key(&handle, &rooms[to].2 .0)
            .await
            .unwrap()
            .wrapped_dek;
        rooms[to]
            .0
            .install_room_grant(&name, &wrapped, &rooms[to].1, 0)
            .await
            .unwrap();
    }
    let room_ref: crate::call::types::RoomRef = Arc::from(text.as_str());
    for (i, who) in [&a, &b].into_iter().enumerate() {
        let spec = JoinSpec {
            room: room_ref.clone(),
            call_id: CallId([7; 32]),
            key: KeyName {
                room: room_ref.clone(),
                minter: PeerRef::new(&who.key),
                epoch: 1,
            },
            attendees: roster.members.iter().map(|m| m.peer.clone()).collect(),
            roster: roster.clone(),
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        };
        assert_eq!(
            meshes[i].call().unwrap().join(spec).await.unwrap(),
            JoinOutcome::Started
        );
    }
    for _ in 0..400 {
        if meshes[0].media_links() == 1 && meshes[1].media_links() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        meshes[0].media_links() == 1 && meshes[1].media_links() == 1,
        "each end holds one media link"
    );
    let cast = Cast::of_meshes(clock, meshes, net);
    let sa = publish(&cast, 0).await;
    let got = talk_until(&cast, 0, sa, 1, 6, 60, |f| f.stream == sa).await;
    assert!(
        got.len() >= 6,
        "b was handed a's frames over the media link"
    );
    // The identity link stayed shaped; the call used the standing the room gave.
    assert_eq!(cast.meshes[0].shaped_links(), 1);
    let t = cast.meshes[0].metrics_totals();
    assert!(
        t.get("mesh_media_standing_room_member")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{t:?}"
    );
    assert_eq!(t.get("mesh_media_fallback_identity"), None, "{t:?}");
    assert_eq!(t.get("mesh_wire_shape_never_shaped"), None, "{t:?}");
    for m in cast.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}
