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

use super::live_tests::{now_ms, real_node, real_node_as, RealNode};
use crate::store_port::{peer_thumbprint, room_group_id, PeerRef, RoomMember, RowId, StorePort};

/// Wait for a condition on counters or store state; never a fixed sleep.
pub(super) async fn until<F, Fut>(what: &str, secs: u64, mut f: F)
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

/// Wait until the pair's key records crossed (each end knows the other's
/// key); on the deadline, fail with both ends' counters and refusals, so the
/// cause is read, not inferred.
async fn keyed_or_dump(
    ma: &crate::mesh::node::MeshHandle,
    mb: &crate::mesh::node::MeshHandle,
    a: &RealNode,
    b: &RealNode,
    secs: u64,
) {
    for _ in 0..secs * 20 {
        if ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "never true: the key records crossed\nA metrics {:?}\nA refusals {:?}\n\
         B metrics {:?}\nB refusals {:?}",
        ma.metrics_totals(),
        ma.refusal_totals(),
        mb.metrics_totals(),
        mb.refusal_totals()
    );
}

/// The seed of `node`'s owner: one no node of these tests uses.
fn owner_seed(node: &RealNode) -> u8 {
    node.seed[0] ^ 0x80
}

/// A person: its own signer and engine, and a `user` key record it signs
/// itself (`key_record_draft`, persist's `tests/ask_moderation.rs` pattern),
/// held on its own engine. No route: only a node carries one.
pub(crate) async fn person_of(seed: u8) -> RealNode {
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
    let (live, signer) = super::live_tests::open_composite_pub(seed).await;
    let public = composite_public_key(&signer).await.expect("a public key");
    let draft = key_record_draft(&public, &["user"], 0, None, None).expect("a record draft");
    let record = live
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("the record");
    live.store
        .put(Arc::from(&record[..]), None)
        .await
        .expect("its own record");
    let (_, iss) = signer_identity(&signer).await.expect("identity");
    super::live_tests::RealNode::of_person(live, signer, seed, iss, record)
}

/// `person` owns `node` in the room `text`: an owner binding scoped to the
/// room (the owner's voice, then the node's), held on every store of
/// `holders`, so the node stands in the room through its owner.
pub(crate) async fn bind_in_room(
    person: &RealNode,
    node: &RealNode,
    text: &str,
    holders: &[&RealNode],
) {
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
    use ciris_persist::federation::edition2::produce::signer_identity;
    let (kid_p, iss_p) = signer_identity(&person.signer).await.expect("identity");
    let (kid_n, iss_n) = signer_identity(&node.signer).await.expect("identity");
    let draft = owner_binding(
        &Pen {
            kid: kid_p,
            iss: iss_p,
        },
        &node.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(text),
        now_ms(),
    )
    .expect("an owner binding");
    let by_owner = person
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("owner voice");
    let by_node = node
        .store
        .engine
        .sign_draft(
            &further_voice(
                &by_owner,
                &Pen {
                    kid: kid_n,
                    iss: iss_n,
                },
            )
            .expect("node voice draft"),
        )
        .await
        .expect("node voice");
    for held in holders {
        for st in [&person.record, &node.record, &by_owner, &by_node] {
            let _ = held.store.put(Arc::from(&st[..]), None).await;
        }
    }
}

/// A public room `people` found together, held on every store of `people`
/// and `holders`: every founder's key record first, then `people[0]`'s
/// founding and each other founder's further voice (persist's own pattern,
/// `tests/ask_moderation.rs`). Returns the room's text and founding row.
async fn found_by_people(
    people: &[&RealNode],
    holders: &[&RealNode],
) -> (String, ciris_persist::federation::edition2::names::RowId) {
    use ciris_persist::ask::produce::{
        found_room, further_voice, Founder, Founding, GroupKind, Pen,
    };
    use ciris_persist::federation::edition2::produce::signer_identity;
    let mut pens = Vec::new();
    for p in people {
        let (kid, iss) = signer_identity(&p.signer).await.expect("identity");
        pens.push(Pen { kid, iss });
    }
    let founders: Vec<Founder> = pens
        .iter()
        .enumerate()
        .map(|(i, p)| Founder {
            key: p.iss.clone(),
            role: (i == 0).then(|| "founder".into()),
        })
        .collect();
    let holder = [pens[0].iss.as_str()];
    // A record that names holders names one of `moderate` (Kernel 0.12).
    let duties: [(&str, &[&str]); 2] = [("founding", &holder), ("moderate", &holder)];
    let nonce: [u8; 32] = people[0].seed;
    let founded = found_room(
        &pens[0],
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: now_ms().saturating_sub(60_000),
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a founding");
    let first = people[0]
        .store
        .engine
        .sign_draft(&founded.draft)
        .await
        .expect("the founder signs");
    let mut voices = vec![first.clone()];
    for (p, pen) in people.iter().zip(&pens).skip(1) {
        let v = p
            .store
            .engine
            .sign_draft(&further_voice(&first, pen).expect("a voice draft"))
            .await
            .expect("a founder voices");
        voices.push(v);
    }
    for held in people.iter().chain(holders.iter()) {
        for p in people {
            let _ = held.store.put(Arc::from(&p.record[..]), None).await;
        }
        for v in &voices {
            let _ = held.store.put(Arc::from(&v[..]), None).await;
        }
    }
    let head =
        ciris_persist::federation::edition2::names::RowId::of_statement(&first).expect("a row id");
    (founded.group, head)
}

/// A room `nodes[0]` founds with every one of `nodes` as a member, on every
/// engine: each member voices the founding row and the voices are carried to
/// every node. Every key record must already be held at every node. Returns
/// the room's text and its founding row.
pub(crate) async fn found_room_of(
    nodes: &[&RealNode],
) -> (String, ciris_persist::federation::edition2::names::RowId) {
    let mut owners = Vec::new();
    for n in nodes {
        owners.push(person_of(owner_seed(n)).await);
    }
    let people: Vec<&RealNode> = owners.iter().collect();
    let (text, head) = found_by_people(&people, nodes).await;
    let all: Vec<&RealNode> = people.iter().chain(nodes.iter()).copied().collect();
    for (p, n) in people.iter().zip(nodes) {
        bind_in_room(p, n, &text, &all).await;
    }
    (text, head)
}

/// The room `a`'s owner founds with `b`'s owner, and the founding row (a content row names it as its
/// head).
pub(crate) async fn found_room_with_head(
    a: &RealNode,
    b: &RealNode,
) -> (
    String,
    [u8; 32],
    ciris_persist::federation::edition2::names::RowId,
) {
    let (text, gid, head, _) = found_room_owned(a, b).await;
    (text, gid, head)
}

/// [`found_room_with_head`], and the two owners (`a`'s, then `b`'s).
pub(crate) async fn found_room_owned(
    a: &RealNode,
    b: &RealNode,
) -> (
    String,
    [u8; 32],
    ciris_persist::federation::edition2::names::RowId,
    [RealNode; 2],
) {
    let (pa, pb) = (
        person_of(owner_seed(a)).await,
        person_of(owner_seed(b)).await,
    );
    let (text, head) = found_by_people(&[&pa, &pb], &[a, b]).await;
    for (p, n) in [(&pa, a), (&pb, b)] {
        bind_in_room(p, n, &text, &[&pa, &pb, a, b]).await;
    }
    let gid = room_group_id(&text).expect("a group text");
    (text, gid, head, [pa, pb])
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
        super::live_tests::layer_of(&net, &a),
        vec![b.dest],
    ))
    .await
    .unwrap();
    let mb = Mesh::start(super::live_tests::mesh_config(
        &b,
        super::live_tests::layer_of(&net, &b),
        vec![],
    ))
    .await
    .unwrap();
    keyed_or_dump(&ma, &mb, &a, &b, 30).await;
    let (_text, room, _, [pa, pb]) = found_room_owned(&a, &b).await;
    for node in [&a, &b] {
        // The people are seated; each node stands through its owner (a node
        // is seated in no room, CC 3.1.3.2).
        for key in [&pa.kid, &pb.kid] {
            let r = node.store.room_member(&room, key).await.unwrap();
            assert!(matches!(r, RoomMember::Member { .. }), "{r:?}");
        }
        for key in [&a.kid, &b.kid] {
            let r = node.store.node_member(&room, key).await.unwrap();
            assert!(
                matches!(r, crate::store_port::NodeStanding::Through { .. }),
                "{r:?}"
            );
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

/// Would catch a node whose standing the real store cannot read in a room its
/// own key is not in: node `c` is owned in-room by `a`'s owner (an owner
/// binding authored by that member, scoped to the room, concluded by `c`'s own
/// voice), so `node_member` answers `Through` for `c` and for `a` (a node is
/// seated in no room, CC 3.1.3.2), and `NotMember` for a stranger;
/// `room_of_key` names no room for a key with no record.
#[tokio::test]
async fn persist_adapter_a_node_owned_in_room_stands_through_its_owner() {
    use crate::store_port::NodeStanding;
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
    use ciris_persist::federation::edition2::produce::signer_identity;
    let (a, b, c) = (
        real_node(0xe5).await,
        real_node(0xe6).await,
        real_node(0xe7).await,
    );
    for held in [&a, &b, &c] {
        for r in [&a.record, &b.record, &c.record] {
            held.store
                .put(Arc::from(&r[..]), None)
                .await
                .expect("a key record is held");
        }
    }
    let (text, room, _, [pa, _pb]) = found_room_owned(&a, &b).await;
    assert!(matches!(
        a.store.room_member(&room, &c.kid).await.unwrap(),
        RoomMember::NotMember
    ));
    // `a`'s owner, a member, owns `c` in the room too.
    let (kid_a, iss_a) = signer_identity(&pa.signer).await.expect("identity");
    let (kid_c, iss_c) = signer_identity(&c.signer).await.expect("identity");
    let (pen_a, pen_c) = (
        Pen {
            kid: kid_a,
            iss: iss_a,
        },
        Pen {
            kid: kid_c,
            iss: iss_c,
        },
    );
    let draft = owner_binding(
        &pen_a,
        &c.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&text),
        now_ms(),
    )
    .expect("a binding");
    let by_owner = pa
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("owner voice");
    let node_voice = further_voice(&by_owner, &pen_c).expect("node voice draft");
    let by_node = c
        .store
        .engine
        .sign_draft(&node_voice)
        .await
        .expect("node voice");
    for st in [by_owner, by_node] {
        let out = a.store.put(Arc::from(&st[..]), None).await;
        println!("owner binding put -> {out:?}");
    }
    let standing = a.store.node_member(&room, &c.kid).await.unwrap();
    assert!(
        matches!(standing, NodeStanding::Through { .. }),
        "{standing:?}"
    );
    // `a` too stands through its owner: a node is seated in no room.
    assert!(matches!(
        a.store.node_member(&room, &a.kid).await.unwrap(),
        NodeStanding::Through { .. }
    ));
    assert_eq!(
        a.store.node_member(&room, &[9u8; 32]).await.unwrap(),
        NodeStanding::NotMember
    );
    assert_eq!(a.store.room_of_key(&[9u8; 32]).await.unwrap(), None);
}

/// Two real nodes in one room-to-be, linked over a shaping-offered mem net,
/// the bulk agreement answered and replication running on the bulk link at
/// both ends. Returns the nodes and their meshes.
async fn offering_pair(
    net_seed: u64,
    seeds: (u8, u8),
) -> (RealNode, RealNode, Vec<crate::mesh::node::MeshHandle>) {
    let (a, b) = (real_node(seeds.0).await, real_node(seeds.1).await);
    let meshes = offering_meshes(net_seed, &a, &b).await;
    (a, b, meshes)
}

/// [`offering_pair`] over two nodes already made.
pub(super) async fn offering_meshes(
    net_seed: u64,
    a: &RealNode,
    b: &RealNode,
) -> Vec<crate::mesh::node::MeshHandle> {
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::LinkLayer;
    use crate::mesh::node::tests::{shaping_on, OneHop};
    use crate::mesh::node::Mesh;
    use crate::mesh::wire::blob::BlobWireConfig;

    let net = MemNet::new(net_seed);
    let mut meshes = Vec::new();
    for (i, n) in [a, b].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: super::live_tests::layer_of(&net, n),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![b.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.blob = Some(BlobWireConfig::default());
        // The bulk statement is a request: a host that sends one has a signer.
        cfg.signer = Arc::new(WitnessSigner(n.record.clone()));
        cfg.verifier = Arc::new(WitnessVerifier);
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    let (ma, mb) = (&meshes[0], &meshes[1]);
    until(
        "both nodes know each other and the link is shaped",
        60,
        || async {
            ma.knows_peer(&PeerRef::new(&b.key))
                && mb.knows_peer(&PeerRef::new(&a.key))
                && ma.shaped_links() == 1
                && mb.shaped_links() == 1
        },
    )
    .await;
    let started = |m: &crate::mesh::node::MeshHandle| {
        m.metrics_totals()
            .get("mesh_bulk_repl_started")
            .copied()
            .unwrap_or(0)
    };
    for _ in 0..1200 {
        if started(ma) >= 1 && started(mb) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        started(ma) >= 1 && started(mb) >= 1,
        "the bulk link carries replication at both ends\n{:#?}\n{:#?}",
        ma.metrics_totals(),
        mb.metrics_totals()
    );
    meshes
}

/// Would catch a file that has no path between two offering nodes on real
/// stores: two nodes in one room, shaping offered at both, the bulk agreement
/// answered `Ok`; an inline public file (a row and its bytes) published at one
/// reaches the other, row by replication on the bulk lane and bytes by a pull
/// whose blob frames ride the plane-1 link, and is opened there.
#[tokio::test]
async fn persist_adapter_an_inline_file_moves_between_two_offering_nodes() {
    use crate::mesh::wire::blob::PullEnd;
    use crate::store_port::{AdoptItem, BlobId, PlanStep};
    use ciris_persist::ask::produce::{
        file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, GroupKind, Pen, RoomVoice,
    };
    use ciris_persist::federation::edition2::produce::signer_identity;
    use sha2::{Digest, Sha256};

    let (a, b, meshes) = offering_pair(93, (0xe8, 0xe9)).await;
    let (ma, mb) = (&meshes[0], &meshes[1]);
    // The room, and an inline public file in it, made by A's own producers.
    let (text, _gid, head) = found_room_with_head(&a, &b).await;
    // Over 16 KiB: a file of at most 16 KiB has no blob (its bytes ride in
    // its row), so only a larger one is pulled.
    let bytes: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let id = BlobId(Sha256::digest(&bytes).into());
    let (kid, iss) = signer_identity(&a.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &text,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "inline.bin",
        codec: None,
    };
    let draft = file_row(
        &pen,
        ProduceAddress::Digest(&digest),
        bytes.len() as u64,
        None,
        &body,
        &facts,
    )
    .expect("a file row");
    let statement = a
        .store
        .engine
        .sign_blind_draft(&draft)
        .await
        .expect("signed");
    let (_, row) = a
        .store
        .id_of(&statement)
        .await
        .unwrap()
        .expect("a row statement");
    assert_eq!(
        a.store.put(Arc::from(&statement[..]), None).await.unwrap(),
        crate::store_port::PutOutcome::Admitted
    );
    let item = AdoptItem {
        id,
        bytes: Arc::from(&bytes[..]),
        from: PeerRef::new("urn:test:sender"),
    };
    a.store.adopt_blobs(&row, &[item]).await.unwrap();
    // A holds the bytes, so it signs its own `here` (the receipt B's gate
    // reads); it reaches B with the other rows.
    let crate::store_port::OwnReceipt::Draft(receipt) = a
        .store
        .own_blob_receipt(&row, &id, crate::store_port::ReceiptState::Here)
        .await
        .expect("a receipt draft")
    else {
        panic!("a public room's receipt is the node key's");
    };
    let receipt_statement = a.store.sign_blob_receipt(&receipt).await.expect("signed");
    a.store
        .put(receipt_statement, None)
        .await
        .expect("the receipt is put");
    mesh_changed(ma);
    // The row reaches B by replication (a file row is the bulk lane's).
    let arrived = tokio::time::timeout(Duration::from_mins(1), async {
        while !matches!(b.store.blob_plan(&row).await, Ok(PlanStep::Ready(_))) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    // It failed twice in a full suite and never alone (CIRISEdge#1171): the
    // next time it says what each node did.
    assert!(
        arrived.is_ok(),
        "never true: b holds the file row\nA sending {}\nB sending {}\nplan {:?}\nA {:#?}\nA refusals {:?}\nB {:#?}\nB refusals {:?}",
        ma.sending(),
        mb.sending(),
        b.store.blob_plan(&row).await,
        ma.metrics_totals(),
        ma.refusal_totals(),
        mb.metrics_totals(),
        mb.refusal_totals()
    );
    // The receipt row follows its file row's audience and rides the shaped
    // identity link as a row (custody:ack is not a bulk family): B holds it by
    // replication alone, with no explicit apply.
    let sender = PeerRef::new(&a.key);
    until("b holds a's receipt by replication", 60, || async {
        matches!(
            b.store
                .may_receive_blob(
                    &sender,
                    &row,
                    &id,
                    &crate::store_port::BlobLink {
                        shaped: false,
                        whole_size: 20_000,
                    },
                )
                .await,
            Ok(crate::store_port::BlobVerdict::Go)
        )
    })
    .await;
    // The bytes: B pulls them from A over the plane-1 link.
    let pull = mb
        .blobs()
        .expect("the blob plane is on")
        .pull(row, None)
        .await
        .expect("B's pull starts");
    let end = tokio::time::timeout(Duration::from_mins(1), pull.done())
        .await
        .expect("the pull ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(
        &*b.store.get_blob(&id).await.unwrap().expect("held"),
        &bytes[..]
    );
    for m in &meshes {
        assert_eq!(
            m.refusal_totals().get("mesh_wire_shape_never_shaped"),
            None,
            "no blob frame was offered to the shaped link"
        );
        // The pull found its holder without `holders_of` (which the adapter
        // answers Unavailable): the linked peer the row's audience allows.
        assert_eq!(
            m.metrics_totals().get("blob_no_candidate_holder"),
            None,
            "a candidate holder was found"
        );
    }
    for m in meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a chunked file (2 MiB, four chunks of 512 KiB) that has no
/// path between two offering nodes on real stores: the manifest with its head
/// is asked for by the stream's address and kept by the store only when the
/// head verifies, then each chunk is gated, kept at its place and receipted,
/// every frame on the plane-1 link; the whole file reads back at B.
#[tokio::test]
async fn persist_adapter_a_2_mib_file_moves_in_chunks_between_two_offering_nodes() {
    use crate::mesh::wire::blob::PullEnd;
    use crate::store_port::{BlobId, OwnReceipt, PlanStep, ReceiptState};
    use ciris_persist::ask::chunks::{plan_file, DEFAULT_CHUNK_BYTES};
    use ciris_persist::ask::produce::{
        file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, GroupKind, Pen, RoomVoice,
    };
    use ciris_persist::federation::edition2::produce::signer_identity;
    use sha2::{Digest, Sha256};

    let (a, b, meshes) = offering_pair(94, (0xea, 0xeb)).await;
    let (ma, mb) = (&meshes[0], &meshes[1]);
    let (text, _gid, head) = found_room_with_head(&a, &b).await;
    let bytes: Vec<u8> = (0..2 * 1024 * 1024u32)
        .map(|i| u8::try_from((i * 31 + i / 977) % 251).unwrap())
        .collect();
    let stream_id = format!("file-{}", hex::encode(Sha256::digest(b"j6 stream")));
    let plan = plan_file(&stream_id, &bytes, DEFAULT_CHUNK_BYTES, None).expect("a plan");
    assert_eq!(plan.chunks.len(), 4);
    let (kid, iss) = signer_identity(&a.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &text,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "chunked.bin",
        codec: None,
    };
    let draft = file_row(
        &pen,
        ProduceAddress::Stream(&stream_id),
        plan.size,
        None,
        &body,
        &facts,
    )
    .expect("a file row");
    let statement = a
        .store
        .engine
        .sign_blind_draft(&draft)
        .await
        .expect("signed");
    let (_, row) = a
        .store
        .id_of(&statement)
        .await
        .unwrap()
        .expect("a row statement");
    assert_eq!(
        a.store.put(Arc::from(&statement[..]), None).await.unwrap(),
        crate::store_port::PutOutcome::Admitted
    );
    // A keeps the manifest, its head and every chunk (the producer's path).
    a.store
        .keep_planned(&row, &stream_id, &plan)
        .await
        .expect("A keeps its own file");
    // A signs its own `here` for each chunk (the receipts B's gate reads); they
    // reach B with the other rows.
    for sha in plan.leaves() {
        let id = BlobId(sha);
        let OwnReceipt::Draft(receipt) = a
            .store
            .own_blob_receipt(&row, &id, ReceiptState::Here)
            .await
            .expect("a receipt draft")
        else {
            panic!("a public room's receipt is the node key's");
        };
        let st = a.store.sign_blob_receipt(&receipt).await.expect("signed");
        a.store.put(st, None).await.expect("the receipt is put");
    }
    mesh_changed(ma);
    until("b holds the file row", 60, || async {
        matches!(
            b.store.blob_plan(&row).await,
            Ok(PlanStep::Fetch(_) | PlanStep::Ready(_))
        )
    })
    .await;
    // The bytes: B pulls them from A over the plane-1 link. A pull begun
    // before a sender's receipt row has arrived ends `sender_no_receipt` (the
    // Kernel's word, a refusal); the host pulls again, and what the first
    // pull kept stays.
    let mut attempts = 0u32;
    let end = loop {
        attempts += 1;
        let pull = mb
            .blobs()
            .expect("the blob plane is on")
            .pull(row, None)
            .await
            .expect("B's pull starts");
        let Ok(end) = tokio::time::timeout(Duration::from_mins(2), pull.done()).await else {
            let pick = |m: &crate::mesh::node::MeshHandle| {
                m.metrics_totals()
                    .into_iter()
                    .filter(|(k, _)| !k.starts_with("mesh_bulk_repl") && !k.starts_with("mesh_rep"))
                    .collect::<Vec<_>>()
            };
            panic!(
                "the pull did not end (attempt {attempts})\nA {:#?}\nB {:#?}\nB refusals {:#?}",
                pick(ma),
                pick(mb),
                mb.refusal_totals()
            );
        };
        match &end {
            PullEnd::Refused(n) if &*n.0 == "sender_no_receipt" && attempts < 60 => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ => break end,
        }
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let got = b
        .store
        .engine
        .read_file(
            &ciris_persist::federation::edition2::names::RowId(row.0),
            &[],
        )
        .await
        .expect("a read")
        .expect("the whole file is held");
    assert_eq!(got, bytes, "B holds the file A made");
    let total = |m: &crate::mesh::node::MeshHandle, t: &str| {
        m.metrics_totals().get(t).copied().unwrap_or(0)
    };
    assert_eq!(total(mb, "mesh_chunk_manifest_held"), 1);
    assert_eq!(total(mb, "mesh_chunk_held"), 4);
    assert!(total(ma, "mesh_chunk_served") >= 5, "manifest and chunks");
    for m in &meshes {
        assert_eq!(
            m.refusal_totals().get("mesh_wire_shape_never_shaped"),
            None,
            "no blob frame was offered to the shaped link"
        );
    }
    for m in meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// The baseline for the store seam Edge and Persist change together, on
/// today's Persist: a recorded video of 4 MiB (eight chunks of 512 KiB) is
/// kept by one node and pulled by the other while a call between the two
/// shows pictures on the same link. Would catch a file's chunks that do not
/// go on streams between two nodes on real stores, a chunk the receiving
/// store keeps that is not the one the file's head names, a file that does
/// not read back whole, and a call whose pictures stop or are lost while the
/// file moves. Every chunk B holds is read back from its store and hashed
/// against the leaf of the plan; the store kept the manifest only because
/// its head verified.
#[tokio::test]
async fn persist_adapter_a_recorded_video_moves_on_streams_beside_a_call_on_the_same_link() {
    use crate::call::api::{Clock as _, TokioClock};
    use crate::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
    use crate::call::core::{Roster, RosterMember};
    use crate::call::group::doubles::GroupHub;
    use crate::call::send::MediaFrame;
    use crate::call::types::{CallId, CodecClass, Layer, LayerPolicy};
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::LinkLayer;
    use crate::mesh::node::tests::wire_witness_call::{publish, talk_until, Cast};
    use crate::mesh::node::tests::{shaping_on, OneHop};
    use crate::mesh::node::Mesh;
    use crate::mesh::wire::blob::{
        BlobWireConfig, PullEnd, PIECE_FRAMED, STREAM_OPENED, STREAM_PIECE_IN, STREAM_PIECE_OUT,
    };
    use crate::mesh::wire::call::pictures::{TOKEN_IN_LOST, TOKEN_IN_WHOLE};
    use crate::mesh::wire::call::{CallWireConfig, JoinOutcome, JoinSpec, StoreRoomMembers};
    use crate::store_port::{BlobId, OwnReceipt, PlanStep, ReceiptState};
    use ciris_persist::ask::chunks::{plan_file, DEFAULT_CHUNK_BYTES};
    use ciris_persist::ask::produce::{
        file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, GroupKind, Pen, RoomVoice,
    };
    use ciris_persist::federation::edition2::produce::signer_identity;
    use sha2::{Digest, Sha256};

    let net = MemNet::new(96);
    let (a, b) = (real_node(0xec).await, real_node(0xed).await);
    let clock = Arc::new(TokioClock::new(
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    ));
    let hub = GroupHub::founded_with(&[&a.key, &b.key]);
    let mut meshes = Vec::new();
    for (i, n) in [&a, &b].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: super::live_tests::layer_of(&net, n),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![b.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.blob = Some(BlobWireConfig::default());
        cfg.signer = Arc::new(WitnessSigner(n.record.clone()));
        cfg.verifier = Arc::new(WitnessVerifier);
        cfg.wire.call = Some(CallWireConfig {
            me: PeerRef::new(&n.key),
            members: Arc::new(StoreRoomMembers(n.store.clone())),
            signer: Arc::new(LocalBinding(n.signer.clone())),
            clock: clock.clone(),
            seed: Some(u64::try_from(i).unwrap() + 1),
            groups: Some(hub.node(&n.key)),
            keeper: None,
        });
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    let total = |m: &crate::mesh::node::MeshHandle, t: &str| {
        m.metrics_totals().get(t).copied().unwrap_or(0)
    };
    until(
        "the two know each other, the link is shaped and bulk rows have their link",
        60,
        || async {
            meshes[0].knows_peer(&PeerRef::new(&b.key))
                && meshes[1].knows_peer(&PeerRef::new(&a.key))
                && meshes
                    .iter()
                    .all(|m| m.shaped_links() == 1 && total(m, "mesh_bulk_repl_started") >= 1)
        },
    )
    .await;

    // The call: both stand in the room through their owners.
    let (text, group, head, owners) = found_room_owned(&a, &b).await;
    let mut roster_members = Vec::new();
    for (n, owner) in [&a, &b].into_iter().zip(&owners) {
        let standing = a.store.node_member(&group, &n.kid).await.unwrap();
        assert!(
            matches!(standing, crate::store_port::NodeStanding::Through { .. }),
            "a member through its owner: {standing:?}"
        );
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&n.signer)
            .await
            .expect("the node's public key");
        roster_members.push(RosterMember {
            peer: PeerRef::new(&n.key),
            thumbprint: n.kid,
            key: Box::new(key),
            device: Arc::from(&*n.key),
            member: Arc::from(&*owner.key),
        });
    }
    let roster = Roster {
        version: 1,
        members: roster_members,
    };
    let room_ref: crate::call::types::RoomRef = Arc::from(text.as_str());
    for (i, mesh) in meshes.iter().enumerate() {
        let spec = JoinSpec {
            room: room_ref.clone(),
            call_id: CallId([9; 32]),
            opened: i == 0,
            signer: None,
            attendees: roster.members.iter().map(|m| m.peer.clone()).collect(),
            roster: roster.clone(),
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        };
        assert_eq!(
            mesh.call().unwrap().join(spec).await.unwrap(),
            JoinOutcome::Started
        );
    }
    until("each end holds one media link", 60, || async {
        meshes.iter().all(|m| m.media_links() == 1)
    })
    .await;
    let cast = Cast::of_meshes(clock.clone(), meshes, net);
    let (ma, mb) = (&cast.meshes[0], &cast.meshes[1]);
    let (alice, bob) = (ma.call().unwrap(), mb.call().unwrap());
    let sound = publish(&cast, 0).await;
    let said = talk_until(&cast, 0, sound, 1, 3, 60, |f| f.stream == sound).await;
    assert!(said.len() >= 3, "b hears a over the media link");
    let video = alice
        .publish_track(
            CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap(),
            Framing::Fragments,
            StreamKind::Media,
        )
        .await
        .unwrap();
    // One picture of 20 kB, and what bob was handed in the 40 ms after it.
    let mut shown = 0u32;
    let show = |n: &mut u32| {
        *n += 1;
        let bytes = (0..20_000u32).map(|i| ((i + *n) % 251) as u8).collect();
        let _ = alice.push_media(
            video,
            MediaFrame {
                codec: CodecClass::TemporalLayered,
                layer: Layer::BASE,
                bytes,
                capture_ms: clock.now_ms(),
            },
        );
    };
    let drain = || async {
        while let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(40), bob.next_call_frame()).await
        {}
    };
    until("pictures cross as streams before the file", 60, || {
        show(&mut shown);
        async {
            drain().await;
            bob.count(TOKEN_IN_WHOLE) >= 5
        }
    })
    .await;

    // The recording: a file of the room, kept by A as its producer keeps it.
    let bytes: Vec<u8> = (0..4 * 1024 * 1024u32)
        .map(|i| u8::try_from((i * 29 + i / 911) % 251).unwrap())
        .collect();
    let stream_id = format!("file-{}", hex::encode(Sha256::digest(b"a kept recording")));
    let plan = plan_file(&stream_id, &bytes, DEFAULT_CHUNK_BYTES, None).expect("a plan");
    assert_eq!(plan.chunks.len(), 8);
    let (kid, iss) = signer_identity(&a.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &text,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = FileBody::Public {
        format: "video/mp4",
        name: "call.mp4",
        codec: None,
    };
    let draft = file_row(
        &pen,
        ProduceAddress::Stream(&stream_id),
        plan.size,
        None,
        &body,
        &facts,
    )
    .expect("a file row");
    let statement = a
        .store
        .engine
        .sign_blind_draft(&draft)
        .await
        .expect("signed");
    let (_, row) = a
        .store
        .id_of(&statement)
        .await
        .unwrap()
        .expect("a row statement");
    assert_eq!(
        a.store.put(Arc::from(&statement[..]), None).await.unwrap(),
        crate::store_port::PutOutcome::Admitted
    );
    a.store
        .keep_planned(&row, &stream_id, &plan)
        .await
        .expect("A keeps its own file");
    for sha in plan.leaves() {
        let OwnReceipt::Draft(receipt) = a
            .store
            .own_blob_receipt(&row, &BlobId(sha), ReceiptState::Here)
            .await
            .expect("a receipt draft")
        else {
            panic!("a public room's receipt is the node key's");
        };
        let st = a.store.sign_blob_receipt(&receipt).await.expect("signed");
        a.store.put(st, None).await.expect("the receipt is put");
    }
    mesh_changed(ma);
    until("b holds the file row", 60, || {
        show(&mut shown);
        async {
            drain().await;
            matches!(
                b.store.blob_plan(&row).await,
                Ok(PlanStep::Fetch(_) | PlanStep::Ready(_))
            )
        }
    })
    .await;

    // B pulls the recording while the pictures go on.
    let (whole_before, shown_before, from) = (bob.count(TOKEN_IN_WHOLE), shown, clock.now_ms());
    let mut attempts = 0u32;
    let end = loop {
        attempts += 1;
        let pull = mb
            .blobs()
            .expect("the blob plane is on")
            .pull(row, None)
            .await
            .expect("B's pull starts");
        let done = pull.done();
        tokio::pin!(done);
        let deadline = tokio::time::Instant::now() + Duration::from_mins(3);
        let end = loop {
            show(&mut shown);
            tokio::select! {
                end = &mut done => break end,
                () = drain() => {}
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the pull did not end (attempt {attempts})\nA {:#?}\nB {:#?}\nB refusals {:#?}",
                ma.metrics_totals(),
                mb.metrics_totals(),
                mb.refusal_totals()
            );
        };
        match &end {
            PullEnd::Refused(n) if &*n.0 == "sender_no_receipt" && attempts < 60 => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ => break end,
        }
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    drain().await;

    // The file: whole at B, chunk by chunk what its head names.
    let got = b
        .store
        .engine
        .read_file(
            &ciris_persist::federation::edition2::names::RowId(row.0),
            &[],
        )
        .await
        .expect("a read")
        .expect("the whole file is held");
    assert!(got == bytes, "B holds the recording A made");
    for (i, sha) in plan.leaves().into_iter().enumerate() {
        let chunk = b
            .store
            .get_blob(&BlobId(sha))
            .await
            .expect("a read")
            .unwrap_or_else(|| panic!("B holds chunk {i}"));
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&chunk)),
            sha,
            "chunk {i} is the one the head names"
        );
    }
    assert_eq!(total(mb, "mesh_chunk_manifest_held"), 1);
    assert_eq!(total(mb, "mesh_chunk_held"), 8);

    // It went on streams of the media link, and nothing of it on the Channel
    // or toward the shaped link.
    assert!(total(ma, STREAM_OPENED) >= 8, "a stream for each chunk");
    assert!(total(ma, STREAM_PIECE_OUT) > 0);
    assert_eq!(total(mb, STREAM_PIECE_IN), total(ma, STREAM_PIECE_OUT));
    assert_eq!(total(ma, PIECE_FRAMED), 0, "no piece went on the Channel");
    for m in &cast.meshes {
        assert_eq!(
            m.media_links(),
            1,
            "one media link, the call's and the file's"
        );
        assert_eq!(m.shaped_links(), 1, "the identity link stayed shaped");
        assert_eq!(
            m.refusal_totals().get("mesh_wire_shape_never_shaped"),
            None,
            "no blob frame was offered to the shaped link"
        );
    }

    // The call beside it: pictures went on arriving whole, and none was lost.
    let (whole, during) = (
        bob.count(TOKEN_IN_WHOLE) - whole_before,
        shown - shown_before,
    );
    assert!(during >= 1, "pictures were shown while the file moved");
    assert!(
        whole + 2 >= u64::from(during),
        "{whole} of the {during} pictures shown while the file moved arrived whole"
    );
    assert_eq!(bob.count(TOKEN_IN_LOST), 0);
    let now = clock.now_ms();
    let span = bob.picture_times().over(now, now - from);
    assert!(span.lost == 0 && span.longest_ms < 2_000, "{span:?}");
    for m in cast.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// A request signer for this witness: a keyed digest over the node's own key
/// record (the proof scheme is the host's; the node only carries it).
pub(super) struct WitnessSigner(pub(super) Vec<u8>);

fn witness_proof(key: &[u8], preimage: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"witness-sig");
    h.update(key);
    h.update(preimage);
    h.finalize().to_vec()
}

impl crate::mesh::node::RequestSigner for WitnessSigner {
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        Ok(witness_proof(&self.0, preimage))
    }
}

pub(super) struct WitnessVerifier;

impl crate::mesh::request::ProofVerifier for WitnessVerifier {
    fn verify(
        &self,
        key_record: &[u8],
        preimage: &[u8],
        proof: &[u8],
    ) -> Result<String, &'static str> {
        if proof == witness_proof(key_record, preimage) {
            Ok(hex::encode(&key_record[..key_record.len().min(16)]))
        } else {
            Err("bad proof")
        }
    }
}

fn mesh_changed(m: &crate::mesh::node::MeshHandle) {
    m.store_changed();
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
    use crate::call::group::doubles::GroupHub;
    use crate::call::types::{CallId, LayerPolicy};
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::LinkLayer;
    use crate::mesh::node::tests::wire_witness_call::{publish, talk_until, Cast};
    use crate::mesh::node::tests::{shaping_on, OneHop};
    use crate::mesh::node::Mesh;
    use crate::mesh::wire::call::{CallWireConfig, JoinOutcome, JoinSpec, StoreRoomMembers};

    let net = MemNet::new(92);
    let (a, b) = (real_node(0xe3).await, real_node(0xe4).await);
    let clock = Arc::new(TokioClock::new(
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    ));
    // The call's group is a table the two share: this test is of the links and
    // of the store's standing.
    let hub = GroupHub::founded_with(&[&a.key, &b.key]);
    // The members' composite keys, found from what the real store will say
    // (checked below against the store's own answer).
    let mut meshes = Vec::new();
    for (i, n) in [&a, &b].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: super::live_tests::layer_of(&net, n),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![b.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.call = Some(CallWireConfig {
            me: PeerRef::new(&n.key),
            members: Arc::new(StoreRoomMembers(n.store.clone())),
            signer: Arc::new(LocalBinding(n.signer.clone())),
            clock: clock.clone(),
            seed: Some(u64::try_from(i).unwrap() + 1),
            groups: Some(hub.node(&n.key)),
            keeper: None,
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
    let (text, group, _, owners) = found_room_owned(&a, &b).await;
    // The store's answer is the truth: each node stands in the room through
    // its owner (a node is seated in no room, CC 3.1.3.2). The roster names
    // the node's own key, which signs its stream bindings, and its owner.
    let mut roster_members = Vec::new();
    for (n, owner) in [&a, &b].into_iter().zip(&owners) {
        let standing = a.store.node_member(&group, &n.kid).await.unwrap();
        assert!(
            matches!(standing, crate::store_port::NodeStanding::Through { .. }),
            "a member through its owner: {standing:?}"
        );
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&n.signer)
            .await
            .expect("the node's public key");
        roster_members.push(RosterMember {
            peer: PeerRef::new(&n.key),
            thumbprint: n.kid,
            key: Box::new(key),
            device: Arc::from(&*n.key),
            member: Arc::from(&*owner.key),
        });
    }
    let roster = Roster {
        version: 1,
        members: roster_members,
    };
    let room_ref: crate::call::types::RoomRef = Arc::from(text.as_str());
    for (i, mesh) in meshes.iter().enumerate().take(2) {
        let spec = JoinSpec {
            room: room_ref.clone(),
            call_id: CallId([7; 32]),
            opened: i == 0,
            signer: None,
            attendees: roster.members.iter().map(|m| m.peer.clone()).collect(),
            roster: roster.clone(),
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        };
        assert_eq!(
            mesh.call().unwrap().join(spec).await.unwrap(),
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
    // The end that dialled the media link read its standing off the call's
    // roster; which end dials is the link layer's tie-break.
    let t1 = cast.meshes[1].metrics_totals();
    assert!(
        [&t, &t1].iter().any(|x| x
            .get("mesh_media_standing_room_member")
            .copied()
            .unwrap_or(0)
            >= 1),
        "{t:?} {t1:?}"
    );
    for x in [&t, &t1] {
        assert_eq!(x.get("mesh_media_fallback_identity"), None, "{x:?}");
        assert_eq!(x.get("mesh_wire_shape_never_shaped"), None, "{x:?}");
    }
    // Nobody keeps this call: no key of it was wrapped to anybody (CC 5.1).
    for n in [&a, &b] {
        let dir = n.store.dir();
        for dimension in ["key_grant:stream:v1", "key_grant:epoch:v1"] {
            let family = ciris_persist::federation::edition2::emit::family_of_dimension(dimension)
                .expect("the dimension has a family");
            let held = ciris_persist::ask::rows::rows_by_family(&*dir, &family)
                .await
                .unwrap();
            assert!(held.is_empty(), "{dimension}: {held:?}");
        }
    }
    for m in cast.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// A link layer that is one hop (so the shaping book shapes it) and records
/// the length of every message it is asked to send, by node. It also counts
/// the dials it has run to the end (a dial the node started and this layer
/// has not yet made is a link still to come), and may hold every dial until
/// a test lets it go (a dial slow to reach the far end).
struct RecordingHop {
    inner: Arc<crate::mesh::link::mem::MemLink>,
    sends: Arc<std::sync::Mutex<Vec<usize>>>,
    dials_made: Arc<std::sync::atomic::AtomicU64>,
    hold: Option<Arc<tokio::sync::Semaphore>>,
}

impl RecordingHop {
    async fn held(&self) {
        if let Some(h) = &self.hold {
            h.acquire()
                .await
                .expect("the hold is never closed")
                .forget();
        }
    }

    fn made<T>(&self, r: T) -> T {
        self.dials_made
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        r
    }
}

#[async_trait::async_trait]
impl crate::mesh::link::LinkLayer for RecordingHop {
    async fn dial(
        &self,
        to: &crate::mesh::link::Destination,
    ) -> Result<crate::mesh::link::LinkHandle, crate::mesh::link::LinkError> {
        self.held().await;
        self.made(self.inner.dial(to).await)
    }
    async fn dial_with_identity(
        &self,
        to: &crate::mesh::link::Destination,
        keys: &crate::mesh::link::PeerKeys,
    ) -> Result<crate::mesh::link::LinkHandle, crate::mesh::link::LinkError> {
        self.held().await;
        self.made(self.inner.dial_with_identity(to, keys).await)
    }
    async fn send(
        &self,
        link: crate::mesh::link::LinkHandle,
        bytes: Vec<u8>,
    ) -> Result<(), crate::mesh::link::LinkError> {
        self.sends.lock().unwrap().push(bytes.len());
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: crate::mesh::link::LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: crate::mesh::link::LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), crate::mesh::link::LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<tokio::sync::mpsc::Receiver<crate::mesh::link::LinkEvent>> {
        self.inner.take_events()
    }
    fn path_of(
        &self,
        _link: crate::mesh::link::LinkHandle,
        _peer: [u8; 16],
    ) -> crate::mesh::link::PathKind {
        crate::mesh::link::PathKind::Neighbour
    }
}

/// Two real nodes that agreed shaping over a recording one-hop layer; the
/// lengths of everything each end sent are logged per node.
struct ShapedPair {
    a: RealNode,
    b: RealNode,
    meshes: Vec<crate::mesh::node::MeshHandle>,
    sends: [Arc<std::sync::Mutex<Vec<usize>>>; 2],
    net: crate::mesh::link::mem::MemNet,
    dials_made: [Arc<std::sync::atomic::AtomicU64>; 2],
    hold: Option<Arc<tokio::sync::Semaphore>>,
}

/// Replication sessions running now at one end: started minus ended. A
/// crossing's second link can be attributed after the first link's session
/// started; when the duplicate rule keeps the second, the first session ends
/// and one starts on the survivor, and `started` alone reads 2.
fn live_sessions(m: &crate::mesh::node::MeshHandle) -> u64 {
    let t = m.metrics_totals();
    let n = |k: &str| t.get(k).copied().unwrap_or(0);
    n("mesh_node_repl_started").saturating_sub(n("mesh_node_repl_ended"))
}

/// A shaped pair with nothing waited for. Node 0 prefers node 1; with
/// `both_prefer` node 1 prefers node 0 too (both dial at start: a crossing
/// every time). With `held_at`, that node's dials wait until
/// [`ShapedPair::release_dials`].
async fn shaped_pair_unsettled(
    a: RealNode,
    b: RealNode,
    net_seed: u64,
    both_prefer: bool,
    held_at: Option<usize>,
) -> ShapedPair {
    let net = crate::mesh::link::mem::MemNet::new(net_seed);
    let sends = [
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(std::sync::Mutex::new(Vec::new())),
    ];
    let dials_made = [
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
    ];
    let gate = held_at.map(|_| Arc::new(tokio::sync::Semaphore::new(0)));
    let mut meshes = Vec::new();
    for (i, n) in [&a, &b].into_iter().enumerate() {
        let layer: Arc<dyn crate::mesh::link::LinkLayer> = Arc::new(RecordingHop {
            inner: super::live_tests::layer_of(&net, n),
            sends: sends[i].clone(),
            dials_made: dials_made[i].clone(),
            hold: if held_at == Some(i) {
                gate.clone()
            } else {
                None
            },
        });
        let prefer = match (i, both_prefer) {
            (0, _) => vec![b.dest],
            (_, true) => vec![a.dest],
            _ => vec![],
        };
        let mut cfg = super::live_tests::mesh_config(n, layer, prefer);
        cfg.shaping = crate::mesh::node::tests::shaping_on();
        meshes.push(crate::mesh::node::Mesh::start(cfg).await.unwrap());
    }
    ShapedPair {
        a,
        b,
        meshes,
        sends,
        net,
        dials_made,
        hold: gate,
    }
}

/// [`shaped_pair_unsettled`], waited until [`ShapedPair::settled`].
async fn shaped_pair(seed_a: u8, seed_b: u8, net_seed: u64) -> ShapedPair {
    let (a, b) = (real_node(seed_a).await, real_node(seed_b).await);
    let p = shaped_pair_unsettled(a, b, net_seed, false, None).await;
    until(
        "one shaped link, replicating, and no link in bring-up at either end",
        60,
        || async { p.settled() },
    )
    .await;
    p
}

impl ShapedPair {
    /// Bring-up is behind us at both ends: each knows the other, holds one
    /// link end at the layer (a link still in its handshake is counted there,
    /// not in the node's keyed table), has made every dial it started (a dial
    /// not yet made is a link still to come), and that one link is shaped and
    /// is the one link its replication session runs on (after a fold, the
    /// folded link's session has ended and the survivor's has started; the
    /// counters alone cannot say so, as one ending and one starting may each
    /// still be under way). Both ends may dial at once; the
    /// second link of that crossing is not shaped (it never negotiates; the
    /// duplicate rule closes one of the two), and its bring-up messages are
    /// not cells, so the accounting starts here.
    fn settled(&self) -> bool {
        let dests = [self.a.dest, self.b.dest];
        self.meshes[0].knows_peer(&PeerRef::new(&self.b.key))
            && self.meshes[1].knows_peer(&PeerRef::new(&self.a.key))
            && self.meshes.iter().enumerate().all(|(i, m)| {
                let started = m
                    .metrics_totals()
                    .get("mesh_node_dial_started")
                    .copied()
                    .unwrap_or(0);
                self.net.link_ends(dests[i]) == 1
                    && started == self.dials_made[i].load(std::sync::atomic::Ordering::SeqCst)
                    && m.shaped_links() == 1
                    && m.replicates_on_its_one_link()
            })
    }

    /// Let the held node's dials run.
    fn release_dials(&self) {
        if let Some(h) = &self.hold {
            h.add_permits(64);
        }
    }

    fn marks(&self) -> [usize; 2] {
        [
            self.sends[0].lock().unwrap().len(),
            self.sends[1].lock().unwrap().len(),
        ]
    }

    /// After `marks`, every message either end sent was one length: one cell.
    fn assert_only_cells_since(&self, marks: [usize; 2]) {
        for (i, log) in self.sends.iter().enumerate() {
            let v = log.lock().unwrap();
            let after = &v[marks[i]..];
            assert!(!after.is_empty(), "node {i} sent something");
            let first = after[0];
            assert!(
                after.iter().all(|l| *l == first),
                "node {i}: every message since shaping is one cell ({first} bytes): {:?}",
                after.iter().collect::<std::collections::BTreeSet<_>>()
            );
        }
    }

    async fn shutdown(self) {
        for m in self.meshes {
            m.shutdown(Duration::from_secs(2)).await;
        }
    }
}

/// Room chat on the real store, over a shaped link: a member writes a room
/// chat row, persist's audience read answers Yes for the other member's node
/// and a named No (`audience_not_in_audience`) for a node outside the room, the
/// member's store HOLDS the row, and everything either end sent from replication
/// on was one cell. (Before persist 62.0.0 placed room rows from the room's
/// roster this answered `Undecided` and the row waited; this test is that
/// witness, flipped.)
#[tokio::test]
async fn persist_adapter_room_chat_rows_deliver_to_a_member_in_cells_and_not_to_a_non_member() {
    use ciris_persist::ask::produce::{content_row, ContentFacts, GroupKind, Pen, RoomVoice};
    use ciris_persist::federation::edition2::produce::signer_identity;
    use ciris_verify_core::cde::Value;
    let p = shaped_pair(0xe5, 0xe6, 93).await;
    let outsider = real_node(0xe9).await;
    let (text, _group, head) = found_room_with_head(&p.a, &p.b).await;
    // Exactly one LIVE replication session per end: started minus ended. Both
    // ends may dial at once (the session config here settles nothing), in
    // which case one end starts a session on the link the duplicate rule then
    // closes; that session ends, and `started` alone reads 2.
    let live = |m: &crate::mesh::node::MeshHandle| {
        let t = m.metrics_totals();
        let n = |k: &str| t.get(k).copied().unwrap_or(0);
        n("mesh_node_repl_started").saturating_sub(n("mesh_node_repl_ended"))
    };
    for _ in 0..60 * 20 {
        if p.meshes.iter().all(|m| live(m) == 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        p.meshes.iter().all(|m| live(m) == 1),
        "one live replication session at both ends: A {:?} B {:?}",
        p.meshes[0].metrics_totals(),
        p.meshes[1].metrics_totals()
    );
    eprintln!(
        "counters after the wait: A {:?} B {:?}",
        p.meshes[0].metrics_totals(),
        p.meshes[1].metrics_totals()
    );
    let marks = p.marks();
    let (kid, iss) = signer_identity(&p.a.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &text,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    };
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("hello".into()),
    )]);
    let draft = content_row(&pen, "chat:message:v1", &body, &facts).expect("a draft");
    let statement =
        p.a.store
            .engine
            .sign_blind_draft(&draft)
            .await
            .expect("signed");
    p.a.store
        .put(Arc::from(&statement[..]), None)
        .await
        .unwrap();
    p.meshes[0].store_changed();
    let id = p.a.store.id_of(&statement).await.unwrap().unwrap().0;
    // The audience: Yes for the member's node, a named No for a node outside.
    assert_eq!(
        p.a.store
            .may_receive(&PeerRef::new(&p.b.key), &id)
            .await
            .unwrap(),
        crate::store_port::MayReceive::Yes
    );
    let outside =
        p.a.store
            .may_receive(&PeerRef::new(&outsider.key), &id)
            .await
            .unwrap();
    assert!(
        matches!(outside, crate::store_port::MayReceive::No(_)),
        "{outside:?}"
    );
    until("the member's store holds the row", 120, || async {
        p.b.store.has(&id).await.unwrap()
    })
    .await;
    assert!(
        !outsider.store.has(&id).await.unwrap(),
        "a non-member gets nothing"
    );
    p.assert_only_cells_since(marks);
    p.shutdown().await;
}

/// Would catch shaped rows that do not deliver on the real store: two
/// offering nodes agree shaping; one writes rows of a kind the store DOES
/// decide (founding rosters of rooms of its own, one carrying a body bigger
/// than a cell so it crosses as fragments); the other's real store holds them,
/// in order; after shaping resolved, every message either end put on the link
/// was exactly one cell, so nothing crossed unshaped.
#[tokio::test]
async fn persist_adapter_shaped_rows_deliver_in_order_and_cross_only_in_cells() {
    let p = shaped_pair(0xe7, 0xe8, 94).await;
    shaped_route_rows_cross_in_cells(&p).await;
    p.shutdown().await;
}

/// The body of the shaped-rows witness, on a settled pair: one live
/// replication session at both ends (a crossing may have started one on the
/// link the duplicate rule then closed, so it is started minus ended, not
/// started), then three republished route rows of `a` reach `b` as a chain,
/// and everything either end sent from the settle on was one cell.
async fn shaped_route_rows_cross_in_cells(p: &ShapedPair) {
    use crate::mesh::handshake::StaticDecap as _;
    use ciris_persist::federation::edition2::names::RowId as EngineRow;
    use ciris_persist::federation::edition2::occurrence::{publish_bind, BindTerms, BindTransport};
    assert!(
        p.meshes.iter().all(|m| live_sessions(m) == 1),
        "one live replication session at both ends: A {:?} B {:?}",
        p.meshes[0].metrics_totals(),
        p.meshes[1].metrics_totals()
    );
    let marks = p.marks();
    // Rows of a kind the store DOES decide: the node's own route row,
    // republished three times (each names the one before as its head). Each
    // statement carries a composite signature, so each is bigger than a cell.
    let mut statements: Vec<Vec<u8>> = Vec::new();
    let dir = p.a.store.engine.federation_directory();
    let mut head = EngineRow::of_statement(&p.a.route).expect("the first route row");
    let transit = crate::mesh::handshake::SoftStatic::from_seed(&p.a.seed)
        .public()
        .to_vec();
    for n in 1..=3u64 {
        let terms = BindTerms {
            author: p.a.key.clone(),
            identity_key_id: p.a.key.clone(),
            occurrence_key_id: p.a.key.clone(),
            device_class: "server".into(),
            asserted_at_ms: super::live_tests::now_ms() + n,
            transport: Some(BindTransport {
                reticulum_x25519_pubkey: vec![p.a.seed[0]; 32],
                reticulum_ed25519_pubkey: vec![p.a.seed[0].wrapping_add(1); 32],
                app_name: "ciris.federation".into(),
                aspects: vec!["serve".into()],
                transit_xwing_pubkey: Some(transit.clone()),
                onion_hop_xwing_pubkey: None,
            }),
            head: Some(head),
            cohort_scope: Some("federation".into()),
            ..Default::default()
        };
        let out = publish_bind(dir.as_ref(), Some(&p.a.signer), Some(&p.a.signer), &terms)
            .await
            .unwrap_or_else(|e| panic!("publish_bind: {} / {e}", e.kind()));
        assert!(out.landed, "the republished route row lands");
        let bytes = out.own_voice.expect("its statement");
        head = EngineRow::of_statement(&bytes).expect("a row id");
        let raw = ciris_persist::ask::audience::may_receive(dir.as_ref(), &head, &p.b.key).await;
        assert!(
            matches!(raw, Ok(ciris_persist::ask::audience::MayReceive::Yes)),
            "the store decides a route row: {raw:?}"
        );
        statements.push(bytes);
        p.meshes[0].store_changed();
    }
    assert!(
        statements.iter().any(|s| s.len() > 1_400),
        "one row is bigger than a cell"
    );
    for (n, bytes) in statements.iter().enumerate() {
        let id = p.b.store.id_of(bytes).await.unwrap().expect("an id").0;
        until(&format!("b holds row {n}"), 120, || async {
            p.b.store.has(&id).await.unwrap()
        })
        .await;
    }
    // The chain is applied as a chain: replication hands rows over in the
    // order the receiver's Wants and applies land, which is not the sender's
    // order, but the head each row names is what decides: b reads a's route
    // as the LAST row, the one the others lead to.
    let last =
        ciris_persist::federation::edition2::names::RowId::of_statement(statements.last().unwrap())
            .unwrap();
    let mut in_force = None;
    for _ in 0..600 {
        if let Ok(crate::store_port::RouteAnswer::Usable { route, .. }) =
            p.b.store
                .node_route(
                    &PeerRef::new(&p.a.key),
                    i64::try_from(super::live_tests::now_ms()).unwrap(),
                )
                .await
        {
            if route.row_id.0 == last.0 {
                in_force = Some(route.row_id);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(in_force.is_some(), "b reads a's newest route row in force");
    p.assert_only_cells_since(marks);
    assert_eq!(p.meshes[0].shaped_links(), 1);
}

/// A crossing whose second dial is slow to reach the far end. Both ends
/// prefer each other, so both dial at start; the `late` end's dial is held at
/// its layer until the first link is shaped and carries a replication session
/// at both ends (where the harness once called the pair settled, and took its
/// marks), then let go. The pair is not settled while that dial is held, and
/// once it is, the survivor replicates at both ends and from there both ends
/// send only cells.
async fn late_crossing(seed_a: u8, seed_b: u8, net_seed: u64, late_wins: bool) {
    let (a, b) = (real_node(seed_a).await, real_node(seed_b).await);
    // Rule 1 of the dial policy: of two links with different diallers, the
    // one whose dialler has the lower destination hash is kept.
    let late = usize::from((b.dest < a.dest) == late_wins);
    let p = shaped_pair_unsettled(a, b, net_seed, true, Some(late)).await;
    until(
        "the first link is shaped and replicating at both ends",
        60,
        || async {
            p.meshes
                .iter()
                .all(|m| m.open_links() == 1 && m.shaped_links() == 1 && live_sessions(m) == 1)
        },
    )
    .await;
    assert!(
        !p.settled(),
        "a dial the late end started and has not made is a link still to come"
    );
    p.release_dials();
    until(
        "one shaped link, replicating, and no link in bring-up at either end",
        60,
        || async { p.settled() },
    )
    .await;
    let started: Vec<u64> = p
        .meshes
        .iter()
        .map(|m| {
            m.metrics_totals()
                .get("mesh_node_repl_started")
                .copied()
                .unwrap_or(0)
        })
        .collect();
    // The late link kept: the first link's session ended at both ends and one
    // started on the survivor. The late link closed: the first session runs on.
    let want = if late_wins { [2, 2] } else { [1, 1] };
    assert_eq!(
        started,
        want,
        "sessions started per end: A {:?} B {:?}",
        p.meshes[0].metrics_totals(),
        p.meshes[1].metrics_totals()
    );
    shaped_route_rows_cross_in_cells(&p).await;
    p.shutdown().await;
}

/// The late dial of a crossing wins the duplicate rule: the first link,
/// already shaped and replicating, is folded onto the late one. The pair is
/// settled only after the fold; replication restarts on the survivor at both
/// ends, and rows then cross as cells only.
#[tokio::test]
async fn persist_adapter_a_late_crossing_dial_that_wins_folds_replication_onto_the_survivor() {
    Box::pin(late_crossing(0xf1, 0xf2, 95, true)).await;
}

/// The late dial of a crossing loses the duplicate rule: its link is closed in
/// bring-up. The pair is settled only after that close (its handshake is not
/// a cell); the first session runs on, and rows cross as cells only.
#[tokio::test]
async fn persist_adapter_a_late_crossing_dial_that_loses_is_closed_before_the_pair_settles() {
    Box::pin(late_crossing(0xf3, 0xf4, 96, false)).await;
}

/// A code naming `kid` and B's transport keys, as the text a person scans.
fn node_code_of(kid: [u8; 32], seed: u8) -> crate::store_port::ContactCode {
    use ciris_verify_core::edition2::fedcode::{Endpoint, FedCodeE2};
    let mut id = [0u8; 64];
    id[..32].copy_from_slice(&[seed; 32]);
    id[32..].copy_from_slice(&[seed.wrapping_add(1); 32]);
    let code = FedCodeE2::node(
        kid,
        Endpoint {
            transport_identity: id,
            hints: vec![],
        },
    );
    crate::store_port::ContactCode::new(code.encode().expect("a code").as_bytes())
}

/// Two real nodes on `MemNet`, B reachable only by its transport keys.
async fn code_world() -> (
    RealNode,
    RealNode,
    crate::mesh::node::MeshHandle,
    crate::mesh::node::MeshHandle,
) {
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::PeerKeys;
    use crate::mesh::node::Mesh;
    let net = MemNet::new(93);
    let (a, b) = (real_node(0xe5).await, real_node(0xe6).await);
    let keys = PeerKeys {
        reticulum_x25519: [0xe6; 32],
        reticulum_ed25519: [0xe7; 32],
    };
    let ma = Mesh::start(super::live_tests::mesh_config(
        &a,
        super::live_tests::layer_of(&net, &a),
        vec![],
    ))
    .await
    .unwrap();
    let mb = Mesh::start(super::live_tests::mesh_config(
        &b,
        net.node_with_keys(b.dest, keys),
        vec![],
    ))
    .await
    .unwrap();
    (a, b, ma, mb)
}

/// The persist-adapter twin of
/// `node_a_code_with_bs_keys_dials_b_with_no_route_heard_and_the_link_keys`:
/// A holds only B's node code (B's kid and transport keys). The real store
/// decodes it and records the dial hint, the dial keys the link by B's
/// transport identity, the real store anchors B's hello against the code (B's
/// own key record and bind), and both ends attribute each other with no
/// `code_*` refusal booked.
#[tokio::test]
async fn persist_adapter_a_node_code_with_bs_keys_dials_b_and_the_link_keys() {
    let (a, b, ma, mb) = code_world().await;
    let code = node_code_of(b.kid, 0xe6);
    ma.dial_contact_code(&code).await.expect("dialled");
    until("a and b attribute each other", 30, || async {
        ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key))
    })
    .await;
    // The real store recorded the hint under B's identity-ref.
    let held = a
        .store
        .engine
        .dial_hints_for(&b.key)
        .await
        .unwrap()
        .expect("the hint is held");
    assert_eq!(held.transport_identity[..32], [0xe6; 32]);
    assert!(ma.refusal_totals().keys().all(|t| !t.starts_with("code_")));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a hello admitted against a code that names another node: the
/// real store answers `code_node_key_mismatch` by name and stores nothing of
/// the hello. Asked of the port directly with B's own hello (its key record
/// and route) against a code for A's kid.
#[tokio::test]
async fn persist_adapter_a_code_that_does_not_match_the_hello_is_refused_by_name() {
    use crate::store_port::AnchorOutcome;
    let (a, b) = (real_node(0xe8).await, real_node(0xe9).await);
    let hello: Vec<(RowId, Arc<[u8]>)> = vec![
        (RowId([1; 32]), Arc::from(&b.record[..])),
        (RowId([2; 32]), Arc::from(&b.route[..])),
    ];
    // The code names A; the hello is B's.
    let wrong = node_code_of(a.kid, 0xe9);
    assert_eq!(
        a.store.admit_dialled_hello(&wrong, &hello).await.unwrap(),
        AnchorOutcome::Refused {
            token: "code_node_key_mismatch"
        }
    );
    // The code names B: B's own hello anchors to B.
    let right = node_code_of(b.kid, 0xe9);
    assert_eq!(
        a.store.admit_dialled_hello(&right, &hello).await.unwrap(),
        AnchorOutcome::Anchored {
            peer: PeerRef::new(&b.key)
        }
    );
}

/// A user code's owner check, refused by name: the owner key record offered is
/// not the code's identity's own, so the real store answers
/// `code_owner_mismatch` and stores nothing. (The admitting case needs an owner
/// binding signed by two keys; it is not built here.)
#[tokio::test]
async fn persist_adapter_an_owner_record_that_is_not_the_codes_identity_is_refused_by_name() {
    use crate::store_port::OwnerOutcome;
    use ciris_verify_core::edition2::fedcode::{Endpoint, FedCodeE2};
    let (a, b, u) = (
        real_node(0xea).await,
        real_node(0xeb).await,
        real_node(0xec).await,
    );
    let node = ciris_verify_core::edition2::fedcode::EmbeddedNode {
        kid: b.kid,
        endpoint: Endpoint {
            transport_identity: [0xeb; 64],
            hints: vec![],
        },
    };
    let code = FedCodeE2::user(u.kid, vec![node]);
    let code = crate::store_port::ContactCode::new(code.encode().unwrap().as_bytes());
    // B's key record is offered as the owner's.
    let got = a
        .store
        .admit_contact_owner(&code, &b.record, &[Arc::from(&b.route[..])])
        .await
        .unwrap();
    assert_eq!(
        got,
        OwnerOutcome::Refused {
            token: "code_owner_mismatch"
        }
    );
}

/// Would catch the mapping of an erased row's re-offer as an error or a
/// retry: `Dropped` is a named, final outcome, not a fault.
#[test]
fn persist_adapter_a_dropped_statement_is_a_named_final_outcome() {
    use super::{outcome_from, Mapped, ROW_DROPPED_ERASED};
    use crate::store_port::{PutOutcome, RefusalName};
    use ciris_persist::federation::edition2::ingest::StatementOutcome;
    use ciris_persist::federation::edition2::names::RowId as ERow;
    let got = outcome_from(&StatementOutcome::Dropped {
        row_id: ERow([3; 32]),
        new: false,
    });
    assert_eq!(
        got,
        Mapped::Done(PutOutcome::Refused {
            name: RefusalName::new(ROW_DROPPED_ERASED),
            retryable: false
        })
    );
}

/// Would catch owner rows the real store admits but does not resolve: a user
/// code names owner U (a `user`-role key record) and node C; U's key record
/// and the two-voice owner binding of C go through the adapter's
/// `admit_contact_owner`, the rows are admitted and the Kernel's owner reading
/// names U as C's one owner (`resolved`).
#[tokio::test]
async fn persist_adapter_owner_rows_of_a_user_code_resolve() {
    use crate::store_port::OwnerOutcome;
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
    use ciris_persist::federation::edition2::produce::signer_identity;
    use ciris_verify_core::edition2::fedcode::{EmbeddedNode, Endpoint, FedCodeE2};
    let (a, u, c) = (
        real_node(0xed).await,
        real_node_as(0xee, "user").await,
        real_node(0xef).await,
    );
    // A holds C's key record and bind already: the pre-seal answer, through
    // the port.
    let hello: Vec<(RowId, Arc<[u8]>)> = vec![
        (RowId([1; 32]), Arc::from(&c.record[..])),
        (RowId([2; 32]), Arc::from(&c.route[..])),
    ];
    let node_code = node_code_of(c.kid, 0xef);
    assert!(matches!(
        a.store
            .admit_dialled_hello(&node_code, &hello)
            .await
            .unwrap(),
        crate::store_port::AnchorOutcome::Anchored { .. }
    ));
    let (kid_u, iss_u) = signer_identity(&u.signer).await.expect("identity");
    let (kid_c, iss_c) = signer_identity(&c.signer).await.expect("identity");
    let (pen_u, pen_c) = (
        Pen {
            kid: kid_u,
            iss: iss_u,
        },
        Pen {
            kid: kid_c,
            iss: iss_c,
        },
    );
    let draft = owner_binding(
        &pen_u,
        &c.key,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        now_ms(),
    )
    .expect("a binding");
    let by_owner = u
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("owner voice");
    let by_node = c
        .store
        .engine
        .sign_draft(&further_voice(&by_owner, &pen_c).expect("node voice draft"))
        .await
        .expect("node voice");
    let code = FedCodeE2::user(
        u.kid,
        vec![EmbeddedNode {
            kid: c.kid,
            endpoint: Endpoint {
                transport_identity: [0xef; 64],
                hints: vec![],
            },
        }],
    );
    let code = crate::store_port::ContactCode::new(code.encode().unwrap().as_bytes());
    let got = a
        .store
        .admit_contact_owner(
            &code,
            &u.record,
            &[Arc::from(&by_owner[..]), Arc::from(&by_node[..])],
        )
        .await
        .unwrap();
    assert_eq!(got, OwnerOutcome::Admitted { resolved: true });
}

/// #1079: would catch an owner reading that answers a wait as a fault. Node
/// C is owned IN-ROOM by A (an owner binding authored by A, scoped to the
/// room, voiced by C); a room row's audience reaches C through it. Persist
/// 62.8 reads a row only from its proven statements (CC 2.6.1.8 step 8), and
/// its audience lists a node only when the node's owner reading CONCLUDES
/// (`owned_nodes`; a wait is not an answer). In order:
///
/// - (a) C's voice only, C's key record not held: no proven voice, no
///   binding yet. The row answers No, and `voice_readings` names C's key.
/// - (b) C's record lands, A's voice still missing: the room row is still No
///   (not yet A's node), and persist's owner reading of C names NOBODY: a
///   binding in one voice is no binding (CC 3.2, persist 63.4), so a
///   stranger's row naming a node keeps nothing waiting. It is still listed as
///   waiting for A's voice. "Nobody" is no fact to keep: see (c).
/// - (c) A's voice lands: the same reading now names A and C receives.
#[tokio::test]
async fn persist_adapter_a_binding_in_one_voice_names_nobody_and_is_never_a_fault() {
    use crate::store_port::MayReceive;
    use ciris_persist::ask::audience::may_receive as engine_may_receive;
    use ciris_persist::ask::produce::{
        content_row, further_voice, owner_binding, BindingScope, ContentFacts, GroupKind, Pen,
        RoomVoice,
    };
    use ciris_persist::federation::edition2::names::RowId as EngineRow;
    use ciris_persist::federation::edition2::produce::signer_identity;
    use ciris_verify_core::cde::Value;
    // A is a person: only a person's key owns a key (CC 3.2, "Who owns a
    // key"); a key registered as a node owns nothing, in a room or out.
    let (a, b, c) = (
        real_node_as(0xc5, "user").await,
        real_node(0xc6).await,
        real_node(0xc7).await,
    );
    for held in [&a, &b] {
        for r in [&a.record, &b.record] {
            held.store
                .put(Arc::from(&r[..]), None)
                .await
                .expect("a key record is held");
        }
    }
    let (text, _room, head) = found_room_with_head(&a, &b).await;
    let (kid_a, iss_a) = signer_identity(&a.signer).await.expect("identity");
    let (kid_c, iss_c) = signer_identity(&c.signer).await.expect("identity");
    let (pen_a, pen_c) = (
        Pen {
            kid: kid_a,
            iss: iss_a,
        },
        Pen {
            kid: kid_c,
            iss: iss_c,
        },
    );
    // A room row, by A.
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &text,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("hello".into()),
    )]);
    let draft = content_row(&pen_a, "chat:message:v1", &body, &facts).expect("a draft");
    let statement = a
        .store
        .engine
        .sign_blind_draft(&draft)
        .await
        .expect("signed");
    let put = a.store.put(Arc::from(&statement[..]), None).await;
    println!("room row put -> {put:?}");
    let id = a.store.id_of(&statement).await.unwrap().expect("held").0;
    // C's route row reaches A, and C's own key record, which it names, never
    // does.
    let kept = a.store.put(Arc::from(&c.route[..]), None).await;
    println!("C's route row put -> {kept:?}");
    // C owned in-room by A.
    let binding = owner_binding(
        &pen_a,
        &c.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&text),
        now_ms(),
    )
    .expect("a binding");
    let by_owner = a
        .store
        .engine
        .sign_draft(&binding)
        .await
        .expect("owner voice");
    let node_voice = further_voice(&by_owner, &pen_c).expect("node voice draft");
    let by_node = c
        .store
        .engine
        .sign_draft(&node_voice)
        .await
        .expect("node voice");
    // C's voice of the binding only; C's key record is not held yet.
    let out = a.store.put(Arc::from(&by_node[..]), None).await;
    println!("node voice put -> {out:?}");
    let dir = a.store.engine.federation_directory();
    let row = EngineRow::of_statement(&statement).expect("a row");
    let binding_row = EngineRow::of_statement(&by_node).expect("a row");
    let peer_c = PeerRef::new(&c.key);
    // No proven voice: no binding yet. The row answers No, and the reason is
    // named: the node voice waits on C's key (CC 2.6.1.8 step 8).
    let raw = engine_may_receive(dir.as_ref(), &row, &c.key).await;
    println!("engine may_receive for C, no proven voice -> {raw:?}");
    assert!(
        matches!(raw, Ok(ciris_persist::ask::audience::MayReceive::No)),
        "a binding with no proven voice is not held: {raw:?}"
    );
    let no = a.store.may_receive(&peer_c, &id).await.expect("an answer");
    assert!(matches!(no, MayReceive::No(_)), "{no:?}");
    let why = a.store.engine.voice_readings(&binding_row.0).await.unwrap();
    assert!(
        why.iter().any(|(_, r)| matches!(
            r,
            ciris_persist::ask::admit::VoiceReading::Waiting(on) if on.iter().any(|w| w.contains(&c.key))
        )),
        "the node voice waits on C's key: {why:?}"
    );
    // C's key record lands (stated before the binding): the node voice is
    // proven, the owner voice is still missing. Not yet A's node: persist's
    // audience lists a node only when its owner reading CONCLUDES
    // (`owned_nodes`; a wait is not an answer), so the room row is still No.
    let kept = a.store.put(Arc::from(&c.record[..]), None).await;
    println!("C's key record put -> {kept:?}");
    let raw = engine_may_receive(dir.as_ref(), &row, &c.key).await;
    println!("engine may_receive for C, node voice proven -> {raw:?}");
    assert!(
        matches!(raw, Ok(ciris_persist::ask::audience::MayReceive::No)),
        "a half-voiced binding is not yet A's node: {raw:?}"
    );
    let no = a.store.may_receive(&peer_c, &id).await.expect("an answer");
    assert!(matches!(no, MayReceive::No(_)), "{no:?}");
    // The owner reading of C: nobody, never a fault (#1079). No port verb
    // reaches it here: `node_answers_for` answers a node-typed key (A's) No
    // before it reads any owner, so persist's own reading is asked, the
    // binding by id.
    let owner = ciris_persist::ask::seats::owner_reading(
        dir.as_ref(),
        &c.key,
        &[binding_row],
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("the owner reading answers, never a fault");
    println!(
        "owner reading of C, owner voice missing -> {:?}",
        owner.owner
    );
    assert_eq!(owner.owner, None, "a binding in one voice names nobody");
    let waiting = a
        .store
        .engine
        .owner_bindings_pending_for(&std::iter::once(a.key.clone()).collect())
        .await
        .expect("the pending list answers");
    assert_eq!(waiting.len(), 1, "it waits for A's voice: {waiting:?}");
    // A's own key record is answered for C, beside the room row, and the
    // page is not failed by either.
    let record_id = a.store.id_of(&a.record).await.unwrap().expect("held").0;
    let alone = a.store.may_receive(&peer_c, &record_id).await.unwrap();
    let page = a
        .store
        .may_receive_many(&peer_c, &[record_id, id])
        .await
        .expect("the page is answered");
    assert_eq!(page.len(), 2);
    assert_eq!(page[0], alone);
    assert!(matches!(page[1], MayReceive::No(_)), "{page:?}");
    // A's voice lands: the binding concludes and C receives the room row.
    let out = a.store.put(Arc::from(&by_owner[..]), None).await;
    println!("owner voice put -> {out:?}");
    // Asked again with both voices held, the reading names A, the person
    // whose key owns C.
    let owner = ciris_persist::ask::seats::owner_reading(
        dir.as_ref(),
        &c.key,
        &[binding_row],
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("the owner reading answers");
    println!("owner reading of C, both voices -> {:?}", owner.owner);
    assert!(
        owner.owner.is_some(),
        "the first answer was no fact to keep"
    );
    assert_eq!(
        a.store.may_receive(&peer_c, &id).await.expect("an answer"),
        MayReceive::Yes
    );
}

/// Would catch `device_list_owed` left at the trait's default on the real
/// store (`Unavailable`, so a contact was never handed a device list; #1178):
/// it answers from persist's `list_owed` (the Kernel's rule from 63.3), and a
/// peer holding no row a device signed as the person is owed nothing.
#[tokio::test]
async fn persist_adapter_device_list_owed_answers_from_the_store() {
    let (a, b) = (real_node(0xe9).await, real_node(0xea).await);
    let person = person_of(owner_seed(&a)).await;
    for n in [&a, &b] {
        for r in [&a.record, &b.record, &person.record] {
            let _ = n.store.put(Arc::from(&r[..]), None).await;
        }
    }
    let owed = a
        .store
        .device_list_owed(&PeerRef::new(&person.key), &PeerRef::new(&b.key))
        .await
        .expect("the real store answers device_list_owed");
    assert!(
        owed.is_empty(),
        "a peer with no row of the person: {owed:?}"
    );
    let unknown = a
        .store
        .device_list_owed(
            &PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:none"),
            &PeerRef::new(&b.key),
        )
        .await
        .expect("an unknown person is an empty answer, not a wait");
    assert!(unknown.is_empty());
}
