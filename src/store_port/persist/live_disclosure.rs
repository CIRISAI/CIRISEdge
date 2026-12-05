//! Disclosure sets on the REAL persist adapter: a Want is served as the asking
//! peer may read the row (its set rides along), and a replicated row is
//! applied under the peer that handed it over.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;

use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::produce::{
    content_row, file_row, ContentFacts, FileAddress, FileBody, GroupKind, Pen, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId as EngineRowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::erasable::{self, DisclosureSet};
use ciris_verify_core::cde::Value;
use sha2::Digest;

use super::live_call::found_room_with_head;
use super::live_tests::{real_node, RealNode};
use crate::store_port::{PeerRef, PutOutcome, RowId, StatementId, StorePort};

struct Fixture {
    a: RealNode,
    b: RealNode,
    outsider: RealNode,
    /// The bare statement A holds, its ids, and the set it was minted with.
    bare: Vec<u8>,
    id: StatementId,
    row: RowId,
    set: DisclosureSet,
}

/// Two nodes in one private-or-public room (A founded it), an outsider, and
/// a chat row A put WITH its disclosure set.
async fn fixture(seed: u8) -> Fixture {
    fixture_with(seed, 33, false).await
}

/// [`fixture`] whose row is a `file:v1` row (inline bytes) rather than a
/// chat message.
async fn file_fixture(seed: u8) -> Fixture {
    fixture_with(seed, 33, true).await
}

/// [`fixture`] with a blind note of `note_len` bytes.
async fn fixture_with(seed: u8, note_len: usize, file: bool) -> Fixture {
    let (a, b, outsider) = (
        real_node(seed).await,
        real_node(seed + 1).await,
        real_node(seed + 2).await,
    );
    // Each node's key record is held by the other before the room exists.
    for (from, to) in [(&a, &b), (&b, &a), (&a, &outsider), (&b, &outsider)] {
        to.store
            .put(Arc::from(&from.record[..]), None)
            .await
            .unwrap();
    }
    let (text, _group, head) = found_room_with_head(&a, &b).await;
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
        asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    };
    let body = Value::Map(vec![(
        Value::Text("note".into()),
        Value::Text("n".repeat(note_len)),
    )]);
    let blind = if file {
        let bytes = vec![7u8; 600];
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
        file_row(
            &pen,
            FileAddress::Digest(&digest),
            bytes.len() as u64,
            Some(&bytes),
            &FileBody::Public {
                format: "application/octet-stream",
                name: "disclosed-name.bin",
                codec: None,
            },
            &facts,
        )
        .expect("a blind file row")
    } else {
        content_row(&pen, "chat:message:v1", &body, &facts).expect("a blind row")
    };
    assert_eq!(blind.disclosures.disclosures.len(), 1);
    let bare = a
        .store
        .engine
        .sign_draft(&blind.draft)
        .await
        .expect("signed");
    let with_set =
        erasable::with_disclosures(&bare, &blind.disclosures.disclosures).expect("presented");
    a.store
        .put(Arc::from(&with_set[..]), None)
        .await
        .expect("A puts the row with its set");
    let (id, row) = a.store.id_of(&bare).await.unwrap().expect("ids");
    Fixture {
        a,
        b,
        outsider,
        bare,
        id,
        row,
        set: blind.disclosures,
    }
}

fn set_of(bytes: &[u8]) -> DisclosureSet {
    erasable::split(bytes).expect("a statement").1
}

/// The reader gets the statement with its set; the holder's own read is bare.
#[tokio::test]
async fn get_for_peer_presents_the_set_to_a_reader_and_the_bare_statement_to_a_holder() {
    let f = fixture(0xa0).await;
    let held = f.a.store.get(&f.id).await.unwrap().expect("held");
    assert_eq!(&*held.bytes, &f.bare[..], "the held statement is bare");
    assert!(set_of(&held.bytes).is_empty());
    let sent =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.b.key), &f.id)
            .await
            .unwrap()
            .expect("a member is served");
    assert_eq!(sent.statement_id, f.id);
    assert_eq!(sent.row_id, f.row);
    assert_eq!(set_of(&sent.bytes), f.set, "the set rides along");
}

/// An unknown id, a peer outside the audience: one answer, `None`.
#[tokio::test]
async fn an_unknown_id_a_non_audience_peer_and_a_waiting_row_are_answered_identically() {
    let f = fixture(0xa4).await;
    let unknown =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.b.key), &StatementId([7; 32]))
            .await
            .unwrap();
    let stranger =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.outsider.key), &f.id)
            .await
            .unwrap();
    // A peer the engine has never heard of is the same.
    let nobody =
        f.a.store
            .get_for_peer(&PeerRef::new("not-a-key"), &f.id)
            .await;
    // A row the engine holds but answers wait for: the outsider node never
    // held the room's head, so the chat row waits there, parked, for it. The
    // fixture proves the row is waiting (the port names what it waits on)
    // before it asks, so the answer below is not one of the other cases.
    let put = f
        .outsider
        .store
        .put(Arc::from(&f.bare[..]), None)
        .await
        .expect("put");
    assert!(
        matches!(
            &put,
            PutOutcome::Held {
                waiting_on: crate::store_port::WaitKind::MissingRow(_)
            }
        ),
        "the engine keeps the row and parks it on a missing row: {put:?}"
    );
    assert!(
        f.outsider
            .store
            .held_reason(&f.row)
            .await
            .unwrap()
            .is_some(),
        "the port names what the row waits on"
    );
    let waiting = f
        .outsider
        .store
        .get_for_peer(&PeerRef::new(&f.b.key), &f.id)
        .await;
    assert!(unknown.is_none(), "{unknown:?}");
    assert!(stranger.is_none(), "{stranger:?}");
    assert!(matches!(nobody, Ok(None)), "{nobody:?}");
    assert!(matches!(waiting, Ok(None)), "{waiting:?}");
}

/// Each statement of a multi-signer row (the founding) comes back by its own
/// id, and a key record is served by its id, to a member.
#[tokio::test]
async fn each_signer_of_a_multi_signer_row_is_served_by_its_own_statement_id() {
    let f = fixture(0xa8).await;
    let founding = f.a.store.statements_of(&f.row).await.unwrap();
    // The chat row is one statement; the room's founding is the row with two.
    assert_eq!(founding, vec![f.id]);
    let ids = f.a.store.since(None, 1000).await.unwrap();
    let mut multi = 0;
    for item in &ids.items {
        let voices = f.a.store.statements_of(&item.row_id).await.unwrap();
        if voices.len() < 2 {
            continue;
        }
        multi += 1;
        for v in &voices {
            let got =
                f.a.store
                    .get_for_peer(&PeerRef::new(&f.b.key), v)
                    .await
                    .unwrap()
                    .unwrap_or_else(|| panic!("voice {v:?} is served to a member"));
            assert_eq!(got.statement_id, *v);
            assert_eq!(
                f.a.store.id_of(&got.bytes).await.unwrap().map(|x| x.0),
                Some(*v),
                "the bytes served are that voice's own"
            );
        }
    }
    assert!(multi > 0, "the founding has two voices");
}

/// Every Want is served through the by-statement read: a key record (placed
/// at the commons) and a genesis bundle voice come back by their own ids,
/// bytes unchanged.
#[tokio::test]
async fn every_want_including_a_key_record_is_served_through_statement_for_peer_by_statement() {
    let f = fixture(0xac).await;
    let (rec_id, _) = f.a.store.id_of(&f.a.record).await.unwrap().expect("ids");
    let peer = PeerRef::new(&f.outsider.key);
    let got =
        f.a.store
            .get_for_peer(&peer, &rec_id)
            .await
            .unwrap()
            .expect("a key record is served to any peer");
    assert_eq!(&*got.bytes, &f.a.record[..]);
    let via_engine =
        f.a.store
            .engine
            .statement_for_peer_by_statement(&f.outsider.key, &rec_id.0)
            .await
            .unwrap()
            .expect("the engine serves it");
    assert_eq!(via_engine, &*got.bytes);
}

/// A genesis bundle voice is public: served by its own statement id.
#[tokio::test]
async fn a_genesis_bundle_voice_is_served_by_its_own_statement_id() {
    let f = fixture(0xb0).await;
    let accord =
        f.a.store
            .accord_set(1000, 4 * 1024 * 1024)
            .await
            .expect("the accord set");
    let mut served = 0;
    for item in accord.items.iter().filter(|i| i.object_id.is_some()) {
        let got = f
            .a
            .store
            .get_for_peer(&PeerRef::new(&f.outsider.key), &item.statement_id)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("bundle voice {:?} is served to anyone", item.statement_id));
        assert_eq!(got.statement_id, item.statement_id);
        assert_eq!(&*got.bytes, &item.bytes[..]);
        served += 1;
    }
    assert!(served > 0, "the baked genesis has a bundle");
}

/// THE WITNESS. A private chat row put with its set on A reaches B through
/// the port as the mesh moves it (`get_for_peer` on A, `apply` naming A on
/// B), and B reads the set; a node outside the room is given nothing.
#[tokio::test]
async fn persist_adapter_a_disclosure_set_reaches_a_reader_and_not_a_holder() {
    let f = fixture(0xb4).await;
    let sent =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.b.key), &f.id)
            .await
            .unwrap()
            .expect("served to the reader");
    let out =
        f.b.store
            .apply(&PeerRef::new(&f.a.key), sent.bytes.clone(), f.row)
            .await
            .expect("B applies the row");
    assert!(
        matches!(out, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
        "{out:?}"
    );
    let got =
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .expect("B's fetch");
    assert_eq!(got, Fetched::Disclosed(f.set.clone()), "B reads the body");
    // What B holds is the bare statement; the set is kept beside it.
    let held = f.b.store.get(&f.id).await.unwrap().expect("held at B");
    assert_eq!(&*held.bytes, &f.bare[..]);
    // The outsider is given neither the row nor a set.
    assert!(f
        .a
        .store
        .get_for_peer(&PeerRef::new(&f.outsider.key), &f.id)
        .await
        .unwrap()
        .is_none());
}

/// The peer that handed a row over is the one the engine hears it from.
#[tokio::test]
async fn apply_names_the_peer_as_presenter() {
    let f = fixture(0xb8).await;
    let sent =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.b.key), &f.id)
            .await
            .unwrap()
            .expect("served");
    // A stranger handing over the same bytes is not a presenter the audience
    // admits: the row lands, but its set is kept only from a member.
    let from_outsider =
        f.b.store
            .apply(&PeerRef::new(&f.outsider.key), sent.bytes.clone(), f.row)
            .await
            .expect("applied");
    let _ = from_outsider;
    let got =
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .expect("fetch");
    assert_eq!(
        got,
        Fetched::Disclosed(DisclosureSet::default()),
        "a set handed over by a peer outside the audience is not kept"
    );
    f.b.store
        .apply(&PeerRef::new(&f.a.key), sent.bytes, f.row)
        .await
        .expect("applied from the member");
    let got =
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .expect("fetch");
    assert_eq!(got, Fetched::Disclosed(f.set.clone()));
}

// ---- over the mesh: the bulk link and the late reader ----------------------

use std::time::Duration;

use crate::mesh::late_reader::LateReaderConfig;
use crate::mesh::link::mem::MemNet;
use crate::mesh::link::LinkLayer;
use crate::mesh::node::tests::{shaping_on, OneHop};
use crate::mesh::node::{Mesh, MeshHandle};
use crate::mesh::wire::blob::BlobWireConfig;

use super::live_call::{until, WitnessSigner, WitnessVerifier};

struct Net {
    f: Fixture,
    ma: MeshHandle,
    mb: MeshHandle,
}

/// The fixture's two nodes, run as meshes over a shaped pair with a bulk link
/// beside it and the blob wire on, with A holding a blind row whose set is
/// `note_len` bytes long, and B holding the row bare.
async fn net(seed: u8, net_seed: u64, note_len: usize, late: bool) -> Net {
    let f = fixture_with(seed, note_len, false).await;
    // B holds the row bare before replication starts: replication offers a
    // held row nothing, so only the late reader or a fetch can bring the set.
    f.b.store
        .put(Arc::from(&f.bare[..]), None)
        .await
        .expect("B holds the row bare");
    let mesh_net = MemNet::new(net_seed);
    let mut meshes = Vec::new();
    for (i, n) in [&f.a, &f.b].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: mesh_net.node_with_keys(
                n.dest,
                crate::mesh::link::PeerKeys {
                    reticulum_x25519: n.seed,
                    reticulum_ed25519: [n.seed[0].wrapping_add(1); 32],
                },
            ),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![f.b.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.blob = Some(BlobWireConfig::default());
        cfg.signer = Arc::new(WitnessSigner(n.record.clone()));
        cfg.verifier = Arc::new(WitnessVerifier);
        cfg.wire.late_reader = late.then(|| LateReaderConfig {
            pass_gap_ms: 100,
            gap_ms: 300,
            ..LateReaderConfig::default()
        });
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    let mb = meshes.pop().unwrap();
    let ma = meshes.pop().unwrap();
    until("both know each other, shaped", 60, || async {
        ma.knows_peer(&PeerRef::new(&f.b.key))
            && mb.knows_peer(&PeerRef::new(&f.a.key))
            && ma.shaped_links() == 1
            && mb.shaped_links() == 1
    })
    .await;
    let started = |m: &MeshHandle| {
        m.metrics_totals()
            .get("mesh_bulk_repl_started")
            .copied()
            .unwrap_or(0)
    };
    until("the bulk link carries replication", 60, || async {
        started(&ma) >= 1 && started(&mb) >= 1
    })
    .await;
    std::mem::forget(mesh_net);
    Net { f, ma, mb }
}

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// A set over 16 KiB is served bare in the row and moves on the bulk link: B
/// fetches it from A, and persist admits it from A as the presenter.
#[tokio::test]
async fn a_member_fetches_a_set_over_16_kib_on_the_bulk_link_and_persist_admits_it() {
    let n = net(0xc0, 97, 20_000, false).await;
    let f = &n.f;
    let reader = PeerRef::new(&f.b.key);
    // Over 16 KiB, the row travels bare to the reader.
    let sent =
        f.a.store
            .get_for_peer(&reader, &f.id)
            .await
            .unwrap()
            .unwrap();
    assert!(set_of(&sent.bytes).is_empty(), "a big set is not inlined");
    f.b.store
        .put(Arc::from(&f.bare[..]), None)
        .await
        .expect("B holds the row bare");
    let before =
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .unwrap();
    assert_eq!(before, Fetched::Disclosed(DisclosureSet::default()));
    assert_eq!(n.mb.fetch_disclosures(f.row).await, 1);
    until("B holds the set", 60, || async {
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .is_ok_and(|g| g == Fetched::Disclosed(f.set.clone()))
    })
    .await;
    assert_eq!(total(&n.mb, "mesh_disclosure_set_kept"), 1);
    assert_eq!(total(&n.ma, "mesh_disclosure_fetch_served"), 1);
    // The outsider fetches nothing: it holds no bulk link and no row.
    n.ma.shutdown(Duration::from_secs(2)).await;
    n.mb.shutdown(Duration::from_secs(2)).await;
}

/// A late reader: B holds the row bare, may now read its set (a member of the
/// room), asks its peer for the row again, and A presents it with the set.
#[tokio::test]
async fn a_late_reader_gets_the_set_from_the_peer_that_holds_it() {
    let n = net(0xc4, 98, 200, true).await;
    let f = &n.f;
    n.mb.store_changed();
    until("B holds the set", 60, || async {
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .is_ok_and(|g| g == Fetched::Disclosed(f.set.clone()))
    })
    .await;
    assert!(total(&n.mb, "mesh_disclosure_rewant") >= 1);
    n.ma.shutdown(Duration::from_secs(2)).await;
    n.mb.shutdown(Duration::from_secs(2)).await;
}

/// The same two-node witness for a FILE row: A writes a blinded `file:v1`
/// row, B is served the row WITH its sealed disclosure, applies it from A as
/// presenter, and holds the set; an outsider is served the bare row.
#[tokio::test]
async fn a_blinded_file_row_reaches_a_member_with_its_set_and_an_outsider_without() {
    let f = file_fixture(0xd0).await;
    assert!(!f.set.disclosures.is_empty(), "a file row blinds members");
    let sent =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.b.key), &f.id)
            .await
            .unwrap()
            .expect("served to a member");
    assert_eq!(set_of(&sent.bytes), f.set, "the member gets the set");
    let bare =
        f.a.store
            .get_for_peer(&PeerRef::new(&f.outsider.key), &f.id)
            .await
            .unwrap();
    assert!(bare.is_none_or(|s| set_of(&s.bytes).is_empty()));
    f.b.store
        .apply(&PeerRef::new(&f.a.key), sent.bytes, f.row)
        .await
        .expect("applied from A");
    let got =
        f.b.store
            .engine
            .fetch_disclosures(&f.b.key, &EngineRowId(f.row.0))
            .await
            .expect("fetch");
    assert_eq!(got, Fetched::Disclosed(f.set.clone()), "B can open it");
}

// ---- the late reader, witnessed by what it claims ---------------------------

/// [`Fixture`] with the room's group text and founding row.
struct RoomFixture {
    f: Fixture,
    group: String,
    founding: RowId,
}

/// [`fixture_with`] for a chat row, keeping the room's names.
async fn room_fixture(seed: u8) -> RoomFixture {
    let (a, b, outsider) = (
        real_node(seed).await,
        real_node(seed + 1).await,
        real_node(seed + 2).await,
    );
    for (from, to) in [(&a, &b), (&b, &a), (&a, &outsider), (&b, &outsider)] {
        to.store
            .put(Arc::from(&from.record[..]), None)
            .await
            .unwrap();
    }
    let (text, _group, head) = found_room_with_head(&a, &b).await;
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
        asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    };
    let body = Value::Map(vec![(
        Value::Text("note".into()),
        Value::Text("n".repeat(200)),
    )]);
    let blind = content_row(&pen, "chat:message:v1", &body, &facts).expect("a blind row");
    let bare = a
        .store
        .engine
        .sign_draft(&blind.draft)
        .await
        .expect("signed");
    let with_set =
        erasable::with_disclosures(&bare, &blind.disclosures.disclosures).expect("presented");
    a.store
        .put(Arc::from(&with_set[..]), None)
        .await
        .expect("A puts the row with its set");
    let (id, row) = a.store.id_of(&bare).await.unwrap().expect("ids");
    RoomFixture {
        f: Fixture {
            a,
            b,
            outsider,
            bare,
            id,
            row,
            set: blind.disclosures,
        },
        group: text,
        founding: RowId(head.0),
    }
}

/// Every statement of `row` held at `from`, put at `to`.
async fn copy_statements(from: &RealNode, to: &RealNode, row: &RowId) {
    for id in from.store.statements_of(row).await.unwrap() {
        let bytes = from.store.get(&id).await.unwrap().expect("held").bytes;
        to.store.put(bytes, None).await.unwrap();
    }
}

/// Whether `node` holds `set` for `row`, read as its own key.
async fn holds_set(node: &RealNode, row: &RowId, set: &DisclosureSet) -> bool {
    node.store
        .engine
        .fetch_disclosures(&node.key, &EngineRowId(row.0))
        .await
        .is_ok_and(|g| g == Fetched::Disclosed(set.clone()))
}

/// Meshes for `x` and `y` over a shaped pair with a bulk link beside it, the
/// blob wire on, `y`'s late reader on (fast gaps), `x` dialling `y`.
async fn late_pair(x: &RealNode, y: &RealNode, net_seed: u64) -> (MeshHandle, MeshHandle) {
    let mesh_net = MemNet::new(net_seed);
    let mut meshes = Vec::new();
    for (i, n) in [x, y].into_iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: mesh_net.node_with_keys(
                n.dest,
                crate::mesh::link::PeerKeys {
                    reticulum_x25519: n.seed,
                    reticulum_ed25519: [n.seed[0].wrapping_add(1); 32],
                },
            ),
        });
        let mut cfg =
            super::live_tests::mesh_config(n, layer, if i == 0 { vec![y.dest] } else { vec![] });
        cfg.shaping = shaping_on();
        cfg.wire.blob = Some(BlobWireConfig::default());
        cfg.signer = Arc::new(WitnessSigner(n.record.clone()));
        cfg.verifier = Arc::new(WitnessVerifier);
        cfg.wire.late_reader = (i == 1).then(|| LateReaderConfig {
            pass_gap_ms: 100,
            gap_ms: 300,
            last_try_ms: 600,
            ..LateReaderConfig::default()
        });
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    let my = meshes.pop().unwrap();
    let mx = meshes.pop().unwrap();
    until("both know each other, shaped", 60, || async {
        mx.knows_peer(&PeerRef::new(&y.key))
            && my.knows_peer(&PeerRef::new(&x.key))
            && mx.shaped_links() == 1
            && my.shaped_links() == 1
    })
    .await;
    std::mem::forget(mesh_net);
    (mx, my)
}

/// Finding 11, said in full: B holds the row BARE first (its store has no
/// disclosure for it, and lists it wanted); B's late reader asks for it again;
/// A, B's only peer, serves it WITH the set (presented, under 16 KiB, so no
/// fetch runs); B applies it and opens it.
#[tokio::test]
async fn a_late_reader_holds_a_row_bare_and_its_re_want_brings_the_set_from_a() {
    let f = fixture_with(0xd4, 200, false).await;
    f.b.store
        .put(Arc::from(&f.bare[..]), None)
        .await
        .expect("B holds the row bare");
    assert!(!holds_set(&f.b, &f.row, &f.set).await, "bare first");
    let (wanted, _) =
        f.b.store
            .disclosures_wanted_since(None, 10_000)
            .await
            .unwrap();
    assert!(wanted.contains(&f.row), "and wanted by B");
    let (ma, mb) = late_pair(&f.a, &f.b, 101).await;
    until("B holds the set", 60, || async {
        holds_set(&f.b, &f.row, &f.set).await
    })
    .await;
    assert!(total(&mb, "mesh_disclosure_rewant") >= 1, "B re-wanted it");
    assert!(
        total(&ma, "mesh_disclosure_presented") >= 1,
        "A served it with the set"
    );
    assert_eq!(total(&mb, "mesh_disclosure_late_fetch"), 0, "no fetch");
    assert_eq!(total(&ma, "mesh_disclosure_fetch_served"), 0, "no fetch");
    assert_eq!(mb.peers().iter().filter(|p| p.peer.is_some()).count(), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// T2, live: node O holds A's row bare and may NOT read it (not in the room);
/// then an in-room owner binding of O, authored by A and voiced by O, lands at
/// O: what O may read changed, the late reader takes a lap from the front
/// (the row was held before), finds the row, gets its set from A, and opens
/// it.
#[tokio::test]
async fn a_binding_that_lets_a_node_read_a_row_it_held_bare_brings_the_set() {
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope};
    let RoomFixture { f, group, founding } = room_fixture(0xd8).await;
    let o = &f.outsider;
    // A holds O's key record (O holds A's already); O holds the room's
    // founding row, so the room resolves there, and the row, bare.
    f.a.store.put(Arc::from(&o.record[..]), None).await.unwrap();
    copy_statements(&f.a, o, &founding).await;
    o.store
        .put(Arc::from(&f.bare[..]), None)
        .await
        .expect("O holds the row bare");
    let (wanted, _) = o
        .store
        .disclosures_wanted_since(None, 10_000)
        .await
        .unwrap();
    assert!(!wanted.contains(&f.row), "O may not read it yet");
    let (ma, mo) = late_pair(&f.a, o, 103).await;
    let laps = total(&mo, "mesh_disclosure_late_lap");
    // The binding: A owns O in the room; O voices it.
    let (kid_a, iss_a) = signer_identity(&f.a.signer).await.expect("identity");
    let (kid_o, iss_o) = signer_identity(&o.signer).await.expect("identity");
    let draft = owner_binding(
        &Pen {
            kid: kid_a,
            iss: iss_a,
        },
        &o.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&group),
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    )
    .expect("a binding");
    let by_a =
        f.a.store
            .engine
            .sign_draft(&draft)
            .await
            .expect("A's voice");
    let o_voice = further_voice(
        &by_a,
        &Pen {
            kid: kid_o,
            iss: iss_o,
        },
    )
    .expect("O's voice draft");
    let by_o = o
        .store
        .engine
        .sign_draft(&o_voice)
        .await
        .expect("O's voice");
    for st in [&by_a, &by_o] {
        f.a.store.put(Arc::from(&st[..]), None).await.unwrap();
        o.store.put(Arc::from(&st[..]), None).await.unwrap();
    }
    let (now_wanted, _) = o
        .store
        .disclosures_wanted_since(None, 10_000)
        .await
        .unwrap();
    assert!(now_wanted.contains(&f.row), "O may read it now");
    // The binding landed at O (a local write): the store changed.
    mo.store_changed();
    until("O holds the set", 60, || async {
        holds_set(o, &f.row, &f.set).await
    })
    .await;
    assert!(
        total(&mo, "mesh_disclosure_late_lap") > laps,
        "the binding took a lap"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mo.shutdown(Duration::from_secs(2)).await;
}

/// Pins what [`crate::mesh::late_reader::wanted_now`] leans on at this
/// persist pin: `disclosures_wanted_since(cursor, limit)` reads exactly
/// `limit` statements SCANNED after the cursor (wanted or not), and returns
/// the last one scanned. If persist ever counted rows listed instead, this
/// turns red before the point check silently widens.
#[tokio::test]
async fn the_wanted_scan_reads_exactly_limit_statements() {
    let f = fixture(0xdc).await;
    // B holds the row bare (wanted) among its other statements.
    f.b.store.put(Arc::from(&f.bare[..]), None).await.unwrap();
    let (all, _) =
        f.b.store
            .disclosures_wanted_since(None, 100_000)
            .await
            .unwrap();
    assert_eq!(all, vec![f.row], "one wanted row");
    // Walk one statement at a time: each read moves the cursor by exactly one
    // held statement, and only the row's own statement lists it.
    let mut cursor = None;
    let mut steps = 0;
    let mut listed = 0;
    loop {
        let (rows, next) = f.b.store.disclosures_wanted_since(cursor, 1).await.unwrap();
        if next == cursor {
            break;
        }
        steps += 1;
        if !rows.is_empty() {
            assert_eq!(next, Some(f.id.0), "listed at its own statement");
            listed += 1;
        }
        cursor = next;
    }
    assert_eq!(listed, 1);
    assert!(steps > 1, "the store holds other statements: {steps}");
    // And the point check reads exactly the statement asked about.
    assert_eq!(
        crate::mesh::late_reader::wanted_now(f.b.store.as_ref(), &f.id)
            .await
            .unwrap(),
        Some(f.row)
    );
}

/// The feed tail at this pin: a statement admitted just before the tail is
/// read is still in the feed read from the tail (the tail sits a minute
/// below now, and persist never stamps an admission below one handed out).
#[tokio::test]
async fn an_admission_just_before_the_tail_is_read_is_still_checked() {
    let f = fixture(0xe0).await;
    f.b.store.put(Arc::from(&f.bare[..]), None).await.unwrap();
    let tail = f.b.store.feed_tail().await.unwrap().expect("a tail");
    let page = f.b.store.since(Some(tail), 1_000).await.unwrap();
    assert!(
        page.items.iter().any(|i| i.statement_id == f.id),
        "the row admitted just before is read from the tail"
    );
}

/// The reading-rights digest at this pin moves with each input it reads and
/// not with rows that do not concern this node. Watched at O (not in A and
/// B's room): a stranger's key record and the room's founding roster (a room
/// O is not in) leave it; a membership proposal naming O, an in-room owner
/// binding of O in A's voice, and O's own second voice each move it.
#[tokio::test]
async fn the_reading_rights_digest_moves_with_each_input_and_not_with_unrelated_rows() {
    use ciris_persist::ask::produce::{
        further_voice, owner_binding, propose_member, BindingScope, Proposal,
    };
    let RoomFixture { f, group, founding } = room_fixture(0xe4).await;
    let o = &f.outsider;
    let digest = || async { o.store.reading_rights_fingerprint().await.unwrap() };
    let base = digest().await;
    // Unrelated: a stranger's key record; a roster of a room O is not in.
    let stranger = real_node(0xe8).await;
    o.store
        .put(Arc::from(&stranger.record[..]), None)
        .await
        .unwrap();
    assert_eq!(digest().await, base, "a stranger's key record");
    copy_statements(&f.a, o, &founding).await;
    assert_eq!(digest().await, base, "a roster of a room O is not in");
    let (kid_a, iss_a) = signer_identity(&f.a.signer).await.expect("identity");
    let pen_a = Pen {
        kid: kid_a,
        iss: iss_a,
    };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    // A membership row about O's key.
    let proposal = propose_member(
        &pen_a,
        &o.key,
        &Proposal {
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: now,
            expires_at_ms: now + 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("a proposal");
    let signed =
        f.a.store
            .engine
            .sign_draft(&proposal)
            .await
            .expect("signed");
    o.store.put(Arc::from(&signed[..]), None).await.unwrap();
    let with_proposal = digest().await;
    assert_ne!(with_proposal, base, "a membership row about O");
    // An owner binding of O, in A's voice, then O's own.
    let draft = owner_binding(
        &pen_a,
        &o.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&group),
        now,
    )
    .expect("a binding");
    let by_a =
        f.a.store
            .engine
            .sign_draft(&draft)
            .await
            .expect("A's voice");
    o.store.put(Arc::from(&by_a[..]), None).await.unwrap();
    let with_binding = digest().await;
    assert_ne!(with_binding, with_proposal, "a binding about O");
    let (kid_o, iss_o) = signer_identity(&o.signer).await.expect("identity");
    let o_voice = further_voice(
        &by_a,
        &Pen {
            kid: kid_o,
            iss: iss_o,
        },
    )
    .expect("O's voice draft");
    let by_o = o
        .store
        .engine
        .sign_draft(&o_voice)
        .await
        .expect("O's voice");
    o.store.put(Arc::from(&by_o[..]), None).await.unwrap();
    assert_ne!(digest().await, with_binding, "the binding's second voice");
}
