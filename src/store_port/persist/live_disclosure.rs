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
use ciris_persist::ask::produce::{content_row, ContentFacts, GroupKind, Pen, RoomVoice};
use ciris_persist::federation::edition2::names::RowId as EngineRowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::erasable::{self, DisclosureSet};
use ciris_verify_core::cde::Value;

use super::live_call::found_room_with_head;
use super::live_tests::{real_node, RealNode};
use crate::store_port::{PeerRef, PutOutcome, RowId, SetKept, StatementId, StorePort};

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
    Box::pin(fixture_with(seed, 33)).await
}

/// [`fixture`] with a blind note of `note_len` bytes.
async fn fixture_with(seed: u8, note_len: usize) -> Fixture {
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
    let blind = content_row(&pen, "chat:message:v1", &body, &facts).expect("a blind row");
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
    let f = Box::pin(fixture(0xa0)).await;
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
    let f = Box::pin(fixture(0xa4)).await;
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
        matches!(put, PutOutcome::Waiting { .. } | PutOutcome::Held { .. }),
        "the row must be waiting for the fixture to mean anything: {put:?}"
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
    let f = Box::pin(fixture(0xa8)).await;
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
    let f = Box::pin(fixture(0xac)).await;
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
    let f = Box::pin(fixture(0xb0)).await;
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

/// A genesis bundle voice belongs to no row, so `id_of` has no pair of ids
/// for it; `statement_id_of` names it all the same, with the id it is
/// served under. That is the name the mesh checks a `Row` by before the door.
/// Would catch every honest bundle voice arriving unnamed (or, were the
/// check to go by `id_of`, a bundle voice no check could ever name).
#[tokio::test]
async fn a_genesis_bundle_voice_is_named_by_its_statement_id_and_has_no_row() {
    let f = Box::pin(fixture(0xb1)).await;
    let accord =
        f.a.store
            .accord_set(1000, 4 * 1024 * 1024)
            .await
            .expect("the accord set");
    let mut voices = 0;
    for item in accord.items.iter().filter(|i| i.object_id.is_some()) {
        assert_eq!(
            f.a.store.statement_id_of(&item.bytes).await.unwrap(),
            Some(item.statement_id),
            "a bundle voice has the id it is served under"
        );
        assert_eq!(
            f.a.store.id_of(&item.bytes).await.unwrap(),
            None,
            "a bundle voice has no row id"
        );
        voices += 1;
    }
    assert!(voices > 0, "the baked genesis has a bundle");
    // An ordinary row: the same statement id by either verb.
    let (rec_id, _) = f.a.store.id_of(&f.a.record).await.unwrap().expect("ids");
    assert_eq!(
        f.a.store.statement_id_of(&f.a.record).await.unwrap(),
        Some(rec_id)
    );
}

/// THE WITNESS. A private chat row put with its set on A reaches B through
/// the port as the mesh moves it (`get_for_peer` on A, `apply` naming A on
/// B), and B reads the set; a node outside the room is given nothing.
#[tokio::test]
async fn persist_adapter_a_disclosure_set_reaches_a_reader_and_not_a_holder() {
    let f = Box::pin(fixture(0xb4)).await;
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

/// Catches the story of #1230: a device that has just joined gets a room's
/// row with its content before the rows that tie the sender to the room. The
/// engine dropped the content then and nobody offered it again. It waits now,
/// and is kept as soon as the room can be read, with no peer asked.
#[tokio::test]
async fn content_that_came_before_the_room_could_be_read_is_kept_once_it_can() {
    let f = Box::pin(fixture(0x76)).await;
    let (from, new) = (PeerRef::new(&f.a.key), &f.outsider.store);
    let sent = erasable::with_disclosures(&f.bare, &f.set.disclosures).expect("presented");
    new.apply(&from, Arc::from(&sent[..]), f.row)
        .await
        .expect("the row comes first");
    assert_eq!(new.settle_disclosures().await, 0, "nothing is known yet");
    let all = f.a.store.since(None, 1_000).await.unwrap();
    for item in all.items.iter().filter(|i| i.statement_id != f.id) {
        let st = f.a.store.get(&item.statement_id).await.unwrap().unwrap();
        let _ = new.apply(&from, st.bytes, st.row_id).await;
    }
    assert_eq!(new.settle_disclosures().await, 1, "the room reads: kept");
    assert_eq!(new.settle_disclosures().await, 0, "and offered once");
    let again = new
        .put_disclosures(&from, &f.row, &f.set.disclosures)
        .await
        .unwrap();
    assert_eq!(again, SetKept::Kept { new: 0, held: 1 });
}

/// Catches #1230: the engine stores a row and then its content, and a
/// session that serves the row in between sends it without. Here B takes in
/// a chat row while another member asks for it all the time: the first copy
/// that member gets has the content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_is_not_passed_on_before_its_content_is_stored() {
    let f = Box::pin(fixture(0x70)).await;
    let (text, _group, head) = found_room_with_head(&f.a, &f.b).await;
    let (kid, iss) = signer_identity(&f.a.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let member = PeerRef::new(&f.a.key);
    let b: &'static _ = Box::leak(Box::new(f.b));
    let mut without = Vec::new();
    for n in 0..40u64 {
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &text,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: n + u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
        };
        let body = Value::Map(vec![(
            Value::Text("note".into()),
            Value::Text(format!("message {n}")),
        )]);
        let blind = content_row(&pen, "chat:message:v1", &body, &facts).expect("a blind row");
        let bare = f.a.store.engine.sign_draft(&blind.draft).await.unwrap();
        let sent = erasable::with_disclosures(&bare, &blind.disclosures.disclosures).unwrap();
        let (id, row) = f.a.store.id_of(&bare).await.unwrap().expect("ids");
        let asker = member.clone();
        let first_copy = tokio::spawn(async move {
            loop {
                if let Some(got) = b.store.get_for_peer(&asker, &id).await.unwrap() {
                    return set_of(&got.bytes);
                }
                tokio::task::yield_now().await;
            }
        });
        let out = b.store.apply(&member, Arc::from(&sent[..]), row).await;
        assert!(matches!(out, Ok(PutOutcome::Admitted)), "{out:?}");
        if first_copy.await.unwrap() != blind.disclosures {
            without.push(n);
        }
    }
    assert!(without.is_empty(), "passed on without content: {without:?}");
}

/// The peer that handed a row over is the one the engine hears it from.
#[tokio::test]
async fn apply_names_the_peer_as_presenter() {
    let f = Box::pin(fixture(0xb8)).await;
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
    let f = Box::pin(fixture_with(seed, note_len)).await;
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
            tick_ms: 500,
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
    let n = Box::pin(net(0xc0, 97, 20_000, false)).await;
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
    let n = Box::pin(net(0xc4, 98, 200, true)).await;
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
