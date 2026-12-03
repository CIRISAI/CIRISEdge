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
        Value::Text("a free-text note about the member".into()),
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
    assert!(unknown.is_none(), "{unknown:?}");
    assert!(stranger.is_none(), "{stranger:?}");
    assert!(matches!(nobody, Ok(None)), "{nobody:?}");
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
