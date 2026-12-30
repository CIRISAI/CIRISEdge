//! Tests of the blob verbs of the in-memory store. Run with `-- store_port::mem::blob`.

use std::collections::BTreeSet;

use super::super::{IdRule, MemStore};
use super::*;
use crate::store_port::StorePort;

fn store() -> MemStore {
    MemStore::new(IdRule::Sha256)
}

fn peer(s: &str) -> PeerRef {
    PeerRef::new(s)
}

fn row(n: u8) -> RowId {
    RowId([n; 32])
}

fn chunk(n: u8, len: usize) -> Arc<[u8]> {
    Arc::from(vec![n; len])
}

fn only(p: &PeerRef) -> Audience {
    Audience::Keys(BTreeSet::from([p.clone()]))
}

fn item(id: BlobId, bytes: &Arc<[u8]>) -> AdoptItem {
    AdoptItem {
        id,
        bytes: Arc::clone(bytes),
        from: peer("urn:test:sender"),
    }
}

/// Rule: a row about other content cannot lend these bytes. Catches a store
/// that says Yes to a blob a row does not cite because the peer may have that
/// row (`NoChunkServedOutsideItsRowAudience`).
#[tokio::test]
async fn the_mem_store_says_no_to_a_blob_a_row_does_not_cite_even_when_the_peer_may_have_the_row() {
    let s = store();
    let p = peer("urn:test:p");
    let ids_a = s.set_blob_row(row(1), &[chunk(1, 10)], Audience::Everyone, true);
    let ids_b = s.set_blob_row(row(2), &[chunk(2, 10)], only(&p), true);
    // Row 2 is the peer's; the blob is row 1's.
    assert_eq!(
        s.may_serve_blob(&p, &row(2), &ids_a[0]).await.unwrap(),
        MayServe::No(RefusalName::new("not-cited"))
    );
    assert_eq!(
        s.may_serve_blob(&p, &row(2), &ids_b[0]).await.unwrap(),
        MayServe::Yes { stored_len: 10 }
    );
    // A peer outside the audience is refused for a blob the row does cite.
    let other = peer("urn:test:other");
    assert_eq!(
        s.may_serve_blob(&other, &row(2), &ids_b[0]).await.unwrap(),
        MayServe::No(RefusalName::new("not-in-audience"))
    );
    // A row the store does not hold is a wait, not a no.
    assert!(matches!(
        s.may_serve_blob(&p, &row(9), &ids_b[0]).await.unwrap(),
        MayServe::Waiting(WaitKind::MissingRow(_))
    ));
    assert_eq!(s.counters().may_serve_asks, 4, "every ask is counted");
    // A withdrawn row serves nothing, at the next ask.
    s.withdraw_blob_row(row(2));
    assert_eq!(
        s.may_serve_blob(&p, &row(2), &ids_b[0]).await.unwrap(),
        MayServe::No(RefusalName::new("withdrawn"))
    );
}

/// RowCarrier `BytesUnchanged`, blob form. Catches a store that copies, trims
/// or re-encodes adopted bytes.
#[tokio::test]
async fn get_blob_returns_the_adopted_bytes_byte_for_byte() {
    let s = store();
    let c = chunk(7, 4096);
    let ids = s.set_blob_row(row(1), &[Arc::clone(&c)], Audience::Everyone, false);
    assert_eq!(s.has_blobs(&row(1), &ids).await.unwrap(), vec![false]);
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &c)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::Admitted]);
    assert_eq!(s.get_blob(&ids[0]).await.unwrap().unwrap(), c);
    assert_eq!(s.has_blobs(&row(1), &ids).await.unwrap(), vec![true]);
    // Again: already held, still the same bytes.
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &c)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::AlreadyHeld]);
}

/// Catches a store that keeps bytes that do not hash to their id.
#[tokio::test]
async fn an_adopt_of_bytes_that_do_not_hash_to_their_id_is_mismatch_and_nothing_is_kept() {
    let s = store();
    let c = chunk(7, 64);
    let ids = s.set_blob_row(row(1), &[Arc::clone(&c)], Audience::Everyone, false);
    let bad = chunk(8, 64);
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &bad)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::Mismatch]);
    assert!(s.held_blobs().is_empty());
    assert_eq!(s.get_blob(&ids[0]).await.unwrap(), None);
    // Bytes that hash to their id but that the row does not cite are refused.
    let stray = chunk(9, 8);
    let sid = sha(&stray);
    let out = s.adopt_blobs(&row(1), &[item(sid, &stray)]).await.unwrap();
    assert!(matches!(
        out[0],
        AdoptOutcome::Refused {
            retryable: false,
            ..
        }
    ));
    assert!(s.held_blobs().is_empty());
}

/// Rule: an unavailable store is an error, never an answer, and no verb has a
/// default yes.
#[tokio::test]
async fn an_unavailable_store_is_an_error_never_an_answer() {
    let s = store();
    let p = peer("urn:test:p");
    let ids = s.set_blob_row(row(1), &[chunk(1, 10)], Audience::Everyone, true);
    s.set_blob_unavailable(true);
    let r = row(1);
    let id = ids[0];
    let item = item(id, &chunk(1, 10));
    macro_rules! down {
        ($e:expr) => {
            assert!(
                matches!($e.await, Err(PortError::Unavailable(_))),
                stringify!($e)
            )
        };
    }
    down!(s.blob_plan(&r));
    down!(s.plan_chunks(&r, 0, 8));
    down!(s.holders_of(&r));
    down!(s.has_blobs(&r, &[id]));
    down!(s.may_serve_blob(&p, &r, &id));
    down!(s.get_blob(&id));
    down!(s.adopt_blobs(&r, &[item]));
    down!(s.owed_blobs(None, 8, None));
    down!(s.read_plain(&r, &p, 0, 4));
    down!(s.begin_blob(b"ctx", 4));
    down!(s.write_part(BlobWriter(0), 0, b"x"));
    down!(s.finish_blob(BlobWriter(0)));
    down!(s.abort_blob(BlobWriter(0)));
    down!(s.received_by(&r));
    // And it answers again when switched back: the old answers were not lost.
    s.set_blob_unavailable(false);
    assert_eq!(
        s.may_serve_blob(&p, &r, &id).await.unwrap(),
        MayServe::Yes { stored_len: 10 }
    );
}

/// Rule: storage pressure DEFERS, at serve and at accept, never a No.
#[tokio::test]
async fn storage_pressure_defers_at_serve_accept_plan_and_write_and_is_never_a_no() {
    let s = store();
    let p = peer("urn:test:p");
    let c = chunk(1, 10);
    let ids = s.set_blob_row(row(1), &[Arc::clone(&c)], Audience::Everyone, true);
    s.set_blob_pressure(true);
    let defer =
        |m: &MayServe| matches!(m, MayServe::Defer { retry_after_ms } if *retry_after_ms > 0);
    assert!(defer(
        &s.may_serve_blob(&p, &row(1), &ids[0]).await.unwrap()
    ));
    assert!(matches!(
        s.blob_plan(&row(1)).await.unwrap(),
        PlanStep::Defer { .. }
    ));
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &c)]).await.unwrap();
    assert!(matches!(out[0], AdoptOutcome::Defer { .. }));
    let w = s.begin_blob(b"c", 3).await.unwrap().unwrap();
    assert!(matches!(
        s.write_part(w, 0, b"abc").await.unwrap(),
        WriteOutcome::Defer { .. }
    ));
    // Pressure ends: the same asks are answered.
    s.set_blob_pressure(false);
    assert_eq!(
        s.may_serve_blob(&p, &row(1), &ids[0]).await.unwrap(),
        MayServe::Yes { stored_len: 10 }
    );
    assert_eq!(s.write_part(w, 0, b"abc").await.unwrap(), WriteOutcome::Ok);
}

/// The hooks answer `Waiting`, `Defer` and `No` on demand, and a queued adopt
/// outcome comes back once, in order.
#[tokio::test]
async fn the_hooks_answer_waiting_defer_and_no_on_demand() {
    let s = store();
    let p = peer("urn:test:p");
    let c = chunk(1, 10);
    let ids = s.set_blob_row(row(1), &[Arc::clone(&c)], Audience::Everyone, true);
    let w = WaitKind::Other(Arc::from("grant"));
    for (hook, want) in [
        (MayServe::Waiting(w.clone()), MayServe::Waiting(w.clone())),
        (
            MayServe::Defer { retry_after_ms: 5 },
            MayServe::Defer { retry_after_ms: 5 },
        ),
        (
            MayServe::No(RefusalName::new("quarantined")),
            MayServe::No(RefusalName::new("quarantined")),
        ),
    ] {
        s.set_serve_hook(row(1), Some(hook));
        assert_eq!(s.may_serve_blob(&p, &row(1), &ids[0]).await.unwrap(), want);
    }
    s.set_serve_hook(row(1), None);
    assert!(matches!(
        s.may_serve_blob(&p, &row(1), &ids[0]).await.unwrap(),
        MayServe::Yes { .. }
    ));
    s.set_plan_hook(row(1), Some(PlanStep::Waiting(w.clone())));
    assert_eq!(
        s.blob_plan(&row(1)).await.unwrap(),
        PlanStep::Waiting(w.clone())
    );
    s.set_plan_hook(row(1), Some(PlanStep::No(RefusalName::new("revoked"))));
    assert_eq!(
        s.blob_plan(&row(1)).await.unwrap(),
        PlanStep::No(RefusalName::new("revoked"))
    );
    s.set_plan_hook(row(1), None);
    s.queue_adopt_outcome(
        row(1),
        AdoptOutcome::Held {
            waiting_on: w.clone(),
        },
    );
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &c)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::Held { waiting_on: w }]);
    let out = s.adopt_blobs(&row(1), &[item(ids[0], &c)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::AlreadyHeld]);
}

/// The plan: head, paged chunks, holders (unknown row is a wait), owed rows.
#[tokio::test]
async fn the_plan_the_chunks_the_holders_and_the_owed_rows_are_answered() {
    let s = store();
    let chunks: Vec<Arc<[u8]>> = (0..5).map(|i| chunk(i, 100 + usize::from(i))).collect();
    let ids = s.set_blob_row(row(1), &chunks, Audience::Everyone, false);
    let PlanStep::Ready(head) = s.blob_plan(&row(1)).await.unwrap() else {
        panic!("ready")
    };
    assert_eq!(head.chunks, 5);
    assert_eq!(head.plain_len, 510);
    let page = s.plan_chunks(&row(1), 3, 10).await.unwrap();
    assert_eq!(page.iter().map(|c| c.seq).collect::<Vec<_>>(), vec![3, 4]);
    assert_eq!(page[0].id, ids[3]);
    assert_eq!(s.plan_chunks(&row(1), 0, 2).await.unwrap().len(), 2);
    assert!(s.plan_chunks(&row(9), 0, 2).await.unwrap().is_empty());
    // An inline blob is one chunk whose id is the root.
    let one = s.set_blob_row(row(2), &[chunk(9, 8)], Audience::Everyone, true);
    let PlanStep::Ready(h2) = s.blob_plan(&row(2)).await.unwrap() else {
        panic!("ready")
    };
    assert_eq!(h2.root, one[0]);
    // Holders.
    assert_eq!(
        s.holders_of(&row(1)).await.unwrap(),
        Holders::Waiting(WaitKind::Other(Arc::from(HOLDERS_NOT_LISTED))),
        "no list was set: the store cannot say"
    );
    s.set_holders(row(1), Holders::Peers(vec![]));
    assert_eq!(s.holders_of(&row(1)).await.unwrap(), Holders::Peers(vec![]));
    assert!(matches!(
        s.holders_of(&row(9)).await.unwrap(),
        Holders::Waiting(_)
    ));
    s.set_holders(row(1), Holders::Peers(vec![peer("urn:test:h")]));
    assert_eq!(
        s.holders_of(&row(1)).await.unwrap(),
        Holders::Peers(vec![peer("urn:test:h")])
    );
    // A row the store does not hold is a wait.
    assert!(matches!(
        s.blob_plan(&row(9)).await.unwrap(),
        PlanStep::Waiting(WaitKind::MissingRow(_))
    ));
    // Owed rows page in row-id order.
    for n in [3u8, 1, 2] {
        s.set_owed(row(n), true);
    }
    assert_eq!(
        s.owed_blobs(None, 2, None).await.unwrap(),
        vec![row(1), row(2)]
    );
    assert_eq!(
        s.owed_blobs(Some(row(2)), 5, None).await.unwrap(),
        vec![row(3)]
    );
    // The port's bounds.
    let many = vec![ids[0]; MAX_HAS_BLOBS + 1];
    assert!(s.has_blobs(&row(1), &many).await.is_err());
}

/// A range read returns exactly the bytes asked, names the chunks not held,
/// and refuses a viewer outside the audience.
#[tokio::test]
async fn a_range_read_returns_exactly_the_bytes_asked_and_names_the_absent_chunks() {
    let s = store();
    let v = peer("urn:test:v");
    let chunks: Vec<Arc<[u8]>> = vec![chunk(1, 10), chunk(2, 10), chunk(3, 10)];
    let ids = s.set_blob_row(row(1), &chunks, only(&v), true);
    let ReadAnswer::Bytes(b) = s.read_plain(&row(1), &v, 8, 6).await.unwrap() else {
        panic!("bytes")
    };
    assert_eq!(b, [1, 1, 2, 2, 2, 2]);
    let ReadAnswer::Bytes(b) = s.read_plain(&row(1), &v, 25, 100).await.unwrap() else {
        panic!("bytes")
    };
    assert_eq!(b, [3; 5], "short at the end of the file");
    s.drop_blob(&ids[1]);
    assert_eq!(
        s.read_plain(&row(1), &v, 0, 30).await.unwrap(),
        ReadAnswer::Absent { seqs: 1..2 }
    );
    assert!(matches!(
        s.read_plain(&row(1), &peer("urn:test:x"), 0, 4)
            .await
            .unwrap(),
        ReadAnswer::No(_)
    ));
    assert!(matches!(
        s.read_plain(&row(9), &v, 0, 4).await.unwrap(),
        ReadAnswer::Waiting(_)
    ));
}

/// Publish: a finished blob is its parts; a count other than the declared one
/// publishes nothing by name; an abort leaves nothing stored.
#[tokio::test]
async fn a_blob_written_in_parts_publishes_by_declared_length_and_abort_leaves_nothing() {
    let s = store();
    let w = s.begin_blob(b"ctx", 8).await.unwrap().unwrap();
    assert_eq!(s.write_part(w, 0, b"abcd").await.unwrap(), WriteOutcome::Ok);
    assert_eq!(s.write_part(w, 1, b"efgh").await.unwrap(), WriteOutcome::Ok);
    let p = s.finish_blob(w).await.unwrap().unwrap();
    assert_eq!(p.plain_len, 8);
    assert_eq!(s.held_blobs().len(), 2);
    assert_eq!(s.open_writers(), 0);
    // Short.
    let w = s.begin_blob(b"ctx", 9).await.unwrap().unwrap();
    s.write_part(w, 0, b"abcd").await.unwrap();
    assert_eq!(
        s.finish_blob(w).await.unwrap(),
        Err(RefusalName::new("declared_length_mismatch"))
    );
    // Abort.
    let held = s.held_blobs();
    let w = s.begin_blob(b"ctx", 4).await.unwrap().unwrap();
    s.write_part(w, 0, b"zzzz").await.unwrap();
    s.abort_blob(w).await.unwrap();
    assert_eq!(s.held_blobs(), held);
    assert_eq!(s.open_writers(), 0);
    // A part for a writer that is gone is refused by name.
    assert!(matches!(
        s.write_part(w, 1, b"x").await.unwrap(),
        WriteOutcome::Refused(_)
    ));
    s.set_received_by(row(1), vec![peer("urn:test:r")]);
    assert_eq!(s.received_by(&row(1)).await.unwrap().len(), 1);
}
