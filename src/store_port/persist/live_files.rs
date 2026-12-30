//! Chunked files on the REAL persist adapter (persist 62.2.0): the plan with
//! both sizes, a holder that serves after a restart, the holder list, the
//! owed list and "received by", and a held row that is not a file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;

use ciris_persist::ask::chunks::{ManifestOutcome, StreamKey};
use ciris_persist::ask::produce::{content_withdraw, Pen, Retraction, RoomVoice};
use ciris_persist::federation::edition2::produce::signer_identity;
use sha2::{Digest, Sha256};

use super::blobs::{
    BLOB_OTHER_LENGTH, BLOB_ROW_NOT_A_FILE, HOLDERS_NO_MANIFEST, ROW_WAIT_RETRY_MS,
};
use super::live_blobs::{
    adopt_bytes, copy_rows, put_chunked_file, put_chunked_row, room_fixture, row_engine, sign_here,
};
use super::live_call::found_room_with_head;
use super::live_tests::{founded_room, now_ms, real_node, RealNode};
use super::PersistStore;
use crate::store_port::{
    AdoptItem, AdoptOutcome, BlobId, BlobLink, BlobVerdict, BlobWait, Holders, MayServe, PeerRef,
    PlanStep, PortError, RefusalName, RowId, StorePort, WaitKind, BLOB_CHUNK_NOT_THE_CHUNK,
    BLOB_CHUNK_WITHDRAWN,
};

/// `n` bytes no two chunks of which are alike.
pub(crate) fn file_bytes(n: usize, salt: u32) -> Vec<u8> {
    (0..n)
        .map(|i| {
            let i = u32::try_from(i).unwrap();
            u8::try_from((i.wrapping_mul(31) ^ (i / 977) ^ salt.wrapping_mul(7)) % 251).unwrap()
        })
        .collect()
}

/// The blob a puller asks a chunked file's manifest by: its stream's address.
pub(crate) fn stream_blob(stream_id: &str) -> BlobId {
    let hex = stream_id.strip_prefix("file-").expect("a stream id");
    BlobId(hex::decode(hex).unwrap().try_into().unwrap())
}

/// The pen a real node signs content with.
pub(crate) async fn pen_of(n: &RealNode) -> Pen {
    let (kid, iss) = signer_identity(&n.signer).await.expect("identity");
    Pen { kid, iss }
}

/// Would catch a holder that refuses the chunks of a file it holds after a
/// restart (edge kept the digest-to-row mapping in memory): a new adapter over
/// the same engine answers by digest alone that the chunks are held, reads
/// them, finds the file at the gate (a wait on its own receipt, not "no file
/// row"), and serves each blob with its stored length, read without its body.
#[tokio::test]
async fn store_port_live_files_a_restarted_adapter_serves_a_chunked_file_it_holds() {
    let r = room_fixture(0xf1).await;
    let bytes = file_bytes(3 * 512 * 1024 + 1_000, 1);
    let (row, sid, plan) = r.put_chunked(&bytes, None, b"restart").await;
    let me = PeerRef::new(&r.pen.iss);
    let chunk_ids: Vec<BlobId> = plan.leaves().into_iter().map(BlobId).collect();
    assert_eq!(chunk_ids.len(), 4);

    let PlanStep::Ready(head) = r.live.store.blob_plan(&row).await.unwrap() else {
        panic!("the producer's plan is ready");
    };
    assert_eq!(head.chunks, 4);
    assert_eq!(head.plain_len, bytes.len() as u64);
    assert_eq!(head.stored_len, plan.size);
    assert_eq!(head.root, BlobId(plan.manifest_sha256));

    // A new adapter over the same engine: nothing edge kept survives.
    let fresh = PersistStore::new(Arc::clone(&r.live.store.engine));
    assert_eq!(
        fresh.has_blobs(&row, &chunk_ids).await.unwrap(),
        vec![true; chunk_ids.len()],
        "held, by digest alone"
    );
    assert_eq!(
        &*fresh.get_blob(&chunk_ids[1]).await.unwrap().expect("read"),
        &plan.chunks[1][..]
    );
    let by_digest = fresh
        .get_blob(&BlobId(plan.manifest_sha256))
        .await
        .unwrap()
        .expect("the manifest by its own digest");
    assert!(by_digest.starts_with(b"CMH1"), "served with its head");
    let link = BlobLink {
        shaped: false,
        whole_size: plan.size,
    };
    assert_eq!(
        fresh
            .may_offer_blob(&me, &row, &chunk_ids[0], &link, true)
            .await
            .unwrap(),
        BlobVerdict::Wait(BlobWait::OwnReceiptPending),
        "the gate finds the file"
    );

    // The manifest by its stream's address, before any verb names the row:
    // the store's address read maps it (nothing is kept in memory).
    let addr = stream_blob(&sid);
    assert_eq!(fresh.has_blobs(&row, &[addr]).await.unwrap(), vec![true]);
    let early = fresh.get_blob(&addr).await.unwrap().expect("the bundle");
    assert_eq!(&*early, &*by_digest);
    let mut all = vec![addr];
    all.extend(&chunk_ids);
    sign_here(&fresh, &row, &all).await;
    for id in [&addr, &chunk_ids[0], &chunk_ids[3]] {
        assert_eq!(
            fresh
                .may_offer_blob(&me, &row, id, &link, true)
                .await
                .unwrap(),
            BlobVerdict::Go
        );
    }
    assert_eq!(
        fresh
            .may_serve_blob(&me, &row, &chunk_ids[3])
            .await
            .unwrap(),
        MayServe::Yes {
            stored_len: u32::try_from(plan.chunks[3].len()).unwrap()
        }
    );
    let bundle = fresh.get_blob(&addr).await.unwrap().expect("the bundle");
    assert_eq!(&*bundle, &*by_digest);
    assert_eq!(
        fresh.may_serve_blob(&me, &row, &addr).await.unwrap(),
        MayServe::Yes {
            stored_len: u32::try_from(bundle.len()).unwrap()
        }
    );
    // A digest this row's manifest does not name is not served in its name.
    assert_eq!(
        fresh
            .may_serve_blob(&me, &row, &BlobId([0x77; 32]))
            .await
            .unwrap(),
        MayServe::No(RefusalName::new(super::blobs::BLOB_NOT_SERVED))
    );
}

/// Would catch a serve that sends other bytes than the whole read gives, or
/// that needs a whole blob in memory: a chunk and a manifest are read in
/// parts that join to the blob as stored, each with the blob's whole length;
/// a part over the end stops at the end, one at the end is no bytes, and a
/// blob not held is no part.
#[tokio::test]
async fn store_port_live_files_a_blob_is_read_in_parts_that_join_to_the_blob_as_stored() {
    let r = room_fixture(0xfc).await;
    let bytes = file_bytes(2 * 512 * 1024 + 1_000, 3);
    let (_row, sid, plan) = r.put_chunked(&bytes, None, b"parts").await;
    let s = &r.live.store;
    let chunk = BlobId(plan.leaves()[1]);
    let addr = stream_blob(&sid);
    for (id, part) in [(chunk, 200_000u32), (addr, 50)] {
        let whole = s.get_blob(&id).await.unwrap().expect("held");
        let len = whole.len() as u64;
        let mut joined = Vec::new();
        let mut reads = 0;
        loop {
            let p = s
                .blob_part(&id, joined.len() as u64, part)
                .await
                .unwrap()
                .expect("held");
            assert_eq!(p.blob_len, len, "every part tells the whole length");
            assert!(p.bytes.len() <= part as usize);
            if p.bytes.is_empty() {
                break;
            }
            joined.extend_from_slice(&p.bytes);
            reads += 1;
        }
        assert_eq!(joined.as_slice(), &*whole, "the parts are the blob");
        assert_eq!(reads, len.div_ceil(u64::from(part)), "no part cut short");
        let last = s.blob_part(&id, len - 1, 10).await.unwrap().expect("held");
        assert_eq!(&*last.bytes, &whole[whole.len() - 1..], "stops at the end");
        let past = s.blob_part(&id, len + 5, 10).await.unwrap().expect("held");
        assert!(past.bytes.is_empty());
        assert_eq!(past.blob_len, len);
    }
    assert_eq!(s.blob_part(&BlobId([0x66; 32]), 0, 10).await.unwrap(), None);
}

/// The same file posted twice: whole for the first row, and of the second the
/// manifest alone. Both name the same chunks. Would catch a node that gives the
/// first file to nobody any more, because it asked whether every row with these
/// bytes has them; and one that takes a chunk of the second for held, because
/// some row has it, and never fetches it.
#[tokio::test]
async fn store_port_live_files_the_same_file_in_two_rows_is_held_for_each_by_itself() {
    let r = room_fixture(0xf7).await;
    let s = &r.live.store;
    let bytes = file_bytes(3 * 512 * 1024 + 100, 5);
    let (first, sid, plan) = r.put_chunked(&bytes, None, b"first").await;
    let room = (&*r.group, &r.head);
    let (second, sid2, plan2) = put_chunked_row(s, &r.pen, room, &bytes, None, b"second").await;
    assert_eq!(plan.leaves(), plan2.leaves(), "the same chunks");
    let chunks: Vec<BlobId> = plan.leaves().into_iter().map(BlobId).collect();
    let (addr, addr2) = (stream_blob(&sid), stream_blob(&sid2));
    let has = async |row: &RowId, ids: &[BlobId]| s.has_blobs(row, ids).await.unwrap();
    assert_eq!(has(&second, &[addr2]).await, [false], "its row alone");

    let leaves = plan2.leaves();
    let head = s
        .engine
        .sign_stream_sth(&sid2, &leaves, leaves.len() as u64);
    let head = head.await.expect("a head");
    let kept = s
        .engine
        .put_file_manifest(&row_engine(&second), &plan2.manifest, &head)
        .await
        .unwrap();
    assert!(matches!(kept, ManifestOutcome::Stored(_)), "{kept:?}");
    let mut all = vec![addr];
    all.extend(&chunks);
    sign_here(s, &first, &all).await;

    assert_eq!(has(&first, &all).await, [true; 5]);
    assert_eq!(has(&second, &[addr2]).await, [true]);
    assert_eq!(has(&second, &chunks).await, [false; 4]);
    let me = PeerRef::new(&r.pen.iss);
    let link = BlobLink {
        shaped: false,
        whole_size: plan.size,
    };
    for id in &all {
        let v = s.may_offer_blob(&me, &first, id, &link, true).await;
        assert_eq!(v.unwrap(), BlobVerdict::Go, "the first goes on");
    }
    // One file's manifest is not a blob of the other.
    let v = s.may_offer_blob(&me, &second, &addr, &link, true).await;
    assert_ne!(v.unwrap(), BlobVerdict::Go);

    for (id, c) in chunks.iter().zip(&plan2.chunks) {
        assert_eq!(has(&second, &[*id]).await, [false]);
        adopt_bytes(s, &second, c).await;
        assert_eq!(has(&second, &[*id]).await, [true]);
    }
}

/// Would catch a sealed file's plan reported at its stored size (the wrong
/// progress and the wrong size for a link's check): a private room's chunked
/// file plans its plaintext size, under its stored size, and each chunk states
/// both lengths; a page from a later position starts there.
#[tokio::test]
async fn store_port_live_files_a_sealed_chunked_file_plans_its_plaintext_size() {
    let r = room_fixture(0xf2).await;
    let bytes = file_bytes(2 * 512 * 1024 + 77, 2);
    let key = StreamKey {
        dek: Sha256::digest(b"a stream epoch key").into(),
        epoch: 4,
    };
    let (row, _sid, plan) = r.put_chunked(&bytes, Some(&key), b"sealed").await;
    assert!(plan.size > bytes.len() as u64, "sealed chunks are larger");
    let PlanStep::Ready(head) = r.live.store.blob_plan(&row).await.unwrap() else {
        panic!("the producer's plan is ready");
    };
    assert_eq!(head.plain_len, bytes.len() as u64);
    assert_eq!(head.stored_len, plan.size);
    let list = r.live.store.plan_chunks(&row, 0, 64).await.unwrap();
    assert_eq!(list.len(), plan.chunks.len());
    let plaintext: u64 = list.iter().map(|c| u64::from(c.plain_len)).sum();
    assert_eq!(plaintext, bytes.len() as u64);
    for (c, stored) in list.iter().zip(&plan.chunks) {
        assert_eq!(c.stored_len as usize, stored.len());
        assert!(c.plain_len < c.stored_len, "{c:?}");
    }
    let tail = r.live.store.plan_chunks(&row, 1, 64).await.unwrap();
    assert_eq!(tail.len(), plan.chunks.len() - 1);
    assert_eq!(tail[0], list[1]);
}

/// Would catch a gate asked for another file than the one named. Two files
/// in two rooms of one node begin with the same half megabyte, so both name
/// that chunk, and the node signed its receipts for the first file only. The
/// chunk is offered under the first row and waits on the node's own receipt
/// under the second, though it is the same chunk; before, both were judged
/// under whichever row the store listed first. Once the second file's
/// receipts are signed it is offered under that row too.
#[tokio::test]
async fn store_port_live_files_a_chunk_two_files_name_is_judged_for_the_row_asked() {
    let (a, b, c) = (
        real_node(0xf7).await,
        real_node(0xf8).await,
        real_node(0xf9).await,
    );
    for other in [&b, &c] {
        for (from, to) in [(&a, other), (other, &a)] {
            to.store
                .put(Arc::from(&from.record[..]), None)
                .await
                .unwrap();
        }
    }
    let (one, _, head_one) = found_room_with_head(&a, &b).await;
    let (two, _, head_two) = found_room_with_head(&a, &c).await;
    assert_ne!(one, two);
    let pen = pen_of(&a).await;
    let chunk = 512 * 1024;
    let bytes_one = file_bytes(2 * chunk + 5, 9);
    let mut bytes_two = bytes_one[..chunk].to_vec();
    bytes_two.extend(file_bytes(chunk + 77, 10));
    let (row_one, sid_one, plan_one) = put_chunked_file(
        &a.store,
        &pen,
        (&one, &head_one.0),
        &bytes_one,
        None,
        b"one",
    )
    .await;
    let (row_two, sid_two, plan_two) = put_chunked_file(
        &a.store,
        &pen,
        (&two, &head_two.0),
        &bytes_two,
        None,
        b"two",
    )
    .await;
    let ids = |p: &ciris_persist::ask::chunks::PlannedFile, sid: &str| {
        let mut all = vec![stream_blob(sid)];
        all.extend(p.leaves().into_iter().map(BlobId));
        all
    };
    let (all_one, all_two) = (ids(&plan_one, &sid_one), ids(&plan_two, &sid_two));
    let shared = all_one[1];
    assert_eq!(shared, all_two[1], "both files begin with this chunk");
    assert_ne!(all_one[2], all_two[2]);

    sign_here(&a.store, &row_one, &all_one).await;
    let me = PeerRef::new(&a.key);
    let offer = |row: RowId, id: BlobId, size: u64| {
        let (store, me) = (Arc::clone(&a.store), me.clone());
        let link = BlobLink {
            shaped: false,
            whole_size: size,
        };
        async move {
            store
                .may_offer_blob(&me, &row, &id, &link, true)
                .await
                .unwrap()
        }
    };
    let pending = BlobVerdict::Wait(BlobWait::OwnReceiptPending);
    assert_eq!(
        offer(row_one, shared, plan_one.size).await,
        BlobVerdict::Go,
        "under the file it signed for"
    );
    assert_eq!(
        offer(row_two, shared, plan_two.size).await,
        pending,
        "under the file it did not sign for"
    );
    // The manifests, each by its own stream's address.
    assert_eq!(
        offer(row_one, all_one[0], plan_one.size).await,
        BlobVerdict::Go
    );
    assert_eq!(offer(row_two, all_two[0], plan_two.size).await, pending);
    // A chunk of the other file is not offered in this row's name.
    assert_ne!(
        offer(row_one, all_two[2], plan_one.size).await,
        BlobVerdict::Go
    );

    sign_here(&a.store, &row_two, &all_two).await;
    assert_eq!(
        offer(row_two, shared, plan_two.size).await,
        BlobVerdict::Go,
        "once it signed for the second file as well"
    );
}

/// Would catch a holder list, owed list or "received by" that edge makes up:
/// on two real engines (distinct keys, one room), A produces a chunked file and
/// signs its receipts; B holds the row and owes the bytes (within a size
/// bound, not over it), reads no holder before the manifest (a wait), reads A
/// as the holder once the manifest is kept, and owes nothing once every chunk
/// is kept; "received by" names A, then A and B.
#[tokio::test]
async fn store_port_live_files_the_holder_list_the_owed_list_and_received_by() {
    let (a, b) = (real_node(0xf3).await, real_node(0xf4).await);
    for (from, to) in [(&a, &b), (&b, &a)] {
        to.store
            .put(Arc::from(&from.record[..]), None)
            .await
            .unwrap();
    }
    let (text, _gid, head) = found_room_with_head(&a, &b).await;
    let pen = pen_of(&a).await;
    let bytes = file_bytes(2 * 512 * 1024 + 5, 3);
    let (row, sid, plan) =
        put_chunked_file(&a.store, &pen, (&text, &head.0), &bytes, None, b"holders").await;
    let addr = stream_blob(&sid);
    let chunk_ids: Vec<BlobId> = plan.leaves().into_iter().map(BlobId).collect();
    let (ka, kb) = (PeerRef::new(&a.key), PeerRef::new(&b.key));
    assert!(matches!(
        a.store.blob_plan(&row).await.unwrap(),
        PlanStep::Ready(_)
    ));
    let mut all = vec![addr];
    all.extend(&chunk_ids);
    sign_here(&a.store, &row, &all).await;
    assert_eq!(a.store.received_by(&row).await.unwrap(), vec![ka.clone()]);
    assert_eq!(
        a.store.holders_of(&row).await.unwrap(),
        Holders::Peers(Vec::new()),
        "the node itself is left out"
    );
    assert!(!a
        .store
        .owed_blobs(None, 64, None)
        .await
        .unwrap()
        .contains(&row));

    copy_rows(&a.store, &b.store, &ka).await;
    let owed = |max| {
        let b = Arc::clone(&b.store);
        async move { b.owed_blobs(None, 64, max).await.unwrap().contains(&row) }
    };
    assert!(owed(None).await, "B holds the row and not the bytes");
    assert!(owed(Some(plan.size)).await);
    assert!(!owed(Some(plan.size - 1)).await, "over the bound");
    assert_eq!(
        b.store.holders_of(&row).await.unwrap(),
        Holders::Waiting(WaitKind::Other(Arc::from(HOLDERS_NO_MANIFEST)))
    );
    assert!(matches!(
        b.store.received_by(&row).await,
        Err(PortError::Unavailable(_))
    ));

    // B keeps the manifest (a pull's first blob): A is the holder.
    assert!(matches!(
        b.store.blob_plan(&row).await.unwrap(),
        PlanStep::Fetch(_)
    ));
    // Without the manifest the file has no plan, and its row still declares
    // its size. The Kernel's gate is asked about a chunk of it all the same,
    // for the row named, and says that no file row names it.
    assert_eq!(b.store.declared_size(&row).await.unwrap(), Some(plan.size));
    let link = BlobLink {
        shaped: false,
        whole_size: plan.size,
    };
    let gate = b
        .store
        .may_offer_blob(&ka, &row, &chunk_ids[0], &link, false)
        .await;
    assert_eq!(
        gate,
        Ok(BlobVerdict::Refuse(RefusalName::new("no_file_row")))
    );
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    let item = |id: BlobId, bytes: Arc<[u8]>| AdoptItem {
        id,
        bytes,
        from: ka.clone(),
    };
    assert_eq!(
        b.store
            .adopt_blobs(&row, &[item(addr, bundle)])
            .await
            .unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    assert_eq!(
        b.store.holders_of(&row).await.unwrap(),
        Holders::Peers(vec![ka.clone()])
    );
    assert_eq!(b.store.received_by(&row).await.unwrap(), vec![ka.clone()]);
    let PlanStep::Ready(bh) = b.store.blob_plan(&row).await.unwrap() else {
        panic!("planned once the manifest is held");
    };
    assert_eq!(bh.plain_len, bytes.len() as u64);
    assert!(owed(None).await, "the chunks are still owed");

    let items: Vec<AdoptItem> = chunk_ids
        .iter()
        .zip(&plan.chunks)
        .map(|(id, c)| item(*id, Arc::from(&c[..])))
        .collect();
    assert_eq!(
        b.store.adopt_blobs(&row, &items).await.unwrap(),
        vec![AdoptOutcome::Admitted; items.len()]
    );
    assert!(!owed(None).await, "held whole: not owed");
    sign_here(&b.store, &row, &all).await;
    let mut got = b.store.received_by(&row).await.unwrap();
    got.sort();
    let mut want = vec![ka.clone(), kb];
    want.sort();
    assert_eq!(got, want);
    assert_eq!(
        b.store.holders_of(&row).await.unwrap(),
        Holders::Peers(vec![ka])
    );
}

/// Would catch a pull by name of a row that is not a file parking without end
/// (CIRISEdge#1068): a held row of another kind plans the final
/// `blob_row_not_a_file`; a row not held is a wait on that row.
#[tokio::test]
async fn store_port_live_files_a_held_row_that_is_not_a_file_ends_by_name_and_an_unheld_row_waits()
{
    let (live, _signer, _room, founding) = founded_room(0xf5).await;
    assert_eq!(
        live.store.blob_plan(&RowId(founding.0)).await.unwrap(),
        PlanStep::No(RefusalName::new(BLOB_ROW_NOT_A_FILE))
    );
    let unheld = RowId([0x5a; 32]);
    assert_eq!(
        live.store.blob_plan(&unheld).await.unwrap(),
        PlanStep::Waiting(WaitKind::MissingRow(unheld))
    );
}

/// `store` signs its own receipt in `state` for blob `id` of `row` and puts
/// it.
async fn sign_receipt(
    store: &PersistStore,
    row: &RowId,
    id: &BlobId,
    state: crate::store_port::ReceiptState,
) {
    let crate::store_port::OwnReceipt::Draft(d) = store
        .own_blob_receipt(row, id, state)
        .await
        .expect("a receipt draft")
    else {
        panic!("a public room's receipt is the node key's");
    };
    let st = store.sign_blob_receipt(&d).await.expect("signed");
    let out = store.put(st, None).await.expect("put");
    assert!(
        matches!(
            out,
            crate::store_port::PutOutcome::Admitted | crate::store_port::PutOutcome::AlreadyHeld
        ),
        "{out:?}"
    );
}

/// Would catch an owed scan that pulls again what this node evicted
/// (persist 62.2.0 at 0793c521): B holds the rows of an inline and of a
/// chunked file and not their bytes, so both are owed; once B signs its own
/// `none` for each file's root object (the blob; the manifest) neither is
/// owed, while a file B never dropped still is.
#[tokio::test]
async fn store_port_live_files_a_file_this_node_dropped_is_not_owed_again() {
    use crate::store_port::ReceiptState;
    use ciris_persist::ask::produce::{
        file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, GroupKind, RoomVoice,
    };
    let (a, b) = (real_node(0xf6).await, real_node(0xf7).await);
    for (from, to) in [(&a, &b), (&b, &a)] {
        to.store
            .put(Arc::from(&from.record[..]), None)
            .await
            .unwrap();
    }
    let (text, _gid, head) = found_room_with_head(&a, &b).await;
    let pen = pen_of(&a).await;
    let ka = PeerRef::new(&a.key);

    // Two inline files at A (over 16 KiB: each has a blob).
    let mut inline = Vec::new();
    for salt in [5u32, 6] {
        let bytes = file_bytes(20_000, salt);
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &text,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: super::live_tests::now_ms(),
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
        let st = a.store.engine.sign_blind_draft(&draft).await.unwrap();
        let (_, row) = a.store.id_of(&st).await.unwrap().unwrap();
        a.store.put(Arc::from(&st[..]), None).await.unwrap();
        super::live_blobs::adopt_bytes(&a.store, &row, &bytes).await;
        let id = BlobId(Sha256::digest(&bytes).into());
        sign_here(&a.store, &row, &[id]).await;
        inline.push((row, id));
    }
    // A chunked file at A.
    let cbytes = file_bytes(512 * 1024 + 9, 7);
    let (crow, sid, _plan) =
        put_chunked_file(&a.store, &pen, (&text, &head.0), &cbytes, None, b"dropped").await;
    let addr = stream_blob(&sid);
    assert!(matches!(
        a.store.blob_plan(&crow).await.unwrap(),
        PlanStep::Ready(_)
    ));
    copy_rows(&a.store, &b.store, &ka).await;

    let owed = || async { b.store.owed_blobs(None, 64, None).await.unwrap() };
    let now = owed().await;
    for r in [inline[0].0, inline[1].0, crow] {
        assert!(now.contains(&r), "B holds the row and not the bytes");
    }
    // B drops the first inline file: its own `none` for the blob.
    sign_receipt(&b.store, &inline[0].0, &inline[0].1, ReceiptState::None).await;
    // B held the chunked file's manifest and dropped it: its own `none` for
    // the manifest (asked by the stream's address).
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    assert!(matches!(
        b.store.blob_plan(&crow).await.unwrap(),
        PlanStep::Fetch(_)
    ));
    assert_eq!(
        b.store
            .adopt_blobs(
                &crow,
                &[AdoptItem {
                    id: addr,
                    bytes: bundle,
                    from: ka.clone(),
                }]
            )
            .await
            .unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    assert!(owed().await.contains(&crow), "the chunks are still owed");
    sign_receipt(&b.store, &crow, &addr, ReceiptState::None).await;
    let after = owed().await;
    assert!(!after.contains(&inline[0].0), "a dropped inline file");
    assert!(!after.contains(&crow), "a dropped chunked file");
    assert!(after.contains(&inline[1].0), "a file B never dropped");
}

/// A chunked public file of three chunks whose first and third are the same
/// bytes (one digest at two positions), kept by its author A; B holds its
/// rows and none of its bytes. Returns the two nodes, the row, the stream's
/// address and the plan.
async fn a_file_with_a_repeated_chunk(
    seeds: (u8, u8),
    tag: &[u8],
) -> (
    RealNode,
    RealNode,
    RowId,
    BlobId,
    ciris_persist::ask::chunks::PlannedFile,
    [u8; 32],
) {
    let (a, b) = (real_node(seeds.0).await, real_node(seeds.1).await);
    for (from, to) in [(&a, &b), (&b, &a)] {
        to.store
            .put(Arc::from(&from.record[..]), None)
            .await
            .unwrap();
    }
    let (text, _gid, head) = found_room_with_head(&a, &b).await;
    let pen = pen_of(&a).await;
    let one = file_bytes(512 * 1024, 7);
    let mut bytes = one.clone();
    bytes.extend(file_bytes(512 * 1024, 8));
    bytes.extend(&one);
    let (row, sid, plan) =
        put_chunked_file(&a.store, &pen, (&text, &head.0), &bytes, None, tag).await;
    let leaves = plan.leaves();
    assert_eq!(leaves.len(), 3);
    assert_eq!(leaves[0], leaves[2], "one digest at two positions");
    assert_ne!(leaves[0], leaves[1]);
    copy_rows(&a.store, &b.store, &PeerRef::new(&a.key)).await;
    (a, b, row, stream_blob(&sid), plan, head.0)
}

/// Would catch a withdrawn chunked file whose bytes stay at a room member's
/// node: B holds the manifest and every chunk, has told the device keys it
/// holds (none of the author's), and is given the author's withdrawal. The
/// author keeps their own bytes.
#[tokio::test]
async fn store_port_live_files_a_withdrawn_chunked_file_is_cut_at_a_members_node() {
    let (a, b, row, addr, plan, head) = a_file_with_a_repeated_chunk((0xea, 0xeb), b"cut").await;
    let ka = PeerRef::new(&a.key);
    let leaves = plan.leaves();
    let ids = [addr, BlobId(leaves[0]), BlobId(leaves[1])];
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    let item = |id: BlobId, bytes: &[u8]| AdoptItem {
        id,
        bytes: Arc::from(bytes),
        from: ka.clone(),
    };
    for it in [
        item(addr, &bundle),
        item(ids[1], &plan.chunks[0]),
        item(ids[2], &plan.chunks[1]),
    ] {
        assert_eq!(
            b.store.adopt_blobs(&row, &[it]).await.unwrap(),
            vec![AdoptOutcome::Admitted]
        );
    }
    assert_eq!(b.store.has_blobs(&row, &ids).await.unwrap(), vec![true; 3]);
    b.store
        .engine
        .set_local_device_keys(std::collections::BTreeSet::new())
        .await
        .expect("keys told");

    let mut file_statement = None;
    for it in &a.store.since(None, 500).await.unwrap().items {
        if it.row_id == row {
            file_statement = a.store.get(&it.statement_id).await.unwrap();
        }
    }
    let file_statement = file_statement.expect("the file row's statement");
    let pen = pen_of(&a).await;
    let draft = content_withdraw(
        &pen,
        &Retraction {
            target_statement: &file_statement.bytes,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a withdraw");
    let signed = a.store.engine.sign_draft(&draft).await.expect("signed");
    a.store.put(Arc::from(&signed[..]), None).await.unwrap();
    copy_rows(&a.store, &b.store, &ka).await;

    // Cut when the withdrawal is admitted, or by the port's own cut after it.
    let _ = b.store.cut_blob_if_withdrawn(&row).await.unwrap();
    assert_eq!(
        b.store.has_blobs(&row, &ids).await.unwrap(),
        vec![false; 3],
        "nothing of the file stays"
    );

    // The author's own copy stays, and their own cut takes nothing.
    assert!(!a.store.cut_blob_if_withdrawn(&row).await.unwrap());
    assert_eq!(a.store.has_blobs(&row, &ids).await.unwrap(), vec![true; 3]);
}

/// The receive doors a puller writes an arriving blob through, on the real
/// store. Would catch a chunk that is not kept when its bytes come in parts,
/// one kept before its last byte, a receiver given up that leaves bytes
/// behind, and an answer the store gives before a byte that is not passed on:
/// a wait with no manifest, a refusal for a manifest's address, "held" for a
/// chunk already kept. Two receivers for one chunk are both taken; the second
/// to finish finds it held.
#[tokio::test]
async fn store_port_live_files_a_chunk_is_received_as_its_bytes_arrive() {
    use crate::store_port::ReceiveBegun;
    let (a, b, row, addr, plan, _head) = a_file_with_a_repeated_chunk((0xe8, 0xe9), b"parts").await;
    let ka = PeerRef::new(&a.key);
    let s = &b.store;
    let c1 = BlobId(plan.leaves()[1]);
    let bytes = &plan.chunks[1];
    let len = u32::try_from(bytes.len()).unwrap();
    let open = |begun: ReceiveBegun| match begun {
        ReceiveBegun::Open(r) => r,
        ReceiveBegun::Decided(o) => panic!("decided before a byte: {o:?}"),
    };
    let decided = |begun: ReceiveBegun| match begun {
        ReceiveBegun::Decided(o) => o,
        ReceiveBegun::Open(_) => panic!("a receiver was opened"),
    };

    // No manifest held: a wait, said before a byte.
    assert_eq!(
        decided(s.receive_begin(&row, &c1, len, &ka).await.unwrap()),
        AdoptOutcome::Defer {
            retry_after_ms: ROW_WAIT_RETRY_MS
        }
    );
    // A manifest is not received this way: it comes whole, with its head.
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    let o = decided(
        s.receive_begin(&row, &addr, u32::try_from(bundle.len()).unwrap(), &ka)
            .await
            .unwrap(),
    );
    assert!(matches!(o, AdoptOutcome::Refused { .. }), "{o:?}");
    let whole = AdoptItem {
        id: addr,
        bytes: Arc::clone(&bundle),
        from: ka.clone(),
    };
    assert_eq!(
        s.adopt_blobs(&row, &[whole]).await.unwrap(),
        vec![AdoptOutcome::Admitted]
    );

    // A receiver given up leaves nothing behind.
    let mut gone = open(s.receive_begin(&row, &c1, len, &ka).await.unwrap());
    assert!(s.receive_write(&mut gone, &bytes[..100_000]).await.unwrap());
    s.receive_abort(gone).await;
    assert_eq!(s.has_blobs(&row, &[c1]).await.unwrap(), vec![false]);

    // More bytes than declared are not taken.
    let mut over = open(s.receive_begin(&row, &c1, len, &ka).await.unwrap());
    assert!(s.receive_write(&mut over, bytes).await.unwrap());
    assert!(!s.receive_write(&mut over, &[0]).await.unwrap(), "too many");
    s.receive_abort(over).await;

    // Two receivers for the one chunk, written in parts, in turn.
    let mut one = open(s.receive_begin(&row, &c1, len, &ka).await.unwrap());
    let mut two = open(s.receive_begin(&row, &c1, len, &ka).await.unwrap());
    for part in bytes.chunks(150_000) {
        assert!(s.receive_write(&mut one, part).await.unwrap());
        assert!(s.receive_write(&mut two, part).await.unwrap());
        assert_eq!(
            s.has_blobs(&row, &[c1]).await.unwrap(),
            vec![false],
            "nothing is kept before the last byte is checked"
        );
    }
    assert_eq!(s.receive_finish(one).await.unwrap(), AdoptOutcome::Admitted);
    assert_eq!(s.has_blobs(&row, &[c1]).await.unwrap(), vec![true]);
    assert_eq!(&*s.get_blob(&c1).await.unwrap().expect("held"), &bytes[..]);
    assert_eq!(
        s.receive_finish(two).await.unwrap(),
        AdoptOutcome::AlreadyHeld
    );
    // Held: said at the begin, before a byte.
    assert_eq!(
        decided(s.receive_begin(&row, &c1, len, &ka).await.unwrap()),
        AdoptOutcome::AlreadyHeld
    );

    // Other bytes of the right length are not the chunk.
    let c0 = BlobId(plan.leaves()[0]);
    let mut wrong = plan.chunks[0].clone();
    wrong[9] ^= 1;
    let mut bad = open(
        s.receive_begin(&row, &c0, u32::try_from(wrong.len()).unwrap(), &ka)
            .await
            .unwrap(),
    );
    assert!(s.receive_write(&mut bad, &wrong).await.unwrap());
    assert_eq!(s.receive_finish(bad).await.unwrap(), AdoptOutcome::Mismatch);
    assert_eq!(s.has_blobs(&row, &[c0]).await.unwrap(), vec![false]);
}

/// Would catch an answer of the store's receive door (persist
/// `Engine::begin_blob`, CIRISPersist#1389) mapped to the wrong outcome: a
/// chunk before its manifest waits and is not kept; a digest the manifest
/// does not name, and a named digest of another length, are refused by name
/// before a byte is kept; bytes that are not the named blob strike the
/// sender; and a chunk the manifest names at two positions is kept at both
/// by one adopt, with no read of the chunk list on this side.
#[tokio::test]
async fn store_port_live_files_the_receive_door_says_by_name_what_it_does_not_keep() {
    let (a, b, row, addr, plan, _head) = a_file_with_a_repeated_chunk((0xf8, 0xf9), b"door").await;
    let ka = PeerRef::new(&a.key);
    let leaves = plan.leaves();
    let (c0, c1) = (BlobId(leaves[0]), BlobId(leaves[1]));
    let item = |id: BlobId, bytes: &[u8]| AdoptItem {
        id,
        bytes: Arc::from(bytes),
        from: ka.clone(),
    };
    let adopt = |it: AdoptItem| {
        let b = Arc::clone(&b.store);
        async move { b.adopt_blobs(&row, &[it]).await.unwrap().remove(0) }
    };
    let refused = |name: &str| AdoptOutcome::Refused {
        name: RefusalName::new(name),
        retryable: false,
    };

    // No manifest held: a wait, by this adapter's own time, and nothing kept.
    assert_eq!(
        adopt(item(c1, &plan.chunks[1])).await,
        AdoptOutcome::Defer {
            retry_after_ms: ROW_WAIT_RETRY_MS
        }
    );
    assert_eq!(b.store.has_blobs(&row, &[c1]).await.unwrap(), vec![false]);

    // The manifest does not go through the receive door.
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    assert_eq!(adopt(item(addr, &bundle)).await, AdoptOutcome::Admitted);

    let stray = file_bytes(1_000, 9);
    assert_eq!(
        adopt(item(BlobId(Sha256::digest(&stray).into()), &stray)).await,
        refused(BLOB_CHUNK_NOT_THE_CHUNK),
        "a digest the manifest does not name"
    );
    assert_eq!(
        adopt(item(c1, &plan.chunks[1][..1_000])).await,
        refused(BLOB_OTHER_LENGTH),
        "a named digest, declared with another length"
    );
    let mut wrong = plan.chunks[1].clone();
    wrong[0] ^= 1;
    assert_eq!(
        adopt(item(c1, &wrong)).await,
        AdoptOutcome::Mismatch,
        "a named digest and its length, other bytes"
    );
    assert_eq!(
        b.store.has_blobs(&row, &[c0, c1]).await.unwrap(),
        vec![false, false],
        "none of the three left bytes behind"
    );

    // One adopt keeps the repeated chunk at both of its positions.
    assert_eq!(
        adopt(item(c0, &plan.chunks[0])).await,
        AdoptOutcome::Admitted
    );
    let held = b
        .store
        .engine
        .file_holdings(&super::EngineRowId(row.0))
        .await
        .unwrap()
        .expect("holdings");
    let at: Vec<(u64, bool)> = held.chunks.iter().map(|(s, _, h)| (*s, *h)).collect();
    assert_eq!(at, vec![(0, true), (1, false), (2, true)]);
    assert_eq!(
        b.store.has_blobs(&row, &[c0, c1]).await.unwrap(),
        vec![true, false]
    );
    assert_eq!(
        adopt(item(c0, &plan.chunks[0])).await,
        AdoptOutcome::AlreadyHeld,
        "here already: answered before a byte is written"
    );
    assert_eq!(
        adopt(item(c1, &plan.chunks[1])).await,
        AdoptOutcome::Admitted
    );
    assert!(
        !b.store
            .owed_blobs(None, 64, None)
            .await
            .unwrap()
            .contains(&row),
        "held whole: not owed"
    );
}

/// Would catch a chunk of a withdrawn chunked file waiting without end, as
/// it did while this adapter looked for the chunk in a manifest that is not
/// held (a withdrawn file's manifest is refused, and a cut takes a held one
/// away): the receive door asks about the withdrawal before the manifest and
/// refuses the chunk by name, final.
#[tokio::test]
async fn store_port_live_files_a_chunk_of_a_withdrawn_chunked_file_is_refused_by_name() {
    let (a, b, row, addr, plan, head) = a_file_with_a_repeated_chunk((0xfa, 0xfb), b"gone").await;
    let ka = PeerRef::new(&a.key);
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    let item = |id: BlobId, bytes: &[u8]| AdoptItem {
        id,
        bytes: Arc::from(bytes),
        from: ka.clone(),
    };

    // The author withdraws the file row; B is given the withdrawal before it
    // pulled anything of the file.
    let mut file_statement = None;
    let page = a.store.since(None, 500).await.unwrap();
    for it in &page.items {
        if it.row_id == row {
            file_statement = a.store.get(&it.statement_id).await.unwrap();
        }
    }
    let file_statement = file_statement.expect("the file row's statement");
    let pen = pen_of(&a).await;
    let draft = content_withdraw(
        &pen,
        &Retraction {
            target_statement: &file_statement.bytes,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a withdraw");
    let signed = a.store.engine.sign_draft(&draft).await.expect("signed");
    a.store.put(Arc::from(&signed[..]), None).await.unwrap();
    copy_rows(&a.store, &b.store, &ka).await;

    let gone = vec![AdoptOutcome::Refused {
        name: RefusalName::new(BLOB_CHUNK_WITHDRAWN),
        retryable: false,
    }];
    assert_eq!(
        b.store
            .adopt_blobs(&row, &[item(addr, &bundle)])
            .await
            .unwrap(),
        gone,
        "the manifest of a withdrawn file is not kept"
    );
    let c1 = BlobId(plan.leaves()[1]);
    assert_eq!(
        b.store
            .adopt_blobs(&row, &[item(c1, &plan.chunks[1])])
            .await
            .unwrap(),
        gone,
        "refused by name with no manifest held, not deferred"
    );
    assert_eq!(
        b.store.has_blobs(&row, &[addr, c1]).await.unwrap(),
        vec![false; 2]
    );
}
