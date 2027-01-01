//! The blob verbs against a REAL engine on a temporary SQLite file. A public
//! inline file row is produced by the store's own producer, offered through
//! the port's `put`, and every later step goes through port verbs only.

use ciris_persist::ask::produce::{
    content_withdraw, file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, GroupKind,
    Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::produce::signer_identity;
use sha2::{Digest, Sha256};

use super::blobs::{
    BLOB_ASSEMBLIES_FULL, BLOB_DECLARED_MISMATCH, BLOB_NOT_THE_ADDRESS, BLOB_NO_SUCH_WRITER,
    BLOB_OVER_CAP, BLOB_PART_OVER_DECLARED, MAX_OPEN_ASSEMBLIES,
};
use super::live_tests::{founded_room, now_ms, Live};
use super::*;

/// A founded public room (`Fixture`), and what a file row in it needs.
pub(crate) struct Fixture {
    pub(crate) live: Live,
    pub(crate) pen: Pen,
    pub(crate) group: String,
    pub(crate) head: [u8; 32],
}

/// A founded public room on a fresh real engine (for tests in other modules).
pub(crate) async fn room_fixture(seed: u8) -> Fixture {
    room(seed).await
}

/// A public inline file row for `bytes` in the room, put through the port.
pub(crate) async fn file_row_in(r: &Fixture, bytes: &[u8]) -> (Vec<u8>, RowId) {
    r.put_inline(bytes).await
}

/// A chunked file row of `bytes` signed by `pen` in the room `group` (whose
/// founding row is `head`), put through `store`'s port, then its manifest,
/// head and chunks kept by the store (the producer's path). `key` seals a
/// private room's file (its row then names a private voice). `tag` makes the
/// stream id. Returns the row, the stream id and the plan.
pub(crate) async fn put_chunked_file(
    store: &PersistStore,
    pen: &Pen,
    room: (&str, &[u8; 32]),
    bytes: &[u8],
    key: Option<&ciris_persist::ask::chunks::StreamKey>,
    tag: &[u8],
) -> (RowId, String, ciris_persist::ask::chunks::PlannedFile) {
    let (row, stream_id, plan) = put_chunked_row(store, pen, room, bytes, key, tag).await;
    store
        .keep_planned(&row, &stream_id, &plan)
        .await
        .expect("the producer keeps its own file");
    (row, stream_id, plan)
}

/// [`put_chunked_file`]'s row alone: nothing of the file is kept yet.
pub(crate) async fn put_chunked_row(
    store: &PersistStore,
    pen: &Pen,
    (group, head): (&str, &[u8; 32]),
    bytes: &[u8],
    key: Option<&ciris_persist::ask::chunks::StreamKey>,
    tag: &[u8],
) -> (RowId, String, ciris_persist::ask::chunks::PlannedFile) {
    use ciris_persist::ask::chunks::{plan_file, DEFAULT_CHUNK_BYTES};
    let stream_id = format!("file-{}", hex::encode(Sha256::digest(tag)));
    let plan = plan_file(&stream_id, bytes, DEFAULT_CHUNK_BYTES, key).expect("a plan");
    let voice_head: [u8; 32] = Sha256::digest(b"a private voice head").into();
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group,
        head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: if key.is_some() {
            RoomVoice::Private(&voice_head)
        } else {
            RoomVoice::Public
        },
        asserted_at_ms: now_ms(),
    };
    let body = if key.is_some() {
        FileBody::Private {
            epoch: 0,
            minter: &pen.iss,
            sealed: b"sealed descriptor",
        }
    } else {
        FileBody::Public {
            format: "application/octet-stream",
            name: "chunked.bin",
            codec: None,
        }
    };
    let draft = file_row(
        pen,
        ProduceAddress::Stream(&stream_id),
        plan.size,
        None,
        &body,
        &facts,
    )
    .expect("a file row");
    let statement = store.engine.sign_blind_draft(&draft).await.expect("signed");
    let (_, row) = store
        .id_of(&statement)
        .await
        .unwrap()
        .expect("a row statement");
    let out = store
        .put(Arc::from(&statement[..]), None)
        .await
        .expect("put");
    assert!(
        matches!(
            out,
            PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. }
        ),
        "the file row is kept: {out:?}"
    );
    (row, stream_id, plan)
}

/// `store` signs its own `here` for each of `ids` of `row` and puts it.
pub(crate) async fn sign_here(store: &PersistStore, row: &RowId, ids: &[BlobId]) {
    use crate::store_port::{OwnReceipt, ReceiptState};
    for id in ids {
        let OwnReceipt::Draft(d) = store
            .own_blob_receipt(row, id, ReceiptState::Here)
            .await
            .expect("a receipt draft")
        else {
            panic!("a public room's receipt is the node key's");
        };
        let st = store.sign_blob_receipt(&d).await.expect("signed");
        let out = store.put(st, None).await.expect("the receipt is put");
        assert!(
            matches!(out, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
            "{out:?}"
        );
    }
}

impl Fixture {
    /// [`put_chunked_file`] in this room, by its founder.
    pub(crate) async fn put_chunked(
        &self,
        bytes: &[u8],
        key: Option<&ciris_persist::ask::chunks::StreamKey>,
        tag: &[u8],
    ) -> (RowId, String, ciris_persist::ask::chunks::PlannedFile) {
        put_chunked_file(
            &self.live.store,
            &self.pen,
            (&self.group, &self.head),
            bytes,
            key,
            tag,
        )
        .await
    }
}

/// Keep `bytes` for `row` through the port's `adopt_blobs`.
pub(crate) async fn adopt_bytes(store: &PersistStore, row: &RowId, bytes: &[u8]) {
    let out = store.adopt_blobs(row, &[adopt(bytes)]).await.unwrap();
    assert_eq!(out, vec![AdoptOutcome::Admitted]);
}

async fn room(seed: u8) -> Fixture {
    let (live, signer, room, founding) = founded_room(seed).await;
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    Fixture {
        live,
        pen: Pen { kid, iss },
        group: room,
        head: founding.0,
    }
}

fn digest_text(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

impl Fixture {
    fn facts(&self) -> ContentFacts<'_> {
        ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        }
    }

    /// A public file row for `address`, put through the port. Returns the
    /// statement bytes, its row id and what the put answered.
    async fn put_file(
        &self,
        address: ProduceAddress<'_>,
        size: u64,
        bytes: Option<&[u8]>,
    ) -> (Vec<u8>, RowId, PutOutcome) {
        let body = FileBody::Public {
            format: "application/octet-stream",
            name: "blob.bin",
            codec: None,
        };
        let draft =
            file_row(&self.pen, address, size, bytes, &body, &self.facts()).expect("a file row");
        let statement = self
            .live
            .store
            .engine
            .sign_blind_draft(&draft)
            .await
            .expect("signed");
        let (_, row) = self
            .live
            .store
            .id_of(&statement)
            .await
            .unwrap()
            .expect("a row statement");
        let out = self
            .live
            .store
            .put(Arc::from(&statement[..]), None)
            .await
            .expect("put");
        (statement, row, out)
    }

    async fn put_inline(&self, bytes: &[u8]) -> (Vec<u8>, RowId) {
        let d = digest_text(bytes);
        let (st, row, out) = self
            .put_file(
                ProduceAddress::Digest(&d),
                bytes.len() as u64,
                // A file of at most 16 KiB carries its bytes in its row.
                (bytes.len() <= 16_384).then_some(bytes),
            )
            .await;
        assert_eq!(out, PutOutcome::Admitted, "the file row is admitted");
        (st, row)
    }
}

fn adopt(bytes: &[u8]) -> AdoptItem {
    AdoptItem {
        id: BlobId(Sha256::digest(bytes).into()),
        bytes: Arc::from(bytes),
        from: PeerRef::new("urn:test:sender"),
    }
}

/// The whole path of a public inline file through port verbs only.
#[tokio::test]
async fn store_port_live_blobs_a_public_inline_file_goes_in_and_out_through_the_port() {
    let r = room(0xb1).await;
    let s = &r.live.store;
    let bytes = b"the quick brown fox".to_vec();
    let id = BlobId(Sha256::digest(&bytes).into());
    let (_st, row) = r.put_inline(&bytes).await;

    // The plan: the address and the size, from the row, one chunk.
    let plan = s.blob_plan(&row).await.expect("plan");
    println!("store_port_live_blobs plan -> {plan:?}");
    // A file of at most 16 KiB has no blob: its plan answers by name.
    assert_eq!(plan, PlanStep::No(RefusalName::new("bytes_in_row")));
    let chunks = s.plan_chunks(&row, 0, 8).await.expect("chunks");
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].id, id);
    assert!(s.plan_chunks(&row, 1, 8).await.unwrap().is_empty());

    // Not held yet.
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![false]);
    assert_eq!(s.get_blob(&id).await.unwrap(), None);

    // Wrong bytes: the named refusal, nothing kept.
    let wrong = adopt(b"not the same bytes");
    let out = s.adopt_blobs(&row, &[wrong]).await.expect("adopt wrong");
    assert_eq!(
        out,
        vec![AdoptOutcome::Refused {
            name: RefusalName::new(BLOB_NOT_THE_ADDRESS),
            retryable: false
        }]
    );
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![false]);

    // Right bytes: stored, then already held.
    assert_eq!(
        s.adopt_blobs(&row, &[adopt(&bytes)]).await.unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    assert_eq!(
        s.adopt_blobs(&row, &[adopt(&bytes)]).await.unwrap(),
        vec![AdoptOutcome::AlreadyHeld]
    );
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![true]);
    assert_eq!(&*s.get_blob(&id).await.unwrap().expect("held"), &bytes[..]);

    // A member of the room, and a stranger outside it.
    let member = PeerRef::new(&r.pen.iss);
    let stranger = PeerRef::new("urn:test:a-stranger");
    let may = s
        .may_serve_blob(&member, &row, &id)
        .await
        .expect("may serve");
    println!("store_port_live_blobs may_serve_blob(member) -> {may:?}");
    let no = s
        .may_serve_blob(&stranger, &row, &id)
        .await
        .expect("stranger");
    println!("store_port_live_blobs may_serve_blob(stranger) -> {no:?}");
    assert!(matches!(no, MayServe::No(_)), "{no:?}");
    assert_eq!(
        may,
        MayServe::Yes {
            stored_len: u32::try_from(bytes.len()).unwrap()
        }
    );
    // The row names this blob only: another id is not served.
    let other = s
        .may_serve_blob(&member, &row, &BlobId([9; 32]))
        .await
        .unwrap();
    assert!(matches!(other, MayServe::No(_)), "{other:?}");

    // read_plain: the stored bytes of a public file, ranged, member only.
    assert_eq!(
        s.read_plain(&row, &member, 0, 1 << 20).await.unwrap(),
        ReadAnswer::Bytes(bytes.clone())
    );
    assert_eq!(
        s.read_plain(&row, &member, 4, 5).await.unwrap(),
        ReadAnswer::Bytes(bytes[4..9].to_vec())
    );
    assert!(matches!(
        s.read_plain(&row, &stranger, 0, 8).await.unwrap(),
        ReadAnswer::No(_)
    ));
}

/// A row the store does not hold is a wait on that row; never a refusal,
/// never a yes.
#[tokio::test]
async fn store_port_live_blobs_an_unknown_row_is_a_wait() {
    let r = room(0xb2).await;
    let s = &r.live.store;
    let row = RowId([0x5a; 32]);
    let id = BlobId([0x5b; 32]);
    let peer = PeerRef::new("urn:test:a-peer");
    assert_eq!(
        s.blob_plan(&row).await.unwrap(),
        PlanStep::Waiting(WaitKind::MissingRow(row))
    );
    assert!(matches!(
        s.plan_chunks(&row, 0, 1).await,
        Err(PortError::Unavailable(_))
    ));
    let may = s.may_serve_blob(&peer, &row, &id).await.unwrap();
    println!("store_port_live_blobs may_serve_blob(unknown row) -> {may:?}");
    assert_eq!(may, MayServe::Waiting(WaitKind::MissingRow(row)));
    assert_eq!(
        s.read_plain(&row, &peer, 0, 8).await.unwrap(),
        ReadAnswer::Waiting(WaitKind::MissingRow(row))
    );
    // Adopting for a row not held is a wait to offer again.
    let out = s.adopt_blobs(&row, &[adopt(b"x")]).await.unwrap();
    assert!(
        matches!(out.as_slice(), [AdoptOutcome::Defer { .. }]),
        "{out:?}"
    );
}

/// A chunked file (`stream_id`) whose manifest is not held: the plan asks for
/// the manifest by the stream's address, the chunk list and a stray blob are
/// waits, and a blob the row does not name is not served.
#[tokio::test]
async fn store_port_live_blobs_a_chunked_file_without_its_manifest_asks_for_it() {
    let r = room(0xb3).await;
    let s = &r.live.store;
    let stream = format!("file-{}", "ab".repeat(32));
    let (_st, row, out) = r
        .put_file(ProduceAddress::Stream(&stream), 9_000_000, None)
        .await;
    assert_eq!(out, PutOutcome::Admitted);
    assert_eq!(
        s.blob_plan(&row).await.unwrap(),
        PlanStep::Fetch(vec![BlobId([0xab; 32])])
    );
    assert!(matches!(
        s.plan_chunks(&row, 0, 8).await,
        Err(PortError::Unavailable(_))
    ));
    let out = s.adopt_blobs(&row, &[adopt(b"x")]).await.unwrap();
    assert!(
        matches!(out.as_slice(), [AdoptOutcome::Defer { .. }]),
        "{out:?}"
    );
    let peer = PeerRef::new("urn:test:a-peer");
    let may = s
        .may_serve_blob(&peer, &row, &BlobId([1; 32]))
        .await
        .unwrap();
    assert!(matches!(may, MayServe::No(_)), "{may:?}");

    // The publisher's own path says why nothing was kept. A row that is not
    // held is a wait (it read as a refused manifest), and a file that names a
    // digest is the manifest's refusal.
    let each = ciris_persist::ask::chunks::DEFAULT_CHUNK_BYTES;
    let plan = ciris_persist::ask::chunks::plan_file(&stream, &vec![5u8; 40_000], each, None)
        .expect("a plan");
    let not_held = s.keep_planned(&RowId([9; 32]), &stream, &plan).await;
    assert!(
        matches!(&not_held, Err(PortError::Unavailable(n)) if n == crate::store_port::BLOB_PUBLISH_WAITS),
        "{not_held:?}"
    );
    let (_st, one_blob) = r.put_inline(&vec![6u8; 20_000]).await;
    let not_chunked = s.keep_planned(&one_blob, &stream, &plan).await;
    assert!(
        matches!(&not_chunked, Err(PortError::Unavailable(n)) if n == crate::store_port::BLOB_MANIFEST_REFUSED),
        "{not_chunked:?}"
    );
}

/// Write a blob in three parts; it comes back the same through the row.
#[tokio::test]
async fn store_port_live_blobs_three_parts_assemble_to_the_same_bytes() {
    let r = room(0xb4).await;
    let s = &r.live.store;
    let parts: [&[u8]; 3] = [b"first part, ", b"second part, ", b"third."];
    let whole: Vec<u8> = parts.concat();
    let w = s
        .begin_blob(&[], whole.len() as u64)
        .await
        .unwrap()
        .expect("begin");
    for (i, p) in parts.iter().enumerate() {
        assert_eq!(
            s.write_part(w, u32::try_from(i).unwrap(), p).await.unwrap(),
            WriteOutcome::Ok
        );
    }
    let published = s.finish_blob(w).await.unwrap().expect("finish");
    let id = BlobId(Sha256::digest(&whole).into());
    assert_eq!(published.root, id);
    assert_eq!(published.plain_len, whole.len() as u64);

    // The host produces the file row from what was published. Admitting it
    // through the port hands the parked bytes to the store at once, without
    // any read verb being asked for it.
    let (_st, row) = r.put_inline(&whole).await;
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![true]);
    assert_eq!(&*s.get_blob(&id).await.unwrap().unwrap(), &whole[..]);
    assert_eq!(
        s.blob_plan(&row).await.unwrap(),
        PlanStep::No(RefusalName::new("bytes_in_row"))
    );
}

/// The row reaches the store by a door that is not the port's `put`: the
/// store keeps the parked bytes when it admits the row, with no ask at all.
#[tokio::test]
async fn store_port_live_blobs_a_row_admitted_elsewhere_keeps_the_parked_bytes_at_admission() {
    let r = room(0xb7).await;
    let s = &r.live.store;
    // Over 16 KiB: a file's bytes are a blob (a smaller one rides in its row).
    let whole = b"parked until its row lands".repeat(800);
    let w = s
        .begin_blob(&[], whole.len() as u64)
        .await
        .unwrap()
        .unwrap();
    s.write_part(w, 0, &whole).await.unwrap();
    let id = s.finish_blob(w).await.unwrap().unwrap().root;
    let d = digest_text(&whole);
    let draft = file_row(
        &r.pen,
        ProduceAddress::Digest(&d),
        whole.len() as u64,
        None,
        &FileBody::Public {
            format: "application/octet-stream",
            name: "p.bin",
            codec: None,
        },
        &r.facts(),
    )
    .unwrap();
    let st = s.engine.sign_blind_draft(&draft).await.unwrap();
    let (_, row) = s.id_of(&st).await.unwrap().expect("ids");
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![false]);
    s.engine.put_edition2_statement(&st, None).await.unwrap();
    assert_eq!(
        s.has_blobs(&row, &[id]).await.unwrap(),
        vec![true],
        "held at admission, before any verb that carries the row"
    );
}

/// The store's park is bounded: when it is full a finish is a wait
/// (`blob_park_full`), never a refusal.
#[tokio::test]
async fn store_port_live_blobs_a_full_park_is_a_wait() {
    let r = room(0xb8).await;
    let s = &r.live.store;
    let cap = s.inline_cap();
    let fits = ciris_persist::ask::blobs::PARK_MAX_BYTES / cap;
    let mut answers = Vec::new();
    for i in 0..=fits {
        let mut bytes = vec![0u8; cap];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let w = s.begin_blob(&[], cap as u64).await.unwrap().unwrap();
        s.write_part(w, 0, &bytes).await.unwrap();
        answers.push(s.finish_blob(w).await);
    }
    assert!(answers[..fits].iter().all(|a| matches!(a, Ok(Ok(_)))));
    assert!(
        matches!(&answers[fits], Err(PortError::Unavailable(t)) if t == "blob_park_full"),
        "{:?}",
        answers[fits]
    );
}

/// Bounds: over the store's inline cap is refused at begin, before any part
/// is held; open writers are bounded; an abort frees the slot.
#[tokio::test]
async fn store_port_live_blobs_the_bounds_refuse_by_fixed_tokens() {
    let r = room(0xb5).await;
    let s = &r.live.store;
    let cap = s.inline_cap() as u64;
    assert_eq!(cap, 1024 * 1024, "the store's default inline cap");
    let over = s.begin_blob(&[], cap + 1).await.unwrap();
    assert_eq!(over, Err(RefusalName::new(BLOB_OVER_CAP)));
    assert_eq!(s.blobs.open_len(), 0, "nothing was opened for it");
    let big = s.begin_blob(&[], cap).await.unwrap().expect("at the cap");
    s.abort_blob(big).await.unwrap();
    assert_eq!(s.blobs.open_len(), 0, "an abort drops the assembly");

    let mut ws = Vec::new();
    for _ in 0..MAX_OPEN_ASSEMBLIES {
        ws.push(s.begin_blob(&[], 4).await.unwrap().expect("begin"));
    }
    assert_eq!(
        s.begin_blob(&[], 4).await.unwrap(),
        Err(RefusalName::new(BLOB_ASSEMBLIES_FULL))
    );
    s.abort_blob(ws.pop().unwrap()).await.unwrap();
    ws.push(s.begin_blob(&[], 4).await.unwrap().expect("a freed slot"));
    for w in ws {
        s.abort_blob(w).await.unwrap();
    }

    // A part past the declared length is refused without being held, and a
    // short finish is refused by a fixed token.
    let w = s.begin_blob(&[], 4).await.unwrap().expect("begin");
    assert_eq!(s.write_part(w, 0, b"abc").await.unwrap(), WriteOutcome::Ok);
    assert_eq!(
        s.write_part(w, 1, b"de").await.unwrap(),
        WriteOutcome::Refused(RefusalName::new(BLOB_PART_OVER_DECLARED))
    );
    assert_eq!(
        s.finish_blob(w).await.unwrap(),
        Err(RefusalName::new(BLOB_DECLARED_MISMATCH))
    );
    assert_eq!(
        s.write_part(w, 1, b"d").await.unwrap(),
        WriteOutcome::Refused(RefusalName::new(BLOB_NO_SUCH_WRITER)),
        "a finished writer is gone"
    );
}

/// A withdraw of the file row: its signer keeps their own bytes; any other
/// node cuts them and the store answers No.
#[tokio::test]
async fn store_port_live_blobs_a_withdrawn_file_is_kept_by_its_signer_and_cut_for_others() {
    let r = room(0xb6).await;
    let s = &r.live.store;
    // Over 16 KiB: the file's bytes are a blob (a smaller file carries them in
    // its row and has no blob to cut).
    let bytes = b"bytes that will be withdrawn".repeat(700);
    let id = BlobId(Sha256::digest(&bytes).into());
    let (st, row) = r.put_inline(&bytes).await;
    assert_eq!(
        s.adopt_blobs(&row, &[adopt(&bytes)]).await.unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    let peer = PeerRef::new(&r.pen.iss);
    let before = s.may_serve_blob(&peer, &row, &id).await.unwrap();
    println!("store_port_live_blobs may_serve_blob(before withdraw) -> {before:?}");
    assert!(matches!(before, MayServe::Yes { .. }), "{before:?}");

    let draft = content_withdraw(
        &r.pen,
        &Retraction {
            target_statement: &st,
            head: &r.head,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a withdraw");
    let signed = r
        .live
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("signed");
    let out = s.put(Arc::from(&signed[..]), None).await.unwrap();
    println!("store_port_live_blobs withdraw put -> {out:?}");
    assert_eq!(out, PutOutcome::Admitted);

    // The signer of a file keeps their own bytes (persist 62.0.3): this node
    // signed the file, so its admitted withdraw cuts nothing here, and the
    // port's own cut says so too.
    assert_eq!(
        s.has_blobs(&row, &[id]).await.unwrap(),
        vec![true],
        "the signer's own bytes stay when its withdraw is admitted"
    );
    assert!(
        !s.cut_blob_if_withdrawn(&row).await.unwrap(),
        "the port cuts nothing for the file's own signer"
    );
    assert_eq!(s.has_blobs(&row, &[id]).await.unwrap(), vec![true]);

    // The same withdrawn file IS cut for any other node: the engine's cut
    // with another node's key takes the bytes. A real node whose key record
    // this store holds (the Kernel's erasure reading reads the node's key; one
    // it cannot read cuts nothing).
    // The host has reported the device keys this node holds: none of the
    // author's (persist 63.1: until it reports, a withdrawn copy waits).
    s.engine
        .set_local_device_keys(std::collections::BTreeSet::new())
        .await
        .expect("keys told");
    let o = super::live_tests::real_node(0xb7).await;
    s.put(Arc::from(&o.record[..]), None)
        .await
        .expect("the other node's key record");
    let other = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(o.kid)
    };
    // Under the reported keys, as the port's own cut runs.
    let cut = ciris_persist::ask::own_copy::with_device_keys(
        Some(std::collections::BTreeSet::new()),
        Box::pin(s.engine.cut_withdrawn_file_blob(&row_engine(&row), &other)),
    )
    .await
    .expect("the cut");
    assert!(
        cut,
        "a node that did not sign the file cuts its withdrawn bytes"
    );
    assert_eq!(
        s.has_blobs(&row, &[id]).await.unwrap(),
        vec![false],
        "the withdrawn bytes are gone for another node"
    );
    let after = s.may_serve_blob(&peer, &row, &id).await.unwrap();
    println!("store_port_live_blobs may_serve_blob(after withdraw) -> {after:?}");
    assert!(matches!(after, MayServe::No(_)), "{after:?}");
    assert!(matches!(
        s.read_plain(&row, &peer, 0, 8).await.unwrap(),
        ReadAnswer::No(_)
    ));
}

pub(crate) fn row_engine(r: &RowId) -> ciris_persist::federation::edition2::names::RowId {
    ciris_persist::federation::edition2::names::RowId(r.0)
}

/// A founding dated BEFORE its signer's key record waits on a key: the node's
/// record (`register_self_federation_key`) is written now, the founding is
/// dated five minutes earlier, so no record covers its instant. The door
/// answers `Pending` and the port's `held_reason` names the key wait. (The one
/// place a backdated statement is wanted in a test.)
#[tokio::test]
async fn store_port_live_blobs_a_backdated_founding_is_held_on_the_covering_record() {
    use ciris_persist::federation::edition2::group::CommunityFounding;
    use ciris_persist::federation::edition2::ingest::StatementOutcome;
    use ciris_persist::federation::types::{identity_type, CommunityMember};
    let (live, _signer) = super::live_tests::open_composite_pub(0xb0).await;
    let node = live
        .store
        .engine
        .register_self_federation_key(identity_type::PRIMITIVE, None, None)
        .await
        .expect("key record");
    let at = chrono::Utc::now() - chrono::Duration::minutes(5);
    let founded = live
        .store
        .engine
        .state_community_founding(CommunityFounding {
            name: "backdated".into(),
            members: vec![CommunityMember {
                key_id: node,
                joined_at: at,
                role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.into()),
            }],
            founded_at: at,
            consensus_protocol: "majority".into(),
            policy_blob: None,
            charter_digest: String::new(),
        })
        .await
        .expect("the founding is taken");
    let StatementOutcome::Pending { row_id, .. } = founded.outcome else {
        panic!("a founding no record covers is held: {:?}", founded.outcome)
    };
    let held = live.store.held_reason(&RowId(row_id.0)).await.unwrap();
    println!("store_port_live_blobs held_reason(backdated founding) -> {held:?}");
    assert_eq!(
        held,
        Some(WaitKind::Other(Arc::from(super::KEY_WAIT_COVERING_RECORD)))
    );
}

/// Every statement `from` holds, offered to `to` through `apply` as `peer`.
/// Three passes, so a row that waits on another lands once its cause is in.
pub(crate) async fn copy_rows(from: &PersistStore, to: &PersistStore, peer: &PeerRef) {
    let mut pending = Vec::new();
    let mut cur = None;
    loop {
        let page = from.since(cur, 500).await.unwrap();
        for it in &page.items {
            let st = from.get(&it.statement_id).await.unwrap().unwrap();
            pending.push((it.row_id, st.bytes));
        }
        cur = page.items.last().map(|i| i.cursor);
        if !page.more {
            break;
        }
    }
    for _ in 0..3 {
        for (rid, st) in &pending {
            let _ = to.apply(peer, st.clone(), *rid).await;
        }
    }
}

/// A blob moves only between receipt holders (CC 3.1.3.3, the Kernel's
/// `blob`), on real engines: the holder waits on its own `here`, signs it,
/// and only then offers; the receiver refuses a sender whose `here` it does
/// not hold, and takes the blob once it does; a node with no file row refuses
/// both ways by name; a file of at most 16 KiB has no blob at all. Catches a
/// gate that is asked over the wrong digest or size, and a receipt the store
/// would not keep.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story, told once
async fn persist_adapter_a_blob_moves_only_between_receipt_holders() {
    use super::live_tests::open_composite_pub;
    use crate::store_port::{
        BlobLink, BlobVerdict, BlobWait, OwnReceipt, ReceiptState, BLOB_WORD_BYTES_IN_ROW,
        BLOB_WORD_NO_FILE_ROW, BLOB_WORD_SENDER_NO_RECEIPT, BLOB_WORD_UNSOLICITED,
    };
    let r = room(0xba).await;
    let a = &r.live.store;
    // One member on two devices: the peer each store is asked about is the
    // member the room's audience allows (as the pull witness does).
    let (b_live, _) = open_composite_pub(0xba).await;
    let b = &b_live.store;
    let me = PeerRef::new(&r.pen.iss);
    let big: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let (_st, row) = r.put_inline(&big).await;
    adopt_bytes(a, &row, &big).await;
    let id = BlobId(Sha256::digest(&big).into());
    let link = |whole_size| BlobLink {
        shaped: false,
        whole_size,
    };

    // A holds the bytes and the row but has signed no receipt: it waits.
    assert_eq!(
        a.may_offer_blob(&me, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Wait(BlobWait::OwnReceiptPending)
    );
    // The bytes are not held: refused by name, before the receipt is read.
    assert_eq!(
        a.may_offer_blob(&me, &row, &id, &link(20_000), false)
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(
            crate::store_port::BLOB_WORD_BYTES_NOT_HELD
        ))
    );
    // A signs its own here and puts it: now it may offer.
    let OwnReceipt::Draft(draft) = a
        .own_blob_receipt(&row, &id, ReceiptState::Here)
        .await
        .expect("a draft")
    else {
        panic!("a public room's receipt is the node key's");
    };
    let statement = a.sign_blob_receipt(&draft).await.expect("signed");
    let receipt_row = a.id_of(&statement).await.unwrap().map(|(_, r)| r);
    let put = a.put(statement, None).await.expect("put");
    assert!(
        matches!(put, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
        "{put:?}"
    );
    assert_eq!(
        a.may_offer_blob(&me, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Go
    );

    // B holds the file row (it was asked for) and not A's receipt: refused.
    // The receipt is the row A signed last, so it is copied after this ask.
    let held_before_receipt = {
        let mut rows = Vec::new();
        let mut cur = None;
        loop {
            let page = a.since(cur, 500).await.unwrap();
            for it in &page.items {
                let st = a.get(&it.statement_id).await.unwrap().unwrap();
                rows.push((it.row_id, st.bytes));
            }
            cur = page.items.last().map(|i| i.cursor);
            if !page.more {
                break;
            }
        }
        rows
    };
    for _ in 0..3 {
        for (rid, st) in &held_before_receipt {
            if Some(*rid) == receipt_row {
                continue;
            }
            let _ = b.apply(&me, st.clone(), *rid).await;
        }
    }
    assert_eq!(
        b.may_receive_blob(&me, &row, &id, &link(20_000))
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_SENDER_NO_RECEIPT))
    );
    // The receipt reaches B: the blob may be taken.
    copy_rows(a, b, &me).await;
    assert_eq!(
        b.may_receive_blob(&me, &row, &id, &link(20_000))
            .await
            .unwrap(),
        BlobVerdict::Go
    );
    // The size is the file's: a link that states 16,384 is a file with no blob.
    assert_eq!(
        b.may_receive_blob(&me, &row, &id, &link(16_384))
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_BYTES_IN_ROW))
    );
    // A shaped link refuses the bytes of a large file by the plane's word.
    let shaped = BlobLink {
        shaped: true,
        whole_size: 20_000,
    };
    assert_eq!(
        b.may_receive_blob(&me, &row, &id, &shaped).await.unwrap(),
        BlobVerdict::Refuse(RefusalName::new("too_large"))
    );

    // B keeps the bytes, then signs its own here.
    adopt_bytes(b, &row, &big).await;
    let OwnReceipt::Draft(own) = b
        .own_blob_receipt(&row, &id, ReceiptState::Here)
        .await
        .expect("a draft")
    else {
        panic!("a public room's receipt is the node key's");
    };
    let st = b.sign_blob_receipt(&own).await.expect("signed");
    assert!(matches!(
        b.put(st, None).await.expect("put"),
        PutOutcome::Admitted | PutOutcome::AlreadyHeld
    ));
    assert_eq!(
        b.may_offer_blob(&me, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Go
    );

    // A node that holds no file row for the digest refuses both ways.
    let (c_live, _) = open_composite_pub(0xbb).await;
    let c = &c_live.store;
    assert_eq!(
        c.may_receive_blob(&me, &row, &id, &link(20_000))
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_UNSOLICITED))
    );
    assert_eq!(
        c.may_offer_blob(&me, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_NO_FILE_ROW))
    );

    // A file of 16,384 bytes carries its bytes in its row: its plan answers
    // by name, and no receipt exists for it.
    let small: Vec<u8> = vec![7u8; 16_384];
    let (_st, srow) = r.put_inline(&small).await;
    assert_eq!(
        a.blob_plan(&srow).await.unwrap(),
        PlanStep::No(RefusalName::new(BLOB_WORD_BYTES_IN_ROW))
    );
    let sid = BlobId(Sha256::digest(&small).into());
    assert!(a
        .own_blob_receipt(&srow, &sid, ReceiptState::Here)
        .await
        .is_err());
}

/// A key on an engine of its own, which only signs: a person, a room key, or
/// a node (whose engine is also the store the gates are asked through).
struct Keyed {
    live: Live,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

/// [`Keyed`] with a key record of identity type `ty`.
async fn keyed(seed: u8, ty: &str) -> Keyed {
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let (live, signer) = super::live_tests::open_composite_pub(seed).await;
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &[ty], now_ms() - 60_000, None, None).expect("record");
    let record = live.store.engine.sign_draft(&rec).await.expect("signed");
    Keyed {
        live,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// The room key `p` of `group` for `person` (a voice of that person, never the
/// person: CC 3.1.3.2): its key record, and the row it heads.
async fn room_key_record(
    p: &Keyed,
    group: &str,
    person: &str,
    nonce: u8,
    at: u64,
) -> (Vec<u8>, ciris_persist::federation::edition2::names::RowId) {
    use ciris_persist::ask::produce::{key_record, KeyRecord, RoomKeyFacts};
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[nonce; 32])
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let st = p.live.store.engine.sign_draft(&rec).await.expect("signed");
    let id = ciris_persist::federation::edition2::names::RowId::of_statement(&st).unwrap();
    (st, id)
}

/// The room key `by` owns the node `node` in `group` (an in-room owner
/// binding), concluded by the node's own voice.
async fn in_room_binding(by: &Keyed, node: &Keyed, group: &str, at: u64) -> Vec<Vec<u8>> {
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope};
    let bd = owner_binding(
        &by.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(group),
        at,
    )
    .expect("in-room binding");
    let o = by.live.store.engine.sign_draft(&bd).await.expect("signed");
    let n = node
        .live
        .store
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("signed");
    vec![o, n]
}

/// A private pair room as the host makes one: room key RA (a voice of person
/// PA) founds it, room key RB (a voice of person PB) is invited and widened
/// in; node NA is owned in-room by RA, node NB by RB; NX is a stranger's node.
/// Every row of the room is held by both member nodes.
struct PrivatePair {
    ra: Keyed,
    rb: Keyed,
    na: Keyed,
    nb: Keyed,
    nx: Keyed,
    group: String,
    founding: ciris_persist::federation::edition2::names::RowId,
    head_a: ciris_persist::federation::edition2::names::RowId,
    head_b: ciris_persist::federation::edition2::names::RowId,
}

#[allow(clippy::too_many_lines)] // the room's rows, made once in order
async fn private_pair(seed: u8) -> PrivatePair {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, found_room, propose_member, Change, Founder, Founding,
        Proposal,
    };
    use ciris_persist::federation::edition2::names::RowId as ERow;
    let ra = keyed(seed, "user").await;
    let rb = keyed(seed + 1, "user").await;
    let na = keyed(seed + 2, "node").await;
    let nb = keyed(seed + 3, "node").await;
    let nx = keyed(seed + 4, "node").await;
    let pa = keyed(seed + 5, "user").await;
    let pb = keyed(seed + 6, "user").await;
    let t = now_ms() - 30_000;
    let nonce: [u8; 32] = Sha256::digest([seed; 8]).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        t,
        &nonce,
    );
    let (rec_a, head_a) = room_key_record(&ra, &group, &pa.pen.iss, 5, t - 100).await;
    let (rec_b, head_b) = room_key_record(&rb, &group, &pb.pen.iss, 6, t + 100).await;
    let founders = [Founder {
        key: ra.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("founding", &holders), ("moderate", &holders)];
    let f = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: t,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("a private founding");
    let fst = ra.live.store.engine.sign_draft(&f.draft).await.unwrap();
    let founding = ERow::of_statement(&fst).unwrap();
    let prop = propose_member(
        &ra.pen,
        &rb.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: t + 200,
            expires_at_ms: t + 9_000_000,
            voice: RoomVoice::Private(&head_a.0),
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        },
    )
    .expect("a proposal");
    let prop_st = ra.live.store.engine.sign_draft(&prop).await.unwrap();
    let prop_row = ERow::of_statement(&prop_st).unwrap();
    let acc = accept_invitation(
        &rb.pen,
        GroupKind::Community,
        &group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_b.0),
        &[head_b.0],
        t + 300,
    )
    .expect("an acceptance");
    let acc_st = rb.live.store.engine.sign_draft(&acc).await.unwrap();
    let acc_row = ERow::of_statement(&acc_st).unwrap();
    let wid = counted_widening(
        &ra.pen,
        &Change {
            further_heads: &[],
            kind: GroupKind::Community,
            group: &group,
            member: &rb.pen.iss,
            head: &founding.0,
            effective_at_ms: t + 400,
            asserted_at_ms: t + 400,
            voice: RoomVoice::Private(&head_a.0),
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        },
        &acc_row.0,
        None,
        t + 400,
    )
    .expect("a widening");
    let wid_st = ra.live.store.engine.sign_draft(&wid).await.unwrap();
    let mut rows: Vec<Vec<u8>> = [&na, &nb, &nx, &pa, &pb]
        .iter()
        .map(|p| p.record.clone())
        .collect();
    rows.extend([rec_a, rec_b, fst, prop_st, acc_st, wid_st]);
    rows.extend(in_room_binding(&ra, &na, &group, t + 500).await);
    rows.extend(in_room_binding(&rb, &nb, &group, t + 500).await);
    // The room's rows into both member nodes through the port's put. Three
    // passes, so a row that waits on another lands once its cause is in.
    for _ in 0..3 {
        for st in &rows {
            for n in [&na, &nb] {
                let _ = n.live.store.put(Arc::from(&st[..]), None).await;
            }
        }
    }
    PrivatePair {
        ra,
        rb,
        na,
        nb,
        nx,
        group,
        founding,
        head_a,
        head_b,
    }
}

/// Hand the statement `id` from one member node to the other the way the mesh
/// does: served for the receiving node (`get_for_peer`), applied from the
/// sending node (`apply`).
async fn deliver(from: &Keyed, to: &Keyed, id: &StatementId) {
    let st = from
        .live
        .store
        .get_for_peer(&PeerRef::new(&to.pen.iss), id)
        .await
        .unwrap()
        .expect("served to the member's node");
    let out = to
        .live
        .store
        .apply(&PeerRef::new(&from.pen.iss), st.bytes, st.row_id)
        .await
        .unwrap();
    assert!(
        matches!(out, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
        "kept on the member's node: {out:?}"
    );
}

/// The host signs a private room's receipt with the room key `room_key`
/// (edge does not hold it: the port answers `OwnReceipt::ToHost`), as
/// persist's `ask::blobs::own_receipt` drafts it over the file row the node
/// holds, and puts it through the node's port.
async fn host_signs_receipt(
    node: &Keyed,
    room_key: &Keyed,
    head: &ciris_persist::federation::edition2::names::RowId,
    row: &RowId,
) -> StatementId {
    use ciris_persist::federation::custody_ack::CustodyState;
    let dir = node.live.store.engine.federation_directory();
    let draft = ciris_persist::ask::blobs::own_receipt(
        dir.as_ref(),
        &room_key.pen,
        &row_engine(row),
        CustodyState::Here,
        RoomVoice::Private(&head.0),
        now_ms(),
    )
    .await
    .expect("the receipt draft");
    let st = room_key
        .live
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("the room key signs");
    let (id, _) = node.live.store.id_of(&st).await.unwrap().expect("ids");
    let put = node
        .live
        .store
        .put(Arc::from(&st[..]), None)
        .await
        .expect("put");
    assert!(
        matches!(put, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
        "{put:?}"
    );
    id
}

/// CIRISPersist#1312 through edge's adapter: the receipt-holder story of
/// [`persist_adapter_a_blob_moves_only_between_receipt_holders`] in a PRIVATE
/// pair room. The file row's audience is the room's wrap set (room keys), and
/// the gates must read the room key that owns each node IN the room; on
/// persist 62.1.0 they read the node's person, which reaches no room key, and
/// every member node was refused `not_audience`. Differences from the public
/// story: the peer each store is asked about is the OTHER member's node (a
/// private room's members are distinct persons, each on its own room key),
/// and every receipt is signed by the holder's room key by the host
/// (`OwnReceipt::ToHost`), never by the node key.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story, told once
async fn persist_adapter_a_private_room_blob_moves_only_between_receipt_holders() {
    use crate::store_port::{
        BlobLink, BlobVerdict, BlobWait, OwnReceipt, ReceiptState, BLOB_WORD_BYTES_IN_ROW,
        BLOB_WORD_BYTES_NOT_HELD, BLOB_WORD_SENDER_NO_RECEIPT,
    };
    use ciris_persist::ask::produce::FileBody as Body;
    let w = Box::pin(private_pair(0xc0)).await;
    let (a, b) = (&w.na.live.store, &w.nb.live.store);
    let (na, nb, nx) = (
        PeerRef::new(&w.na.pen.iss),
        PeerRef::new(&w.nb.pen.iss),
        PeerRef::new(&w.nx.pen.iss),
    );
    // Each node's own key is the key the gates are asked as.
    assert_eq!(a.engine.local_derived_key_id().await.unwrap(), w.na.pen.iss);
    assert_eq!(b.engine.local_derived_key_id().await.unwrap(), w.nb.pen.iss);
    for (s, k) in [(a, &w.ra), (a, &w.rb), (b, &w.ra), (b, &w.rb)] {
        let m = s.engine.federation_directory();
        assert!(
            !m.edition2_statements_about(
                ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY,
                &k.pen.iss
            )
            .await
            .unwrap()
            .is_empty(),
            "both room keys are held on both member nodes"
        );
    }

    // RA posts a 20,000-byte file in the private room from its node A.
    let big: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 241).unwrap())
        .collect();
    let id = BlobId(Sha256::digest(&big).into());
    let d = digest_text(&big);
    let blind = file_row(
        &w.ra.pen,
        ProduceAddress::Digest(&d),
        big.len() as u64,
        None,
        &Body::Private {
            epoch: 0,
            minter: &w.ra.pen.iss,
            sealed: b"sealed descriptor",
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.founding.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Private(&w.head_a.0),
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a private file row");
    let statement =
        w.ra.live
            .store
            .engine
            .sign_blind_draft(&blind)
            .await
            .expect("the room key signs");
    let (file_id, row) = a.id_of(&statement).await.unwrap().expect("ids");
    let put = a.put(Arc::from(&statement[..]), None).await.expect("put");
    assert_eq!(put, PutOutcome::Admitted, "the file row is admitted on A");
    adopt_bytes(a, &row, &big).await;
    let link = |whole_size| BlobLink {
        shaped: false,
        whole_size,
    };

    // A holds the bytes and the row but has no receipt: it waits. (A wait on
    // its own receipt is past the audience question: the member's node is in
    // the file's audience.)
    let first = a
        .may_offer_blob(&nb, &row, &id, &link(20_000), true)
        .await
        .unwrap();
    println!("persist_adapter_private may_offer_blob(A->NB, no receipt) -> {first:?}");
    assert_eq!(first, BlobVerdict::Wait(BlobWait::OwnReceiptPending));
    // The bytes are not held: refused by name, before the receipt is read.
    assert_eq!(
        a.may_offer_blob(&nb, &row, &id, &link(20_000), false)
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_BYTES_NOT_HELD))
    );
    // A private room's receipt is the room key's: the port hands it to the
    // host, which signs it with RA (A's room key) and puts it.
    let own = a
        .own_blob_receipt(&row, &id, ReceiptState::Here)
        .await
        .expect("an answer");
    assert!(
        matches!(own, OwnReceipt::ToHost(sha) if sha == id),
        "a private room's receipt is the room key's: {own:?}"
    );
    let receipt_a = host_signs_receipt(&w.na, &w.ra, &w.head_a, &row).await;
    assert_eq!(
        a.may_offer_blob(&nb, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Go
    );

    // B holds the file row and not A's receipt: refused.
    deliver(&w.na, &w.nb, &file_id).await;
    assert_eq!(
        b.may_receive_blob(&na, &row, &id, &link(20_000))
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_SENDER_NO_RECEIPT))
    );
    // The receipt reaches B: the blob may be taken.
    deliver(&w.na, &w.nb, &receipt_a).await;
    assert_eq!(
        b.may_receive_blob(&na, &row, &id, &link(20_000))
            .await
            .unwrap(),
        BlobVerdict::Go
    );
    // The size is the file's: a link that states 16,384 is a file with no blob.
    assert_eq!(
        b.may_receive_blob(&na, &row, &id, &link(16_384))
            .await
            .unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_BYTES_IN_ROW))
    );
    // A shaped link refuses the bytes of a large file by the plane's word.
    let shaped = BlobLink {
        shaped: true,
        whole_size: 20_000,
    };
    assert_eq!(
        b.may_receive_blob(&na, &row, &id, &shaped).await.unwrap(),
        BlobVerdict::Refuse(RefusalName::new("too_large"))
    );

    // B keeps the bytes; its own receipt is RB's (B's room key), signed by
    // the host; then B may offer to A.
    adopt_bytes(b, &row, &big).await;
    assert!(matches!(
        b.own_blob_receipt(&row, &id, ReceiptState::Here)
            .await
            .expect("an answer"),
        OwnReceipt::ToHost(sha) if sha == id
    ));
    assert_eq!(
        b.may_offer_blob(&na, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Wait(BlobWait::OwnReceiptPending)
    );
    let _ = host_signs_receipt(&w.nb, &w.rb, &w.head_b, &row).await;
    assert_eq!(
        b.may_offer_blob(&na, &row, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Go
    );

    // A stranger's node is not in a private room's file audience: refused by
    // name both ways, though it holds a key record on both stores.
    for s in [a, b] {
        let _ = s.put(Arc::from(&w.nx.record[..]), None).await;
    }
    let out = a
        .may_offer_blob(&nx, &row, &id, &link(20_000), true)
        .await
        .unwrap();
    println!("persist_adapter_private may_offer_blob(A->NX) -> {out:?}");
    assert_eq!(out, BlobVerdict::Refuse(RefusalName::new("not_audience")));
    let inn = b
        .may_receive_blob(&nx, &row, &id, &link(20_000))
        .await
        .unwrap();
    println!("persist_adapter_private may_receive_blob(NX->B) -> {inn:?}");
    assert!(matches!(inn, BlobVerdict::Refuse(_)), "{inn:?}");
}
