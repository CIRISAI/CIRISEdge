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
    group: String,
    head: [u8; 32],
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
    store
        .keep_planned(&row, &stream_id, &plan)
        .await
        .expect("the producer keeps its own file");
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
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![false]);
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
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![false]);

    // Right bytes: stored, then already held.
    assert_eq!(
        s.adopt_blobs(&row, &[adopt(&bytes)]).await.unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    assert_eq!(
        s.adopt_blobs(&row, &[adopt(&bytes)]).await.unwrap(),
        vec![AdoptOutcome::AlreadyHeld]
    );
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![true]);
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
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![true]);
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
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![false]);
    s.engine.put_edition2_statement(&st, None).await.unwrap();
    assert_eq!(
        s.has_blobs(&[id]).await.unwrap(),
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
    let cap = s.inline_cap().unwrap();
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
    let cap = s.inline_cap().expect("the backend states its cap") as u64;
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
        s.has_blobs(&[id]).await.unwrap(),
        vec![true],
        "the signer's own bytes stay when its withdraw is admitted"
    );
    assert!(
        !s.cut_blob_if_withdrawn(&row).await.unwrap(),
        "the port cuts nothing for the file's own signer"
    );
    assert_eq!(s.has_blobs(&[id]).await.unwrap(), vec![true]);

    // The same withdrawn file IS cut for any other node: the engine's cut
    // with another node's key takes the bytes.
    let other = "e".repeat(43);
    let cut = match s.engine.backend() {
        ciris_persist::engine::BackendDispatch::Sqlite(b) => {
            ciris_persist::ask::blobs::cut_if_withdrawn(b.as_ref(), &row_engine(&row), &other)
                .await
                .expect("the cut")
        }
        #[allow(unreachable_patterns)]
        _ => panic!("sqlite backend"),
    };
    assert!(
        cut,
        "a node that did not sign the file cuts its withdrawn bytes"
    );
    assert_eq!(
        s.has_blobs(&[id]).await.unwrap(),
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

fn row_engine(r: &RowId) -> ciris_persist::federation::edition2::names::RowId {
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
        a.may_offer_blob(&me, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Wait(BlobWait::OwnReceiptPending)
    );
    // The bytes are not held: refused by name, before the receipt is read.
    assert_eq!(
        a.may_offer_blob(&me, &id, &link(20_000), false)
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
        a.may_offer_blob(&me, &id, &link(20_000), true)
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
        b.may_receive_blob(&me, &id, &link(20_000)).await.unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_SENDER_NO_RECEIPT))
    );
    // The receipt reaches B: the blob may be taken.
    copy_rows(a, b, &me).await;
    assert_eq!(
        b.may_receive_blob(&me, &id, &link(20_000)).await.unwrap(),
        BlobVerdict::Go
    );
    // The size is the file's: a link that states 16,384 is a file with no blob.
    assert_eq!(
        b.may_receive_blob(&me, &id, &link(16_384)).await.unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_BYTES_IN_ROW))
    );
    // A shaped link refuses the bytes of a large file by the plane's word.
    let shaped = BlobLink {
        shaped: true,
        whole_size: 20_000,
    };
    assert_eq!(
        b.may_receive_blob(&me, &id, &shaped).await.unwrap(),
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
        b.may_offer_blob(&me, &id, &link(20_000), true)
            .await
            .unwrap(),
        BlobVerdict::Go
    );

    // A node that holds no file row for the digest refuses both ways.
    let (c_live, _) = open_composite_pub(0xbb).await;
    let c = &c_live.store;
    assert_eq!(
        c.may_receive_blob(&me, &id, &link(20_000)).await.unwrap(),
        BlobVerdict::Refuse(RefusalName::new(BLOB_WORD_UNSOLICITED))
    );
    assert_eq!(
        c.may_offer_blob(&me, &id, &link(20_000), true)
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
