//! A PRIVATE room on a real engine, founded the way persist's pin requires:
//! a room key `R` voices its own self-issued key record, and the founding
//! cites it. Nothing here is dated before its signer's key record.
//!
//! The store's own producers draft every row; test code only signs them (a
//! signing engine per key, as persist's own tests do) and puts them through
//! the engine's statement door.

use std::sync::Arc;

use ciris_persist::ask::produce::{
    content_row, found_room, key_record, ContentFacts, Founder, Founding, GroupKind, KeyRecord,
    Pen, RoomKeyFacts, RoomVoice,
};
use ciris_persist::federation::edition2::group_id::derive_group_id;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::room::seat_commitment;

use super::live_tests::{now_ms, open_composite_pub, Live};
use super::*;

/// A key that signs room rows: its signing engine (never the store), its pen
/// and its composite public key.
struct KeyHolder {
    engine: Engine,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
    _dir: tempfile::TempDir,
}

async fn key_holder(seed: u8) -> KeyHolder {
    let dir = tempfile::tempdir().expect("temp dir");
    let (s, p) = (dir.path().join("seed.bin"), dir.path().join("pqc.bin"));
    std::fs::write(&s, [seed; 32]).unwrap();
    std::fs::write(&p, [seed.wrapping_add(100); 32]).unwrap();
    let signer = Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("live-private-{seed}"),
            key_path: s,
            pqc_key_id: Some(format!("live-private-pqc-{seed}")),
            pqc_key_path: Some(p),
        })
        .expect("signer"),
    );
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("signing engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    KeyHolder {
        engine,
        pen: Pen { kid, iss },
        key,
        _dir: dir,
    }
}

/// A private room, founded by one room key, and what the tests read.
struct PrivateRoom {
    live: Live,
    r: KeyHolder,
    group: String,
    founding_row: [u8; 32],
    voice_head: [u8; 32],
}

fn row_of_statement(st: &[u8]) -> [u8; 32] {
    ciris_persist::federation::edition2::names::RowId::of_statement(st)
        .expect("a row statement")
        .0
}

async fn private_room(seed: u8) -> PrivateRoom {
    let (live, _) = open_composite_pub(seed).await;
    let r = key_holder(seed.wrapping_add(1)).await;
    let engine = &live.store.engine;
    let at = now_ms() - 2_000;
    let nonce = [seed; 32];
    let group = derive_group_id("community", &[r.pen.iss.as_str()], at, &nonce);
    let seat_nonce = [seed.wrapping_add(2); 32];
    let commitment = seat_commitment(&group, &r.pen.kid, &r.pen.iss, &seat_nonce).expect("commit");
    let xwing = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &r.key,
        identity_types: &["user"],
        asserted_at_ms: at - 1_000,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &group,
            kem_xwing_pubkey: &xwing,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let rec_st = r.engine.sign_draft(&rec).await.expect("signed");
    let out = engine
        .put_edition2_statement(&rec_st, None)
        .await
        .expect("the record is taken");
    println!("live_private record -> {out:?}");
    let rec_row = row_of_statement(&rec_st);
    let founding = found_room(
        &r.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "private witness room",
            founders: &[Founder {
                key: r.pen.iss.clone(),
                role: Some("founder".into()),
            }],
            duty_holders: &[("moderate", &[r.pen.iss.as_str()])],
            consensus_protocol: "majority",
            founded_at_ms: at,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[rec_row],
            voice: Some(&rec_row),
        },
    )
    .expect("found_room");
    assert_eq!(founding.group, group);
    let st = r.engine.sign_draft(&founding.draft).await.expect("signed");
    let out = engine
        .put_edition2_statement(&st, None)
        .await
        .expect("the founding is taken");
    println!("live_private founding -> {out:?}");
    assert!(
        matches!(out, StatementOutcome::Row { .. }),
        "the founding concludes: {out:?}"
    );
    PrivateRoom {
        live,
        r,
        group,
        founding_row: row_of_statement(&st),
        voice_head: rec_row,
    }
}

impl PrivateRoom {
    /// A private chat row signed by the room key, put through the PORT.
    async fn chat(&self, text: &str) -> StatementId {
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.founding_row,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Private(&self.voice_head),
            asserted_at_ms: now_ms(),
        };
        let body = Value::Map(vec![(Value::Text("text".into()), Value::Text(text.into()))]);
        let draft = content_row(&self.r.pen, "chat:message:v1", &body, &facts).expect("a draft");
        let st = self.r.engine.sign_draft(&draft).await.expect("signed");
        let out = self
            .live
            .store
            .put(Arc::from(&st[..]), None)
            .await
            .expect("put");
        println!("live_private chat put -> {out:?}");
        assert_eq!(
            out,
            PutOutcome::Admitted,
            "the private chat row is admitted"
        );
        self.live.store.id_of(&st).await.unwrap().unwrap().0
    }
}

/// A private chat row is placed for the room key in the wrap set and for no
/// stranger.
#[tokio::test]
async fn store_port_live_private_a_seated_key_may_receive_a_private_row_and_a_stranger_may_not() {
    let room = private_room(0xe1).await;
    let s = &room.live.store;
    let id = room.chat("hello, private").await;
    let seated = PeerRef::new(&room.r.pen.iss);
    let stranger = PeerRef::new(
        "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    let yes = s.may_receive(&seated, &id).await.unwrap();
    println!("live_private may_receive(seated) -> {yes:?}");
    let no = s.may_receive(&stranger, &id).await.unwrap();
    println!("live_private may_receive(stranger) -> {no:?}");
    assert_eq!(yes, MayReceive::Yes);
    assert!(matches!(no, MayReceive::No(_)), "{no:?}");
}
