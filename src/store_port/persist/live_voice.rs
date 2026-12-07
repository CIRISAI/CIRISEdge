//! CIRISEdge#1085 on the REAL persist adapter: a person's second device in a
//! private room is granted the epochs the first device minted.
//!
//! Person P's device A (node NA) speaks in a private room through room key RA,
//! the first key of P's voice. A minted three epochs and sealed a body under
//! each. Device B (node NB) gets room key RB in the same voice: RB's own
//! `key:record` (issued by the voice, signed by RB) and the voice's
//! `identity:occurrence` placing RB in the room (signed by RA, cosigned by
//! RB), all made by persist's producers and admitted by persist's door at both
//! stores. A's rooms wire then reads its own store through the port and grants
//! RB every epoch; the host's step (a `key_grant:epoch:v1` row per grant,
//! signed by RA) is done here with persist's producer, and the rows are
//! admitted at B's store. B installs them from its store and opens every
//! earlier seal.
//!
//! Not on the wire here: the rows travel store to store through the port
//! (`put`), not over a mesh, and the sealed bodies are kept in memory rather
//! than as content rows. Both are outside what this issue changes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::sync::Arc;

use ciris_crypto::composite::CompositePublicKey;
use ciris_crypto::xwing::XWingSecretKey;
use ciris_persist::ask::produce::{
    found_room, further_voice, key_grant, key_record, occurrence, owner_binding, BindingScope,
    Founder, Founding, GrantAt, GrantAxis, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen,
    RoomKeyFacts,
};
use ciris_persist::federation::edition2::door::raw_payload;
use ciris_persist::federation::edition2::emit::{family_of_dimension, key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId as EngineRow;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::ROOM_WRAP_ALGORITHM;

use super::live_tests::{now_ms, real_node, RealNode};
use crate::mesh::wire::rooms::voice::{
    ROOMS_VOICE_FEED_MARKED, ROOMS_VOICE_KEY_GRANTED, ROOMS_VOICE_KEY_SETTLED,
    ROOMS_VOICE_ROOM_READ, ROOMS_VOICE_SWEEP,
};
use crate::mesh::wire::rooms::{chat_aad, RoomsOut, RoomsWire, RoomsWireConfig, SealedBody};
use crate::rooms::keys::{Installed, KeyName, OpenOutcome, RecipientKey, RoomId};
use crate::rooms::store::MemoryRoomStateStore;
use crate::store_port::{
    room_group_id, NodeStanding, PutOutcome, RoomMember, RoomVoices, StorePort,
};

/// A room key: a composite signer of its own (no engine), its pen and key.
struct RoomKey {
    signer: LocalSigner,
    pen: Pen,
    key: CompositePublicKey,
    _dir: tempfile::TempDir,
}

async fn room_key(seed: u8) -> RoomKey {
    let dir = tempfile::tempdir().expect("temp dir");
    let (s, q) = (dir.path().join("s.bin"), dir.path().join("q.bin"));
    std::fs::write(&s, [seed; 32]).unwrap();
    std::fs::write(&q, [seed.wrapping_add(100); 32]).unwrap();
    let signer = LocalSigner::from_config(&LocalSignerConfig {
        key_id: format!("voice-{seed}"),
        key_path: s,
        pqc_key_id: Some(format!("voice-pqc-{seed}")),
        pqc_key_path: Some(q),
    })
    .expect("signer");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    RoomKey {
        signer,
        pen: Pen { kid, iss },
        key,
        _dir: dir,
    }
}

impl RoomKey {
    async fn sign(&self, d: &Draft) -> Vec<u8> {
        d.assemble(self.signer.sign_composite(&d.sig_structure).await.unwrap())
    }
    /// The same key speaking as the voice (`iss` the voice, `kid` its own).
    fn as_voice(&self, voice: &str) -> Pen {
        Pen {
            kid: self.pen.kid,
            iss: voice.to_owned(),
        }
    }
}

/// A room key's own record in `group`: `voice` `None` for a voice's first
/// key, `Some(voice)` for a further key (issued by the voice).
async fn room_record(
    k: &RoomKey,
    xw: &XWingSecretKey,
    group: &str,
    person: &str,
    voice: Option<&str>,
    at: u64,
) -> Vec<u8> {
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        group,
        &k.pen.kid,
        person,
        &[k.pen.kid[0]; 32],
    )
    .expect("commitment");
    let xw = RecipientKey::of(xw).0;
    let draft = key_record(&KeyRecord {
        key: &k.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw[..],
            seat_commitment: &commitment,
            voice,
        }),
        issuer: None,
    })
    .expect("room key record");
    k.sign(&draft).await
}

/// An in-room owner binding: room key `by` (speaking as `voice`) owns
/// `node` in `group`, the node voicing it too.
async fn in_room_binding(
    by: &RoomKey,
    voice: &str,
    node: &RealNode,
    group: &str,
    at: u64,
) -> (Vec<u8>, Vec<u8>) {
    let d = owner_binding(
        &by.as_voice(voice),
        &node.key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(group),
        at,
    )
    .expect("in-room binding");
    let o = by.sign(&d).await;
    let n = node
        .store
        .engine
        .sign_draft(&further_voice(&o, &pen_of(node)).unwrap())
        .await
        .unwrap();
    (o, n)
}

fn pen_of(n: &RealNode) -> Pen {
    Pen {
        kid: n.kid,
        iss: n.key.clone(),
    }
}

fn row(st: &[u8]) -> EngineRow {
    EngineRow::of_statement(st).expect("a row")
}

/// Put statements into a store, each admitted.
async fn put_all(to: &RealNode, what: &str, sts: &[&Vec<u8>]) {
    for (i, st) in sts.iter().enumerate() {
        let o = to.store.put(Arc::from(&st[..]), None).await.expect("put");
        assert_eq!(o, PutOutcome::Admitted, "{what} [{i}] at {}", to.key);
    }
}

/// The voice's keys as `store` reads them.
async fn voice_keys(store: &RealNode, gid: &[u8; 32], voice: &str) -> Vec<String> {
    match store.store.room_voices(gid).await.expect("room voices") {
        RoomVoices::Seated(v) => {
            let mut k: Vec<String> = v
                .into_iter()
                .filter(|v| v.voice == voice)
                .flat_map(|v| v.keys.into_iter().map(|k| k.key))
                .collect();
            k.sort();
            k
        }
        RoomVoices::Waiting(w) => panic!("the room waits: {w:?}"),
    }
}

/// The wraps addressed to `key` held at `at`: (minter, epoch, wrapped_dek).
async fn wraps_to(at: &RealNode, key: &str) -> Vec<(String, u64, Vec<u8>)> {
    let fam = family_of_dimension("key_grant:epoch:v1").unwrap();
    let dir = at.store.engine.federation_directory();
    let mut out: Vec<(String, u64, Vec<u8>)> = dir
        .edition2_statements_about(&fam, key)
        .await
        .unwrap()
        .iter()
        .map(|b| {
            let p = cde::decode(&raw_payload(b).unwrap()).unwrap();
            let text = |m: &str| p.get_text(m).and_then(Value::as_text).unwrap().to_owned();
            (
                text("minter"),
                p.get_text("epoch").and_then(Value::as_u64).unwrap(),
                p.get_text("wrapped_dek")
                    .and_then(Value::as_bytes)
                    .unwrap()
                    .to_vec(),
            )
        })
        .collect();
    out.sort_by_key(|w| w.1);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_second_device_reads_the_rooms_history_on_two_real_stores() {
    let na = real_node(0xe1).await;
    let nb = real_node(0xe2).await;
    let p = room_key(0xe3).await; // the person's own key (the binding's person)
    let ra = room_key(0xe4).await; // device A's room key: the voice
    let rb = room_key(0xe5).await; // device B's room key: a further key
    let voice = ra.pen.iss.clone();
    let (xa, xb) = (
        XWingSecretKey::generate().unwrap(),
        XWingSecretKey::generate().unwrap(),
    );
    let base = now_ms() - 600_000;
    let nonce = [0x5a; 32];
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[voice.as_str()],
        base,
        &nonce,
    );
    let gid = room_group_id(&group).expect("a group id");
    let rec_p = p
        .sign(&key_record_draft(&p.key, &["user"], base, None, None).unwrap())
        .await;
    let rec_a = room_record(&ra, &xa, &group, &p.pen.iss, None, base).await;
    let head_a = row(&rec_a);
    let founders = [Founder {
        key: voice.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [voice.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
    let founded = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "two devices",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("a private founding");
    assert_eq!(founded.group, group);
    let founding = ra.sign(&founded.draft).await;
    let founding_row = row(&founding);
    // Node A is owned in the room by device A's room key.
    let (bind_a, bind_a_node) = in_room_binding(&ra, &voice, &na, &group, base + 10).await;
    for (to, other) in [(&na, &nb), (&nb, &na)] {
        put_all(
            to,
            "background",
            &[&other.record, &rec_p, &rec_a, &founding, &bind_a],
        )
        .await;
        // The node's own voice on its binding: the store may hold it while
        // the row concludes; the standing read below is what counts.
        to.store
            .put(Arc::from(&bind_a_node[..]), None)
            .await
            .expect("put");
    }
    assert_eq!(voice_keys(&na, &gid, &voice).await, vec![voice.clone()]);
    let standing = na.store.node_member(&gid, &na.kid).await.expect("standing");
    assert!(
        matches!(&standing, NodeStanding::Through { member: RoomMember::Member { identity, .. }, .. } if *identity == voice),
        "node A stands in the room through P's voice: {standing:?}"
    );

    // Device A mints three epochs (granted to its own room key) and seals a
    // body under each.
    let room = RoomId(group.clone());
    let cfg = RoomsWireConfig::default();
    let a = RoomsWire::open(Arc::new(MemoryRoomStateStore::new()), na.key.clone(), cfg)
        .await
        .unwrap();
    let own = crate::mesh::wire::rooms::Recipient::RoomKey {
        id: voice.clone(),
        key: RecipientKey::of(&xa).0,
    };
    let mut sealed: Vec<(SealedBody, Vec<u8>)> = Vec::new();
    for e in 1..=3u64 {
        a.mint_for_recipients(&room, base + e * 1_000, std::slice::from_ref(&own))
            .await
            .unwrap();
        let text = format!("message of epoch {e}").into_bytes();
        let s = a
            .seal_body(
                &room,
                &voice,
                &ra.pen.kid,
                &text,
                &chat_aad(&room, &voice, &na.key, e, "chat"),
            )
            .unwrap();
        assert_eq!(s.epoch, e);
        sealed.push((s, text));
    }
    // Only A's own key: nothing is owed.
    let now = now_ms();
    assert!(a.voice_pass(na.store.as_ref(), now, true).await.is_empty());
    assert_eq!(a.counts().get(ROOMS_VOICE_ROOM_READ), Some(&1));

    // B's room key joins P's voice: RB's record (issued by the voice, signed
    // by RB), and the voice's occurrence placing it (RA signs, RB cosigns).
    let rec_b = room_record(&rb, &xb, &group, &p.pen.iss, Some(voice.as_str()), base).await;
    let rec_b_row = row(&rec_b);
    let occ = occurrence(
        &ra.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &voice,
            occurrence_key_id: &rb.pen.iss,
            device_class: "phone",
            asserted_at_ms: base + 5_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head_a.0,
            further_heads: &[],
            cites: &[rec_b_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&group),
        },
    )
    .expect("the voice's add");
    let add_a = ra.sign(&occ).await;
    let add_b = rb.sign(&further_voice(&add_a, &rb.pen).unwrap()).await;
    // Held, not concluded: RB's record and A's voice only. RB is no key yet,
    // and A grants nothing.
    for to in [&na, &nb] {
        for st in [&rec_b, &add_a] {
            to.store.put(Arc::from(&st[..]), None).await.expect("put");
        }
    }
    assert_eq!(voice_keys(&na, &gid, &voice).await, vec![voice.clone()]);
    assert!(a
        .voice_pass(na.store.as_ref(), now + 1, true)
        .await
        .is_empty());
    // RB's own voice concludes the add.
    for to in [&na, &nb] {
        to.store
            .put(Arc::from(&add_b[..]), None)
            .await
            .expect("put");
    }
    let mut both = vec![voice.clone(), rb.pen.iss.clone()];
    both.sort();
    assert_eq!(voice_keys(&na, &gid, &voice).await, both);

    // A grants RB every epoch it minted; nothing to its own key.
    let out = a.voice_pass(na.store.as_ref(), now + 2, true).await;
    assert_eq!(out.len(), 1, "{out:?}");
    let RoomsOut::VoiceKeyGrants {
        room: r,
        voice: v,
        key,
        grants,
        past_window,
        expired,
    } = &out[0]
    else {
        panic!("a voice grant: {out:?}")
    };
    assert_eq!((r, v, key), (&room, &voice, &rb.pen.iss));
    assert_eq!(
        grants.iter().map(|g| g.name.epoch).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!((*past_window, *expired), (0, 0));
    assert_eq!(a.counts().get(ROOMS_VOICE_KEY_GRANTED), Some(&3));
    // The room was read because the feed's voice rows named it, not by a
    // sweep: the one sweep is the start's.
    let c = a.counts();
    assert!(
        c.get(ROOMS_VOICE_FEED_MARKED).copied().unwrap_or(0) >= 1,
        "{c:?}"
    );
    assert_eq!(c.get(ROOMS_VOICE_SWEEP), Some(&1), "{c:?}");

    // The host's step: each grant becomes a key_grant row in the room, signed
    // by RA as the voice, admitted at both stores.
    for g in grants {
        let d = key_grant(
            &ra.pen,
            &g.recipient,
            &GrantAxis::Epoch {
                community: &group,
                minter: &g.name.minter,
                epoch: g.name.epoch,
            },
            &GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id: &group,
                head: &founding_row.0,
                voice: &head_a.0,
            },
            ROOM_WRAP_ALGORITHM,
            &g.grant.wrapped_dek,
            base + 9_000,
        )
        .expect("a key grant");
        let st = ra.sign(&d).await;
        put_all(&na, "grant", &[&st]).await;
        put_all(&nb, "grant", &[&st]).await;
    }

    // B, from its own store: installs every wrap and opens every earlier seal.
    let b = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        nb.key.clone(),
        RoomsWireConfig::default(),
    )
    .await
    .unwrap();
    let wraps = wraps_to(&nb, &rb.pen.iss).await;
    assert_eq!(wraps.len(), 3, "B's store holds three grants to RB");
    for (minter, epoch, wrapped) in &wraps {
        let name = KeyName {
            room: room.clone(),
            minter: minter.clone(),
            epoch: *epoch,
        };
        let (i, _) = b.install_room_grant(&name, wrapped, &xb, 0).await.unwrap();
        assert!(matches!(i, Installed::New(_)), "epoch {epoch}: {i:?}");
    }
    for (s, text) in &sealed {
        let aad = chat_aad(&room, &voice, &s.minter, s.epoch, "chat");
        let opened = b
            .open_body(
                &room,
                &s.minter,
                s.epoch,
                &voice,
                &ra.pen.kid,
                &s.sealed,
                &aad,
            )
            .await
            .unwrap();
        assert!(
            matches!(opened, OpenOutcome::Plain { ref bytes, .. } if bytes == text),
            "epoch {}: {opened:?}",
            s.epoch
        );
    }

    // A second run grants nothing new: at once (pending), and after the
    // pending window, from the rows the store now holds.
    assert!(a
        .voice_pass(na.store.as_ref(), now + 3, true)
        .await
        .is_empty());
    let later = now + 3 + cfg.voice_pending_ms + 1;
    assert!(a
        .voice_pass(na.store.as_ref(), later, true)
        .await
        .is_empty());
    let c = a.counts();
    assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), Some(&3));
    assert!(
        c.get(ROOMS_VOICE_KEY_SETTLED).copied().unwrap_or(0) >= 1,
        "{c:?}"
    );

    // No change and no sweep due: nothing is read.
    let reads = a.counts().get(ROOMS_VOICE_ROOM_READ).copied();
    assert!(a
        .voice_pass(na.store.as_ref(), later + 1, false)
        .await
        .is_empty());
    assert_eq!(a.counts().get(ROOMS_VOICE_ROOM_READ).copied(), reads);

    // B minted nothing: it grants nothing, and reads nothing.
    assert!(b
        .voice_pass(nb.store.as_ref(), later, true)
        .await
        .is_empty());
    assert_eq!(b.counts().get(ROOMS_VOICE_ROOM_READ), None);
    assert_eq!(b.counts().get(ROOMS_VOICE_KEY_GRANTED), None);
}
