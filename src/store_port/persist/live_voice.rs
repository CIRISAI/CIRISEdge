//! CIRISEdge#1085 on the REAL persist adapter: a person's second device in a
//! private room is granted the epochs the first device minted.
//!
//! Alice's device (node NA) speaks in a private room through room key RA, the
//! first key of her voice; Bob (node NBOB) through RBOB. Each writer mints
//! under its VOICE, as a room's host does: Alice three epochs, Bob one, each
//! sealing a body under each and granting it to the other (the host's
//! `key_grant:epoch:v1` rows, minter the voice). Alice's phone (node NP) gets
//! room key RK in her voice: RK's own `key:record` (issued by the voice,
//! signed by RK) and the voice's `identity:occurrence` placing RK in the room
//! (signed by RA, cosigned by RK), all made by persist's producers and
//! admitted by persist's door at every store. Each minter's rooms wire then
//! reads its own store through the port: Alice grants RK her three epochs,
//! and Bob, a second person, grants RK his one, because Alice's voice holds
//! it through RA. The host's step (one `key_grant:epoch:v1` row per grant)
//! is done here with persist's producer; the rows are admitted at the phone's
//! store, which installs them and opens every earlier seal. The rows the
//! host wrote stop any second grant.
//!
//! Not on the wire here: the rows travel store to store through the port
//! (`put`), not over a mesh, and the sealed bodies are kept in memory rather
//! than as content rows. Both are outside what this issue changes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]

use std::sync::Arc;

use ciris_crypto::composite::CompositePublicKey;
use ciris_crypto::xwing::XWingSecretKey;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, key_grant, key_record,
    occurrence, owner_binding, propose_member, BindingScope, Change, Founder, Founding, GrantAt,
    GrantAxis, GrantTo, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen, Proposal,
    RoomKeyFacts, RoomVoice,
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
    ROOMS_VOICE_FEED_MARKED, ROOMS_VOICE_GRANT_UNWRITTEN, ROOMS_VOICE_KEY_GRANTED,
    ROOMS_VOICE_KEY_SETTLED, ROOMS_VOICE_ROOM_READ, ROOMS_VOICE_SWEEP,
};
use crate::mesh::wire::rooms::{chat_aad, RoomsOut, RoomsWire, RoomsWireConfig};
use crate::rooms::keys::{KeyName, OpenOutcome, RecipientKey, RoomId};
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

/// The wraps to `key` held at `at`, as an installer finds them: the grants
/// about its VOICE whose `recipient_key` is `key` (CC rc23 3.3.2), each read
/// by persist as concluding: (minter, epoch, wrapped_dek).
async fn wraps_to(at: &RealNode, voice: &str, key: &str) -> Vec<(String, u64, Vec<u8>)> {
    use ciris_persist::ask::key_grants::{grant_reading, ConcludedBy, GrantReading};
    let fam = family_of_dimension("key_grant:epoch:v1").unwrap();
    let dir = at.store.engine.federation_directory();
    let mut out: Vec<(String, u64, Vec<u8>)> = Vec::new();
    for b in dir.edition2_statements_about(&fam, voice).await.unwrap() {
        let p = cde::decode(&raw_payload(&b).unwrap()).unwrap();
        let text = |m: &str| p.get_text(m).and_then(Value::as_text).map(str::to_owned);
        if text("recipient_key").as_deref() != Some(key) {
            continue;
        }
        let reading = grant_reading(dir.as_ref(), &row(&b)).await.unwrap();
        assert_eq!(
            reading,
            GrantReading::Concludes {
                voice: voice.to_owned(),
                key: key.to_owned(),
                by: ConcludedBy::Sealer,
            },
            "the grant concludes, by the minter's own arm"
        );
        out.push((
            text("minter").unwrap(),
            p.get_text("epoch").and_then(Value::as_u64).unwrap(),
            p.get_text("wrapped_dek")
                .and_then(Value::as_bytes)
                .unwrap()
                .to_vec(),
        ));
    }
    out.sort_by_key(|w| w.1);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_second_device_reads_the_rooms_history_on_two_real_stores() {
    let na = real_node(0xe1).await;
    let nbob = real_node(0xe2).await;
    let np = real_node(0xe6).await;
    let p = room_key(0xe3).await; // Alice the person
    let q = room_key(0xe7).await; // Bob the person
    let ra = room_key(0xe4).await; // Alice's device's room key: her voice
    let rbob = room_key(0xe8).await; // Bob's room key: his voice
    let rk = room_key(0xe5).await; // Alice's phone's room key: a further key
    let (va, vb) = (ra.pen.iss.clone(), rbob.pen.iss.clone());
    let (xa, xbob, xk) = (
        XWingSecretKey::generate().unwrap(),
        XWingSecretKey::generate().unwrap(),
        XWingSecretKey::generate().unwrap(),
    );
    let base = now_ms() - 600_000;
    let nonce = [0x5a; 32];
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[va.as_str()],
        base,
        &nonce,
    );
    let gid = room_group_id(&group).expect("a group id");
    let rec_p = p
        .sign(&key_record_draft(&p.key, &["user"], base, None, None).unwrap())
        .await;
    let rec_q = q
        .sign(&key_record_draft(&q.key, &["user"], base, None, None).unwrap())
        .await;
    let rec_a = room_record(&ra, &xa, &group, &p.pen.iss, None, base).await;
    let rec_bob = room_record(&rbob, &xbob, &group, &q.pen.iss, None, base).await;
    let (head_a, head_bob) = (row(&rec_a), row(&rec_bob));
    let founders = [Founder {
        key: va.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [va.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
    let founded = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a pair",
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
    // Alice invites Bob, Bob accepts, Alice's voice counts the widening.
    let prop = ra
        .sign(
            &propose_member(
                &ra.pen,
                &vb,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &founding_row.0,
                    role: None,
                    asserted_at_ms: base + 200,
                    expires_at_ms: base + 9_000_000,
                    voice: RoomVoice::Private(&head_a.0),
                },
            )
            .expect("proposal"),
        )
        .await;
    let acc = rbob
        .sign(
            &accept_invitation(
                &rbob.pen,
                GroupKind::Community,
                &group,
                &row(&prop).0,
                None,
                &RoomVoice::Private(&head_bob.0),
                base + 300,
            )
            .expect("acceptance"),
        )
        .await;
    let wid = ra
        .sign(
            &counted_widening(
                &ra.pen,
                &Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &vb,
                    head: &founding_row.0,
                    effective_at_ms: base + 400,
                    asserted_at_ms: base + 400,
                    voice: RoomVoice::Private(&head_a.0),
                },
                &row(&acc).0,
                None,
                base + 400,
            )
            .expect("widening"),
        )
        .await;
    // The room's roster head now: a grant names it, and its recipient voice
    // must be seated there (`key_grant_recipient_not_seat` otherwise).
    let roster_head = row(&wid);
    // Each node is owned in the room by its person's room key.
    let (bind_a, bind_a_node) = in_room_binding(&ra, &va, &na, &group, base + 500).await;
    let (bind_b, bind_b_node) = in_room_binding(&rbob, &vb, &nbob, &group, base + 500).await;
    let nodes = [&na, &nbob, &np];
    for to in nodes {
        for other in nodes {
            if other.key != to.key {
                to.store
                    .put(Arc::from(&other.record[..]), None)
                    .await
                    .expect("put");
            }
        }
        put_all(
            to,
            "background",
            &[
                &rec_p, &rec_q, &rec_a, &rec_bob, &founding, &prop, &acc, &wid, &bind_a, &bind_b,
            ],
        )
        .await;
        for st in [&bind_a_node, &bind_b_node] {
            to.store.put(Arc::from(&st[..]), None).await.expect("put");
        }
    }
    assert_eq!(voice_keys(&na, &gid, &va).await, vec![va.clone()]);
    assert_eq!(voice_keys(&na, &gid, &vb).await, vec![vb.clone()]);
    for (n, v) in [(&na, &va), (&nbob, &vb)] {
        let standing = n.store.node_member(&gid, &n.kid).await.expect("standing");
        assert!(
            matches!(&standing, NodeStanding::Through { member: RoomMember::Member { identity, .. }, .. } if identity == v),
            "the node stands in the room through its person's voice: {standing:?}"
        );
    }

    // Each writer mints under its VOICE (the host's minter), seals a body
    // under each epoch, and grants it to the other's room key; the host
    // writes the grant row, admitted everywhere.
    let room = RoomId(group.clone());
    let cfg = RoomsWireConfig {
        voice_grants: true,
        ..RoomsWireConfig::default()
    };
    let wire =
        |n: &RealNode| RoomsWire::open(Arc::new(MemoryRoomStateStore::new()), n.key.clone(), cfg);
    let a = wire(&na).await.unwrap();
    let bob = wire(&nbob).await.unwrap();
    let mut sealed: Vec<(String, [u8; 32], crate::rooms::keys::Sealed, Vec<u8>)> = Vec::new();
    let writers: [(
        &RoomsWire,
        &RoomKey,
        EngineRow,
        &XWingSecretKey,
        &RoomKey,
        EngineRow,
        u64,
    ); 2] = [
        (&a, &ra, head_a, &xbob, &rbob, head_bob, 3),
        (&bob, &rbob, head_bob, &xa, &ra, head_a, 1),
    ];
    for (w, by, vhead, to_x, to, to_head, n) in writers {
        let voice = by.pen.iss.clone();
        for e in 1..=n {
            let (name, h) = w
                .store()
                .mint(&room, &voice, e, base + e * 1_000)
                .await
                .unwrap();
            let g = w
                .store()
                .grant_to_room_key(&h, &RecipientKey::of(to_x).0)
                .await
                .unwrap();
            // To the other's voice: its first key, whose roster head is its
            // own key record (CC: a voice of one key).
            let st = host_grant(
                by,
                &GrantTo {
                    voice: &to.pen.iss,
                    key: &to.pen.iss,
                    roster: std::slice::from_ref(&to_head),
                },
                &group,
                &name,
                &g.wrapped_dek,
                &roster_head,
                &vhead,
            )
            .await;
            for to in nodes {
                put_all(to, "a writer's grant", &[&st]).await;
            }
            let text = format!("{voice} at epoch {e}").into_bytes();
            let aad = chat_aad(&room, &voice, &voice, e, "chat");
            let s = w
                .store()
                .seal_current(&room, &voice, &voice, &by.pen.kid, &text, &aad)
                .unwrap();
            assert_eq!((s.epoch, s.minter.as_str()), (e, voice.as_str()));
            sealed.push((voice.clone(), by.pen.kid, s, text));
        }
    }
    // Only one key per voice: nothing is owed by either.
    let now = now_ms();
    assert!(a.voice_pass(na.store.as_ref(), now, true).await.is_empty());
    assert!(bob
        .voice_pass(nbob.store.as_ref(), now, true)
        .await
        .is_empty());

    // The phone's room key joins Alice's voice: RK's record (issued by the
    // voice, signed by RK), and the voice's occurrence placing it (RA signs,
    // RK cosigns).
    let rec_k = room_record(&rk, &xk, &group, &p.pen.iss, Some(va.as_str()), base).await;
    let occ = occurrence(
        &ra.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &va,
            occurrence_key_id: &rk.pen.iss,
            device_class: "phone",
            asserted_at_ms: base + 5_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head_a.0,
            further_heads: &[],
            cites: &[row(&rec_k).0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&group),
        },
    )
    .expect("the voice's add");
    let add_a = ra.sign(&occ).await;
    let add_k = rk.sign(&further_voice(&add_a, &rk.pen).unwrap()).await;
    // Held, not concluded: RK's record and Alice's voice only. RK is no key
    // yet, and nobody grants.
    for to in nodes {
        for st in [&rec_k, &add_a] {
            to.store.put(Arc::from(&st[..]), None).await.expect("put");
        }
    }
    assert_eq!(voice_keys(&na, &gid, &va).await, vec![va.clone()]);
    assert!(a
        .voice_pass(na.store.as_ref(), now + 1, true)
        .await
        .is_empty());
    assert!(bob
        .voice_pass(nbob.store.as_ref(), now + 1, true)
        .await
        .is_empty());
    // RK's own voice concludes the add.
    for to in nodes {
        to.store
            .put(Arc::from(&add_k[..]), None)
            .await
            .expect("put");
    }
    let mut both = vec![va.clone(), rk.pen.iss.clone()];
    both.sort();
    assert_eq!(voice_keys(&na, &gid, &va).await, both);
    assert_eq!(voice_keys(&nbob, &gid, &va).await, both);

    // Alice grants RK her three epochs (nothing to her own key); Bob, a
    // second person, grants RK his one, which Alice's voice holds through RA.
    let mut granted = Vec::new();
    for (w, n, by, want) in [
        (&a, &na, &ra, vec![1u64, 2, 3]),
        (&bob, &nbob, &rbob, vec![1]),
    ] {
        let out = w.voice_pass(n.store.as_ref(), now + 2, true).await;
        assert_eq!(out.len(), 1, "{}: {out:?}", by.pen.iss);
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
        assert_eq!((r, v, key), (&room, &va, &rk.pen.iss));
        assert_eq!(
            grants.iter().map(|g| g.name.epoch).collect::<Vec<_>>(),
            want
        );
        assert!(grants.iter().all(|g| g.name.minter == by.pen.iss));
        assert_eq!((*past_window, *expired), (0, 0));
        let c = w.counts();
        assert_eq!(
            c.get(ROOMS_VOICE_KEY_GRANTED).copied(),
            Some(want.len() as u64)
        );
        assert!(
            c.get(ROOMS_VOICE_FEED_MARKED).copied().unwrap_or(0) >= 1,
            "{c:?}"
        );
        assert_eq!(c.get(ROOMS_VOICE_SWEEP), Some(&1), "{c:?}");
        // The host's step: each grant is a key_grant row signed under the
        // writer's room key, admitted at every store.
        let vhead = if by.pen.iss == va { head_a } else { head_bob };
        for g in grants {
            let roster: Vec<EngineRow> = g.roster.iter().map(|r| EngineRow(r.0)).collect();
            let st = host_grant(
                by,
                &GrantTo {
                    voice: &g.voice,
                    key: &g.recipient,
                    roster: &roster,
                },
                &group,
                &g.name,
                &g.grant.wrapped_dek,
                &roster_head,
                &vhead,
            )
            .await;
            for to in nodes {
                put_all(to, "grant", &[&st]).await;
            }
        }
        granted.push((w, n, want.len() as u64));
    }

    // The phone, from its own store: installs every wrap and opens every
    // earlier seal, Alice's and Bob's.
    let phone = RoomsWire::open(Arc::new(MemoryRoomStateStore::new()), np.key.clone(), cfg)
        .await
        .unwrap();
    // Every grant to RK concludes (persist's own reading).
    let wraps = wraps_to(&np, &va, &rk.pen.iss).await;
    assert_eq!(wraps.len(), 4, "the phone's store holds four grants to RK");
    // Edge's install read: the grants to Alice's VOICE that conclude, kept to
    // RK (persist `concluded_grants_to`), installed with RK's secret.
    let n = phone
        .install_voice_grants(np.store.as_ref(), &room, &va, &rk.pen.iss, &xk, 0)
        .await
        .unwrap();
    assert_eq!((n.new, n.already, n.not_for_me), (4, 0, 0), "{n:?}");
    let again = phone
        .install_voice_grants(np.store.as_ref(), &room, &va, &rk.pen.iss, &xk, 1)
        .await
        .unwrap();
    assert_eq!((again.new, again.already), (0, 4), "{again:?}");
    for (voice, kid, s, text) in &sealed {
        let aad = chat_aad(&room, voice, &s.minter, s.epoch, "chat");
        let opened = phone
            .open_body(&room, &s.minter, s.epoch, voice, kid, &s.sealed, &aad)
            .await
            .unwrap();
        assert!(
            matches!(opened, OpenOutcome::Plain { ref bytes, .. } if bytes == text),
            "{voice} epoch {}: {opened:?}",
            s.epoch
        );
    }

    // A second run grants nothing new: at once (pending), and after the
    // pending window, from the rows the host wrote. Nothing is unwritten.
    let later = now + 3 + cfg.voice_pending_ms + 1;
    for (w, n, count) in &granted {
        assert!(w
            .voice_pass(n.store.as_ref(), now + 3, true)
            .await
            .is_empty());
        assert!(w.voice_pass(n.store.as_ref(), later, true).await.is_empty());
        assert!(w
            .voice_pass(n.store.as_ref(), later + cfg.voice_pending_ms, false)
            .await
            .is_empty());
        let c = w.counts();
        assert_eq!(
            c.get(ROOMS_VOICE_KEY_GRANTED).copied(),
            Some(*count),
            "{c:?}"
        );
        assert_eq!(c.get(ROOMS_VOICE_GRANT_UNWRITTEN), None, "{c:?}");
        assert!(
            c.get(ROOMS_VOICE_KEY_SETTLED).copied().unwrap_or(0) >= 1,
            "{c:?}"
        );
        // No change and no sweep due: nothing is read.
        let reads = c.get(ROOMS_VOICE_ROOM_READ).copied();
        assert!(w
            .voice_pass(n.store.as_ref(), later + 2 * cfg.voice_pending_ms, false)
            .await
            .is_empty());
        assert_eq!(w.counts().get(ROOMS_VOICE_ROOM_READ).copied(), reads);
    }

    // The phone minted nothing: it grants nothing, and reads nothing.
    assert!(phone
        .voice_pass(np.store.as_ref(), later, true)
        .await
        .is_empty());
    assert_eq!(phone.counts().get(ROOMS_VOICE_ROOM_READ), None);
    assert_eq!(phone.counts().get(ROOMS_VOICE_KEY_GRANTED), None);
}

/// The host's step for one grant: a `key_grant:epoch:v1` row in `group`,
/// signed under `by` (as its voice), minter the key's name, as the contract
/// on `RoomsOut::VoiceKeyGrants` says.
#[allow(clippy::too_many_arguments)]
async fn host_grant(
    by: &RoomKey,
    to: &GrantTo<'_>,
    group: &str,
    name: &KeyName,
    wrapped: &[u8],
    roster_head: &EngineRow,
    voice_head: &EngineRow,
) -> Vec<u8> {
    let d = key_grant(
        &by.pen,
        to,
        &GrantAxis::Epoch {
            community: group,
            minter: &name.minter,
            epoch: name.epoch,
        },
        &GrantAt::PrivateRoom {
            kind: GroupKind::Community,
            id: group,
            head: &roster_head.0,
            voice: &voice_head.0,
        },
        ROOM_WRAP_ALGORITHM,
        wrapped,
        now_ms() - 1_000,
    )
    .expect("a key grant");
    by.sign(&d).await
}
