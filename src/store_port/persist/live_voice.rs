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

use std::collections::BTreeSet;
use std::sync::Arc;

use ciris_crypto::composite::CompositePublicKey;
use ciris_crypto::xwing::XWingSecretKey;
use ciris_persist::ask::key_grants::{grant_reading, ConcludedBy, GrantReading};
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, forward_grant, found_room, further_voice, key_grant,
    key_grant_signed, key_record, occurrence, owner_binding, propose_member, BindingScope, Change,
    Founder, Founding, GrantAt, GrantAxis, GrantTo, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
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
    InstallCount, ROOMS_VOICE_FEED_MARKED, ROOMS_VOICE_GRANT_UNWRITTEN, ROOMS_VOICE_KEY_GRANTED,
    ROOMS_VOICE_KEY_SETTLED, ROOMS_VOICE_ROOM_READ, ROOMS_VOICE_SWEEP,
};
use crate::mesh::wire::rooms::{chat_aad, RoomsOut, RoomsWire, RoomsWireConfig};
use crate::rooms::keys::{KeyName, OpenOutcome, RecipientKey, RoomId};
use crate::rooms::store::MemoryRoomStateStore;
use crate::store_port::{
    room_group_id, NodeStanding, PutOutcome, RoomMember, RoomVoices, StorePort,
};

#[cfg(feature = "rooms-mls")]
#[path = "live_voice_mls.rs"]
mod calls;

/// A room key: a composite signer of its own (no engine), its pen and key.
struct RoomKey {
    signer: Arc<LocalSigner>,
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
        signer: Arc::new(signer),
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

/// The room every witness here runs on: Alice's device (node NA, room key
/// RA, the first key of her voice) founds a private room and invites Bob
/// (node NBOB, room key RBOB), who accepts and is counted in; each node is
/// owned in the room by its person's room key. Alice's phone (node NP) and
/// its room key RK exist, RK not yet added. Every statement is admitted at
/// all three stores. `seeds`: NA, NBOB, NP, Alice, Bob, RA, RBOB, RK.
struct Scene {
    na: RealNode,
    nbob: RealNode,
    np: RealNode,
    p: RoomKey,
    q: RoomKey,
    ra: RoomKey,
    rbob: RoomKey,
    rk: RoomKey,
    va: String,
    vb: String,
    xa: XWingSecretKey,
    xbob: XWingSecretKey,
    xk: XWingSecretKey,
    base: u64,
    group: String,
    gid: [u8; 32],
    head_a: EngineRow,
    head_bob: EngineRow,
    /// The room's founding.
    #[cfg_attr(not(feature = "rooms-mls"), allow(dead_code))]
    founding: EngineRow,
    /// Bob's acceptance, as he signed it.
    #[cfg_attr(not(feature = "rooms-mls"), allow(dead_code))]
    accepted: Vec<u8>,
    /// The room's roster head after Bob is counted in.
    roster_head: EngineRow,
    room: RoomId,
    cfg: RoomsWireConfig,
}

async fn scene(seeds: [u8; 8]) -> Scene {
    let [s_na, s_nbob, s_np, s_p, s_q, s_ra, s_rbob, s_rk] = seeds;
    let na = real_node(s_na).await;
    let nbob = real_node(s_nbob).await;
    let np = real_node(s_np).await;
    let p = room_key(s_p).await; // Alice the person
    let q = room_key(s_q).await; // Bob the person
    let ra = room_key(s_ra).await; // Alice's device's room key: her voice
    let rbob = room_key(s_rbob).await; // Bob's room key: his voice
    let rk = room_key(s_rk).await; // Alice's phone's room key: a further key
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
    let duties: [(&str, &[&str]); 2] = [("founding", &holders), ("moderate", &holders)];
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
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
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
                &[head_bob.0],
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
                    further_heads: &[],
                    effective_at_ms: base + 400,
                    asserted_at_ms: base + 400,
                    voice: RoomVoice::Private(&head_a.0),
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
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
    // Each node is owned in the room by its person's room key. The binding
    // is stamped now, after the node's own key record: a node speaks only
    // from its record's `asserted_at` (persist 62.8), so the node's voice of
    // a binding stamped before its record exists is not proven.
    let bound_at = now_ms();
    let (bind_a, bind_a_node) = in_room_binding(&ra, &va, &na, &group, bound_at).await;
    let (bind_b, bind_b_node) = in_room_binding(&rbob, &vb, &nbob, &group, bound_at).await;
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
    Scene {
        na,
        nbob,
        np,
        p,
        q,
        ra,
        rbob,
        rk,
        va,
        vb,
        xa,
        xbob,
        xk,
        base,
        group: group.clone(),
        gid,
        head_a,
        head_bob,
        founding: founding_row,
        accepted: acc,
        roster_head,
        room: RoomId(group),
        cfg: RoomsWireConfig {
            voice_grants: true,
            ..RoomsWireConfig::default()
        },
    }
}

/// RK joins Alice's voice: RK's record (issued by the voice, signed by RK),
/// the voice's occurrence placing it (RA signs), and RK's own voice of it.
async fn phone_add(
    p: &RoomKey,
    ra: &RoomKey,
    rk: &RoomKey,
    xk: &XWingSecretKey,
    group: &str,
    head_a: &EngineRow,
    base: u64,
) -> [Vec<u8>; 3] {
    let va = ra.pen.iss.clone();
    let rec_k = room_record(rk, xk, group, &p.pen.iss, Some(va.as_str()), base).await;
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
            at: BindingScope::Community(group),
        },
    )
    .expect("the voice's add");
    let add_a = ra.sign(&occ).await;
    let add_k = rk.sign(&further_voice(&add_a, &rk.pen).unwrap()).await;
    [rec_k, add_a, add_k]
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_second_device_reads_the_rooms_history_on_two_real_stores() {
    let Scene {
        na,
        nbob,
        np,
        p,
        ra,
        rbob,
        rk,
        va,
        xa,
        xbob,
        xk,
        base,
        group,
        gid,
        head_a,
        head_bob,
        roster_head,
        room,
        cfg,
        ..
    } = Box::pin(scene([0xe1, 0xe2, 0xe6, 0xe3, 0xe7, 0xe4, 0xe8, 0xe5])).await;
    let nodes = [&na, &nbob, &np];

    // Each writer mints under its VOICE (the host's minter), seals a body
    // under each epoch, and grants it to the other's room key; the host
    // writes the grant row, admitted everywhere.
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
    let [rec_k, add_a, add_k] = phone_add(&p, &ra, &rk, &xk, &group, &head_a, base).await;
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
            further_heads: &[],
            voice: &voice_head.0,
        },
        ROOM_WRAP_ALGORITHM,
        wrapped,
        now_ms() - 1_000,
    )
    .expect("a key grant");
    by.sign(&d).await
}

// ---- v62.8: who may sign a grant -------------------------------------------
//
// Persist 62.8 concludes an epoch grant only where its SIGNING key is placed
// in the signer's voice (the minter's arm), or where a key of a voice that
// holds a concluded grant of the mint forwards it to another key of that
// same voice, citing the grant it holds (the holder's arm). The three
// witnesses below run on the same room as the one above, with Alice's phone
// key RK already added to her voice.

/// The room above, with RK's add concluded at every store. Where asked, Bob's
/// voice gains a second room key too (`bob2`: its record, Bob's add, its own
/// voice), the same shape as RK's.
struct Seated {
    s: Scene,
    /// RK's add (the voice's occurrence row).
    add_rk: EngineRow,
    /// Bob's second room key and its X-Wing secret.
    bob2: Option<(RoomKey, XWingSecretKey)>,
}

/// A further room key `new` of the voice whose first key is `first` (roster
/// head `head`), for `person`: its record, the add, and the new key's voice.
#[allow(clippy::too_many_arguments)]
async fn further_key(
    first: &RoomKey,
    head: &EngineRow,
    person: &str,
    new: &RoomKey,
    x: &XWingSecretKey,
    group: &str,
    base: u64,
    at: u64,
) -> [Vec<u8>; 3] {
    let voice = first.pen.iss.clone();
    let rec = room_record(new, x, group, person, Some(voice.as_str()), base).await;
    let occ = occurrence(
        &first.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &voice,
            occurrence_key_id: &new.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[row(&rec).0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(group),
        },
    )
    .expect("the voice's add");
    let by_voice = first.sign(&occ).await;
    let by_new = new.sign(&further_voice(&by_voice, &new.pen).unwrap()).await;
    [rec, by_voice, by_new]
}

async fn seated(seeds: [u8; 8], with_bob2: bool) -> Seated {
    let s = Box::pin(scene(seeds)).await;
    let [rec_k, add_a, add_k] =
        phone_add(&s.p, &s.ra, &s.rk, &s.xk, &s.group, &s.head_a, s.base).await;
    let nodes = [&s.na, &s.nbob, &s.np];
    // RK's record waits on its proof (the add) until the add is held: each
    // is kept, and Alice's voice has RK once all three are.
    for to in nodes {
        for st in [&rec_k, &add_a, &add_k] {
            put_kept(to, "RK's record and add", st).await;
        }
    }
    let add_rk = row(&add_a);
    let mut alice = vec![s.va.clone(), s.rk.pen.iss.clone()];
    alice.sort();
    let bob2 = if with_bob2 {
        let rb2 = room_key(seeds[7].wrapping_add(0x10)).await;
        let xb2 = XWingSecretKey::generate().unwrap();
        let sts = further_key(
            &s.rbob,
            &s.head_bob,
            &s.q.pen.iss,
            &rb2,
            &xb2,
            &s.group,
            s.base,
            s.base + 6_000,
        )
        .await;
        for to in nodes {
            for st in &sts {
                put_kept(to, "Bob's second key's record and add", st).await;
            }
        }
        let mut bob = vec![s.vb.clone(), rb2.pen.iss.clone()];
        bob.sort();
        for n in nodes {
            assert_eq!(
                voice_keys(n, &s.gid, &s.vb).await,
                bob,
                "Bob's voice has its second key at {}",
                n.key
            );
        }
        Some((rb2, xb2))
    } else {
        None
    };
    for n in nodes {
        assert_eq!(
            voice_keys(n, &s.gid, &s.va).await,
            alice,
            "Alice's voice has RK at {}",
            n.key
        );
    }
    Seated { s, add_rk, bob2 }
}

/// The heads the real adapter's room read gives for `key` of `voice`.
async fn roster_of(at: &RealNode, gid: &[u8; 32], voice: &str, key: &str) -> Vec<EngineRow> {
    match at.store.room_voices(gid).await.expect("room voices") {
        RoomVoices::Seated(v) => v
            .into_iter()
            .filter(|v| v.voice == voice)
            .flat_map(|v| v.keys)
            .find(|k| k.key == key)
            .unwrap_or_else(|| panic!("{key} is a key of {voice}"))
            .roster
            .into_iter()
            .map(|r| EngineRow(r.0))
            .collect(),
        RoomVoices::Waiting(w) => panic!("the room waits: {w:?}"),
    }
}

/// How one grant row is signed: by whom, as which `iss`, and what it cites
/// of the signer's own voice and of a grant it stands on.
struct Signing<'a> {
    by: &'a RoomKey,
    pen: Pen,
    signer_roster: &'a [EngineRow],
    entitling: Option<&'a EngineRow>,
}

/// One `key_grant:epoch:v1` row in the scene's room, of `minter`'s `epoch`,
/// made with persist's `key_grant_signed` (or `forward_grant` where it cites
/// an entitling grant).
#[allow(clippy::too_many_arguments)]
async fn grant_row(
    s: &Scene,
    how: &Signing<'_>,
    to: &GrantTo<'_>,
    minter: &str,
    epoch: u64,
    wrapped: &[u8],
    voice_head: &EngineRow,
) -> Vec<u8> {
    let axis = GrantAxis::Epoch {
        community: &s.group,
        minter,
        epoch,
    };
    let at = GrantAt::PrivateRoom {
        kind: GroupKind::Community,
        id: &s.group,
        head: &s.roster_head.0,
        further_heads: &[],
        voice: &voice_head.0,
    };
    let when = now_ms() - 1_000;
    let d = match how.entitling {
        None => key_grant_signed(
            &how.pen,
            how.signer_roster,
            to,
            &axis,
            &at,
            ROOM_WRAP_ALGORITHM,
            wrapped,
            when,
        ),
        Some(e) => forward_grant(
            &how.pen,
            how.signer_roster,
            to,
            e,
            &axis,
            &at,
            ROOM_WRAP_ALGORITHM,
            wrapped,
            when,
        ),
    }
    .expect("a grant draft");
    how.by.sign(&d).await
}

/// Put one statement the door keeps but whose reading may conclude nothing:
/// kept (admitted, or held waiting), never refused.
async fn put_kept(to: &RealNode, what: &str, st: &[u8]) {
    let o = to.store.put(Arc::from(st), None).await.expect("put");
    assert!(
        matches!(o, PutOutcome::Admitted | PutOutcome::Held { .. }),
        "{what} is kept at {}: {o:?}",
        to.key
    );
    let sid = crate::store_port::StatementId(
        ciris_persist::federation::edition2::receipts::statement_id_of(st).unwrap(),
    );
    assert!(to.store.has(&sid).await.unwrap(), "{what} is stored");
}

/// Persist's reading of one held grant row at `at`.
async fn reading(at: &RealNode, st: &[u8]) -> GrantReading {
    let dir = at.store.engine.federation_directory();
    grant_reading(dir.as_ref(), &row(st)).await.unwrap()
}

/// Would catch a grant from a person's ADDED room key that concludes nothing:
/// the phone's key RK is not the first key of Alice's voice, so a grant it
/// signs must cite the heads seating it (persist 62.8 `key_grant_signed`).
/// The phone's voice pass hands the host those heads as
/// `GrantOut::signer_roster`, read from the real adapter's room read. Written
/// with them, the grant concludes by the minter's arm at Bob's store, and
/// Bob installs it and opens a body sealed under it. The same grant written
/// with plain `key_grant` (no signer roster) reads `NotSealer` there and Bob
/// installs nothing from it.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_grant_signed_by_an_added_room_key_concludes_only_citing_its_seating() {
    let Seated { s, add_rk, .. } = Box::pin(seated(
        [0xa1, 0xa2, 0xa6, 0xa3, 0xa7, 0xa4, 0xa8, 0xa5],
        false,
    ))
    .await;
    let nodes = [&s.na, &s.nbob, &s.np];
    // The phone's node is owned in the room by Alice's voice, RK signing for
    // it, as Server's node signs it.
    let (bind_p, bind_p_node) = in_room_binding(&s.rk, &s.va, &s.np, &s.group, now_ms()).await;
    for to in nodes {
        put_all(to, "the phone's in-room binding", &[&bind_p, &bind_p_node]).await;
    }
    let standing = s.np.store.node_member(&s.gid, &s.np.kid).await.unwrap();
    assert!(
        matches!(&standing, NodeStanding::Through { member: RoomMember::Member { identity, .. }, .. } if identity == &s.va),
        "the phone stands in the room through Alice's voice: {standing:?}"
    );
    // `member` names the voice, so its `verifying_key` is the voice's first
    // key; the key that owns the node is the binding's signer.
    if let NodeStanding::Through { signing_key, .. } = &standing {
        assert_eq!(
            signing_key.as_ref(),
            Some(&s.rk.pen.iss),
            "the phone stands through RK: the voice pass's own room key"
        );
    } else {
        unreachable!("asserted above");
    }

    // What the real room read gives as the heads seating RK: the tips of
    // Alice's voice key roster, which after one add is that add's row.
    let rk_roster = roster_of(&s.np, &s.gid, &s.va, &s.rk.pen.iss).await;
    assert_eq!(
        rk_roster,
        vec![add_rk],
        "the real adapter's roster for RK is the tip of Alice's voice roster"
    );

    // The phone mints under Alice's voice and runs its voice pass: it owes
    // the epoch to Alice's first key and to Bob's key.
    let phone = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.np.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let now = now_ms();
    phone
        .store()
        .mint(&s.room, &s.va, 1, now - 5_000)
        .await
        .unwrap();
    let out = phone.voice_pass(s.np.store.as_ref(), now, true).await;
    let mut to_bob = None;
    for o in &out {
        let RoomsOut::VoiceKeyGrants {
            voice, key, grants, ..
        } = o
        else {
            panic!("a voice grant: {out:?}")
        };
        for g in grants {
            let signer: Vec<EngineRow> = g.signer_roster.iter().map(|r| EngineRow(r.0)).collect();
            assert!(
                !signer.is_empty(),
                "an added key's grant carries heads: {g:?}"
            );
            assert_eq!(
                signer, rk_roster,
                "the grant carries the heads seating RK, as the room read gives them"
            );
            assert_eq!((g.name.minter.as_str(), g.name.epoch), (s.va.as_str(), 1));
            if voice == &s.vb && key == &s.vb {
                to_bob = Some(g.clone());
            }
        }
    }
    let g = to_bob.unwrap_or_else(|| panic!("the phone grants Bob's key: {out:?}"));
    let roster: Vec<EngineRow> = g.roster.iter().map(|r| EngineRow(r.0)).collect();
    let signer: Vec<EngineRow> = g.signer_roster.iter().map(|r| EngineRow(r.0)).collect();
    let to = GrantTo {
        voice: &g.voice,
        key: &g.recipient,
        roster: &roster,
    };
    let bob = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.nbob.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();

    // Plain `key_grant` (no signer roster): kept, and nothing.
    let bare = grant_row(
        &s,
        &Signing {
            by: &s.rk,
            pen: s.rk.as_voice(&s.va),
            signer_roster: &[],
            entitling: None,
        },
        &to,
        &s.va,
        1,
        &g.grant.wrapped_dek,
        &s.head_a,
    )
    .await;
    put_kept(&s.nbob, "the bare grant", &bare).await;
    assert_eq!(
        reading(&s.nbob, &bare).await,
        GrantReading::NotSealer,
        "an added key's grant citing nothing of its own voice"
    );
    let n = bob
        .install_voice_grants(s.nbob.store.as_ref(), &s.room, &s.vb, &s.vb, &s.xbob, now)
        .await
        .unwrap();
    assert_eq!(n, InstallCount::default(), "Bob installs nothing from it");

    // `key_grant_signed` with the heads the voice pass gave: it concludes.
    let signed = grant_row(
        &s,
        &Signing {
            by: &s.rk,
            pen: s.rk.as_voice(&s.va),
            signer_roster: &signer,
            entitling: None,
        },
        &to,
        &s.va,
        1,
        &g.grant.wrapped_dek,
        &s.head_a,
    )
    .await;
    put_all(&s.nbob, "the signed grant", &[&signed]).await;
    assert_eq!(
        reading(&s.nbob, &signed).await,
        GrantReading::Concludes {
            voice: s.vb.clone(),
            key: s.vb.clone(),
            by: ConcludedBy::Sealer,
        },
        "an added key of the minter's voice, citing its seating"
    );
    let n = bob
        .install_voice_grants(s.nbob.store.as_ref(), &s.room, &s.vb, &s.vb, &s.xbob, now)
        .await
        .unwrap();
    assert_eq!((n.new, n.already, n.not_for_me), (1, 0, 0), "{n:?}");
    let text = b"from Alice's phone".to_vec();
    let aad = chat_aad(&s.room, &s.va, &s.va, 1, "chat");
    let sealed = phone
        .store()
        .seal_current(&s.room, &s.va, &s.va, &s.rk.pen.kid, &text, &aad)
        .unwrap();
    let opened = bob
        .open_body(
            &s.room,
            &s.va,
            1,
            &s.va,
            &s.rk.pen.kid,
            &sealed.sealed,
            &aad,
        )
        .await
        .unwrap();
    assert!(
        matches!(opened, OpenOutcome::Plain { ref bytes, .. } if *bytes == text),
        "Bob opens the phone's body: {opened:?}"
    );
}

/// Would catch a holder's forward that does not reach its own voice's other
/// key, or one that outranks the minter's grant. In a private room the minter
/// is the voice, so any key of Alice's voice signs on the minter's arm; the
/// holder's arm is another voice's. Bob's room key RBOB holds Alice's epoch
/// through the minter's grant (RA to RBOB) and forwards it to Bob's second
/// key (`bob2`) with `forward_grant`, citing that grant. It concludes by the
/// holder's arm, naming the minter's row as its root, and `bob2` installs it.
/// The same forward without the cite concludes nothing. With the minter's
/// own grant to `bob2` held as well, `concluded_grants_to` lists the
/// minter's first, and the install takes the minter's key: the body sealed
/// under the epoch opens, though the forward here wraps a DIFFERENT key.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_holder_forwards_an_epoch_to_its_own_voices_key_and_the_minters_grant_wins() {
    let Seated { s, bob2, .. } = Box::pin(seated(
        [0xb1, 0xb2, 0xb6, 0xb3, 0xb7, 0xb4, 0xb8, 0xb5],
        true,
    ))
    .await;
    let (rb2, xb2) = bob2.expect("Bob's second key");
    let nodes = [&s.na, &s.nbob, &s.np];
    let gid = s.gid;
    let rbob_roster = roster_of(&s.nbob, &gid, &s.vb, &s.vb).await;
    let rb2_roster = roster_of(&s.nbob, &gid, &s.vb, &rb2.pen.iss).await;
    assert!(!rbob_roster.is_empty() && !rb2_roster.is_empty());

    // Alice's device mints epoch 1 under her voice and grants it to RBOB.
    let alice = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.na.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let now = now_ms();
    let (_, h) = alice
        .store()
        .mint(&s.room, &s.va, 1, now - 5_000)
        .await
        .unwrap();
    let ra_signs = Signing {
        by: &s.ra,
        pen: s.ra.pen.clone(),
        signer_roster: &[],
        entitling: None,
    };
    let wrap = alice
        .store()
        .grant_to_room_key(&h, &RecipientKey::of(&s.xbob).0)
        .await
        .unwrap();
    let to_rbob = grant_row(
        &s,
        &ra_signs,
        &GrantTo {
            voice: &s.vb,
            key: &s.vb,
            roster: &rbob_roster,
        },
        &s.va,
        1,
        &wrap.wrapped_dek,
        &s.head_a,
    )
    .await;
    for to in nodes {
        put_all(to, "the minter's grant to RBOB", &[&to_rbob]).await;
    }
    let entitling = row(&to_rbob);
    assert_eq!(
        reading(&s.nbob, &to_rbob).await,
        GrantReading::Concludes {
            voice: s.vb.clone(),
            key: s.vb.clone(),
            by: ConcludedBy::Sealer,
        }
    );
    let text = b"Alice at epoch 1".to_vec();
    let aad = chat_aad(&s.room, &s.va, &s.va, 1, "chat");
    let sealed = alice
        .store()
        .seal_current(&s.room, &s.va, &s.va, &s.ra.pen.kid, &text, &aad)
        .unwrap();

    // Bob's device installs it; the key it now holds is the key it forwards.
    let bob = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.nbob.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let n = bob
        .install_voice_grants(s.nbob.store.as_ref(), &s.room, &s.vb, &s.vb, &s.xbob, now)
        .await
        .unwrap();
    assert_eq!(n.new, 1, "{n:?}");
    let (_, held) = bob.store().current_key(&s.room, &s.va).expect("held");
    let fwd_wrap = bob
        .store()
        .grant_to_room_key(&held, &RecipientKey::of(&xb2).0)
        .await
        .unwrap();
    let to_rb2 = GrantTo {
        voice: &s.vb,
        key: &rb2.pen.iss,
        roster: &rb2_roster,
    };
    let rbob_signs = |entitling| Signing {
        by: &s.rbob,
        pen: s.rbob.pen.clone(),
        signer_roster: &[],
        entitling,
    };

    // Without the cite: a member's row to its own voice's other key, nothing.
    let uncited = grant_row(
        &s,
        &rbob_signs(None),
        &to_rb2,
        &s.va,
        1,
        &fwd_wrap.wrapped_dek,
        &s.head_bob,
    )
    .await;
    put_kept(&s.nbob, "the uncited forward", &uncited).await;
    assert_eq!(
        reading(&s.nbob, &uncited).await,
        GrantReading::NotSealer,
        "a forward naming no entitling grant concludes nothing"
    );
    assert!(
        s.nbob
            .store
            .concluded_grants_to(&s.vb)
            .await
            .unwrap()
            .iter()
            .all(|g| g.key != rb2.pen.iss),
        "nothing to Bob's second key concludes yet"
    );

    // With the cite: the holder's arm, rooted at the minter's row.
    let fwd = grant_row(
        &s,
        &rbob_signs(Some(&entitling)),
        &to_rb2,
        &s.va,
        1,
        &fwd_wrap.wrapped_dek,
        &s.head_bob,
    )
    .await;
    put_all(&s.nbob, "the cited forward", &[&fwd]).await;
    assert_eq!(
        reading(&s.nbob, &fwd).await,
        GrantReading::Concludes {
            voice: s.vb.clone(),
            key: rb2.pen.iss.clone(),
            by: ConcludedBy::Holder { entitling },
        },
        "the holder's forward to its own voice's other key"
    );
    // On its own, the forward is what Bob's second device installs.
    let second = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.nbob.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let n = second
        .install_voice_grants(
            s.nbob.store.as_ref(),
            &s.room,
            &s.vb,
            &rb2.pen.iss,
            &xb2,
            now,
        )
        .await
        .unwrap();
    assert_eq!((n.new, n.already, n.not_for_me), (1, 0, 0), "{n:?}");
    let opened = second
        .open_body(
            &s.room,
            &s.va,
            1,
            &s.va,
            &s.ra.pen.kid,
            &sealed.sealed,
            &aad,
        )
        .await
        .unwrap();
    assert!(
        matches!(opened, OpenOutcome::Plain { ref bytes, .. } if *bytes == text),
        "the forwarded key opens Alice's body: {opened:?}"
    );

    // Epoch 2: the forward arrives FIRST and wraps a different key (a decoy
    // minted elsewhere); the minter's own grant to bob2 arrives after. The
    // minter's row is listed first and is what bob2 installs.
    let (_, h2) = alice
        .store()
        .mint(&s.room, &s.va, 2, now - 4_000)
        .await
        .unwrap();
    let wrap2 = alice
        .store()
        .grant_to_room_key(&h2, &RecipientKey::of(&s.xbob).0)
        .await
        .unwrap();
    let to_rbob2 = grant_row(
        &s,
        &ra_signs,
        &GrantTo {
            voice: &s.vb,
            key: &s.vb,
            roster: &rbob_roster,
        },
        &s.va,
        2,
        &wrap2.wrapped_dek,
        &s.head_a,
    )
    .await;
    put_all(
        &s.nbob,
        "the minter's grant of epoch 2 to RBOB",
        &[&to_rbob2],
    )
    .await;
    let other = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.np.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let (_, decoy) = other
        .store()
        .mint(&s.room, "a decoy", 2, now - 4_000)
        .await
        .unwrap();
    let decoy_wrap = other
        .store()
        .grant_to_room_key(&decoy, &RecipientKey::of(&xb2).0)
        .await
        .unwrap();
    let entitling2 = row(&to_rbob2);
    let fwd2 = grant_row(
        &s,
        &rbob_signs(Some(&entitling2)),
        &to_rb2,
        &s.va,
        2,
        &decoy_wrap.wrapped_dek,
        &s.head_bob,
    )
    .await;
    put_all(&s.nbob, "the forward of epoch 2", &[&fwd2]).await;
    let wrap_rb2 = alice
        .store()
        .grant_to_room_key(&h2, &RecipientKey::of(&xb2).0)
        .await
        .unwrap();
    let sealer2 = grant_row(
        &s,
        &ra_signs,
        &to_rb2,
        &s.va,
        2,
        &wrap_rb2.wrapped_dek,
        &s.head_a,
    )
    .await;
    put_all(
        &s.nbob,
        "the minter's grant of epoch 2 to bob2",
        &[&sealer2],
    )
    .await;
    assert_eq!(
        reading(&s.nbob, &fwd2).await,
        GrantReading::Concludes {
            voice: s.vb.clone(),
            key: rb2.pen.iss.clone(),
            by: ConcludedBy::Holder {
                entitling: entitling2
            },
        }
    );
    let listed: Vec<EngineRow> = s
        .nbob
        .store
        .concluded_grants_to(&s.vb)
        .await
        .unwrap()
        .into_iter()
        .filter(|g| g.key == rb2.pen.iss && g.epoch == 2)
        .map(|g| EngineRow(g.row.0))
        .collect();
    assert_eq!(
        listed,
        vec![row(&sealer2), row(&fwd2)],
        "the minter's row is listed before the holder's"
    );
    let n = second
        .install_voice_grants(
            s.nbob.store.as_ref(),
            &s.room,
            &s.vb,
            &rb2.pen.iss,
            &xb2,
            now,
        )
        .await
        .unwrap();
    // New: the minter's key (listed first), then the forward's other key,
    // which edge holds beside it under the same name (`MAX_KEYS_PER_NAME`);
    // already held: epoch 1's forward.
    assert_eq!((n.new, n.already, n.not_for_me), (2, 1, 0), "{n:?}");
    let text2 = b"Alice at epoch 2".to_vec();
    let aad2 = chat_aad(&s.room, &s.va, &s.va, 2, "chat");
    let sealed2 = alice
        .store()
        .seal_current(&s.room, &s.va, &s.va, &s.ra.pen.kid, &text2, &aad2)
        .unwrap();
    let opened = second
        .open_body(
            &s.room,
            &s.va,
            2,
            &s.va,
            &s.ra.pen.kid,
            &sealed2.sealed,
            &aad2,
        )
        .await
        .unwrap();
    assert!(
        matches!(opened, OpenOutcome::Plain { ref bytes, .. } if *bytes == text2),
        "bob2 holds the minter's key for epoch 2: {opened:?}"
    );
}

/// Would catch a grant that names Alice as minter but is signed by a key
/// that is not hers being installed: one signed by Bob's room key (its own
/// voice), and one signed by a stranger's key claiming Alice's voice as its
/// `iss`, each to RK with a junk wrap. Both are kept at the phone's store and
/// neither concludes; the phone installs nothing. A later grant from the
/// minter installs, and opens Alice's body.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_grant_naming_the_minter_signed_by_another_key_installs_nothing() {
    let Seated { s, .. } = Box::pin(seated(
        [0xc1, 0xc2, 0xc6, 0xc3, 0xc7, 0xc4, 0xc8, 0xc5],
        false,
    ))
    .await;
    let nodes = [&s.na, &s.nbob, &s.np];
    let rk_roster = roster_of(&s.np, &s.gid, &s.va, &s.rk.pen.iss).await;
    let to_rk = GrantTo {
        voice: &s.va,
        key: &s.rk.pen.iss,
        roster: &rk_roster,
    };
    let junk = vec![0x5au8; 1_200];
    let phone = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.np.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let now = now_ms();

    // Bob's room key, as Bob's voice.
    let by_bob = grant_row(
        &s,
        &Signing {
            by: &s.rbob,
            pen: s.rbob.pen.clone(),
            signer_roster: &[],
            entitling: None,
        },
        &to_rk,
        &s.va,
        1,
        &junk,
        &s.head_bob,
    )
    .await;
    put_kept(&s.np, "Bob's grant of Alice's mint", &by_bob).await;
    assert_eq!(
        reading(&s.np, &by_bob).await,
        GrantReading::NotSealer,
        "Bob's key is no key of the minter"
    );

    // A stranger's key, its own record held, claiming Alice's voice.
    let stranger = room_key(0xcf).await;
    let rec = stranger
        .sign(&key_record_draft(&stranger.key, &["user"], s.base, None, None).unwrap())
        .await;
    put_all(&s.np, "the stranger's key record", &[&rec]).await;
    let forged = grant_row(
        &s,
        &Signing {
            by: &stranger,
            pen: stranger.as_voice(&s.va),
            signer_roster: &[],
            entitling: None,
        },
        &to_rk,
        &s.va,
        1,
        &junk,
        &s.head_a,
    )
    .await;
    put_kept(&s.np, "the forged-issuer grant", &forged).await;
    let r = reading(&s.np, &forged).await;
    assert!(
        !matches!(r, GrantReading::Concludes { .. }),
        "a grant no statement of which is proven concludes nothing: {r:?}"
    );
    let why =
        s.np.store
            .engine
            .voice_readings(&row(&forged).0)
            .await
            .unwrap();
    assert!(
        !why.is_empty()
            && why
                .iter()
                .all(|(_, v)| !matches!(v, ciris_persist::ask::admit::VoiceReading::Proven)),
        "the forged statement is stored and not proven: {why:?}"
    );

    assert!(
        s.np.store
            .concluded_grants_to(&s.va)
            .await
            .unwrap()
            .is_empty(),
        "nothing to Alice's voice concludes"
    );
    let n = phone
        .install_voice_grants(
            s.np.store.as_ref(),
            &s.room,
            &s.va,
            &s.rk.pen.iss,
            &s.xk,
            now,
        )
        .await
        .unwrap();
    assert_eq!(n, InstallCount::default(), "the phone installs nothing");

    // The minter's own grant installs.
    let alice = RoomsWire::open(
        Arc::new(MemoryRoomStateStore::new()),
        s.na.key.clone(),
        s.cfg,
    )
    .await
    .unwrap();
    let (_, h) = alice
        .store()
        .mint(&s.room, &s.va, 1, now - 5_000)
        .await
        .unwrap();
    let wrap = alice
        .store()
        .grant_to_room_key(&h, &RecipientKey::of(&s.xk).0)
        .await
        .unwrap();
    let real = grant_row(
        &s,
        &Signing {
            by: &s.ra,
            pen: s.ra.pen.clone(),
            signer_roster: &[],
            entitling: None,
        },
        &to_rk,
        &s.va,
        1,
        &wrap.wrapped_dek,
        &s.head_a,
    )
    .await;
    for to in nodes {
        put_all(to, "the minter's grant", &[&real]).await;
    }
    let n = phone
        .install_voice_grants(
            s.np.store.as_ref(),
            &s.room,
            &s.va,
            &s.rk.pen.iss,
            &s.xk,
            now,
        )
        .await
        .unwrap();
    assert_eq!((n.new, n.already, n.not_for_me), (1, 0, 0), "{n:?}");
    let text = b"Alice, really".to_vec();
    let aad = chat_aad(&s.room, &s.va, &s.va, 1, "chat");
    let sealed = alice
        .store()
        .seal_current(&s.room, &s.va, &s.va, &s.ra.pen.kid, &text, &aad)
        .unwrap();
    let opened = phone
        .open_body(
            &s.room,
            &s.va,
            1,
            &s.va,
            &s.ra.pen.kid,
            &sealed.sealed,
            &aad,
        )
        .await
        .unwrap();
    assert!(
        matches!(opened, OpenOutcome::Plain { ref bytes, .. } if *bytes == text),
        "{opened:?}"
    );
}

/// Would catch a third room key of a voice that the roster's quorum does not
/// seat. Alice's voice has two keys, RA and RK (RK's add is the roster's tip).
/// RA proposes the laptop's key RL, naming RK's add as head, and RL cosigns.
/// With two keys seated at that head, RA alone is not a strict majority, so
/// RL is not seated yet (Kernel 0.6.12, CC 3.3.6.4: the count is a strict
/// majority of the roster at the head the proposal names, the proposer
/// counted). Once RK assents (`objection:assent:v1` at `self`, persist's
/// `roster_vote`), the add lands at every store: RL is a key of Alice's voice,
/// and a grant to it names its add and the yes that let it in.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_third_key_added_on_the_rosters_tip_is_seated_once_the_roster_assents() {
    use ciris_persist::ask::moderation::{roster_vote, VoteState};
    let Seated { s, add_rk, .. } = Box::pin(seated(
        [0xd1, 0xd2, 0xd6, 0xd3, 0xd7, 0xd4, 0xd8, 0xd5],
        false,
    ))
    .await;
    let nodes = [&s.na, &s.nbob, &s.np];
    assert_eq!(
        roster_of(&s.np, &s.gid, &s.va, &s.rk.pen.iss).await,
        vec![add_rk]
    );
    let rl = room_key(0xd9).await;
    let xl = XWingSecretKey::generate().unwrap();
    let sts = further_key(
        &s.ra,
        &add_rk,
        &s.p.pen.iss,
        &rl,
        &xl,
        &s.group,
        s.base,
        s.base + 6_000,
    )
    .await;
    for to in nodes {
        for st in &sts {
            put_kept(to, "the laptop's record and add", st).await;
        }
    }
    let mut two = vec![s.va.clone(), s.rk.pen.iss.clone()];
    two.sort();
    for n in nodes {
        assert_eq!(
            voice_keys(n, &s.gid, &s.va).await,
            two,
            "RA alone is one of two: RL waits on the count at {}",
            n.key
        );
    }
    let add_l = row(&sts[1]);
    let dir = s.np.store.engine.federation_directory();
    let vote = roster_vote(
        dir.as_ref(),
        &s.rk.pen,
        VoteState::Assent,
        &s.va,
        &add_l.0,
        &s.ra.pen.iss,
        None,
        s.base + 7_000,
    )
    .await
    .expect("RK's assent");
    let vote = s.rk.sign(&vote).await;
    for to in nodes {
        put_kept(to, "RK's assent", &vote).await;
    }
    let mut alice = vec![s.va.clone(), s.rk.pen.iss.clone(), rl.pen.iss.clone()];
    alice.sort();
    for n in nodes {
        assert_eq!(
            voice_keys(n, &s.gid, &s.va).await,
            alice,
            "RL is seated at {}",
            n.key
        );
        // A grant to RL names RK's yes beside the add: in the past of the add alone
        // RL is on no list, and could not read the key it is given (persist v63.11.0).
        let named: BTreeSet<EngineRow> = roster_of(n, &s.gid, &s.va, &rl.pen.iss)
            .await
            .into_iter()
            .collect();
        assert_eq!(named, BTreeSet::from([add_l, row(&vote)]), "at {}", n.key);
    }
}

// ---- v63.1: a receipt signed by a person's second device -------------------

/// Alice's phone (node NP, room key RK, a further key of her voice VA) holds a
/// private room's file and says `here` with RK, as VA; Bob's node, no serve
/// seat, pulls it. The receipt counts at Bob's node once it holds the voice's
/// `identity:occurrence` of RK, and what brings that row is replication.
///
/// `binding_late` false: the occurrence crosses with everything else. True:
/// Bob's node holds the file row and the receipt first. The receipt does not
/// count and nothing is taken; a pull started then waits, and ends complete
/// once the occurrence has crossed.
async fn second_device_receipt(seeds: [u8; 8], net_seed: u64, binding_late: bool) {
    use super::live_call::{offering_meshes, until};
    use crate::mesh::replicate::ReachSet;
    use crate::mesh::wire::blob::PullEnd;
    use crate::store_port::{
        AdoptItem, AdoptOutcome, BlobId, BlobLink, BlobVerdict, MayReceive, OwnReceipt, PeerRef,
        PlanStep, ReceiptState, StatementId,
    };
    use ciris_persist::ask::blobs::own_receipt;
    use ciris_persist::ask::produce::{file_row, ContentFacts, FileAddress, FileBody};
    use ciris_persist::federation::custody_ack::CustodyState;
    use sha2::{Digest, Sha256};

    let s = Box::pin(scene(seeds)).await;
    let (np, nbob) = (&s.np, &s.nbob);
    let (from, to) = (PeerRef::new(&np.key), PeerRef::new(&nbob.key));
    // The phone's key joins Alice's voice and owns the phone's node in the
    // room. The phone holds those rows; Bob's node holds none of them yet.
    let adds = phone_add(&s.p, &s.ra, &s.rk, &s.xk, &s.group, &s.head_a, s.base).await;
    // RK binds the node speaking as Alice's voice, as Server's node signs it.
    let (bind, bind_node) = in_room_binding(&s.rk, &s.va, np, &s.group, now_ms()).await;
    for st in adds.iter().chain([&bind, &bind_node]) {
        put_kept(np, "the phone's own rows", st).await;
    }
    let add_rk = row(&adds[1]);

    // Alice's first device posted the file; the phone holds row and bytes.
    let bytes: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 239).unwrap())
        .collect();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let id = BlobId(digest);
    let named = format!("sha256:{}", hex::encode(digest));
    let blind = file_row(
        &s.ra.pen,
        FileAddress::Digest(&named),
        bytes.len() as u64,
        None,
        &FileBody::Private {
            epoch: 0,
            minter: &s.va,
            sealed: b"sealed descriptor",
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &s.group,
            head: &s.roster_head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Private(&s.head_a.0),
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a private file row");
    let file = blind.assemble(
        s.ra.signer
            .sign_composite(blind.sig_structure())
            .await
            .unwrap(),
    );
    put_all(np, "the file row", &[&file]).await;
    let (_, file_id) = np.store.id_of(&file).await.unwrap().expect("ids");
    let got = np
        .store
        .adopt_blobs(
            &file_id,
            &[AdoptItem {
                id,
                bytes: Arc::from(&bytes[..]),
                from: PeerRef::new(&s.na.key),
            }],
        )
        .await
        .unwrap();
    assert_eq!(got, vec![AdoptOutcome::Admitted]);

    // A private room's receipt is the host's to sign: RK signs it, as VA.
    assert!(matches!(
        np.store
            .own_blob_receipt(&file_id, &id, ReceiptState::Here)
            .await
            .unwrap(),
        OwnReceipt::ToHost(sha) if sha == id
    ));
    let draft = own_receipt(
        np.store.engine.federation_directory().as_ref(),
        &s.rk.as_voice(&s.va),
        &row(&file),
        CustodyState::Here,
        RoomVoice::Private(&add_rk.0),
        now_ms(),
    )
    .await
    .expect("a receipt draft");
    let receipt = s.rk.sign(&draft).await;
    put_all(np, "the phone's receipt", &[&receipt]).await;
    let link = BlobLink {
        shaped: false,
        whole_size: 20_000,
    };
    assert_eq!(
        np.store
            .may_offer_blob(&to, &file_id, &id, &link, true)
            .await
            .unwrap(),
        BlobVerdict::Go,
        "the phone's own receipt counts at the phone"
    );

    // Whoever may have the receipt may have the occurrence that proves its
    // key, and no rule of replication narrows it: it is placed in the room,
    // not for everyone, so it needs no name a peer requires.
    let seats = nbob.store.serve_seats().await.unwrap();
    assert!(
        !seats.contains(&to) && !seats.contains(&from),
        "no seat here"
    );
    for (what, st) in [
        ("the receipt", &receipt),
        ("RK's record", &adds[0]),
        ("the occurrence, by the voice", &adds[1]),
        ("the occurrence, by RK", &adds[2]),
    ] {
        let (sid, _) = np.store.id_of(st).await.unwrap().expect("ids");
        assert_eq!(
            np.store.may_receive(&to, &sid).await.unwrap(),
            MayReceive::Yes,
            "{what}"
        );
        let facts = np.store.row_facts(st).expect("facts");
        assert!(ReachSet::default().requires(&facts), "{what}: {facts:?}");
    }

    if binding_late {
        put_all(nbob, "the file row", &[&file]).await;
        put_kept(nbob, "the receipt", &receipt).await;
        let early = nbob
            .store
            .may_receive_blob(&from, &file_id, &id, &link)
            .await
            .unwrap();
        assert_ne!(early, BlobVerdict::Go, "the receipt does not count yet");
    }
    let held = |st: &[u8]| {
        StatementId(ciris_persist::federation::edition2::receipts::statement_id_of(st).unwrap())
    };
    for st in &adds[1..] {
        assert!(!nbob.store.has(&held(st)).await.unwrap());
    }
    let meshes = offering_meshes(net_seed, np, nbob).await;
    until("Bob's node holds the file row", 60, || async {
        matches!(nbob.store.blob_plan(&file_id).await, Ok(PlanStep::Ready(_)))
    })
    .await;
    let pull = meshes[1]
        .blobs()
        .expect("the blob plane is on")
        .pull(file_id, None)
        .await
        .expect("the pull starts");
    until("the occurrence crosses to Bob's node", 60, || async {
        nbob.store.has(&held(&adds[1])).await.unwrap()
            && nbob.store.has(&held(&adds[2])).await.unwrap()
    })
    .await;
    until("the receipt counts at Bob's node", 60, || async {
        matches!(
            nbob.store
                .may_receive_blob(&from, &file_id, &id, &link)
                .await,
            Ok(BlobVerdict::Go)
        )
    })
    .await;
    let end = tokio::time::timeout(std::time::Duration::from_mins(1), pull.done())
        .await
        .expect("the pull ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(
        &*nbob.store.get_blob(&id).await.unwrap().expect("held"),
        &bytes[..]
    );
    for m in meshes {
        m.shutdown(std::time::Duration::from_secs(2)).await;
    }
}

/// Would catch a second device's receipt that another member never counts: the
/// occurrence that binds its key crosses to a member's node that is no seat.
#[tokio::test]
async fn voice_key_a_second_devices_receipt_lets_a_member_pull_the_file() {
    Box::pin(second_device_receipt(
        [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
        121,
        false,
    ))
    .await;
}

/// Would catch a pull that gives up, or a receipt that stays uncounted, when
/// the receipt arrives before the occurrence that binds its key.
#[tokio::test]
async fn voice_key_a_second_devices_receipt_counts_once_its_occurrence_arrives() {
    Box::pin(second_device_receipt(
        [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
        122,
        true,
    ))
    .await;
}
