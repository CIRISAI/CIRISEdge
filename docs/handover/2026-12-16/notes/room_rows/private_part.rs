
// ---- rows about a private room's founding record -------------------------

use super::live_room_rows::{look, put, Seen};

/// A further room key `by` signs the founding record as `pen`, then withdraws
/// it as `pen`, citing `voice` (its voice roster's head). Returns the
/// withdrawal.
async fn signs_then_withdraws(
    at: &RealNode,
    s: &Scene,
    who: &[(&'static str, &str)],
    by: &RoomKey,
    pen: &Pen,
    voice: &EngineRow,
    sign: bool,
) -> (Seen, Seen) {
    let before = look(at, &s.gid, &s.founding_row(), "before", who, &[]).await;
    if sign {
        let st = by.sign(&further_voice(&s.founding, pen).unwrap()).await;
        put(at, "the further statement over the founding payload", &st).await;
        look(at, &s.gid, &s.founding_row(), "after the statement", who, &[]).await;
    }
    let d = ciris_persist::ask::produce::claim_withdraw(
        pen,
        &s.founding,
        Some(&s.roster_head.0),
        now_ms(),
    )
    .unwrap();
    let bare = by.sign(&d).await;
    put(at, "the withdrawal with no voice head", &bare).await;
    look(at, &s.gid, &s.founding_row(), "after it", who, &[("withdrawal", &bare)]).await;
    // The same row naming the signer's voice head, as a private room's rows do.
    let mut p = cde::decode(&raw_payload(&bare).unwrap()).unwrap();
    let cited = Value::Array(vec![Value::Int(-16), Value::Bytes(voice.0.to_vec())]);
    let Value::Map(m) = &mut p else { panic!("a map") };
    for (k, v) in m.iter_mut() {
        if k.as_text() == Some("refs") {
            let Value::Map(r) = v else { panic!("refs") };
            r.push((
                Value::Text("also".into()),
                Value::Map(vec![(
                    Value::Text("voice".into()),
                    Value::Tag(258, Box::new(Value::Array(vec![cited.clone()]))),
                )]),
            ));
            r.sort_by_key(|(k, _)| cde::encode(k));
        }
    }
    let fam = family_of_dimension("group:roster").unwrap_or_else(|_| "group:roster".into());
    let d = ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid, &pen.iss, &s.group, "withdraws", &fam, &p,
    )
    .expect("a withdrawal naming its voice head");
    let wd = by.sign(&d).await;
    put(at, "the withdrawal naming the voice head", &wd).await;
    let rows: [(&str, &[u8]); 2] = [("bare withdrawal", &bare), ("withdrawal", &wd)];
    let after = look(at, &s.gid, &s.founding_row(), "after", who, &rows).await;
    (before, after)
}

impl Scene {
    fn founding_row(&self) -> EngineRow {
        row(&self.founding)
    }
}

/// Dana, invited by Alice and never joined: her person key, her room key and
/// its record, and the invitation. Her node is the scene's third (`np`).
async fn invite_dana(s: &Scene, seeds: [u8; 2]) -> (RoomKey, EngineRow) {
    let (t, rd) = (room_key(seeds[0]).await, room_key(seeds[1]).await);
    let x = XWingSecretKey::generate().unwrap();
    let rec_t = t
        .sign(&key_record_draft(&t.key, &["user"], s.base, None, None).unwrap())
        .await;
    let rec_d = room_record(&rd, &x, &s.group, &t.pen.iss, None, s.base).await;
    let np = crate::store_port::PeerRef::new(&s.np.key);
    let dana = crate::store_port::PeerRef::new(&rd.pen.iss);
    let person = crate::store_port::PeerRef::new(&t.pen.iss);
    let founding = StatementId(statement_id_of(&s.founding).unwrap());
    let ask = async |when: &str| {
        for (who, peer) in [("her room key", &dana), ("her person", &person), ("her node", &np)] {
            println!(
                "  {when}: may {who} have the founding record? {:?}",
                s.na.store.may_receive(peer, &founding).await
            );
        }
    };
    put(&s.na, "dana's person record", &rec_t).await;
    put(&s.na, "dana's room key record", &rec_d).await;
    ask("not invited").await;
    let prop = s
        .ra
        .sign(
            &propose_member(
                &s.ra.pen,
                &rd.pen.iss,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &s.group,
                    head: &s.roster_head.0,
                    role: None,
                    asserted_at_ms: now_ms(),
                    expires_at_ms: now_ms() + 9_000_000,
                    voice: RoomVoice::Private(&s.head_a.0),
                },
            )
            .unwrap(),
        )
        .await;
    put(&s.na, "alice's invitation of dana", &prop).await;
    ask("invited").await;
    let (o, n) = in_room_binding(&rd, &rd.pen.iss, &s.np, &s.group, now_ms()).await;
    put(&s.na, "dana's in-room binding of her node", &o).await;
    put(&s.na, "her node's voice of it", &n).await;
    ask("invited, her node bound in the room").await;
    let head = row(&rec_d);
    (rd, head)
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_an_invited_voice_that_never_joined() {
    let s = Box::pin(scene([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18])).await;
    let (rd, head) = invite_dana(&s, [0x19, 0x1a]).await;
    let who = [("alice", s.va.as_str()), ("bob", &s.vb), ("dana", &rd.pen.iss)];
    let (b, a) = signs_then_withdraws(&s.na, &s, &who, &rd, &rd.pen, &head, true).await;
    s.na.keep_as("private_invited");
    assert_eq!(a.members, b.members);
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_an_invited_voice_that_did_not_sign() {
    let s = Box::pin(scene([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28])).await;
    let (rd, head) = invite_dana(&s, [0x29, 0x2a]).await;
    let who = [("alice", s.va.as_str()), ("bob", &s.vb), ("dana", &rd.pen.iss)];
    let (b, a) = signs_then_withdraws(&s.na, &s, &who, &rd, &rd.pen, &head, false).await;
    s.na.keep_as("private_invited_control");
    assert_eq!(a.members, b.members);
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_a_former_member() {
    let s = Box::pin(scene([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38])).await;
    let founding = StatementId(statement_id_of(&s.founding).unwrap());
    let bob = crate::store_port::PeerRef::new(&s.nbob.key);
    println!(
        "  as a member: bob's node holds the founding record={}, may have it: {:?}",
        s.nbob.store.has(&founding).await.unwrap(),
        s.na.store.may_receive(&bob, &founding).await
    );
    let bye = ciris_persist::ask::produce::resign(
        &s.rbob.pen,
        GroupKind::Community,
        &s.group,
        &ciris_persist::ask::produce::ResignRefs::PrivateRoom {
            head: &s.roster_head.0,
            voice: &s.head_bob.0,
            trusted_through: &[],
        },
        None,
        now_ms(),
    )
    .unwrap();
    let bye = s.rbob.sign(&bye).await;
    put(&s.na, "bob's resignation", &bye).await;
    println!(
        "  after leaving: may bob's node have it: {:?}",
        s.na.store.may_receive(&bob, &founding).await
    );
    let who = [("alice", s.va.as_str()), ("bob", &s.vb)];
    let (b, a) =
        signs_then_withdraws(&s.na, &s, &who, &s.rbob, &s.rbob.pen, &s.head_bob, true).await;
    s.na.keep_as("private_former_member");
    assert_eq!(b.members, ["alice"], "bob has left");
    assert_eq!(a.members, b.members);
}

/// A seated member who is no founder.
#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_a_member_who_is_no_founder() {
    let s = Box::pin(scene([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48])).await;
    let who = [("alice", s.va.as_str()), ("bob", &s.vb)];
    let (b, a) =
        signs_then_withdraws(&s.na, &s, &who, &s.rbob, &s.rbob.pen, &s.head_bob, true).await;
    s.na.keep_as("private_member");
    assert_eq!(a.members, b.members);
}

async fn second_key(seeds: [u8; 8], as_voice: bool, store: &str) {
    let seated = Box::pin(seated(seeds, false)).await;
    let s = &seated.s;
    let who = [
        ("alice", s.va.as_str()),
        ("bob", &s.vb),
        ("alice's phone", &s.rk.pen.iss),
    ];
    let pen = if as_voice {
        s.rk.as_voice(&s.va)
    } else {
        s.rk.as_voice(&s.rk.pen.iss)
    };
    let (b, a) = signs_then_withdraws(&s.na, s, &who, &s.rk, &pen, &seated.add_rk, true).await;
    s.na.keep_as(store);
    println!("  members before={:?} after={:?}", b.members, a.members);
    assert!(a.members.contains(&"bob"));
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_the_founders_second_key_under_its_own_reference() {
    second_key([0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58], false, "private_second_key").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_the_founders_second_key_as_the_voice() {
    second_key([0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68], true, "private_second_key_voice").await;
}

/// The listed founder withdraws the founding record: its own seat ends and no
/// other.
#[tokio::test(flavor = "multi_thread")]
async fn voice_rows_the_listed_founder() {
    let s = Box::pin(scene([0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78])).await;
    let who = [("alice", s.va.as_str()), ("bob", &s.vb)];
    let (b, a) = signs_then_withdraws(&s.na, &s, &who, &s.ra, &s.ra.pen, &s.head_a, false).await;
    s.na.keep_as("private_listed_founder");
    assert_eq!(b.members, ["alice", "bob"]);
    assert_eq!(a.members, ["bob"]);
}
