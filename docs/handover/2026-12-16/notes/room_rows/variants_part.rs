
// ---- who the unlisted key may be ----------------------------------------

use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, key_record, occurrence, propose_member, resign,
    BindingScope, Change, KeyRecord, Occurrence, OccurrenceKind, Proposal, ResignRefs, RoomVoice,
};
use ciris_persist::federation::edition2::produce::composite_public_key;

impl Room {
    fn text(&self) -> String {
        ciris_persist::ask::seats::group_text(&self.id)
    }
}

/// `a`'s invitation of `x` to the room, held at `p`.
async fn invited(p: &RealNode, room: &Room, x: &RealNode) -> Vec<u8> {
    let d = propose_member(
        &pen_of(&room.a),
        &x.key,
        &Proposal {
            kind: GroupKind::Community,
            group: &room.text(),
            head: &room.head.0,
            role: None,
            asserted_at_ms: now_ms(),
            expires_at_ms: now_ms() + 9_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("a proposal");
    let st = room.a.store.engine.sign_draft(&d).await.unwrap();
    put(p, "a's invitation of x", &st).await;
    st
}

#[tokio::test]
async fn room_rows_an_invited_key_that_never_joined_withdraws_the_founding_record() {
    let room = two_founders(0x81).await;
    let x = real_node_as(0x83, "user").await;
    let p = store_with(0x84, &room, &[&x]).await;
    let who = [("a", &room.a), ("c", &room.c), ("x", &x)];
    invited(&p, &room, &x).await;
    let before = members(&p, &room, "before", &who, &[]).await;
    put(&p, "x's statement", &signs(&x, &room.by_a).await).await;
    let wd = withdraws(&x, &room).await;
    put(&p, "x's withdrawal", &wd).await;
    let after = members(&p, &room, "after", &who, &[("withdrawal", &wd)]).await;
    assert_eq!(after, before);
}

#[tokio::test]
async fn room_rows_a_former_member_withdraws_the_founding_record() {
    let room = two_founders(0x85).await;
    let x = real_node_as(0x87, "user").await;
    let p = store_with(0x88, &room, &[&x]).await;
    let who = [("a", &room.a), ("c", &room.c), ("x", &x)];
    let text = room.text();
    let row = |st: &[u8]| EngineRow::of_statement(st).unwrap();
    let prop = invited(&p, &room, &x).await;
    let acc = accept_invitation(
        &pen_of(&x),
        GroupKind::Community,
        &text,
        &row(&prop).0,
        None,
        &RoomVoice::Public,
        now_ms(),
    )
    .unwrap();
    let acc = x.store.engine.sign_draft(&acc).await.unwrap();
    put(&p, "x's acceptance", &acc).await;
    let at = now_ms();
    let wid = counted_widening(
        &pen_of(&room.a),
        &Change {
            kind: GroupKind::Community,
            group: &text,
            member: &x.key,
            head: &room.head.0,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
        },
        &row(&acc).0,
        None,
        at,
    )
    .unwrap();
    let wid_a = room.a.store.engine.sign_draft(&wid).await.unwrap();
    put(&p, "a's widening", &wid_a).await;
    put(&p, "c's widening", &signs(&room.c, &wid_a).await).await;
    let joined = members(&p, &room, "x joined", &who, &[]).await;
    assert_eq!(joined, ["a", "c", "x"]);
    let bye = resign(
        &pen_of(&x),
        GroupKind::Community,
        &text,
        &ResignRefs::PublicRoom {
            head: &row(&wid_a).0,
            trusted_through: &[],
        },
        None,
        now_ms(),
    )
    .unwrap();
    let bye = x.store.engine.sign_draft(&bye).await.unwrap();
    put(&p, "x's resignation", &bye).await;
    let before = members(&p, &room, "x left", &who, &[]).await;
    assert_eq!(before, ["a", "c"]);
    put(&p, "x's statement", &signs(&x, &room.by_a).await).await;
    let wd = withdraws(&x, &room).await;
    put(&p, "x's withdrawal", &wd).await;
    let after = members(&p, &room, "after", &who, &[("withdrawal", &wd)]).await;
    assert_eq!(after, before);
}

/// `as_owner`: the second device signs as its owner (`iss` the owner's,
/// `kid` its own); otherwise under its own reference.
async fn second_device(seeds: [u8; 3], as_owner: bool) {
    let room = two_founders(seeds[0]).await;
    let d2 = real_node_as(seeds[1], "user").await;
    let p = store_with(seeds[2], &room, &[&d2]).await;
    let who = [("a", &room.a), ("c", &room.c), ("c's device", &d2)];
    let row = |st: &[u8]| EngineRow::of_statement(st).unwrap();
    let key = composite_public_key(&d2.signer).await.unwrap();
    let rec = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: now_ms(),
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&room.c.key),
    })
    .unwrap();
    let rec = d2.store.engine.sign_draft(&rec).await.unwrap();
    put(&p, "the device's record under c", &rec).await;
    let text = room.text();
    let occ = occurrence(
        &pen_of(&room.c),
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &room.c.key,
            occurrence_key_id: &d2.key,
            device_class: "laptop",
            asserted_at_ms: now_ms(),
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &row(&room.c.record).0,
            further_heads: &[],
            cites: &[row(&rec).0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&text),
        },
    )
    .unwrap();
    let occ = room.c.store.engine.sign_draft(&occ).await.unwrap();
    put(&p, "c's occurrence of the device", &occ).await;
    put(&p, "the device's voice of it", &signs(&d2, &occ).await).await;
    let before = members(&p, &room, "before", &who, &[]).await;
    let pen = Pen {
        kid: d2.kid,
        iss: if as_owner {
            room.c.key.clone()
        } else {
            d2.key.clone()
        },
    };
    let sign = async |d: &ciris_persist::federation::edition2::emit::Draft| {
        d2.store.engine.sign_draft(d).await.unwrap()
    };
    let voice = sign(&further_voice(&room.by_a, &pen).unwrap()).await;
    put(&p, "the device's statement", &voice).await;
    let wd = claim_withdraw(&pen, &room.by_a, Some(&room.head.0), now_ms()).unwrap();
    let wd = sign(&wd).await;
    put(&p, "the device's withdrawal", &wd).await;
    let after = members(&p, &room, "after", &who, &[("withdrawal", &wd)]).await;
    assert!(
        after.contains(&"a"),
        "c's device ends no other founder's seat: {after:?}"
    );
    let _ = before;
}

#[tokio::test]
async fn room_rows_a_founders_second_device_withdraws_under_its_own_reference() {
    second_device([0x91, 0x93, 0x94], false).await;
}

#[tokio::test]
async fn room_rows_a_founders_second_device_withdraws_as_the_founder() {
    second_device([0x95, 0x97, 0x98], true).await;
}
