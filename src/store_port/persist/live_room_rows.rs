//! Rows about a room's founding record, put through the port on real stores:
//! what the door answers, and what the room reads afterwards.

#![allow(clippy::too_many_lines, clippy::similar_names)]

use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_persist::ask::produce::{
    accept_invitation, claim_withdraw, counted_widening, counted_withdraw, found_room,
    further_voice, key_record, occurrence, propose_member, resign, BindingScope, Change, Founder,
    Founding, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen, Proposal, ResignRefs,
    RoomVoice,
};
use ciris_persist::ask::seats::concluded_room;
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, Draft,
};
use ciris_persist::federation::edition2::names::RowId as EngineRow;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::present::k5::seat::Obj;
use ciris_verify_core::cde::{self, Value};

use super::live_tests::{now_ms, real_node, real_node_as, RealNode};
use super::*;
use crate::store_port::{room_group_id, PutOutcome};

/// Which door a row takes: a local write's, or a peer's row's.
#[derive(Clone, Copy, Debug)]
pub(super) enum Door {
    Local,
    Peer,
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

async fn sign(n: &RealNode, d: &ciris_persist::federation::edition2::emit::Draft) -> Vec<u8> {
    n.store.engine.sign_draft(d).await.expect("signs")
}

/// A room of two founders (`a`, `c`), both having signed its founding record.
struct Room {
    a: RealNode,
    c: RealNode,
    by_a: Vec<u8>,
    by_c: Vec<u8>,
    id: [u8; 32],
    text: String,
    /// The founding record's row, and the roster head while nobody joins.
    head: EngineRow,
    founded_at: u64,
}

async fn founders(seed: u8) -> (RealNode, RealNode) {
    (
        real_node_as(seed, "user").await,
        real_node_as(seed + 1, "user").await,
    )
}

async fn found(a: RealNode, c: RealNode, seed: u8) -> Room {
    let listed = [&a, &c].map(|n| Founder {
        key: n.key.clone(),
        role: Some("founder".into()),
    });
    let holders: [&str; 2] = [a.key.as_str(), c.key.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
    let founded_at = now_ms();
    let founded = found_room(
        &pen_of(&a),
        &Founding {
            kind: GroupKind::Community,
            name: "a room of two",
            founders: &listed,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: founded_at,
            nonce: &[seed; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let by_a = sign(&a, &founded.draft).await;
    let by_c = signs(&c, &by_a).await;
    Room {
        id: room_group_id(&founded.group).expect("a group id"),
        text: founded.group,
        head: row(&by_a),
        a,
        c,
        by_a,
        by_c,
        founded_at,
    }
}

/// `n`'s own statement over the payload of `statement`.
async fn signs(n: &RealNode, statement: &[u8]) -> Vec<u8> {
    sign(n, &further_voice(statement, &pen_of(n)).expect("a voice")).await
}

/// Put one statement through `door`, printing the answer (and persist's own
/// words where it refuses).
pub(super) async fn put(door: Door, at: &RealNode, what: &str, st: &[u8]) -> PutOutcome {
    let out = match door {
        Door::Local => at.store.put(Arc::from(st), None).await,
        Door::Peer => {
            let from = PeerRef::new(&at.key);
            at.store.apply(&from, Arc::from(st), RowId(row(st).0)).await
        }
    }
    .unwrap_or_else(|e| panic!("{what}: {e}"));
    println!("  put {what}: {out:?}");
    if matches!(out, PutOutcome::Refused { .. }) {
        println!(
            "    persist says: {:?}",
            at.store.engine.put_edition2_statement(st, None).await
        );
    }
    out
}

/// What a room read answers, by name.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Seen {
    pub(super) members: Vec<&'static str>,
    founders: Vec<&'static str>,
    duty: Vec<&'static str>,
    wraps: Vec<(&'static str, &'static str)>,
    removals: usize,
}

/// The room as `at`'s store concludes it, printed.
pub(super) async fn look(
    at: &RealNode,
    room: &[u8; 32],
    founding: &EngineRow,
    when: &str,
    who: &[(&'static str, &str)],
    rows: &[(&str, &[u8])],
) -> Option<Seen> {
    let names: BTreeMap<&str, &'static str> = who.iter().map(|(n, k)| (*k, *n)).collect();
    let name = |k: &String| names.get(k.as_str()).copied().unwrap_or("?");
    let cr = match concluded_room(at.store.dir().as_ref(), room).await {
        Ok(cr) => cr,
        Err(e) => {
            println!("  {when}: the room does not conclude: {e:?}");
            return None;
        }
    };
    let f = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == *founding)
        .expect("the founding row is presented");
    println!(
        "  {when}: founding signer={} cosigners={:?}",
        name(&f.signer),
        f.seat.cosigners.iter().map(name).collect::<Vec<_>>(),
    );
    for (what, st) in rows {
        let id = row(st);
        println!(
            "  {when}: {what} presented={} concluded={}",
            cr.presented().rows().iter().any(|r| r.id == id),
            cr.read(|_, sc| sc.concluded_id(&id)),
        );
    }
    let holders = |scope: &str| {
        let mut v: Vec<&'static str> = cr
            .read(|seats, _| seats.holders(scope, &Obj::Row(*founding), None))
            .iter()
            .map(name)
            .collect();
        v.sort_unstable();
        v
    };
    let mut members: Vec<&'static str> = cr.roster().iter().map(name).collect();
    members.sort_unstable();
    let mut wraps: Vec<_> = cr
        .wrap_to()
        .iter()
        .map(|w| (name(&w.voice), name(&w.key)))
        .collect();
    wraps.sort_unstable();
    let seen = Seen {
        members,
        founders: holders("founder"),
        duty: holders("founding"),
        wraps,
        removals: cr.removals().len(),
    };
    println!("  {when}: {seen:?}");
    Some(seen)
}

/// A store (no member's) holding the room and `records`.
async fn store_with(door: Door, seed: u8, room: &Room, records: &[&[u8]]) -> RealNode {
    let p = real_node(seed).await;
    for r in records
        .iter()
        .copied()
        .chain([&room.a.record[..], &room.c.record[..]])
    {
        put(door, &p, "a key record", r).await;
    }
    put(door, &p, "founding by a", &room.by_a).await;
    put(door, &p, "founding by c", &room.by_c).await;
    p
}

/// `pen`'s withdrawals of the founding record at `head`, in each form one may
/// be written: stating its author; counted (stating none); and stating its
/// author under a family that is not its target's. `voice` is the signer's
/// voice head, which a private room's rows name.
pub(super) fn withdrawal_drafts(
    pen: &Pen,
    founding: &[u8],
    head: &EngineRow,
    voice: Option<&EngineRow>,
) -> Vec<(String, Draft)> {
    let at = now_ms();
    let authored = claim_withdraw(pen, founding, Some(&head.0), at).expect("a draft");
    let counted = counted_withdraw(pen, founding, Some(&head.0), at).expect("a draft");
    let sub = row_sub(founding);
    let mut out = Vec::new();
    for (form, d, family) in [
        ("authored", &authored, Some("group:roster".to_owned())),
        ("counted", &counted, Some("group:roster".to_owned())),
        (
            "authored as membership",
            &authored,
            family_of_dimension("membership:resignation:v1"),
        ),
        (
            "authored as chat",
            &authored,
            family_of_dimension("chat:message:v1"),
        ),
    ] {
        let family = family.expect("a family");
        let mut payload = cde::decode(&d.payload).expect("a payload");
        if let Some(v) = voice {
            name_voice(&mut payload, v);
        }
        match draft_row(&pen.kid, &pen.iss, &sub, "withdraws", &family, &payload) {
            Ok(d) => out.push((format!("{form} withdrawal"), d)),
            Err(e) => println!("  {form} withdrawal: not drafted: {e:?}"),
        }
    }
    out
}

fn row_sub(statement: &[u8]) -> String {
    ciris_persist::ask::rows::decode_statement(statement)
        .expect("decodes")
        .sub
}

/// Add `refs.also.voice` to a withdrawal's payload.
fn name_voice(payload: &mut Value, voice: &EngineRow) {
    let Value::Map(m) = payload else {
        panic!("a map")
    };
    let refs = m.iter_mut().find(|(k, _)| k.as_text() == Some("refs"));
    let Some((_, Value::Map(refs))) = refs else {
        panic!("refs")
    };
    let cited = Value::Array(vec![Value::Nint(15), Value::Bytes(voice.0.to_vec())]);
    refs.push((
        Value::Text("also".into()),
        Value::Map(vec![(
            Value::Text("voice".into()),
            Value::Array(vec![cited]),
        )]),
    ));
    refs.sort_by_key(|(k, _)| cde::encode(k));
}

async fn withdrawals(
    n: &RealNode,
    pen: &Pen,
    room: &Room,
    head: &EngineRow,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (what, d) in withdrawal_drafts(pen, &room.by_a, head, None) {
        out.push((what, sign(n, &d).await));
    }
    out
}

/// The steps every case shares, at one store: the room before, the extra
/// statement (`voice`, if any), then both withdrawals, the room read after
/// each. `first` puts the withdrawals before the statement.
async fn steps(
    door: Door,
    p: &RealNode,
    room: &Room,
    who: &[(&'static str, &str)],
    voice: Option<&[u8]>,
    wds: &[(String, Vec<u8>)],
    first: bool,
) -> (Seen, Seen) {
    let rows: Vec<(&str, &[u8])> = wds.iter().map(|(w, st)| (&w[..], &st[..])).collect();
    let f = &room.head;
    let before = look(p, &room.id, f, "before", who, &[]).await;
    let mut order = rows.clone();
    if let Some(v) = voice {
        let i = if first { rows.len() } else { 0 };
        order.insert(i, ("the extra statement", v));
    }
    let mut last = None;
    for (what, st) in order {
        put(door, p, what, st).await;
        last = look(p, &room.id, f, &format!("after {what}"), who, &rows).await;
    }
    (
        before.expect("the room reads"),
        last.expect("the room reads"),
    )
}

fn names<'a>(room: &'a Room, x: (&'static str, &'a str)) -> [(&'static str, &'a str); 3] {
    [("a", &room.a.key), ("c", &room.c.key), x]
}

#[tokio::test]
async fn room_rows_an_unlisted_key_signs_the_founding_record_and_withdraws_it() {
    for (door, seed) in [(Door::Local, 0x20u8), (Door::Peer, 0x28)] {
        println!(" == {door:?}");
        let x = real_node_as(seed, "user").await;
        let (a, c) = founders(seed + 1).await;
        let room = found(a, c, seed).await;
        let p = store_with(door, seed + 3, &room, &[&x.record]).await;
        let voice = signs(&x, &room.by_a).await;
        let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
        let who = names(&room, ("x", &x.key));
        let (b, e) = steps(door, &p, &room, &who, Some(&voice), &wds, false).await;
        p.keep_as(&format!("public_unlisted_{door:?}"));
        assert_eq!(b, e, "an unlisted key ends no founder's seat");
    }
}

#[tokio::test]
async fn room_rows_an_unlisted_key_that_did_not_sign_withdraws_the_founding_record() {
    for (door, seed) in [(Door::Local, 0x30u8), (Door::Peer, 0x38)] {
        println!(" == {door:?}");
        let x = real_node_as(seed, "user").await;
        let (a, c) = founders(seed + 1).await;
        let room = found(a, c, seed).await;
        let p = store_with(door, seed + 3, &room, &[&x.record]).await;
        let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
        let who = names(&room, ("x", &x.key));
        let (b, e) = steps(door, &p, &room, &who, None, &wds, false).await;
        p.keep_as(&format!("public_unlisted_control_{door:?}"));
        assert_eq!(b, e);
    }
}

#[tokio::test]
async fn room_rows_the_withdrawal_arrives_before_the_unlisted_statement() {
    let x = real_node_as(0x40, "user").await;
    let (a, c) = founders(0x41).await;
    let room = found(a, c, 0x40).await;
    let p = store_with(Door::Local, 0x43, &room, &[&x.record]).await;
    let voice = signs(&x, &room.by_a).await;
    let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
    let who = names(&room, ("x", &x.key));
    let (b, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, true).await;
    p.keep_as("public_unlisted_withdrawal_first");
    assert_eq!(b, e);
}

/// A key made after the founding: its record as made, then one that states an
/// instant before the founding.
#[tokio::test]
async fn room_rows_a_key_made_after_the_founding_signs_it() {
    for (seed, backdated) in [(0x48u8, false), (0x50, true)] {
        println!(" == record stated before the founding: {backdated}");
        let (a, c) = founders(seed).await;
        let room = found(a, c, seed).await;
        let x = real_node_as(seed + 2, "user").await;
        let record = if backdated {
            let key = composite_public_key(&x.signer).await.unwrap();
            let at = room.founded_at - 60_000;
            sign(
                &x,
                &key_record_draft(&key, &["user"], at, None, None).unwrap(),
            )
            .await
        } else {
            x.record.clone()
        };
        let p = store_with(Door::Local, seed + 3, &room, &[&record]).await;
        let voice = signs(&x, &room.by_a).await;
        let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
        let who = names(&room, ("x", &x.key));
        let (b, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, false).await;
        assert_eq!(b, e);
    }
}

/// The signer presented is the statement of least id. The id is over the
/// protected header and the payload, so signing again does not change it and
/// another key does: one of several keys sorts first, another does not.
#[tokio::test]
async fn room_rows_the_unlisted_statement_sorts_first_or_not() {
    let id = |st: &[u8]| statement_id_of(st).expect("an id");
    for (seed, first) in [(0xa0u8, true), (0xb0, false)] {
        let mut keys = Vec::new();
        for i in 0..8 {
            keys.push(real_node_as(seed + i, "user").await);
        }
        let (a, c) = founders(seed + 8).await;
        let room = found(a, c, seed).await;
        let least = id(&room.by_a).min(id(&room.by_c));
        let mut found = None;
        for x in keys {
            let voice = signs(&x, &room.by_a).await;
            assert_eq!(id(&voice), id(&signs(&x, &room.by_a).await));
            if (id(&voice) < least) == first {
                found = Some((x, voice));
                break;
            }
        }
        let Some((x, voice)) = found else {
            println!(" == no key of eight has first={first}");
            continue;
        };
        println!(" == the extra statement sorts first: {first}");
        let p = store_with(Door::Local, seed + 10, &room, &[&x.record]).await;
        let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
        let who = names(&room, ("x", &x.key));
        let (b, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, false).await;
        p.keep_as(&format!("public_unlisted_sorts_first_{first}"));
        assert_eq!(b, e);
    }
}

/// Both founders voice one counted withdrawal: the group's own act.
#[tokio::test]
async fn room_rows_both_founders_withdraw_the_founding_record() {
    let (a, c) = founders(0x98).await;
    let room = found(a, c, 0x98).await;
    let p = store_with(Door::Local, 0x9b, &room, &[]).await;
    let who = names(&room, ("-", "-"));
    let d = counted_withdraw(&pen_of(&room.a), &room.by_a, Some(&room.head.0), now_ms()).unwrap();
    let by_a = sign(&room.a, &d).await;
    let by_c = signs(&room.c, &by_a).await;
    for (what, st) in [("a's voice", &by_a), ("c's voice", &by_c)] {
        put(Door::Local, &p, what, st).await;
        look(
            &p,
            &room.id,
            &room.head,
            what,
            &who,
            &[("withdrawal", &by_a)],
        )
        .await;
    }
    p.keep_as("public_both_founders");
}

#[tokio::test]
async fn room_rows_a_listed_founder_withdraws_the_founding_record() {
    let (a, c) = founders(0x68).await;
    let room = found(a, c, 0x68).await;
    let p = store_with(Door::Local, 0x6b, &room, &[]).await;
    let wds = withdrawals(&room.c, &pen_of(&room.c), &room, &room.head).await;
    let who = names(&room, ("-", "-"));
    let (_, e) = steps(Door::Local, &p, &room, &who, None, &wds, false).await;
    p.keep_as("public_listed_founder");
    println!("  a listed founder's withdrawal leaves {:?}", e.members);
    assert!(e.members.contains(&"a"), "a keeps its seat");
}

/// A listed founder leaves by its resignation: only its own seat ends.
#[tokio::test]
async fn room_rows_a_listed_founder_resigns() {
    let (a, c) = founders(0x70).await;
    let room = found(a, c, 0x70).await;
    let p = store_with(Door::Local, 0x73, &room, &[]).await;
    let who = names(&room, ("-", "-"));
    look(&p, &room.id, &room.head, "before", &who, &[]).await;
    put(
        Door::Local,
        &p,
        "c's resignation",
        &resigns(&room.c, &room, &room.head).await,
    )
    .await;
    let e = look(&p, &room.id, &room.head, "after", &who, &[])
        .await
        .unwrap();
    assert_eq!(e.members, ["a"]);
}

async fn resigns(n: &RealNode, room: &Room, head: &EngineRow) -> Vec<u8> {
    let d = resign(
        &pen_of(n),
        GroupKind::Community,
        &room.text,
        &ResignRefs::PublicRoom {
            head: &head.0,
            trusted_through: &[],
        },
        None,
        now_ms(),
    )
    .expect("a resignation");
    sign(n, &d).await
}

async fn invites(room: &Room, x: &RealNode) -> Vec<u8> {
    let d = propose_member(
        &pen_of(&room.a),
        &x.key,
        &Proposal {
            kind: GroupKind::Community,
            group: &room.text,
            head: &room.head.0,
            role: None,
            asserted_at_ms: now_ms(),
            expires_at_ms: now_ms() + 9_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("a proposal");
    sign(&room.a, &d).await
}

#[tokio::test]
async fn room_rows_an_invited_key_that_never_joined() {
    let x = real_node_as(0x78, "user").await;
    let (a, c) = founders(0x79).await;
    let room = found(a, c, 0x78).await;
    let p = store_with(Door::Local, 0x7b, &room, &[&x.record]).await;
    put(
        Door::Local,
        &p,
        "a's invitation of x",
        &invites(&room, &x).await,
    )
    .await;
    let voice = signs(&x, &room.by_a).await;
    let wds = withdrawals(&x, &pen_of(&x), &room, &room.head).await;
    let who = names(&room, ("x", &x.key));
    let (b, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, false).await;
    p.keep_as("public_invited");
    assert_eq!(b, e);
}

#[tokio::test]
async fn room_rows_a_former_member() {
    let x = real_node_as(0x80, "user").await;
    let (a, c) = founders(0x81).await;
    let room = found(a, c, 0x80).await;
    let p = store_with(Door::Local, 0x83, &room, &[&x.record]).await;
    let who = names(&room, ("x", &x.key));
    let prop = invites(&room, &x).await;
    put(Door::Local, &p, "a's invitation of x", &prop).await;
    let acc = accept_invitation(
        &pen_of(&x),
        GroupKind::Community,
        &room.text,
        &row(&prop).0,
        None,
        &RoomVoice::Public,
        now_ms(),
    )
    .unwrap();
    let acc = sign(&x, &acc).await;
    put(Door::Local, &p, "x's acceptance", &acc).await;
    let at = now_ms();
    let wid = counted_widening(
        &pen_of(&room.a),
        &Change {
            kind: GroupKind::Community,
            group: &room.text,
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
    let wid_a = sign(&room.a, &wid).await;
    put(Door::Local, &p, "a's widening", &wid_a).await;
    put(
        Door::Local,
        &p,
        "c's widening",
        &signs(&room.c, &wid_a).await,
    )
    .await;
    let joined = look(&p, &room.id, &room.head, "x joined", &who, &[]).await;
    assert_eq!(joined.unwrap().members, ["a", "c", "x"]);
    let bye = resigns(&x, &room, &row(&wid_a)).await;
    put(Door::Local, &p, "x's resignation", &bye).await;
    let voice = signs(&x, &room.by_a).await;
    let wds = withdrawals(&x, &pen_of(&x), &room, &row(&wid_a)).await;
    let (b, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, false).await;
    p.keep_as("public_former_member");
    assert_eq!(b.members, ["a", "c"]);
    assert_eq!(b, e);
}

/// `as_owner`: the second device signs as its owner (`iss` the owner's, `kid`
/// its own); otherwise under its own reference.
async fn second_device(seed: u8, as_owner: bool) {
    let (a, c) = founders(seed).await;
    let d2 = real_node_as(seed + 2, "user").await;
    let key = composite_public_key(&d2.signer).await.unwrap();
    let rec = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: now_ms(),
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&c.key),
    })
    .unwrap();
    let rec = sign(&d2, &rec).await;
    let room = found(a, c, seed).await;
    let p = store_with(Door::Local, seed + 3, &room, &[&rec]).await;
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
            at: BindingScope::Community(&room.text),
        },
    )
    .unwrap();
    let occ = sign(&room.c, &occ).await;
    put(Door::Local, &p, "c's occurrence of the device", &occ).await;
    put(
        Door::Local,
        &p,
        "the device's voice of it",
        &signs(&d2, &occ).await,
    )
    .await;
    let pen = Pen {
        kid: d2.kid,
        iss: if as_owner {
            room.c.key.clone()
        } else {
            d2.key.clone()
        },
    };
    let voice = sign(&d2, &further_voice(&room.by_a, &pen).unwrap()).await;
    let wds = withdrawals(&d2, &pen, &room, &room.head).await;
    let who = names(&room, ("c's device", &d2.key));
    let (_, e) = steps(Door::Local, &p, &room, &who, Some(&voice), &wds, false).await;
    p.keep_as(&format!("public_second_device_as_owner_{as_owner}"));
    assert!(e.members.contains(&"a"), "a keeps its seat: {e:?}");
}

#[tokio::test]
async fn room_rows_a_founders_second_device_under_its_own_reference() {
    second_device(0x88, false).await;
}

#[tokio::test]
async fn room_rows_a_founders_second_device_as_the_founder() {
    second_device(0x90, true).await;
}
