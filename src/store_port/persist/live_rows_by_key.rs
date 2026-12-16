//! What the store answers for a room act, a key package and a consent by each
//! key of one person's list, after each change of that list.
//!
//! Only persist's public API is used, with no edge type, so the file can be
//! copied into persist's `tests/` as it stands. Each case prints one line,
//! `CASE | act | list | signer | answer`, and compares it with the answer the
//! Kernel's page expects for the row named in the case's comment. A case that
//! differs today is ignored under the name of the function that answers it, and
//! still runs with `--include-ignored`.

#![allow(
    clippy::large_futures,
    clippy::many_single_char_names,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use ciris_persist::ask::consent::{capacity_consent, consent_refs};
use ciris_persist::ask::mls_voice::{row_voice, MlsRowVoice};
use ciris_persist::ask::moderation::{
    lone_act_in_force, quarantine_withhold, roster_vote, window_held, window_landing, Landing,
    RoomAct, VoteState, WindowAt,
};
use ciris_persist::ask::party::{party_at, statement_voice_at};
use ciris_persist::ask::produce::mls::{key_package, KeyPackageFacts, MlsRoom};
use ciris_persist::ask::produce::{
    accept_invitation, consent_row, counted_widening, evict_device, file_row, found_room,
    further_voice, key_record, occurrence, owner_binding, propose_member, resign, revoke_key,
    takedown_notice, BindingScope, Change, ClaimScope, ConsentStatement, ContentFacts, Eviction,
    FileAddress, FileBody, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, KeyRevocation,
    Occurrence, OccurrenceKind, Pen, Proposal, ResignRefs, RoomKeyFacts, RoomVoice, TakedownNotice,
};
use ciris_persist::ask::replies::widening_duty;
use ciris_persist::ask::seats::{concluded_room, devices_of, group_id32, takedown_reading};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_persist::Engine;
use sha2::Digest as _;

const DAY: u64 = 86_400_000;
/// When a list changes, and when the act is made (past a one-day change).
const CHANGE: u64 = 10_000;
const ACT: u64 = 200_000_000;

fn fresh() -> [u8; 32] {
    static N: AtomicU8 = AtomicU8::new(1);
    [N.fetch_add(1, Ordering::SeqCst); 32]
}

/// One key, with an engine that signs as it.
struct Device {
    engine: Engine,
    /// Its own pen: `iss` its own reference.
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

impl Device {
    /// This key signing as `identity`.
    fn speaking_as(&self, identity: &str) -> Pen {
        Pen {
            kid: self.pen.kid,
            iss: identity.to_owned(),
        }
    }
}

async fn device(ty: &str) -> Device {
    let seed = fresh();
    let dir = tempfile::tempdir().expect("a directory");
    let (key, pqc) = (dir.path().join("seed"), dir.path().join("pqc"));
    std::fs::write(&key, seed).expect("a seed");
    std::fs::write(&pqc, seed).expect("a seed");
    let signer = Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("by-key-{}", seed[0]),
            key_path: key,
            pqc_key_id: Some(format!("by-key-pqc-{}", seed[0])),
            pqc_key_path: Some(pqc),
        })
        .expect("a signer"),
    );
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &[ty], 0, None, None).expect("record");
    let record = engine.sign_draft(&rec).await.expect("signed");
    Device {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn sign(by: &Device, d: &Draft) -> Vec<u8> {
    by.engine.sign_draft(d).await.expect("signed")
}

/// Put a row that must be kept.
async fn put(store: &Engine, st: &[u8]) -> RowId {
    store
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("kept: {e}"));
    RowId::of_statement(st).expect("a row")
}

/// Put the act under test: its row, or the door's refusal.
async fn offer(store: &Engine, st: &[u8]) -> Result<RowId, String> {
    match store.put_edition2_statement(st, None).await {
        Ok(_) => Ok(RowId::of_statement(st).expect("a row")),
        Err(e) => Err(format!("refused at the door: {e}")),
    }
}

/// One person, named by `a`, with the devices `a` and `b`; a bystander `h`. A
/// third device `c` joins the list only where a removal by count needs it.
struct World {
    store: Engine,
    a: Device,
    b: Device,
    c: Device,
    h: Device,
    a_rec: RowId,
    b_rec: RowId,
    /// The row that added `b`.
    list: RowId,
}

impl World {
    fn person(&self) -> &str {
        &self.a.pen.iss
    }
}

/// A further device's own record, issued by `by`.
async fn add_record(store: &Engine, by: &Device, dev: &Device, at: u64) -> RowId {
    let d = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&by.pen.iss),
    })
    .expect("a record");
    put(store, &sign(dev, &d).await).await
}

/// `by` adds `dev` to the list of `identity`, at `heads`.
async fn add(
    store: &Engine,
    by: &Device,
    identity: &str,
    dev: &Device,
    rec: RowId,
    heads: &[RowId],
    scope: BindingScope<'_>,
    at: u64,
) -> RowId {
    let further: Vec<[u8; 32]> = heads[1..].iter().map(|h| h.0).collect();
    let d = occurrence(
        &by.speaking_as(identity),
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: identity,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &heads[0].0,
            further_heads: &further,
            cites: &[rec.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: scope,
        },
    )
    .expect("an occurrence");
    let first = sign(by, &d).await;
    let second = sign(dev, &further_voice(&first, &dev.pen).expect("voice")).await;
    let row = put(store, &first).await;
    put(store, &second).await;
    row
}

async fn world() -> World {
    let n = device("node").await;
    let (a, b, c, h) = (
        device("user").await,
        device("user").await,
        device("user").await,
        device("user").await,
    );
    let store = n.engine.clone();
    for r in [&n.record, &h.record] {
        put(&store, r).await;
    }
    let a_rec = put(&store, &a.record).await;
    let b_rec = add_record(&store, &a, &b, 1_000).await;
    let list = add(
        &store,
        &a,
        &a.pen.iss,
        &b,
        b_rec,
        &[a_rec],
        BindingScope::SelfScope,
        2_000,
    )
    .await;
    World {
        store,
        a,
        b,
        c,
        h,
        a_rec,
        b_rec,
        list,
    }
}

/// What happened to the list before the act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    /// Both devices are on it.
    Both,
    /// A third device joined, and it and the other remove `a`, or `b`.
    FirstOff,
    SecondOff,
    /// No third device: `b` asks to remove `a` and `a` itself says yes, or
    /// the other way round.
    FirstOffByBoth,
    SecondOffByBoth,
    /// The other device asks alone, a day passes, it lands.
    FirstOffByTheDay,
    SecondOffByTheDay,
    /// `a` revoked its own key, stating no moment.
    FirstRevokedItself,
}

async fn tips(store: &Engine, of: &Device) -> Vec<[u8; 32]> {
    let t = store.trusted_through_of(&of.pen.iss).await.expect("tips");
    t.iter().map(|r| r.0).collect()
}

/// `by` asks to remove `target`, at `head`, naming `cites`.
async fn ask_removal(
    w: &World,
    by: &Device,
    target: &Device,
    head: RowId,
    cites: &[[u8; 32]],
) -> RowId {
    let d = evict_device(
        &by.speaking_as(w.person()),
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: w.person(),
            occurrence_key_id: &target.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: CHANGE,
            effective_at_ms: CHANGE,
            head: &head.0,
            further_heads: &[],
            cites,
            trusted_through: &tips(&w.store, target).await,
            asserted_at_ms: CHANGE,
        },
    )
    .expect("a removal");
    put(&w.store, &sign(by, &d).await).await
}

/// `c` joins the list, then `by` and `c` remove `target`: two of three.
async fn removed_by_count(w: &World, by: &Device, target: &Device, rec: RowId) -> RowId {
    let c_rec = add_record(&w.store, &w.a, &w.c, 8_000).await;
    let own = BindingScope::SelfScope;
    let joined = add(
        &w.store,
        &w.a,
        w.person(),
        &w.c,
        c_rec,
        &[w.list],
        own,
        9_000,
    )
    .await;
    let yes = assent(&w.store, w.person(), &w.a, joined, &w.b, 9_001).await;
    let r = ask_removal(w, by, target, joined, &[rec.0, yes.0]).await;
    assent(&w.store, w.person(), by, r, &w.c, CHANGE + 1).await;
    r
}

/// `by` says yes to `proposer`'s change of the list of `person`.
async fn assent(
    store: &Engine,
    person: &str,
    proposer: &Device,
    change: RowId,
    by: &Device,
    at: u64,
) -> RowId {
    let d = roster_vote(
        store.federation_directory().as_ref(),
        &by.pen,
        VoteState::Assent,
        person,
        &change.0,
        &proposer.pen.iss,
        None,
        at,
    )
    .await
    .expect("an answer");
    put(store, &sign(by, &d).await).await
}

async fn a_day(w: &World, by: &Device, request: RowId) {
    let pen = by.speaking_as(w.person());
    let at = WindowAt {
        cohort_scope: "self",
        group: None,
    };
    let held = window_held(&pen, &at, &request.0, CHANGE + 1).expect("a waiting row");
    let held = put(&w.store, &sign(by, &held).await).await;
    let land = window_landing(
        &pen,
        &at,
        Landing::Landed,
        &request.0,
        &held.0,
        &[],
        CHANGE + 2 + DAY,
    )
    .expect("a landing");
    put(&w.store, &sign(by, &land).await).await;
}

/// Change the list, and give the row that asks for the change.
async fn change(w: &World, list: List) -> Option<RowId> {
    match list {
        List::Both => None,
        List::FirstOff => {
            let r = removed_by_count(w, &w.b, &w.a, w.a_rec).await;
            assert_eq!(on_the_list(w).await, "B,C", "the removal landed");
            Some(r)
        }
        List::SecondOff => {
            let r = removed_by_count(w, &w.a, &w.b, w.b_rec).await;
            assert_eq!(on_the_list(w).await, "A,C", "the removal landed");
            Some(r)
        }
        List::FirstOffByBoth => {
            let r = ask_removal(w, &w.b, &w.a, w.list, &[w.a_rec.0]).await;
            assent(&w.store, w.person(), &w.b, r, &w.a, CHANGE + 1).await;
            Some(r)
        }
        List::SecondOffByBoth => {
            let r = ask_removal(w, &w.a, &w.b, w.list, &[w.b_rec.0]).await;
            assent(&w.store, w.person(), &w.a, r, &w.b, CHANGE + 1).await;
            Some(r)
        }
        List::FirstOffByTheDay => {
            let r = ask_removal(w, &w.b, &w.a, w.list, &[w.a_rec.0]).await;
            a_day(w, &w.b, r).await;
            Some(r)
        }
        List::SecondOffByTheDay => {
            let r = ask_removal(w, &w.a, &w.b, w.list, &[w.b_rec.0]).await;
            a_day(w, &w.a, r).await;
            Some(r)
        }
        List::FirstRevokedItself => {
            let d = revoke_key(
                &w.a.pen,
                &KeyRevocation {
                    revoked_key: &w.a.pen.iss,
                    revoked_after_ms: None,
                    placement: GrantPlacement::Federation,
                    trusted_through: &tips(&w.store, &w.a).await,
                    asserted_at_ms: CHANGE,
                },
            )
            .expect("a revocation");
            Some(put(&w.store, &sign(&w.a, &d).await).await)
        }
    }
}

/// The live keys the store reads on the person's list, as `A`, `B` and `C`.
async fn on_the_list(w: &World) -> String {
    match devices_of(w.store.federation_directory().as_ref(), &w.a.pen.iss, false).await {
        Ok(v) => [("A", &w.a), ("B", &w.b), ("C", &w.c)]
            .iter()
            .filter(|(_, d)| v.iter().any(|x| x.key == d.pen.iss))
            .map(|(n, _)| *n)
            .collect::<Vec<_>>()
            .join(","),
        Err(e) => format!("{e:?}"),
    }
}

/// What the signer names on its row: the list's head as persist gives it,
/// nothing, or the row that asked for the last change of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    Head,
    Nothing,
    Change,
}

async fn head_of(w: &World, by: &Device, names: Names, changed: Option<RowId>) -> Option<RowId> {
    match names {
        Names::Nothing => None,
        Names::Change => changed,
        Names::Head => w.store.mls_signer_voice(&by.pen.iss).await.expect("read"),
    }
}

fn voice_of(head: Option<&RowId>) -> RoomVoice<'_> {
    head.map_or(RoomVoice::Public, |h| RoomVoice::Roster(&h.0))
}

/// A public room founded by `founders`, the first of them with every duty
/// unless `holder` names another.
async fn room(store: &Engine, founders: &[&Device], holder: &str) -> (String, RowId) {
    let listed: Vec<Founder> = founders
        .iter()
        .map(|f| Founder {
            key: f.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holders = [holder];
    let duties: [(&str, &[&str]); 3] = [
        ("moderate", &holders),
        ("slash", &holders),
        ("takedown", &holders),
    ];
    let f = found_room(
        &founders[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &listed,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a room");
    let first = sign(founders[0], &f.draft).await;
    let row = put(store, &first).await;
    for o in &founders[1..] {
        let v = further_voice(&first, &o.pen).expect("voice");
        put(store, &sign(o, &v).await).await;
    }
    (f.group, row)
}

async fn seated(store: &Engine, group: &str, who: &str) -> Result<bool, String> {
    let gid = group_id32(group).expect("a group id");
    concluded_room(store.federation_directory().as_ref(), &gid)
        .await
        .map(|c| c.roster().contains(who))
        .map_err(|e| format!("{e:?}"))
}

fn member_word(r: Result<bool, String>) -> String {
    match r {
        Ok(true) => "a member".into(),
        Ok(false) => "not a member".into(),
        Err(e) => e,
    }
}

/// `by` answers `h`'s invitation of the person as that person, and `h` (a
/// majority alone) admits it. The admission, or the refusal.
async fn admitted(
    w: &World,
    group: &str,
    founding: RowId,
    by: &Device,
    names: Names,
    changed: Option<RowId>,
    at: u64,
) -> Result<RowId, String> {
    let invite = propose_member(
        &w.h.pen,
        w.person(),
        &Proposal {
            kind: GroupKind::Community,
            group,
            head: &founding.0,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: 9_000_000_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("an invitation");
    let invite = put(&w.store, &sign(&w.h, &invite).await).await;
    let head = head_of(w, by, names, changed).await;
    let yes = accept_invitation(
        &by.speaking_as(w.person()),
        GroupKind::Community,
        group,
        &invite.0,
        None,
        &voice_of(head.as_ref()),
        at + 1,
    )
    .map_err(|e| format!("no draft: {e}"))?;
    let yes = offer(&w.store, &sign(by, &yes).await).await?;
    println!(
        "DETAIL | the door's question for the admission: {:?}",
        widening_duty(w.store.federation_directory().as_ref(), &invite).await
    );
    let wide = counted_widening(
        &w.h.pen,
        &Change {
            kind: GroupKind::Community,
            group,
            member: w.person(),
            head: &founding.0,
            effective_at_ms: at + 2,
            asserted_at_ms: at + 2,
            voice: RoomVoice::Public,
        },
        &yes.0,
        None,
        at + 2,
    )
    .expect("an admission");
    offer(&w.store, &sign(&w.h, &wide).await).await
}

async fn accept(w: &World, list: List, by: &Device, names: Names) -> String {
    let changed = change(w, list).await;
    let (group, founding) = room(&w.store, &[&w.h], &w.h.pen.iss).await;
    match admitted(w, &group, founding, by, names, changed, ACT).await {
        Ok(_) => member_word(seated(&w.store, &group, w.person()).await),
        Err(e) => e,
    }
}

/// The person is a member (by `a`, before the list changes); `by` leaves.
async fn leave(w: &World, list: List, by: &Device) -> String {
    let (group, founding) = room(&w.store, &[&w.h], &w.h.pen.iss).await;
    let head = admitted(w, &group, founding, &w.a, Names::Head, None, 4_000)
        .await
        .expect("admitted");
    assert_eq!(seated(&w.store, &group, w.person()).await, Ok(true));
    change(w, list).await;
    let before = member_word(seated(&w.store, &group, w.person()).await);
    let d = resign(
        &by.speaking_as(w.person()),
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            trusted_through: &[],
        },
        None,
        ACT,
    )
    .expect("a resignation");
    match offer(&w.store, &sign(by, &d).await).await {
        Ok(_) => format!(
            "{before}, then {}",
            member_word(seated(&w.store, &group, w.person()).await)
        ),
        Err(e) => e,
    }
}

/// The person founded the room beside `h` and holds its duties; `by` takes
/// down a file of `h`'s, and withholds a key.
async fn moderate(w: &World, list: List, by: &Device, names: Names) -> String {
    let (group, founding) = room(&w.store, &[&w.h, &w.a], w.person()).await;
    let bytes = b"a small file";
    let sha: [u8; 32] = sha2::Sha256::digest(bytes).into();
    let address = format!("sha256:{}", hex::encode(sha));
    let file = file_row(
        &w.h.pen,
        FileAddress::Digest(&address),
        bytes.len() as u64,
        Some(bytes),
        &FileBody::Public {
            format: "text/plain",
            name: "f.txt",
            codec: None,
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_000,
        },
    )
    .expect("a file");
    let file = put(&w.store, &sign(&w.h, &file.draft).await).await;
    let changed = change(w, list).await;
    let head = head_of(w, by, names, changed).await;
    let pen = by.speaking_as(w.person());
    let dir = w.store.federation_directory();
    let notice = takedown_notice(
        &pen,
        &TakedownNotice {
            legal_basis: "community_standards",
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            content_row: &file.0,
            content_sha256: &sha,
            content_holders: &[&w.h.pen.iss],
            claimant: w.person(),
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "breaks the room's standards",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: voice_of(head.as_ref()),
            asserted_at_ms: ACT,
        },
    )
    .expect("a notice");
    let takedown = match offer(&w.store, &sign(by, &notice).await).await {
        Ok(row) => match takedown_reading(dir.as_ref(), &row).await {
            Ok(r) if r.in_force => "in force".to_owned(),
            Ok(_) => "not in force".to_owned(),
            Err(e) => format!("{e:?}"),
        },
        Err(e) => e,
    };
    let withhold = quarantine_withhold(
        &pen,
        &RoomAct {
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            voice: voice_of(head.as_ref()),
            asserted_at_ms: ACT + 1,
        },
        &w.h.pen.iss,
    )
    .expect("a withholding");
    let gid = group_id32(&group).expect("a group id");
    let withhold = match offer(&w.store, &sign(by, &withhold).await).await {
        Ok(row) => match lone_act_in_force(dir.as_ref(), &gid, &row).await {
            Ok(true) => "in force".to_owned(),
            Ok(false) => "not in force".to_owned(),
            Err(e) => format!("{e:?}"),
        },
        Err(e) => e,
    };
    format!("takedown {takedown}, withholding {withhold}")
}

/// A room key's record: the room's, with the person behind it by commitment.
async fn room_key(
    store: &Engine,
    k: &Device,
    group: &str,
    person: &str,
    voice: Option<&str>,
    at: u64,
) -> RowId {
    let c = ciris_verify_core::edition2::room::seat_commitment(group, &k.pen.kid, person, &[5; 32])
        .expect("a commitment");
    let d = key_record(&KeyRecord {
        key: &k.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &[0x42; 1216],
            seat_commitment: &c,
            voice,
        }),
        issuer: None,
    })
    .expect("a room key record");
    put(store, &sign(k, &d).await).await
}

/// The control, a private room. The person's device `b` is invited by its own
/// room key, accepts and leaves; with `further`, a second room key of the same
/// voice leaves instead.
async fn private_room(further: bool) -> String {
    let w = world().await;
    let (founder, invited) = (device("user").await, device("user").await);
    let nonce = fresh();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[founder.pen.iss.as_str()],
        3_000,
        &nonce,
    );
    let f_head = room_key(&w.store, &founder, &group, &w.h.pen.iss, None, 2_900).await;
    let i_head = room_key(&w.store, &invited, &group, w.person(), None, 3_100).await;
    let holders = [founder.pen.iss.as_str()];
    let f = found_room(
        &founder.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &[Founder {
                key: founder.pen.iss.clone(),
                role: Some("founder".into()),
            }],
            duty_holders: &[("founding", &holders)],
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[f_head.0],
            voice: Some(&f_head.0),
        },
    )
    .expect("a private room");
    let founding = put(&w.store, &sign(&founder, &f.draft).await).await;
    let invite = propose_member(
        &founder.pen,
        &invited.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 4_000,
            expires_at_ms: 9_000_000_000_000,
            voice: RoomVoice::Private(&f_head.0),
        },
    )
    .expect("an invitation");
    let invite = put(&w.store, &sign(&founder, &invite).await).await;
    let yes = accept_invitation(
        &invited.pen,
        GroupKind::Community,
        &group,
        &invite.0,
        None,
        &RoomVoice::Private(&i_head.0),
        4_001,
    )
    .expect("an acceptance");
    let yes = put(&w.store, &sign(&invited, &yes).await).await;
    let wide = counted_widening(
        &founder.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &invited.pen.iss,
            head: &founding.0,
            effective_at_ms: 4_002,
            asserted_at_ms: 4_002,
            voice: RoomVoice::Private(&f_head.0),
        },
        &yes.0,
        None,
        4_002,
    )
    .expect("an admission");
    let wide = put(&w.store, &sign(&founder, &wide).await).await;
    let accepted = member_word(seated(&w.store, &group, &invited.pen.iss).await);

    let mut leaver = (&invited, i_head);
    let second = device("user").await;
    if further {
        let voice = invited.pen.iss.as_str();
        let rec = room_key(&w.store, &second, &group, w.person(), Some(voice), 5_000).await;
        let seat = add(
            &w.store,
            &invited,
            voice,
            &second,
            rec,
            &[i_head],
            BindingScope::Community(&group),
            5_001,
        )
        .await;
        leaver = (&second, seat);
    }
    let d = resign(
        &leaver.0.speaking_as(&invited.pen.iss),
        GroupKind::Community,
        &group,
        &ResignRefs::PrivateRoom {
            head: &wide.0,
            voice: &leaver.1 .0,
            trusted_through: &[],
        },
        None,
        ACT,
    )
    .expect("a resignation");
    match offer(&w.store, &sign(leaver.0, &d).await).await {
        Ok(_) => format!(
            "{accepted}, then {}",
            member_word(seated(&w.store, &group, &invited.pen.iss).await)
        ),
        Err(e) => format!("{accepted}, then {e}"),
    }
}

/// Two additions at one head: `b` at `b_at`, `c` at `c_at`, both by `a`. What
/// `b`'s rows are told to name, whom they speak for, and how a consent of
/// `b`'s reads before and after a later addition joins the two.
struct TwoHeads {
    /// The head `consent_refs` gives for a key package: whose addition it is.
    named: &'static str,
    /// Whom `b`'s key package naming it speaks for.
    package: String,
    /// The consent, as `capacity_consent` reads it.
    consent: String,
    /// The same row, once the two additions are joined.
    consent_joined: String,
    /// What `b` is told to name then.
    named_joined: &'static str,
}

/// Whose name `b` signs its consent under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Under {
    Person,
    Itself,
}

async fn two_heads(b_at: u64, c_at: u64, under: Under) -> TwoHeads {
    let n = device("node").await;
    let (a, b, c, d, h) = (
        device("user").await,
        device("user").await,
        device("user").await,
        device("user").await,
        device("user").await,
    );
    let store = n.engine.clone();
    put(&store, &n.record).await;
    put(&store, &h.record).await;
    let first = put(&store, &a.record).await;
    let own = BindingScope::SelfScope;
    let person = a.pen.iss.clone();
    let b_rec = add_record(&store, &a, &b, 1_000).await;
    let c_rec = add_record(&store, &a, &c, 1_000).await;
    let b_row = add(&store, &a, &person, &b, b_rec, &[first], own, b_at).await;
    let c_row = add(&store, &a, &person, &c, c_rec, &[first], own, c_at).await;
    let bind = owner_binding(
        &a.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        1_500,
    )
    .expect("a binding");
    let bind = sign(&a, &bind).await;
    let by_node = sign(&n, &further_voice(&bind, &n.pen).expect("voice")).await;
    put(&store, &bind).await;
    put(&store, &by_node).await;
    let dir = store.federation_directory();
    let whose = |r: Option<RowId>, joined: Option<RowId>| match r {
        None => "none",
        Some(r) if r == b_row => "B's addition",
        Some(r) if r == c_row => "C's addition",
        Some(r) if Some(r) == joined => "the joining row",
        Some(_) => "another row",
    };

    let voice = store.mls_signer_voice(&b.pen.iss).await.expect("read");
    let (group, _) = room(&store, &[&h], &h.pen.iss).await;
    let as_person = b.speaking_as(&person);
    let kp = key_package(
        &as_person,
        &KeyPackageFacts {
            room: MlsRoom {
                kind: GroupKind::Community,
                group: &group,
            },
            message: b"a key package",
            voice: voice_of(voice.as_ref()),
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 6_000,
        },
    )
    .expect("a key package");
    let kp = put(&store, &sign(&b, &kp).await).await;
    let package = match row_voice(dir.as_ref(), &kp).await {
        Ok(MlsRowVoice::SpeaksFor(p)) if p == person => "the person".to_owned(),
        Ok(MlsRowVoice::SpeaksFor(p)) if p == b.pen.iss => "itself".to_owned(),
        Ok(v) => format!("{v:?}"),
        Err(e) => format!("{e:?}"),
    };

    let refs = consent_refs(dir.as_ref(), &b.pen.iss, &n.pen.iss)
        .await
        .expect("refs");
    assert_eq!(refs.voice, voice, "one lookup");
    let pen = match under {
        Under::Person => as_person,
        Under::Itself => b.pen.clone(),
    };
    let (rh, rv) = (refs.head.map(|r| r.0), refs.voice.map(|r| r.0));
    let grant = consent_row(
        &pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &pen.iss,
            consent_scope: Some("analyze"),
            for_key: Some(&n.pen.iss),
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: rh.as_ref(),
            voice: rv.as_ref(),
            prev: None,
            cites: &[],
            asserted_at_ms: 7_000,
        },
    )
    .expect("a consent");
    let grant = put(&store, &sign(&b, &grant).await).await;
    let read = || async {
        let c = capacity_consent(dir.as_ref(), &h.pen.iss, &n.pen.iss, None, Some(8_000)).await;
        let party = party_at(dir.as_ref(), &b.pen.iss, &grant).await;
        let said = statement_voice_at(dir.as_ref(), &grant, &b.pen.iss, &pen.iss, false).await;
        println!("DETAIL | consent party {party:?} | voice {said:?} | {c:?}");
        match c {
            Ok(c)
                if c.basis
                    .iter()
                    .any(|x| x.row_id == grant && x.principal == person) =>
            {
                format!("{:?} for the person", c.stance)
            }
            Ok(c) => format!("{:?}, {} rows counted", c.stance, c.basis.len()),
            Err(e) => format!("{e:?}"),
        }
    };
    let consent = read().await;
    let d_rec = add_record(&store, &a, &d, 4_000).await;
    let joined = add(&store, &a, &person, &d, d_rec, &[b_row, c_row], own, 9_000).await;
    assent(&store, &person, &a, joined, &b, 9_001).await;
    let consent_joined = read().await;
    let after = store.mls_signer_voice(&b.pen.iss).await.expect("read");
    TwoHeads {
        named: whose(voice, None),
        package,
        consent,
        consent_joined,
        named_joined: whose(after, Some(joined)),
    }
}

/// The store's futures are deep: each case runs on a wide stack.
fn wide<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let r = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("a thread")
        .join();
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
}

#[derive(Clone, Copy, Debug)]
enum By {
    A,
    B,
}

#[derive(Clone, Copy, Debug)]
enum Act {
    Accept(Names),
    Leave,
    Moderate(Names),
}

/// Run one act and compare the store's answer with the expected one.
fn case(act: Act, list: List, by: By, expected: &'static str) {
    wide(move || async move {
        let w = world().await;
        let signer = match by {
            By::A => &w.a,
            By::B => &w.b,
        };
        let got = match act {
            Act::Accept(names) => accept(&w, list, signer, names).await,
            Act::Leave => leave(&w, list, signer).await,
            Act::Moderate(names) => moderate(&w, list, signer, names).await,
        };
        let on = on_the_list(&w).await;
        println!("CASE | {act:?} | {list:?}, list reads {on} | {by:?} | {got}");
        assert_eq!(got, expected);
    });
}

const IN: &str = "a member";
const OUT: &str = "not a member";
const LEFT: &str = "a member, then not a member";
const STAYS: &str = "a member, then a member";
const STANDS: &str = "takedown in force, withholding in force";
const NOTHING: &str = "takedown not in force, withholding not in force";

macro_rules! cases {
    ($($(#[$m:meta])* $name:ident: $act:expr, $list:ident, $by:ident => $want:expr;)*) => {$(
        $(#[$m])*
        #[test]
        fn $name() {
            case($act, List::$list, By::$by, $want);
        }
    )*};
}

cases! {
    /// Row 2.
    rows_by_key_accept_row_2: Act::Accept(Names::Head), Both, A => IN;
    /// Row 3.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_3: Act::Accept(Names::Head), Both, B => IN;
    /// Row 3, the list's head not named.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_3_unnamed: Act::Accept(Names::Nothing), Both, B => IN;
    /// Row 4.
    rows_by_key_accept_row_4: Act::Accept(Names::Change), SecondOff, B => OUT;
    /// Row 8b for B: the act doesn't name the removal.
    rows_by_key_accept_row_8b_b: Act::Accept(Names::Nothing), SecondOff, B => OUT;
    /// Row 5.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_5: Act::Accept(Names::Change), FirstOff, A => OUT;
    /// Row 8b for A: the act doesn't name the removal.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_8b_a: Act::Accept(Names::Nothing), FirstOff, A => OUT;
    /// Row 6.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_6: Act::Accept(Names::Head), FirstOff, B => IN;
    /// Row 7.
    #[ignore = "Kernel seat::admission: the reply is read by the signing key"]
    rows_by_key_accept_row_7: Act::Accept(Names::Head), FirstRevokedItself, B => IN;
    /// Story 1, the first device silent.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_accept_story_1: Act::Accept(Names::Head), FirstOffByTheDay, B => IN;
    /// Story 2, the second device silent.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_accept_story_2: Act::Accept(Names::Head), SecondOffByTheDay, A => IN;

    /// Row 2.
    rows_by_key_leave_row_2: Act::Leave, Both, A => LEFT;
    /// Row 3.
    #[ignore = "Kernel seat::resigned_stays: the leaver is read by the signing key"]
    rows_by_key_leave_row_3: Act::Leave, Both, B => LEFT;
    /// Row 4.
    rows_by_key_leave_row_4: Act::Leave, SecondOff, B => STAYS;
    /// Row 5.
    #[ignore = "Kernel seat::resigned_stays: the leaver is read by the signing key"]
    rows_by_key_leave_row_5: Act::Leave, FirstOff, A => STAYS;
    /// Row 6.
    #[ignore = "Kernel seat::resigned_stays: the leaver is read by the signing key"]
    rows_by_key_leave_row_6: Act::Leave, FirstOff, B => LEFT;
    /// Row 7.
    #[ignore = "Kernel: the seat ends with the key that accepted it; then seat::resigned_stays"]
    rows_by_key_leave_row_7: Act::Leave, FirstRevokedItself, B => LEFT;
    /// Story 1.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_leave_story_1: Act::Leave, FirstOffByTheDay, B => LEFT;
    /// Story 2.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_leave_story_2: Act::Leave, SecondOffByTheDay, A => LEFT;

    /// Row 2.
    rows_by_key_moderate_row_2: Act::Moderate(Names::Head), Both, A => STANDS;
    /// Row 3.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_3: Act::Moderate(Names::Head), Both, B => STANDS;
    /// Row 3, the list's head not named.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_3_unnamed: Act::Moderate(Names::Nothing), Both, B => STANDS;
    /// Row 4.
    rows_by_key_moderate_row_4: Act::Moderate(Names::Change), SecondOff, B => NOTHING;
    /// Row 8b for B: the act doesn't name the removal.
    rows_by_key_moderate_row_8b_b: Act::Moderate(Names::Nothing), SecondOff, B => NOTHING;
    /// Row 5.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_5: Act::Moderate(Names::Change), FirstOff, A => NOTHING;
    /// Row 8b for A: the act doesn't name the removal.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_8b_a: Act::Moderate(Names::Nothing), FirstOff, A => NOTHING;
    /// Row 6.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_6: Act::Moderate(Names::Head), FirstOff, B => STANDS;
    /// Row 7.
    #[ignore = "Kernel seat::lone_act_rule: the duty is read by the signing key"]
    rows_by_key_moderate_row_7: Act::Moderate(Names::Head), FirstRevokedItself, B => STANDS;
    /// Story 1.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_moderate_story_1: Act::Moderate(Names::Head), FirstOffByTheDay, B => STANDS;
    /// Story 2.
    #[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
    rows_by_key_moderate_story_2: Act::Moderate(Names::Head), SecondOffByTheDay, A => STANDS;
}

/// The control (row 3 with "room key" for "device").
#[test]
fn rows_by_key_private_room_accept_and_leave() {
    wide(|| async {
        let got = private_room(false).await;
        println!("CASE | private accept, leave | one room key | it | {got}");
        assert_eq!(got, LEFT);
    });
}

/// The same room left by a further room key of the voice.
#[test]
#[ignore = "Kernel seat::resigned_stays: the leaver is read by the signing key"]
fn rows_by_key_private_room_leave_by_a_further_key() {
    wide(|| async {
        let got = private_room(true).await;
        println!("CASE | private accept, leave | two room keys | the further | {got}");
        assert_eq!(got, LEFT);
    });
}

fn heads_case(b_at: u64, c_at: u64, under: Under) {
    wide(move || async move {
        let t = two_heads(b_at, c_at, under).await;
        let who = if under == Under::Person {
            "as the person"
        } else {
            "under its own name"
        };
        println!(
            "CASE | two heads, B at {b_at}, C at {c_at}, consent {who} | names {} | package speaks for {} | consent {} | joined: {} | then names {}",
            t.named, t.package, t.consent, t.consent_joined, t.named_joined
        );
        assert_eq!(t.named, "B's addition");
        assert_eq!(t.package, "the person");
        assert_eq!(t.consent, "Granted for the person");
        assert_eq!(t.consent_joined, "Granted for the person");
        assert_eq!(t.named_joined, "the joining row");
    });
}

/// The newest head whose past has the signer's own seating, C's the later.
#[test]
#[ignore = "persist ask::consent::refs_of: the newest stated time, whoever it seats"]
fn rows_by_key_two_heads_the_other_later() {
    heads_case(2_000, 3_000, Under::Person);
}

/// The same with the stated times reversed.
#[test]
fn rows_by_key_two_heads_its_own_later() {
    heads_case(3_000, 2_000, Under::Person);
}

/// Row 11c beside them: the consent signed under the key's own name.
#[test]
#[ignore = "persist ask::consent::refs_of: the newest stated time, whoever it seats"]
fn rows_by_key_two_heads_the_other_later_own_name() {
    heads_case(2_000, 3_000, Under::Itself);
}

/// Row 11c, the stated times reversed.
#[test]
fn rows_by_key_two_heads_its_own_later_own_name() {
    heads_case(3_000, 2_000, Under::Itself);
}

fn list_case(list: List, expected: &'static str) {
    wide(move || async move {
        let w = world().await;
        change(&w, list).await;
        let got = on_the_list(&w).await;
        println!("CASE | the list itself | {list:?} | - | {got}");
        assert_eq!(got, expected);
    });
}

/// D4: of two devices, the second asks and the first says yes to its own
/// removal.
#[test]
#[ignore = "Kernel seat::count_under: the target's own yes is no voice"]
fn rows_by_key_list_of_two_both_sign_the_first_off() {
    list_case(List::FirstOffByBoth, "B");
}

/// D4, the other way round.
#[test]
#[ignore = "Kernel seat::count_under: the target's own yes is no voice"]
fn rows_by_key_list_of_two_both_sign_the_second_off() {
    list_case(List::SecondOffByBoth, "A");
}

/// D2, story 1: of two devices, the second asks and a day passes.
#[test]
#[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
fn rows_by_key_list_of_two_a_day_takes_the_first_off() {
    list_case(List::FirstOffByTheDay, "B");
}

/// D2, story 2: the other way round.
#[test]
#[ignore = "persist ask::seats::present_rows: a list's window rows are not read"]
fn rows_by_key_list_of_two_a_day_takes_the_second_off() {
    list_case(List::SecondOffByTheDay, "A");
}
