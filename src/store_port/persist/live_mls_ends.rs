//! The end of a leaf's vouch (W5, CC 5.1) read through a REAL engine: what the
//! store answers for a Commit not placed yet, for a device's withdrawal, and
//! for a device whose key was ended by its person.

use super::*;
use crate::rooms::mls::rows::SignedWithdrawal;
use crate::store_port::mls::{MlsEndHow, MlsEndsDraft, MlsVouchEnd};

/// What a Commit naming `parents`, placed at `at_ms` over a tree presenting
/// `presented`, would stand over.
async fn draft_ends(
    w: &World,
    parents: &[RowId],
    at_ms: u64,
    presented: &[Vec<u8>],
) -> MlsRead<Vec<MlsVouchEnd>> {
    w.p.store
        .mls_draft_ends(
            &w.text,
            MlsEndsDraft {
                parents,
                voice: None,
                at_ms,
                presented,
            },
        )
        .await
        .expect("read")
}

/// A leaf of `signer`'s device in the tree of a Commit by `a`: its vouch (the
/// presentation and row), the Commit, and the state a reader states for it.
async fn in_a_tree(w: &World, signer: &LocalMlsSigner) -> (Vec<u8>, RowId, RowId, MlsState) {
    let t = now_ms();
    let (p, v) = vouch(w, signer, [0x75; 32], t - 1_000, t + DAY).await;
    let k = w.key_package(signer, b"a package").await;
    let m = mls_commits(&w.chat(), 1).await;
    let c = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![k])
        .await;
    let mut vouches = w.vouches.clone();
    vouches.push(v);
    let tree = vec![w.a.key.clone(), signer.pen().device];
    (p, v, c, state(&[(c, tree)], &vouches))
}

/// The device's withdrawal of the vouch `p`, signed and put.
async fn withdraw(w: &World, signer: &LocalMlsSigner, p: &[u8]) -> RowId {
    let signed = w
        .rows
        .sign_withdrawal(signer, MlsVoice::Public, p, &w.room(), now_ms())
        .await
        .expect("drafted");
    let SignedWithdrawal::Signed(st) = signed else {
        panic!("no earlier one: {signed:?}");
    };
    let put = w
        .rows
        .put_signed(Arc::clone(&st), Vec::new())
        .await
        .expect("put");
    assert!(
        matches!(put.outcome, PutOutcome::Admitted | PutOutcome::Held { .. }),
        "{:?}",
        put.outcome
    );
    row_in_p(w, &st).await
}

/// A vouch's term is read at the Commit's own instant, half-open. Would catch:
/// a read at the store's clock, or one instant late.
#[tokio::test]
async fn ends_rows_a_lapse_is_read_at_the_drafts_own_instant() {
    let w = world(0xa0).await;
    let t = now_ms();
    let (p, v) = vouch(&w, &w.sc, [0x75; 32], t - 1_000, t + DAY).await;
    let parents = [w.head];
    let shown = [p];
    assert_eq!(
        draft_ends(&w, &parents, t + DAY - 1, &shown).await,
        MlsRead::Answer(vec![])
    );
    assert_eq!(
        draft_ends(&w, &parents, t + DAY, &shown).await,
        MlsRead::Answer(vec![MlsVouchEnd {
            vouch: v,
            device: w.c.key.clone(),
            how: MlsEndHow::Lapsed,
            by: None,
        }])
    );
}

/// A device's ask, from its withdrawal to the Commit that names it: the store
/// lists it for a committer, reads the vouch ended for a Commit that names it
/// and says by which row, and drafts the device no second one until a Commit
/// names the first. Would catch: a withdrawal no committer is told of, an end
/// with no row to cite, or a device with two unanswered asks.
#[tokio::test]
async fn ends_rows_a_withdrawal_is_listed_ends_the_vouch_and_is_one_at_a_time() {
    let w = world(0xa4).await;
    let (p, v, c, st) = in_a_tree(&w, &w.sc).await;
    let store = &w.p.store;
    let trees = MlsTrees::Stated(&st);
    let list = |on| store.mls_uncited_withdrawals(&w.text, MlsGroupSel::Chat, on, &[], trees);
    assert_eq!(list(Some(c)).await.unwrap(), MlsRead::Answer(vec![]));
    let ask = withdraw(&w, &w.sc, &p).await;
    let MlsRead::Answer(listed) = list(Some(c)).await.unwrap() else {
        panic!("answered");
    };
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].row, listed[0].vouch), (ask, v));
    assert_eq!(listed[0].device, w.c.key);
    assert_eq!(listed[0].member, w.c.key);
    let (fresh, _) = vouch(&w, &w.sc, [0x76; 32], now_ms() - 1_000, now_ms() + DAY).await;
    let again = w
        .rows
        .sign_withdrawal(&w.sc, MlsVoice::Public, &fresh, &w.room(), now_ms())
        .await
        .unwrap();
    assert_eq!(again, SignedWithdrawal::Unanswered(ask));
    // For a Commit that names it, over a tree with a vouch still in force.
    assert_eq!(
        draft_ends(&w, &[w.head, c, ask], now_ms(), &[p, fresh.clone()]).await,
        MlsRead::Answer(vec![MlsVouchEnd {
            vouch: v,
            device: w.c.key.clone(),
            how: MlsEndHow::Withdrawn,
            by: Some(ask),
        }])
    );
    let m = mls_commits(&w.chat(), 2).await;
    let put = w
        .rows
        .put_commit(
            &w.sa,
            &CommitDraft {
                room: w.room(),
                message: m[1].clone(),
                head: w.head,
                further_heads: Vec::new(),
                prev: Some(c),
                further_prev: Vec::new(),
                spends: Vec::new(),
                follows: vec![ask],
                group: w.chat().group_id().unwrap(),
                call: None,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .unwrap();
    assert_eq!(put.outcome, PutOutcome::Admitted);
    let answered = row_in_p(&w, &put.statement).await;
    assert_eq!(list(Some(answered)).await.unwrap(), MlsRead::Answer(vec![]));
    assert!(matches!(
        w.rows
            .sign_withdrawal(&w.sc, MlsVoice::Public, &fresh, &w.room(), now_ms())
            .await
            .unwrap(),
        SignedWithdrawal::Signed(_)
    ));
}

/// The same for a person's second device.
///
/// It waits on persist's reading of a withdrawn vouch: persist lists the ask
/// by the vouch's signer, and `mls_step` finds the list still empty for a
/// second device.
#[tokio::test]
#[ignore = "persist c99cf889 `uncited` compares the withdrawal's signer, a device, with the vouch's author, a person"]
async fn ends_rows_a_second_devices_withdrawal_is_listed_for_its_member() {
    let w = world(0xa8).await;
    let (d, sd, _) = second_device(&w, 0xaf).await;
    let (p, v, c, st) = in_a_tree(&w, &sd).await;
    let ask = withdraw(&w, &sd, &p).await;
    let MlsRead::Answer(listed) =
        w.p.store
            .mls_uncited_withdrawals(
                &w.text,
                MlsGroupSel::Chat,
                Some(c),
                &[],
                MlsTrees::Stated(&st),
            )
            .await
            .unwrap()
    else {
        panic!("answered");
    };
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].row, listed[0].vouch), (ask, v));
    assert_eq!(listed[0].device, d.key);
    assert_eq!(listed[0].member, w.a.key);
}

/// Who may be added again is read by device: a member's first key and its
/// second device hold its seat, a key of no member holds none. Would catch: a
/// seat read by the roster's own keys, which no second device is.
#[tokio::test]
async fn ends_rows_a_seat_is_read_by_device() {
    let w = world(0xb0).await;
    let (d, _, _) = second_device(&w, 0xb7).await;
    assert_eq!(w_seated(&w, &w.a.key).await, MlsRead::Answer(true));
    assert_eq!(w_seated(&w, &d.key).await, MlsRead::Answer(true));
    assert_eq!(w_seated(&w, &w.b.key).await, MlsRead::Answer(false));
}

async fn w_seated(w: &World, device: &str) -> MlsRead<bool> {
    w.p.store
        .mls_device_seated(&w.text, device)
        .await
        .expect("read")
}

/// The key of the second device `d` is ended by the key lane: its own
/// `identity:key_revocation`. ([`evict_by_count`] is its person's.)
async fn end_device(w: &World, d: &RealNode, keeps: &[RowId]) {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let at = now_ms();
    let draft = revoke_key(
        &pen_of(d),
        &KeyRevocation {
            revoked_key: &d.key,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            trusted_through: &keeps.iter().map(|r| r.0).collect::<Vec<_>>(),
            cites: &[],
            asserted_at_ms: at,
        },
    )
    .expect("a revocation");
    let st = d.store.engine.sign_draft(&draft).await.expect("signed");
    let out = w.p.store.put(Arc::from(&st[..]), None).await.expect("put");
    assert_eq!(out, PutOutcome::Admitted);
}

/// A device whose key was ended holds no seat, so it is not added again; its
/// person's other key keeps its own. Would catch: a seat read by member, which
/// brings a removed device back.
#[tokio::test]
async fn ends_rows_a_device_whose_key_was_ended_holds_no_seat() {
    let w = world(0xb8).await;
    let (d, _, _) = second_device(&w, 0xbf).await;
    end_device(&w, &d, &[]).await;
    assert_eq!(w_seated(&w, &d.key).await, MlsRead::Answer(false));
    assert_eq!(w_seated(&w, &w.a.key).await, MlsRead::Answer(true));
}

/// A committer is given the rows that ended a key. A Commit on `c` that names
/// them is over that device's vouch (`gone`) and no other; one that does not is
/// over none.
async fn only_the_ended_key(
    w: &World,
    st: &MlsState,
    c: RowId,
    presented: &[Vec<u8>],
    gone: (RowId, &str),
) {
    let mut parents = vec![w.head, c];
    assert_eq!(
        draft_ends(w, &parents, now_ms(), presented).await,
        MlsRead::Answer(vec![]),
        "not in its past"
    );
    let MlsRead::Answer(rows) =
        w.p.store
            .mls_uncited_key_endings(&w.text, MlsGroupSel::Chat, &[], MlsTrees::Stated(st))
            .await
            .unwrap()
    else {
        panic!("every row is held");
    };
    assert!(!rows.is_empty(), "the rows to name");
    parents.extend(rows);
    let MlsRead::Answer(ends) = draft_ends(w, &parents, now_ms(), presented).await else {
        panic!("every row is held");
    };
    let ends: Vec<_> = ends
        .iter()
        .map(|e| (e.vouch, e.device.as_str(), e.how))
        .collect();
    assert_eq!(ends, [(gone.0, gone.1, MlsEndHow::KeyEnded)]);
}

/// The store's one reading of ended vouches names each device's own, so a
/// committer drops that leaf alone.
#[tokio::test]
async fn ends_rows_a_vouch_whose_signers_key_was_ended_is_at_its_end() {
    let w = world(0xbc).await;
    let (d, sd, _) = second_device(&w, 0xc3).await;
    let (p, v, c, st) = in_a_tree(&w, &sd).await;
    let (mine, _) = vouch(&w, &w.sa, [0x77; 32], now_ms() - 1_000, now_ms() + DAY).await;
    end_device(&w, &d, &[]).await;
    only_the_ended_key(&w, &st, c, &[p, mine], (v, &d.key)).await;
}

/// "A Commit that does not have it in its past is read as before": a Commit
/// made before a vouch's withdrawal stands once the withdrawal is held. The
/// leaf has no other vouch. Would catch: a withdrawal that unmakes the group's
/// line under its members.
#[tokio::test]
#[ignore = "persist c99cf889 no longer holds a withdrawn vouch, and the leaf then has none"]
async fn ends_rows_a_commit_before_the_withdrawal_still_stands() {
    let w = world(0xc4).await;
    let (p, v, c, mut st) = in_a_tree(&w, &w.sc).await;
    st.vouches = [w.vouches[0], v].into();
    let store = &w.p.store;
    let stands = || store.mls_branch_standing(&w.text, &c, MlsTrees::Stated(&st));
    assert_eq!(stands().await.unwrap(), MlsRead::Answer(true));
    withdraw(&w, &w.sc, &p).await;
    assert_eq!(stands().await.unwrap(), MlsRead::Answer(true));
}

/// The Commit that answers an ask names it, takes the leaf out and stands.
/// Would catch: a committer whose Commit no reader follows.
#[tokio::test]
#[ignore = "Kernel `mls::kp_suite_is` reads a cited withdrawal as a package of no suite"]
async fn ends_rows_a_commit_that_names_an_ask_stands() {
    let w = world(0xec).await;
    let (p, _, c, mut st) = in_a_tree(&w, &w.sc).await;
    let ask = withdraw(&w, &w.sc, &p).await;
    let m = mls_commits(&w.chat(), 2).await;
    let answer = w
        .commit(&w.sa, &w.chat(), &m[1], Some(c), vec![], vec![ask])
        .await;
    st.trees.insert(answer, vec![w.a.key.clone()]);
    let trees = MlsTrees::Stated(&st);
    for row in [c, answer] {
        assert_eq!(
            w.p.store
                .mls_branch_standing(&w.text, &row, trees)
                .await
                .unwrap(),
            MlsRead::Answer(true),
            "the one that names the ask: {}",
            row == answer
        );
    }
}

/// `voter`, a device of `w.a`'s person, says yes to the change `row` of that
/// person's list, which `proposer` signed.
async fn assent(w: &World, voter: &RealNode, proposer: &RealNode, row: [u8; 32]) -> RowId {
    use ciris_persist::ask::moderation::{roster_vote, VoteState};
    let dir = w.p.store.engine.federation_directory();
    let draft = roster_vote(
        dir.as_ref(),
        &pen_of(voter),
        VoteState::Assent,
        &w.a.key,
        &row,
        &proposer.key,
        None,
        now_ms(),
    )
    .await
    .expect("an answer");
    put_signed_by(w, voter, &draft).await
}

async fn put_signed_by(w: &World, by: &RealNode, draft: &Draft) -> RowId {
    let st = by.store.engine.sign_draft(draft).await.expect("signed");
    let out = w.p.store.put(Arc::from(&st[..]), None).await.expect("put");
    assert!(!matches!(out, PutOutcome::Refused { .. }), "{out:?}");
    RowId(EngineRow::of_statement(&st).expect("a row").0)
}

/// Three devices of `w.a`'s person: its first, `d` and `e`. `e` asks to remove
/// `d`, and the first says yes: two of three.
async fn evict_by_count(w: &World, d: &RealNode, d_row: RowId, e: &RealNode, keeps: &[RowId]) {
    use ciris_persist::ask::produce::{
        evict_device, key_record, occurrence, BindingScope, Eviction, GrantPlacement, KeyRecord,
        Occurrence, OccurrenceKind,
    };
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let key = composite_public_key(&e.signer).await.expect("key");
    let rec = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: now_ms(),
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.a.key),
    })
    .expect("a device record");
    let rec = put_signed_by(w, e, &rec).await;
    let occ = occurrence(
        &pen_of(&w.a),
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.a.key,
            occurrence_key_id: &e.key,
            device_class: "phone",
            asserted_at_ms: now_ms(),
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &d_row.0,
            further_heads: &[],
            cites: &[rec.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("an occurrence");
    let e_row = put_signed_by(w, &w.a, &occ).await;
    let by_a = w.a.store.engine.sign_draft(&occ).await.expect("signed");
    put_signed_by(w, e, &further_voice(&by_a, &pen_of(e)).expect("voice")).await;
    let yes = assent(w, d, &w.a, e_row.0).await;
    let removal = evict_device(
        &Pen {
            kid: e.kid,
            iss: w.a.key.clone(),
        },
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.a.key,
            occurrence_key_id: &d.key,
            author: None,
            for_key_id: None,
            revoked_at_ms: now_ms(),
            effective_at_ms: now_ms(),
            head: &e_row.0,
            further_heads: &[],
            cites: &[d_row.0, yes.0],
            trusted_through: &keeps.iter().map(|r| r.0).collect::<Vec<_>>(),
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a removal");
    let removal = put_signed_by(w, e, &removal).await;
    assent(w, &w.a, e, removal.0).await;
}

/// The person removes a device by the count of its list, with no row from that
/// device: it holds no seat, the other two keep theirs, and the store names
/// that device's vouch, and no other, at its end. Would catch: a key's own
/// revocation read as the only end of a key.
#[tokio::test]
async fn ends_rows_a_vouch_of_a_device_its_person_removed_is_at_its_end() {
    let w = world(0xc8).await;
    let (d, sd, d_row) = second_device(&w, 0xcf).await;
    let e = real_node_as(0xd1, "user").await;
    let (p, v, c, st) = in_a_tree(&w, &sd).await;
    let (mine, _) = vouch(&w, &w.sa, [0x77; 32], now_ms() - 1_000, now_ms() + DAY).await;
    evict_by_count(&w, &d, d_row, &e, &[]).await;
    assert_eq!(w_seated(&w, &d.key).await, MlsRead::Answer(false), "landed");
    assert_eq!(w_seated(&w, &e.key).await, MlsRead::Answer(true));
    assert_eq!(w_seated(&w, &w.a.key).await, MlsRead::Answer(true));
    only_the_ended_key(&w, &st, c, &[p, mine], (v, &d.key)).await;
}

/// A person ends one of their devices. The group has its head after the Commit that takes the
/// leaf out, where the end keeps the device's vouch. Would catch: a removal that stops the
/// whole room, for the Commits from before it held that leaf.
#[tokio::test]
async fn ends_rows_the_group_goes_on_after_a_device_whose_vouch_is_kept() {
    for by_count in [false, true] {
        let (between, after, c, n) = Box::pin(heads_after_an_end(by_count, true)).await;
        assert_eq!(between, CommitHeadAnswer::One(c), "by_count {by_count}");
        assert_eq!(after, CommitHeadAnswer::One(n), "by_count {by_count}");
    }
}

/// The same where nothing is kept of the device, as of a stolen one.
#[tokio::test]
#[ignore = "kernel 0.12.3 to 0.15.0 end the vouch for the Commits before the end as well: no head, ever (CC 5.1, CIRISKernel#172)"]
async fn ends_rows_the_group_goes_on_after_a_device_that_nothing_is_kept_of() {
    for by_count in [false, true] {
        let (_, after, _, n) = Box::pin(heads_after_an_end(by_count, false)).await;
        assert_eq!(after, CommitHeadAnswer::One(n), "by_count {by_count}");
    }
}

/// A device of `w.a`'s person is ended, by its own key or by the count of the list, and `keeps`
/// says whether the end keeps its vouch. The group's head then, its head after the Commit that
/// takes the leaf out, the Commit before and that one.
async fn heads_after_an_end(
    by_count: bool,
    keeps: bool,
) -> (CommitHeadAnswer, CommitHeadAnswer, RowId, RowId) {
    let w = world(0xe8 + 8 * u8::from(by_count) + 2 * u8::from(keeps)).await;
    let (d, sd, d_row) = second_device(&w, 0x18 + 2 * u8::from(by_count)).await;
    let (_, v, c, st) = in_a_tree(&w, &sd).await;
    let store = &w.p.store;
    let head = async |st: &MlsState| {
        let trees = MlsTrees::Stated(st);
        let head = store.mls_commit_head(&w.text, MlsGroupSel::Chat, trees);
        head.await.unwrap()
    };
    assert_eq!(head(&st).await, CommitHeadAnswer::One(c), "before");
    let kept = if keeps { vec![v] } else { vec![] };
    if by_count {
        let e = real_node_as(0x1c, "user").await;
        evict_by_count(&w, &d, d_row, &e, &kept).await;
    } else {
        end_device(&w, &d, &kept).await;
    }
    let between = head(&st).await;
    let ends =
        store.mls_uncited_key_endings(&w.text, MlsGroupSel::Chat, &[], MlsTrees::Stated(&st));
    let MlsRead::Answer(follows) = ends.await.unwrap() else {
        panic!("every row is held");
    };
    let m = mls_commits(&w.chat(), 2).await;
    let next = CommitDraft {
        room: w.room(),
        message: m[1].clone(),
        head: w.head,
        further_heads: Vec::new(),
        prev: Some(c),
        further_prev: Vec::new(),
        spends: Vec::new(),
        follows,
        group: w.chat().group_id().unwrap(),
        call: None,
        voice: MlsVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let put = w.rows.put_commit(&w.sa, &next).await.unwrap();
    let n = row_in_p(&w, &put.statement).await;
    let with = vec![w.a.key.clone(), sd.pen().device];
    let without = vec![w.a.key.clone()];
    let mut vouches = w.vouches.clone();
    vouches.push(v);
    let after = head(&state(&[(c, with), (n, without)], &vouches)).await;
    println!("ENDED by_count {by_count} keeps {keeps}: between {between:?}, after {after:?}; {c:?} {n:?}");
    (between, after, c, n)
}

/// Only the key that signed a vouch withdraws it: the first key of a person
/// withdraws its second device's vouch, which ends nothing and is listed to no
/// committer.
#[tokio::test]
#[ignore = "persist c99cf889 `uncited` compares the withdrawal's signer with the vouch's author, not with its signer"]
async fn ends_rows_a_withdrawal_by_another_device_of_the_person_ends_nothing() {
    let w = world(0xd4).await;
    let (_d, sd, _) = second_device(&w, 0xdb).await;
    let (p, _, c, st) = in_a_tree(&w, &sd).await;
    let by_a = put_bytes(&w, &withdrawal(&w, &p, &w.a).await).await;
    let listed =
        w.p.store
            .mls_uncited_withdrawals(
                &w.text,
                MlsGroupSel::Chat,
                Some(c),
                &[],
                MlsTrees::Stated(&st),
            )
            .await
            .unwrap();
    let ends = draft_ends(&w, &[w.head, c, by_a], now_ms(), &[p]).await;
    assert_eq!(
        (listed, ends),
        (MlsRead::Answer(vec![]), MlsRead::Answer(vec![]))
    );
}

async fn put_bytes(w: &World, st: &[u8]) -> RowId {
    let out = w.p.store.put(Arc::from(st), None).await.expect("put");
    assert!(!matches!(out, PutOutcome::Refused { .. }), "{out:?}");
    RowId(EngineRow::of_statement(st).expect("a row").0)
}

/// An ask named only by a Commit of another branch is owed on this one.
#[tokio::test]
#[ignore = "persist c99cf889 `uncited` drops what any held Commit names, whether it stands or not"]
async fn ends_rows_an_ask_only_another_branch_names_is_still_listed() {
    let w = world(0xe0).await;
    let (p, _, c, st) = in_a_tree(&w, &w.sc).await;
    let ask = withdraw(&w, &w.sc, &p).await;
    let m = mls_commits(&w.chat(), 2).await;
    let other = w
        .commit(&w.sa, &w.chat(), &m[1], None, vec![], vec![ask])
        .await;
    assert_ne!(other, c);
    let on = |row| {
        w.p.store.mls_uncited_withdrawals(
            &w.text,
            MlsGroupSel::Chat,
            Some(row),
            &[],
            MlsTrees::Stated(&st),
        )
    };
    assert_eq!(on(other).await.unwrap(), MlsRead::Answer(vec![]));
    let MlsRead::Answer(listed) = on(c).await.unwrap() else {
        panic!("answered");
    };
    assert_eq!(listed.iter().map(|x| x.row).collect::<Vec<_>>(), vec![ask]);
}
