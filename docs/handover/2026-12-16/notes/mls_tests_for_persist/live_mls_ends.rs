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
    let list = || store.mls_uncited_withdrawals(&w.text, MlsGroupSel::Chat, &[], trees);
    assert_eq!(list().await.unwrap(), MlsRead::Answer(vec![]));
    let ask = withdraw(&w, &w.sc, &p).await;
    let MlsRead::Answer(listed) = list().await.unwrap() else {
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
    assert_eq!(list().await.unwrap(), MlsRead::Answer(vec![]));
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
/// BLOCKED on persist 63.2 (`src/ask/mls.rs`, `uncited`): it keeps a
/// withdrawal only where the signer equals the vouch's `author`. A second
/// device signs as itself under its person's `author`, so its ask is listed to
/// no committer, and nothing stops it signing a second one.
#[tokio::test]
#[ignore = "persist c99cf889 `uncited` compares the withdrawal's signer, a device, with the vouch's author, a person"]
async fn ends_rows_a_second_devices_withdrawal_is_listed_for_its_member() {
    let w = world(0xa8).await;
    let (d, sd, _) = second_device(&w, 0xaf).await;
    let (p, v, _, st) = in_a_tree(&w, &sd).await;
    let ask = withdraw(&w, &sd, &p).await;
    let MlsRead::Answer(listed) =
        w.p.store
            .mls_uncited_withdrawals(&w.text, MlsGroupSel::Chat, &[], MlsTrees::Stated(&st))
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
/// `identity:key_revocation`. (The person's counted eviction of it needs the
/// window's opener and landing, which persist has no producer for; both end
/// the key, and the reads below are of the key's end.)
async fn end_device(w: &World, d: &RealNode) {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let at = now_ms();
    let draft = revoke_key(
        &pen_of(d),
        &KeyRevocation {
            revoked_key: &d.key,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            trusted_through: &[],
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
    end_device(&w, &d).await;
    assert_eq!(w_seated(&w, &d.key).await, MlsRead::Answer(false));
    assert_eq!(w_seated(&w, &w.a.key).await, MlsRead::Answer(true));
}

/// The store's one reading of ended vouches names each device's own, so a
/// committer drops that leaf alone. Waits on the next persist rev.
#[tokio::test]
#[ignore = "waits on the next persist rev"]
async fn ends_rows_a_vouch_whose_signers_key_was_ended_is_at_its_end() {
    let w = world(0xbc).await;
    let (d, sd, _) = second_device(&w, 0xc3).await;
    let (p, v, c, _) = in_a_tree(&w, &sd).await;
    let (mine, _) = vouch(&w, &w.sa, [0x77; 32], now_ms() - 1_000, now_ms() + DAY).await;
    end_device(&w, &d).await;
    assert_eq!(
        draft_ends(&w, &[w.head, c], now_ms(), &[p, mine]).await,
        MlsRead::Answer(vec![MlsVouchEnd {
            vouch: v,
            device: d.key.clone(),
            how: MlsEndHow::KeyEnded,
            by: None,
        }])
    );
}

/// "A Commit that does not have it in its past is read as before": a Commit
/// made before a vouch's withdrawal stands once the withdrawal is held. Would
/// catch: a withdrawal that unmakes the group's line under its members.
#[tokio::test]
async fn ends_rows_a_commit_before_the_withdrawal_still_stands() {
    let w = world(0xc4).await;
    let (p, _, c, st) = in_a_tree(&w, &w.sc).await;
    let store = &w.p.store;
    let stands = || store.mls_branch_standing(&w.text, &c, MlsTrees::Stated(&st));
    assert_eq!(stands().await.unwrap(), MlsRead::Answer(true));
    withdraw(&w, &w.sc, &p).await;
    assert_eq!(stands().await.unwrap(), MlsRead::Answer(true));
}
