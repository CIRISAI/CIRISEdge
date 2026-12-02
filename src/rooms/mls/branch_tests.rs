//! Branches, not ranks (J8): Commits are rows, a sibling is recorded and applied
//! to nothing, and which branch stands is the [`Standing`] port's answer.
use super::*;
use crate::call::types::StreamId;
use crate::rooms::mls::stream_key::stream_dek;
use crate::rooms::mls::test_support::*;

fn store() -> RoomState {
    RoomState::in_memory_for_tests()
}

async fn secret(g: &RoomGroup) -> [u8; 32] {
    *g.destination_secret().await.unwrap().as_bytes()
}

struct World {
    a: RoomGroup,
    b: RoomGroup,
    c: RoomGroup,
    /// The row all three are at.
    head: RowId,
    c_store: RoomState,
    room: String,
    std: Arc<MemStanding>,
}

/// A founds; B and C join; B applies the Add of C: three nodes at one epoch and one
/// head row, each over its own store, each reading standing from one shared fake.
async fn three(room: &str, retained: u64) -> World {
    let a = t_create(store(), room, "node-a", retained).await.unwrap();
    let (mb, kpb) = t_mint("node-b").unwrap();
    let add_b = a.add_member("node-b", kpb).await.unwrap();
    let b = t_join(store(), room, mb, add_b.welcome().unwrap(), retained)
        .await
        .unwrap();
    joined(&b, &add_b).await;
    let (mc, kpc) = t_mint("node-c").unwrap();
    let add_c = a.add_member("node-c", kpc).await.unwrap();
    let c_store = store();
    let c = t_join(
        c_store.clone(),
        room,
        mc,
        add_c.welcome().unwrap(),
        retained,
    )
    .await
    .unwrap();
    joined(&c, &add_c).await;
    let _ = apply(&b, &add_c).await.unwrap();
    assert_eq!(secret(&a).await, secret(&b).await);
    assert_eq!(secret(&a).await, secret(&c).await);
    let std = MemStanding::new();
    for g in [&a, &b, &c] {
        g.set_standing(std.clone()).await;
    }
    World {
        a,
        b,
        c,
        head: rid(&add_c),
        c_store,
        room: room.to_owned(),
        std,
    }
}

#[tokio::test]
async fn two_commits_on_one_predecessor_both_stand_until_one_names_both() {
    let w = three("br-both", 16).await;
    let ra = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    assert_eq!(ra.prev(), Some(w.head));
    assert_eq!(rb.prev(), Some(w.head));

    // C hears both: the first applies, the second is a sibling and applies to nothing.
    assert!(matches!(
        apply(&w.c, &ra).await.unwrap(),
        CommitApplyOutcome::Applied(_)
    ));
    let epoch = w.c.epoch().await;
    assert!(matches!(
        apply(&w.c, &rb).await.unwrap(),
        CommitApplyOutcome::Sibling { fork_heads: 1 }
    ));
    assert_eq!(w.c.epoch().await, epoch);
    assert_eq!(w.c.door_count(MLS_COMMIT_SIBLING_RECORDED).await, 1);

    // Both stand: nothing moves.
    w.std.set(rid(&ra), StandingAnswer::Stands);
    w.std.set(rid(&rb), StandingAnswer::Stands);
    assert_eq!(w.c.resolve_forks().await.unwrap(), ForkOutcome::Pending);
    assert_eq!(w.c.epoch().await, epoch);

    // The next Commit C makes names both.
    let next = w.c.rotate().await.unwrap();
    assert_eq!(next.prev(), Some(rid(&ra)));
    assert_eq!(next.further_prev(), &[rid(&rb)]);
}

/// One fork, decided only by standing, from every vantage: the author of each
/// branch and a bystander that heard the branches in either order.
async fn run_fork(room: &str, winner_is_a: bool, c_hears_a_first: bool) {
    let w = three(room, 16).await;
    let ra = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    let (win, lose) = if winner_is_a { (&ra, &rb) } else { (&rb, &ra) };
    w.std.set(rid(win), StandingAnswer::Stands);
    w.std.set(rid(lose), StandingAnswer::DoesNot);

    let (first, second) = if c_hears_a_first {
        (&ra, &rb)
    } else {
        (&rb, &ra)
    };
    let _ = apply(&w.c, first).await.unwrap();
    let _ = apply(&w.c, second).await.unwrap();
    // The authors each hear the other's.
    assert!(matches!(
        apply(&w.a, &rb).await.unwrap(),
        CommitApplyOutcome::Sibling { .. }
    ));
    assert!(matches!(
        apply(&w.b, &ra).await.unwrap(),
        CommitApplyOutcome::Sibling { .. }
    ));

    for g in [&w.a, &w.b, &w.c] {
        let _ = g.resolve_forks().await.unwrap();
    }
    assert_eq!(w.a.epoch().await, w.b.epoch().await);
    assert_eq!(w.a.epoch().await, w.c.epoch().await);
    assert_eq!(secret(&w.a).await, secret(&w.b).await);
    assert_eq!(secret(&w.a).await, secret(&w.c).await);
    let winner = if winner_is_a { &w.a } else { &w.b };
    assert!(w.a.fork_heads().await.is_empty());
    assert!(w.b.fork_heads().await.is_empty());
    assert!(w.c.fork_heads().await.is_empty());
    // The line is the winner's: its own head is where everyone is.
    assert_eq!(secret(winner).await, secret(&w.c).await);
}

#[tokio::test]
async fn no_instant_decides_a_fork() {
    // The earlier author wins in one world and the later one in the other; no
    // instant, key id or order is an input, only standing is.
    run_fork("br-instant-a", true, true).await;
    run_fork("br-instant-b", false, true).await;
}

#[tokio::test]
async fn arrival_order_does_not_decide_a_fork() {
    run_fork("br-arrive-1", true, true).await;
    run_fork("br-arrive-2", true, false).await;
    run_fork("br-arrive-3", false, true).await;
    run_fork("br-arrive-4", false, false).await;
}

#[tokio::test]
async fn a_commit_naming_a_head_not_applied_here_is_held_not_applied() {
    let w = three("br-held", 16).await;
    let c1 = w.a.rotate().await.unwrap();
    let c2 = w.a.rotate().await.unwrap();
    let epoch = w.b.epoch().await;
    // c2 extends c1, which B has not applied.
    let out = apply(&w.b, &c2).await.unwrap();
    assert_eq!(
        out,
        CommitApplyOutcome::Deferred {
            waiting_on: rid(&c1)
        }
    );
    assert_eq!(w.b.epoch().await, epoch);
    assert_eq!(w.b.door_count(MLS_COMMIT_HELD).await, 1);
    // The predecessor lands: both apply, in `prev` order.
    let out = apply(&w.b, &c1).await.unwrap();
    assert_eq!(out, CommitApplyOutcome::Applied(c2.epoch()));
    assert_eq!(secret(&w.a).await, secret(&w.b).await);
}

#[tokio::test]
async fn the_next_own_commit_names_every_sibling_head_in_further_prev() {
    let w = three("br-further", 16).await;
    let ra = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    let _ = apply(&w.c, &ra).await.unwrap();
    let _ = apply(&w.c, &rb).await.unwrap();
    assert_eq!(w.c.fork_heads().await, vec![rid(&rb)]);
    let next = w.c.rotate().await.unwrap();
    assert_eq!(next.prev(), Some(rid(&ra)));
    assert_eq!(next.further_prev(), &[rid(&rb)]);
    // The artifact the host places carries both.
    match &next.artifacts()[0] {
        Artifact::Commit {
            prev, further_prev, ..
        } => {
            assert_eq!(*prev, Some(rid(&ra)));
            assert_eq!(further_prev, &[rid(&rb)]);
        }
        other @ Artifact::Welcome { .. } => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn no_call_key_from_a_branch_that_does_not_stand() {
    let w = three("br-nokey", 16).await;
    let s = StreamId([0x11; 32]);
    // The reading says the head does not stand: no key, counted.
    assert!(stream_dek(&w.a, s).await.unwrap().is_none());
    assert_eq!(w.a.door_count(MLS_CALL_KEY_REFUSED_NOT_STANDING).await, 1);
    // It stands: the key is derived.
    w.std.set(w.head, StandingAnswer::Stands);
    assert!(stream_dek(&w.a, s).await.unwrap().is_some());
    // It waits on a row: still none.
    w.std.set(w.head, StandingAnswer::Waits([5; 32]));
    assert!(stream_dek(&w.a, s).await.unwrap().is_none());
    assert_eq!(w.a.door_count(MLS_CALL_KEY_REFUSED_NOT_STANDING).await, 2);
}

#[tokio::test]
async fn no_call_key_while_a_removal_is_pending_at_the_epochs_head() {
    let w = three("br-removal", 16).await;
    let s = StreamId([0x22; 32]);
    w.std.set(w.head, StandingAnswer::Stands);
    w.std.set_removal_pending(w.head, true);
    assert!(stream_dek(&w.a, s).await.unwrap().is_none());
    assert_eq!(
        w.a.door_count(MLS_CALL_KEY_REFUSED_REMOVAL_PENDING).await,
        1
    );
    assert_eq!(w.a.door_count(MLS_CALL_KEY_REFUSED_NOT_STANDING).await, 0);
    w.std.set_removal_pending(w.head, false);
    assert!(stream_dek(&w.a, s).await.unwrap().is_some());
}

#[tokio::test]
async fn a_stranded_member_asks_for_a_welcome_and_derives_no_key() {
    let w = three("br-strand", 16).await;
    // B rotates; A removes C, on the same predecessor.
    let rb = w.b.rotate().await.unwrap();
    let rem = w.a.remove_member("node-c").await.unwrap();
    // C heard B's first, and A's removal of C second: a sibling.
    let _ = apply(&w.c, &rb).await.unwrap();
    let epoch = w.c.epoch().await;
    let before = secret(&w.c).await;
    assert!(matches!(
        apply(&w.c, &rem).await.unwrap(),
        CommitApplyOutcome::Sibling { .. }
    ));
    // The removal stands, B's rotation does not: C's leaf is not in the deciding line.
    w.std.set(rid(&rem), StandingAnswer::Stands);
    assert_eq!(w.c.resolve_forks().await.unwrap(), ForkOutcome::Stranded);
    assert!(w.c.stranded().await);
    assert_eq!(w.c.door_count(MLS_GROUP_STRANDED).await, 1);
    // The state it held is as it was, and it derives no key.
    assert_eq!(w.c.epoch().await, epoch);
    assert_eq!(secret(&w.c).await, before);
    w.std.set(rid(&rb), StandingAnswer::Stands);
    assert!(stream_dek(&w.c, StreamId([1; 32])).await.unwrap().is_none());
    assert_eq!(w.c.door_count(MLS_CALL_KEY_REFUSED_NOT_STANDING).await, 1);
}

#[tokio::test]
async fn a_member_whose_leaf_is_in_the_deciding_line_applies_it_from_the_fork_point() {
    let w = three("br-line", 16).await;
    let ra = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    let _ = apply(&w.a, &rb).await.unwrap();
    // B's rotation stands; A's, which A authored, does not.
    w.std.set(rid(&rb), StandingAnswer::Stands);
    let out = w.a.resolve_forks().await.unwrap();
    assert_eq!(out, ForkOutcome::DecidingLineApplied { epoch: rb.epoch() });
    assert_eq!(w.a.door_count(MLS_FORK_DECIDING_LINE_APPLIED).await, 1);
    assert!(!w.a.stranded().await);
    assert_eq!(secret(&w.a).await, secret(&w.b).await);
    // A's next Commit extends the deciding line.
    let next = w.a.rotate().await.unwrap();
    assert_eq!(next.prev(), Some(rid(&rb)));
    // The Commit A had authored on the abandoned line is not owed any more.
    assert!(w
        .a
        .unplaced_commits()
        .await
        .iter()
        .all(|c| c.commit() != ra.commit()));
}

#[tokio::test]
async fn a_standing_member_removes_a_stale_leaf_and_readds_it_from_an_unspent_key_package() {
    let w = three("br-readd", 16).await;
    // C's device lost its state; it published a fresh KeyPackage.
    let (mc2, kp2) = t_mint("node-c").unwrap();
    let readd = w.a.readd_member("node-c", kp2).await.unwrap();
    assert_eq!(w.a.door_count(MLS_STALE_LEAF_READDED).await, 1);
    let welcome = readd.welcome().expect("the re-add carries a Welcome");
    assert_eq!(readd.welcome_recipients(), &["node-c".to_owned()]);
    let _ = apply(&w.b, &readd).await.unwrap();
    let c2 = t_join(store(), &w.room, mc2, welcome, 16).await.unwrap();
    joined(&c2, &readd).await;
    assert_eq!(c2.epoch().await, w.a.epoch().await);
    assert_eq!(secret(&c2).await, secret(&w.a).await);
    assert_eq!(secret(&w.b).await, secret(&w.a).await);
    let mut ids = w.a.member_key_ids().await;
    ids.sort();
    assert_eq!(ids, ["node-a", "node-b", "node-c"]);
}

#[tokio::test]
async fn an_external_commit_is_refused() {
    use openmls::prelude::{MlsGroup, MlsMessageIn};
    let w = three("br-external", 16).await;
    let (gi, _) = {
        let inner = w.a.inner.lock().await;
        let gi = inner
            .group
            .export_group_info(inner.provider.crypto(), &inner.signer, true)
            .unwrap();
        (serialize_mls_message(&gi).unwrap(), ())
    };
    let gi = match MlsMessageIn::tls_deserialize(&mut gi.as_slice())
        .unwrap()
        .extract()
    {
        openmls::prelude::MlsMessageBodyIn::GroupInfo(gi) => gi,
        _ => panic!("not a GroupInfo"),
    };
    let provider = LibcruxProvider::default();
    let (signer, p) = leaf("node-x");
    signer.store(provider.storage()).unwrap();
    let cwk = CredentialWithKey {
        credential: credential_for(&p),
        signature_key: signer.to_public_vec().into(),
    };
    let (_group, bundle) = MlsGroup::external_commit_builder()
        .build_group(&provider, gi, cwk)
        .unwrap()
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .unwrap()
        .finalize(&provider)
        .unwrap();
    let bytes = serialize_mls_message(bundle.commit()).unwrap();
    let epoch = w.a.epoch().await;
    let err =
        w.a.apply_remote_commit(&bytes, [9; 32], Some(w.head))
            .await
            .unwrap_err();
    assert!(
        matches!(err, RoomGroupError::ExternalCommitRefused),
        "{err:?}"
    );
    assert_eq!(w.a.door_count(MLS_EXTERNAL_COMMIT_REFUSED).await, 1);
    assert_eq!(w.a.epoch().await, epoch);
}

#[tokio::test]
async fn the_fork_point_snapshot_is_dropped_once_a_deciding_commit_stands() {
    let w = three("br-snap", 2).await;
    let fork_epoch = w.c.epoch().await;
    let slot = slot(&w.room);
    let ra = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    let _ = apply(&w.c, &ra).await.unwrap();
    let _ = apply(&w.c, &rb).await.unwrap();
    // C moves on, past the retention window of 2: the fork point stays.
    let _ = w.c.rotate().await.unwrap();
    let _ = w.c.rotate().await.unwrap();
    assert!(w
        .c_store
        .group_state_get(&slot, fork_epoch)
        .await
        .unwrap()
        .is_some());
    // The head stands and the sibling does not: the fork point is let go.
    let head = w.c.inner.lock().await.head_row().unwrap();
    w.std.set(head, StandingAnswer::Stands);
    assert_eq!(
        w.c.resolve_forks().await.unwrap(),
        ForkOutcome::SiblingsDropped(1)
    );
    assert!(w
        .c_store
        .group_state_get(&slot, fork_epoch)
        .await
        .unwrap()
        .is_none());
    assert!(w.c.fork_heads().await.is_empty());
}

#[tokio::test]
async fn the_commit_reports_the_device_keys_its_tree_holds() {
    let w = three("br-leaves", 16).await;
    let mut want: Vec<[u8; 32]> = Vec::new();
    {
        let inner = w.a.inner.lock().await;
        for m in inner.group.members() {
            want.push(m.signature_key.as_slice().try_into().unwrap());
        }
    }
    assert_eq!(want.len(), 3);
    for g in [&w.a, &w.b, &w.c] {
        let got = g.commit_leaves(&w.head).await.expect("applied here");
        assert_eq!(got, want);
    }
}

#[tokio::test]
async fn a_commit_whose_tree_this_node_does_not_hold_states_no_leaves_and_does_not_stand_here() {
    let w = three("br-noleaves", 16).await;
    let _ = w.a.rotate().await.unwrap();
    let ra2 = w.a.rotate().await.unwrap();
    // B has not applied either: the second is held, so B holds no tree for it.
    let _ = apply(&w.b, &ra2).await.unwrap();
    assert_eq!(w.b.commit_leaves(&rid(&ra2)).await, None);
    assert_eq!(w.b.commit_leaves(&[0xee; 32]).await, None);
    assert_eq!(w.b.door_count(MLS_COMMIT_NO_TREE_HERE).await, 2);
}

#[tokio::test]
async fn the_commit_row_carries_no_leaf_set() {
    let w = three("br-noset", 16).await;
    let rot = w.a.rotate().await.unwrap();
    // Every field of the artifact the host places is listed: a leaf set is not one.
    match &rot.artifacts()[0] {
        Artifact::Commit {
            epoch: _,
            bytes: _,
            prev: _,
            further_prev: _,
        } => {}
        Artifact::Welcome { .. } => panic!("a rotation carries no Welcome"),
    }
}

#[tokio::test]
async fn an_applied_commit_survives_a_restart_with_its_prev() {
    let st = store();
    let a = t_create(st.clone(), "br-restart", "node-a", 16)
        .await
        .unwrap();
    let (mb, kpb) = t_mint("node-b").unwrap();
    let add_b = a.add_member("node-b", kpb).await.unwrap();
    let b_store = store();
    let b = t_join(
        b_store.clone(),
        "br-restart",
        mb,
        add_b.welcome().unwrap(),
        16,
    )
    .await
    .unwrap();
    joined(&b, &add_b).await;
    let rot = a.rotate().await.unwrap();
    let _ = apply(&b, &rot).await.unwrap();
    drop(a);
    drop(b);

    let a = t_load(st, "br-restart", 16).await.unwrap().unwrap();
    let b = t_load(b_store, "br-restart", 16).await.unwrap().unwrap();
    assert!(a.commit_leaves(&rid(&add_b)).await.is_some());
    assert!(b.commit_leaves(&rid(&rot)).await.is_some());
    // Each node's next Commit extends the row it had reached.
    assert_eq!(a.rotate().await.unwrap().prev(), Some(rid(&rot)));
    assert_eq!(b.rotate().await.unwrap().prev(), Some(rid(&rot)));
}

#[tokio::test]
async fn the_fork_table_is_bounded() {
    let w = three("br-table", 16).await;
    let _head = w.a.rotate().await.unwrap();
    let rb = w.b.rotate().await.unwrap();
    for i in 0..MLS_FORK_TABLE_MAX {
        let row = [u8::try_from(i).unwrap() + 1; 32];
        let out =
            w.a.apply_remote_commit(rb.commit(), row, rb.prev())
                .await
                .unwrap();
        assert!(matches!(out, CommitApplyOutcome::Sibling { .. }));
    }
    let err =
        w.a.apply_remote_commit(rb.commit(), [0xff; 32], rb.prev())
            .await
            .unwrap_err();
    assert!(matches!(err, RoomGroupError::ForkTableFull), "{err:?}");
    assert_eq!(w.a.door_count(MLS_COMMIT_FORK_TABLE_FULL).await, 1);
}

#[tokio::test]
async fn a_commit_authored_on_an_unplaced_head_waits_for_its_row() {
    let w = three("br-unplaced", 16).await;
    w.a.inner.lock().await.auto_place = false;
    let first = w.a.rotate().await.unwrap();
    // The host has not said which row the head is.
    let err = w.a.rotate().await.unwrap_err();
    assert!(matches!(err, RoomGroupError::HeadNotPlaced), "{err:?}");
    let row = [0x42; 32];
    assert_eq!(
        w.a.mark_placed(&first, row).await.unwrap(),
        MarkPlaced::Removed
    );
    assert_eq!(w.a.rotate().await.unwrap().prev(), Some(row));
}
