//! A call's own group (W6, CC 5.1) over the store double of [`super`]: who
//! founds it, who is let in and by whom, what a removal does, and how a fork
//! ends. Every duty runs through the node's own rounds.

use super::*;
use crate::call::group::{CallGroupState, CallGroupView, CallReach, CallSaid};

const CALL: CallId = CallId([0xC1; 32]);
const OTHER: CallId = CallId([0xC2; 32]);

fn call_ref(call: CallId) -> GroupRef {
    GroupRef::Call { room: room(), call }
}

/// A seated device that was told the roster head, and runs its first round:
/// it holds a KeyPackage pool and no group.
async fn device(w: &World, name: &str) -> Node {
    let n = w.node(name, MlsVoice::Public).await;
    n.wire
        .note_roster(&room(), roster("alice", &[], &[]), 0)
        .await
        .unwrap();
    n.tick(0).await;
    assert!(n.chat().await.is_none(), "{name} is in no chat group");
    n
}

type View = tokio::sync::watch::Receiver<CallGroupView>;

/// The devices reached, each with the epoch it says it holds the key of.
fn reached(linked: &[(&str, u64)]) -> CallReach {
    CallReach {
        linked: linked
            .iter()
            .map(|(d, epoch)| {
                let said = CallSaid {
                    epoch: *epoch,
                    making: false,
                };
                ((*d).to_owned(), said)
            })
            .collect(),
        ..CallReach::default()
    }
}

/// [`reached`], and `device` says that it is making the next Commit.
fn making(linked: &[(&str, u64)], device: &str) -> CallReach {
    let mut r = reached(linked);
    r.linked.get_mut(device).unwrap().making = true;
    r
}

/// Alice founds the call; each of `others` enters it and is let in by her, all
/// in one Commit.
async fn in_call(w: &World, others: &[&str]) -> (Node, View, Vec<(Node, View)>) {
    let mut seats = vec!["alice"];
    seats.extend(others);
    w.seat_devices(&seats);
    let a = device(w, "alice").await;
    let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let mut out = Vec::new();
    for name in others {
        let n = device(w, name).await;
        let v = n.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        assert_eq!(v.borrow().state, CallGroupState::Waiting);
        a.wire
            .call_add(&room(), &CALL, member_of(name), name, 0)
            .await
            .unwrap();
        out.push((n, v));
    }
    a.tick(0).await;
    for (n, v) in &out {
        n.tick(0).await;
        assert_eq!(v.borrow().state, CallGroupState::In, "{} is in", n.name);
    }
    (a, va, out)
}

fn members_of(v: &View) -> Vec<String> {
    let mut m: Vec<String> = v
        .borrow()
        .leaves
        .iter()
        .map(|l| l.member.to_string())
        .collect();
    m.sort();
    m
}

/// The current epoch's seed, where the view holds one.
fn seed_of(v: &View) -> Option<[u8; 32]> {
    let v = v.borrow();
    v.seeds
        .iter()
        .find(|s| s.epoch == v.epoch)
        .map(|s| **s.seed)
}

/// The key the call reads for a stream at `epoch`, as it reads it.
fn call_key(v: &View, epoch: u64) -> Option<crate::call::keys::StreamDek> {
    use crate::call::keys::{CallKeys, GroupKeys};
    GroupKeys(v.clone()).stream_dek(epoch, &crate::call::types::StreamId([5; 32]))
}

fn call_commits(w: &World, call: CallId) -> Vec<CommitRow> {
    let id = call_ref(call).group_id().unwrap();
    w.commits()
        .into_iter()
        .filter(|c| c.group == Some(id))
        .collect()
}

/// W6 witness: two nodes form a call group over rows alone, in a room where
/// neither holds a chat group, and read one key seed.
///
/// Would catch: a call that needs the chat group; a Welcome to a call group
/// never read; an Add citing no room KeyPackage.
#[tokio::test]
async fn call_a_two_node_group_forms_over_rows_with_no_chat_group() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    let (b, vb) = &others[0];
    assert!(a.chat().await.is_none() && b.chat().await.is_none());
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
    assert_eq!(members_of(vb), vec!["alice", "bob"]);
    assert_eq!((va.borrow().epoch, vb.borrow().epoch), (1, 1));
    let seed = seed_of(&va).expect("a standing epoch has a seed");
    assert_eq!(seed_of(vb), Some(seed), "both read one seed");
    let commits = call_commits(&w, CALL);
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].spends.len(), 1, "it cites the package it spends");
    assert_eq!(a.wire.counted(MLS_CALL_GROUP_STARTED), 1);
}

/// CIRISEdge#1180: a joiner whose standing read waits once, in a call where
/// nothing in the store changes after, still reads the call's key: the read
/// is asked again on the call's own clock, not only on a store change.
///
/// Would catch: a joiner left without a seed (frames reach it, it opens none)
/// because its one standing read came back a wait under load.
#[tokio::test]
async fn call_a_joiner_whose_standing_read_waits_once_still_reads_the_key() {
    let w = world();
    w.seat_devices(&["alice", "bob"]);
    let a = device(&w, "alice").await;
    let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let b = device(&w, "bob").await;
    let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    a.wire
        .call_add(&room(), &CALL, member_of("bob"), "bob", 0)
        .await
        .unwrap();
    a.tick(0).await;
    assert!(seed_of(&va).is_some(), "the founder reads its key");
    // Bob's read of his new head's standing waits once.
    w.standing_waits(1);
    b.tick(0).await;
    assert_eq!(vb.borrow().state, CallGroupState::In);
    // Nothing in the store changes from here: only the clocks move.
    for now in [1_000, 2_000, 5_000, 10_000] {
        b.wire.on_timer(now, NOW).await;
    }
    assert_eq!(
        seed_of(&vb),
        seed_of(&va),
        "the joiner reads the key without a store change"
    );
}

/// W6 witness: an Add and a Remove each advance the epoch on every node, and
/// the removed member's leaf is gone as soon as the proposer holds the removal.
///
/// Would catch: a removal from the room that leaves the call's tree as it was;
/// one that waits for a window; a removed member that reads the next seed.
#[tokio::test]
async fn call_adds_and_removals_advance_the_epoch_on_every_node() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
    let ((b, vb), (c, vc)) = (&others[0], &others[1]);
    assert_eq!(call_commits(&w, CALL).len(), 1, "both joins in one Commit");
    // The third comes later: every member applies the Add.
    let d = device(&w, "dave").await;
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    let vd = d.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    for n in [&a, b, c] {
        n.wire
            .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
            .await
            .unwrap();
    }
    for n in [&a, b, c, &d] {
        n.tick(10_000).await;
    }
    assert_eq!(
        call_commits(&w, CALL).len(),
        2,
        "one member commits the Add"
    );
    for v in [&va, vb, vc, &vd] {
        assert_eq!(v.borrow().epoch, 2);
        assert_eq!(members_of(v), vec!["alice", "bob", "carol", "dave"]);
        assert_eq!(seed_of(v), seed_of(&va));
    }
    let before = seed_of(&va).unwrap();
    // The room removes carol.
    w.seat_devices(&["alice", "bob", "dave"]);
    for n in [&a, b, &d] {
        n.wire
            .note_roster(&room(), roster("alice", &[], &["carol"]), 20_000)
            .await
            .unwrap();
    }
    assert!(
        va.borrow().removing.contains("carol") && !va.borrow().admits("carol"),
        "the media side hears of the removal at once"
    );
    a.tick(20_000).await;
    assert_eq!(va.borrow().epoch, 3, "committed at once");
    for n in [b, c, &d] {
        n.tick(20_000).await;
    }
    for v in [&va, vb, &vd] {
        assert_eq!(members_of(v), vec!["alice", "bob", "dave"]);
        assert_eq!(v.borrow().epoch, 3);
        assert!(v.borrow().removing.is_empty());
        assert_eq!(seed_of(v), seed_of(&va));
    }
    assert_ne!(seed_of(&va), Some(before));
    assert_eq!(vc.borrow().state, CallGroupState::Out);
    assert!(
        vc.borrow().seeds.is_empty(),
        "the removed member keeps no key"
    );
}

/// Would catch: a removal told while the call was not run here being lost, and
/// the leaf of a device with no seat staying in the call for good.
#[tokio::test]
async fn call_a_removal_the_host_never_told_is_found_at_the_next_round() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    a.wire.leave_call(&room(), &CALL).await;
    w.seat_devices(&["alice"]);
    a.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    a.tick(50_000).await;
    assert_eq!(members_of(&va), vec!["alice"]);
    drop(others);
}

/// Would catch: an Add that waits for the first in order for ever where that
/// one cannot be reached, or two members that commit the same Add at once.
#[tokio::test]
async fn call_the_next_in_order_commits_where_the_first_does_not() {
    let w = world();
    let (a, _va, others) = in_call(&w, &["bob", "carol"]).await;
    let ((b, _), (c, vc)) = (&others[0], &others[1]);
    let d = device(&w, "dave").await;
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    let vd = d.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    for n in [b, c] {
        n.wire
            .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
            .await
            .unwrap();
    }
    // Alice runs no round. Bob is second, carol third.
    b.tick(13_999).await;
    c.tick(13_999).await;
    assert_eq!(call_commits(&w, CALL).len(), 1, "alice still has her turn");
    b.tick(14_000).await;
    c.tick(14_000).await;
    assert_eq!(
        call_commits(&w, CALL).len(),
        2,
        "bob took it, carol did not"
    );
    d.tick(14_000).await;
    assert_eq!(vd.borrow().state, CallGroupState::In);
    assert_eq!(vc.borrow().epoch, 2);
    // Where the call says alice cannot be reached, bob does not wait for her.
    let e = device(&w, "erin").await;
    w.seat_devices(&["alice", "bob", "carol", "dave", "erin"]);
    let ve = e.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    b.wire
        .call_reach(
            &room(),
            &CALL,
            reached(&[("carol", 2), ("dave", 2)]),
            20_000,
        )
        .await;
    b.wire
        .call_add(&room(), &CALL, member_of("erin"), "erin", 20_000)
        .await
        .unwrap();
    b.tick(20_000).await;
    e.tick(20_000).await;
    assert_eq!(ve.borrow().state, CallGroupState::In);
    drop(a);
}

/// Would catch: a joiner that signs a Commit while its own join row is still
/// owed. That row is the first a joiner sends: who reads the Commit without it
/// finds nothing that says how the device came in.
#[tokio::test]
async fn call_a_joiner_lets_nobody_in_before_its_own_join_row_stands() {
    let w = world();
    w.seat_devices(&["alice", "bob", "dave"]);
    let a = device(&w, "alice").await;
    let _va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let b = device(&w, "bob").await;
    let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    let d = device(&w, "dave").await;
    let vd = d.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    a.wire
        .call_add(&room(), &CALL, member_of("bob"), "bob", 0)
        .await
        .unwrap();
    a.tick(0).await;
    // The store has no answer for bob's join row, and alice runs no round.
    w.ledger.lock().unwrap().wait_packages = usize::MAX;
    b.tick(0).await;
    assert_eq!(vb.borrow().state, CallGroupState::In);
    assert!(b.wire.counted(MLS_JOIN_ROW_NOT_PLACED) > 0);
    b.wire
        .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
        .await
        .unwrap();
    for at in [14_000, 20_000, 40_000] {
        b.tick(at).await;
        assert_eq!(call_commits(&w, CALL).len(), 1, "at {at}");
    }
    w.ledger.lock().unwrap().wait_packages = 0;
    b.tick(41_000).await;
    assert_eq!(b.wire.counted(MLS_JOIN_ROW_PLACED), 1);
    assert_eq!(call_commits(&w, CALL).len(), 2, "and then at once");
    d.tick(41_000).await;
    assert_eq!(vd.borrow().state, CallGroupState::In);
}

/// Would catch: a Commit for every join of a call that fills up at once.
#[tokio::test]
async fn call_a_joins_commit_waits_for_the_spacing() {
    let w = world();
    let (a, va, _others) = in_call(&w, &["bob"]).await;
    w.seat_devices(&["alice", "bob", "carol"]);
    let _c = device(&w, "carol").await;
    a.wire
        .call_add(&room(), &CALL, member_of("carol"), "carol", 100)
        .await
        .unwrap();
    a.tick(100).await;
    assert_eq!(va.borrow().epoch, 1);
    // The timer alone finds it: nothing in the store changes.
    a.wire.on_timer(1_999, NOW).await;
    assert_eq!(va.borrow().epoch, 1);
    a.wire.on_timer(2_000, NOW).await;
    assert_eq!(va.borrow().epoch, 2);
}

/// W7 witness's ground: a forked call group gives no seed until a branch
/// stands, and the fork ends by itself.
///
/// Would catch: a seed of an undecided branch; a fork nobody decides where no
/// join or removal comes to do it.
#[tokio::test]
async fn call_a_fork_gives_no_seed_and_is_decided_at_once_by_one() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
    let ((b, vb), (c, vc)) = (&others[0], &others[1]);
    w.seat_devices(&["alice", "bob", "carol", "dave", "erin"]);
    let d = device(&w, "dave").await;
    let e = device(&w, "erin").await;
    let vd = d.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    let ve = e.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    // Alice lets dave in. Bob has not her Commit yet, cannot reach her, and
    // lets erin in.
    a.wire
        .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
        .await
        .unwrap();
    a.tick(10_000).await;
    d.tick(10_000).await;
    let hers = call_commits(&w, CALL)[1].row;
    b.store.hidden.lock().unwrap().insert(hers.0);
    b.wire
        .call_reach(&room(), &CALL, reached(&[("carol", 1)]), 10_000)
        .await;
    b.wire
        .call_add(&room(), &CALL, member_of("erin"), "erin", 10_000)
        .await
        .unwrap();
    b.tick(10_000).await;
    e.tick(10_000).await;
    assert_eq!(
        call_commits(&w, CALL).len(),
        3,
        "two Commits on one epoch: {:?}",
        b.wire.counts.lock().unwrap()
    );
    // Now each has the other's. Whoever made the lowest head decides; the
    // other two see the fork first.
    b.store.hidden.lock().unwrap().clear();
    let his = call_commits(&w, CALL)[2].row;
    let alice_decides = hers.0 < his.0;
    let (first, vfirst, other, vother) = if alice_decides {
        (&a, &va, b, vb)
    } else {
        (b, vb, &a, &va)
    };
    for (n, v) in [(other, vother), (c, vc)] {
        n.tick(10_100).await;
        assert_eq!(v.borrow().epoch, 2);
        assert_eq!(seed_of(v), None, "no seed from an undecided branch");
        assert!(call_key(v, 2).is_none() && call_key(v, 1).is_some());
        assert_eq!(
            v.borrow().keyed_epoch(),
            Some(1),
            "the epoch before it still opens"
        );
    }
    assert_eq!(
        call_commits(&w, CALL).len(),
        3,
        "they leave it to the first"
    );
    first.tick(10_100).await;
    assert_eq!(call_commits(&w, CALL).len(), 4);
    assert_eq!(first.wire.counted(MLS_CALL_FORK_DECIDED), 1);
    for n in [&a, b, c, &d, &e] {
        n.tick(10_200).await;
    }
    assert_eq!(call_commits(&w, CALL).len(), 4, "one Commit decided it");
    let seed = seed_of(vfirst).expect("the decided branch stands");
    let sid = crate::call::types::StreamId([5; 32]);
    let sealed =
        crate::call::inner::seal_inner(&call_key(vfirst, 3).unwrap(), sid, 3, 0, false, b"decided")
            .unwrap();
    let opened =
        crate::call::inner::open_inner(&call_key(vother, 3).unwrap(), sid, 3, 0, &sealed).unwrap();
    assert_eq!(opened.plaintext, b"decided");
    let (came, vcame, vlost) = if alice_decides {
        ("dave", &vd, &ve)
    } else {
        ("erin", &ve, &vd)
    };
    for v in [vother, vc, vcame] {
        assert_eq!(v.borrow().epoch, 3);
        assert_eq!(seed_of(v), Some(seed));
    }
    assert_eq!(members_of(vfirst), vec!["alice", "bob", "carol", came]);
    // Whoever was let in on the branch decided against only is told so.
    assert!(vlost.borrow().behind && !vfirst.borrow().behind);
    assert_ne!(seed_of(vlost), Some(seed));
}

/// Tell each of `nodes` at `now` that the room removed `gone`; the seats of the
/// rest stay.
async fn removed(w: &World, nodes: &[&Node], left: &[&str], gone: &str, now: u64) {
    w.seat_devices(left);
    for n in nodes {
        n.wire
            .note_roster(&room(), roster("alice", &[], &[gone]), now)
            .await
            .unwrap();
    }
}

/// CC 5.1: the window is the T that ends at its Commit. The first removal is
/// committed at once; those that come within T of that Commit go into one, at
/// its end.
///
/// Would catch: a first removal that waits; a further removal that moves the
/// time, which keeps the one before it in for longer than T; a Commit each.
#[tokio::test]
async fn call_removals_after_the_first_share_the_commit_that_ends_t() {
    let w = world();
    let (a, va, _others) = in_call(&w, &["bob", "carol", "dave", "erin"]).await;
    removed(
        &w,
        &[&a],
        &["alice", "bob", "carol", "dave"],
        "erin",
        20_000,
    )
    .await;
    a.tick(20_000).await;
    assert_eq!(members_of(&va), vec!["alice", "bob", "carol", "dave"]);
    removed(&w, &[&a], &["alice", "bob", "carol"], "dave", 20_100).await;
    a.tick(20_100).await;
    removed(&w, &[&a], &["alice", "bob"], "carol", 21_900).await;
    a.tick(21_900).await;
    assert_eq!(va.borrow().epoch, 2, "T after the last one is not over");
    a.wire.on_timer(21_999, NOW).await;
    assert_eq!(va.borrow().epoch, 2);
    a.wire.on_timer(22_000, NOW).await;
    assert_eq!(members_of(&va), vec!["alice", "bob"], "both in one Commit");
    assert_eq!(va.borrow().epoch, 3);
}

/// A removal does not wait for a join's spacing.
///
/// Would catch: the removed member's epoch used up to T longer because someone
/// joined just before.
#[tokio::test]
async fn call_a_removal_right_after_a_join_is_committed_at_once() {
    let w = world();
    let (a, va, _others) = in_call(&w, &["bob", "carol"]).await;
    let epoch = va.borrow().epoch;
    removed(&w, &[&a], &["alice", "bob"], "carol", 100).await;
    a.tick(100).await;
    assert_eq!(va.borrow().epoch, epoch + 1);
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
}

/// Would catch: a removal nobody commits because the proposer of the roster
/// head is silent; or every member committing it at once.
#[tokio::test]
async fn call_the_others_hold_back_for_the_proposer_and_follow_in_order() {
    let w = world();
    let (a, _va, others) = in_call(&w, &["bob", "carol", "dave"]).await;
    let ((b, vb), (c, _)) = (&others[0], &others[1]);
    // Carol proposed it: she is first, whatever her place in the tree.
    w.seat_devices(&["alice", "bob", "carol"]);
    for n in [&a, b, c] {
        n.wire
            .note_roster(&room(), roster("carol", &[], &["dave"]), 20_000)
            .await
            .unwrap();
    }
    // She runs no round, and neither does alice, who is second.
    let before = call_commits(&w, CALL).len();
    b.tick(20_000).await;
    b.wire
        .on_timer(20_000 + calls::hold_back(2, 0) - 1, NOW)
        .await;
    assert_eq!(call_commits(&w, CALL).len(), before);
    let at = 20_000 + calls::hold_back(2, 0);
    b.wire.on_timer(at, NOW).await;
    assert_eq!(call_commits(&w, CALL).len(), before + 1);
    assert_eq!(members_of(vb), vec!["alice", "bob", "carol"]);
    for n in [&a, c] {
        n.tick(at).await;
        n.wire.on_timer(at + 5_000, NOW).await;
    }
    assert_eq!(call_commits(&w, CALL).len(), before + 1, "it was realised");
}

/// Where the proposer is in no call, or not reached, the call's own order says
/// who is first.
///
/// Would catch: a removal that waits for a member who is not there.
#[tokio::test]
async fn call_a_proposer_who_is_not_in_the_call_is_not_waited_for() {
    let w = world();
    let (a, va, _others) = in_call(&w, &["bob", "carol"]).await;
    w.seat_devices(&["alice", "bob"]);
    a.wire
        .note_roster(&room(), roster("zoe", &[], &["carol"]), 20_000)
        .await
        .unwrap();
    a.tick(20_000).await;
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
}

/// Two members realise one removal at once, the second because the first one's
/// Commit has not reached it. They end on one branch, without the removed
/// member, and no key is read from either branch before.
///
/// Would catch: two halves of a call that go on apart; a fork decided by each of
/// its makers again and again.
#[tokio::test]
async fn call_two_members_that_realise_one_removal_at_once_end_on_one_branch() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol", "dave"]).await;
    let ((b, vb), (c, vc), (d, vd)) = (&others[0], &others[1], &others[2]);
    // Bob holds the removal first and waits for alice, who proposed it.
    let left = ["alice", "bob", "carol"];
    removed(&w, &[b], &left, "dave", 20_000).await;
    b.tick(20_000).await;
    let before = call_commits(&w, CALL).len();
    b.wire.on_timer(20_000 + calls::hold_back(1, 0), NOW).await;
    assert_eq!(call_commits(&w, CALL).len(), before + 1);
    // It reaches alice later, and bob's Commit later still.
    let his = call_commits(&w, CALL)[before].row;
    a.store.hidden.lock().unwrap().insert(his.0);
    removed(&w, &[&a, c], &left, "dave", 23_100).await;
    a.tick(23_100).await;
    assert_eq!(
        call_commits(&w, CALL).len(),
        before + 2,
        "two branches: {:?}",
        a.wire.counts.lock().unwrap()
    );
    a.store.hidden.lock().unwrap().clear();
    // Whatever order they read it in, two rounds of everybody settle it.
    for at in [23_200, 23_300, 23_400] {
        for n in [c, &a, b, d] {
            n.tick(at).await;
        }
    }
    assert_eq!(call_commits(&w, CALL).len(), before + 3, "one decided it");
    let seed = seed_of(&va).expect("one branch stands");
    for v in [vb, vc] {
        assert_eq!(seed_of(v), Some(seed));
        assert_eq!(members_of(v), vec!["alice", "bob", "carol"]);
        assert!(v.borrow().removing.is_empty());
    }
    assert_ne!(seed_of(vd), Some(seed));
    assert_ne!(vd.borrow().state, CallGroupState::In);
}

/// Run `nodes` for `ms` from `from`, a step every 100 ms, with every Commit row
/// reaching the others `lag` after it was placed. Returns the Commits placed.
async fn lagged(w: &World, nodes: &[&Node], from: u64, ms: u64, lag: u64) -> usize {
    let start = call_commits(w, CALL).len();
    let mut coming: Vec<(u64, usize, [u8; 32])> = Vec::new();
    // A row a node places itself wakes it as one that arrives does.
    let mut woken = vec![false; nodes.len()];
    for at in (from..from + ms).step_by(100) {
        for (i, n) in nodes.iter().enumerate() {
            let due: Vec<[u8; 32]> = coming
                .iter()
                .filter(|(t, to, _)| *to == i && *t <= at)
                .map(|(_, _, r)| *r)
                .collect();
            coming.retain(|(t, to, _)| !(*to == i && *t <= at));
            let came = !due.is_empty() || std::mem::take(&mut woken[i]);
            {
                let mut hidden = n.store.hidden.lock().unwrap();
                for r in due {
                    hidden.remove(&r);
                }
            }
            let before = call_commits(w, CALL).len();
            if came {
                n.tick(at).await;
            } else {
                n.wire.on_timer(at, NOW).await;
            }
            for c in call_commits(w, CALL).into_iter().skip(before) {
                woken[i] = true;
                for (j, other) in nodes.iter().enumerate().filter(|(j, _)| *j != i) {
                    other.store.hidden.lock().unwrap().insert(c.row.0);
                    coming.push((at + lag, j, c.row.0));
                }
            }
        }
    }
    call_commits(w, CALL).len() - start
}

/// CIRISServer's `stream_leave`: somebody leaves the room during a call, both
/// that stay commit the removal at once, and every Commit takes longer to
/// arrive than the others wait for the one that decides. They end on one
/// branch and hear each other again, whatever the delay.
///
/// Would catch: a wait shorter than the delivery, so each decides the other's
/// decision again and again and the call is silent for good.
#[tokio::test]
async fn call_a_fork_ends_where_commits_arrive_later_than_the_others_wait() {
    // Up to 9 s the wait covers the delivery and one Commit decides. Past it
    // each side has decided before the other's word comes: then a Commit has
    // to name where the other branch is by now, and the wait has to grow.
    for (lag, most) in [
        (300, 1),
        (1_500, 3),
        (3_000, 3),
        (5_000, 3),
        (9_000, 3),
        (15_000, 7),
        (30_000, 7),
    ] {
        let w = world();
        let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
        let ((b, vb), (_c, _vc)) = (&others[0], &others[1]);
        let left = ["alice", "bob"];
        // Both hold the removal, and neither has the other's Commit.
        removed(&w, &[&a, b], &left, "carol", 20_000).await;
        let long = 60_000 + 10 * lag;
        let commits = lagged(&w, &[&a, b], 20_000, long, lag).await;
        assert_eq!(
            va.borrow().epoch,
            vb.borrow().epoch,
            "{lag} ms: {commits} Commits and still apart"
        );
        let seed = seed_of(&va).unwrap_or_else(|| panic!("{lag} ms: one branch stands"));
        assert_eq!(seed_of(vb), Some(seed), "{lag} ms: they hear each other");
        assert_eq!(members_of(&va), vec!["alice", "bob"]);
        assert!(
            commits <= most,
            "{lag} ms: {commits} Commits for one removal"
        );
        // And it is over: nobody commits again.
        let after = lagged(&w, &[&a, b], 20_000 + long, 20_000, lag).await;
        assert_eq!(after, 0, "{lag} ms: it is over");
    }
}

/// Would catch what every leave did (#1212): the second member committed after
/// half a second, the first one's Commit takes longer than that on any network,
/// and the two that stayed heard nothing until the fork was decided. One Commit
/// for one leave, and no fork, for every delay up to the wait.
#[tokio::test]
async fn call_a_leave_costs_one_commit_and_no_fork() {
    for lag in [100, 300, 700, 1_500, 2_800, 3_800] {
        let w = world();
        let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
        let ((b, vb), _) = (&others[0], &others[1]);
        removed(&w, &[&a, b], &["alice", "bob"], "carol", 20_000).await;
        let commits = lagged(&w, &[&a, b], 20_000, 30_000, lag).await;
        assert_eq!(commits, 1, "{lag} ms");
        let seed = seed_of(&va).expect("a key");
        assert_eq!(seed_of(vb), Some(seed), "{lag} ms: they hear each other");
        for n in [&a, b] {
            let counts = n.wire.counts.lock().unwrap().clone();
            assert_eq!(
                counts.get(MLS_CALL_FORK_DECIDED).copied().unwrap_or(0),
                0,
                "{lag} ms"
            );
        }
    }
}

/// Where Commits take longer than the wait, the first leave still forks, and
/// the wait has grown for the next one.
///
/// Would catch: a call on a slow network that forks at every leave.
#[tokio::test]
async fn call_after_a_fork_the_next_leave_is_waited_for_longer() {
    let lag = 4_500;
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol", "dave"]).await;
    let (b, vb) = &others[0];
    removed(&w, &[&a, b], &["alice", "bob", "dave"], "carol", 20_000).await;
    let first = lagged(&w, &[&a, b], 20_000, 60_000, lag).await;
    assert!(first > 1, "{first}: slower than the wait");
    removed(&w, &[&a, b], &["alice", "bob"], "dave", 100_000).await;
    let second = lagged(&w, &[&a, b], 100_000, 60_000, lag).await;
    assert_eq!(second, 1, "one Commit this time");
    assert_eq!(seed_of(&va), seed_of(vb));
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
    assert_eq!(
        [(0, 0), (1, 0), (2, 0), (1, 1), (1, 2), (1, 9)].map(|(n, f)| calls::hold_back(n, f)),
        [0, 4_000, 8_000, 8_000, 16_000, 16_000]
    );
}

/// Run a call that fills up: `nodes[0]` founded it, each of the others asks every
/// member to be let in from its `from` on, every 2 s, as its hello does. The
/// Commits and Welcomes of the first second reach the others after half a
/// second, every later one `lag` after it was placed: a store that fills up
/// answers later. A member's hello, with the epoch it holds the key of, comes a
/// step of 100 ms after. Returns the Commits placed.
async fn fills_up(
    w: &World,
    nodes: &[&Node],
    views: &[&View],
    from: &[u64],
    ms: u64,
    lag: u64,
) -> usize {
    let mut coming: Vec<(u64, usize, [u8; 32])> = Vec::new();
    let mut known: HashSet<[u8; 32]> = HashSet::new();
    let mut woken = vec![false; nodes.len()];
    let mut said: Vec<Option<CallReach>> = vec![None; nodes.len()];
    // Every Commit and Welcome placed, by its row.
    let rows = |w: &World| -> Vec<[u8; 32]> {
        let l = w.ledger.lock().unwrap();
        l.held
            .iter()
            .filter(|(_, f)| matches!(f, Facts::Commit(..) | Facts::Welcome(..)))
            .map(|(r, _)| *r)
            .collect()
    };
    known.extend(rows(w));
    let start = call_commits(w, CALL).len();
    let is_in = |v: &View| v.borrow().state == CallGroupState::In;
    for at in (0..ms).step_by(100) {
        // What the live links said by now.
        let hello: Vec<(bool, u64)> = views
            .iter()
            .map(|v| (is_in(v), v.borrow().keyed_epoch().unwrap_or(0)))
            .collect();
        for (i, n) in nodes.iter().enumerate() {
            let due: Vec<[u8; 32]> = coming
                .iter()
                .filter(|(t, to, _)| *to == i && *t <= at)
                .map(|(_, _, r)| *r)
                .collect();
            coming.retain(|(t, to, _)| !(*to == i && *t <= at));
            let came = !due.is_empty() || std::mem::take(&mut woken[i]);
            for r in due {
                n.store.hidden.lock().unwrap().remove(&r);
            }
            if hello[i].0 {
                let leaves = members_of(views[i]);
                let linked: Vec<(&str, u64)> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(j, o)| *j != i && hello[*j].0 && leaves.contains(&o.name))
                    .map(|(j, o)| (o.name.as_str(), hello[j].1))
                    .collect();
                let now = Some(reached(&linked));
                if said[i] != now {
                    n.wire
                        .call_reach(&room(), &CALL, now.clone().unwrap(), at)
                        .await;
                    said[i] = now;
                }
                for (j, o) in nodes.iter().enumerate() {
                    if !hello[j].0 && at >= from[j] && (at - from[j]).is_multiple_of(2_000) {
                        n.wire
                            .call_add(&room(), &CALL, member_of(&o.name), &o.name, at)
                            .await
                            .unwrap();
                    }
                }
            }
            if came {
                n.tick(at).await;
            } else {
                n.wire.on_timer(at, NOW).await;
            }
            for row in rows(w) {
                if known.insert(row) {
                    woken[i] = true;
                    for (j, other) in nodes.iter().enumerate().filter(|(j, _)| *j != i) {
                        other.store.hidden.lock().unwrap().insert(row);
                        let way = if at < 1_000 { 500 } else { lag };
                        coming.push((at + way, j, row));
                    }
                }
            }
        }
    }
    call_commits(w, CALL).len() - start
}

/// CIRISServer#1120: four people join an audio call within a few seconds, and in
/// four of five rounds somebody heard nobody to the end. The member second in
/// turn let the last ones in as well, for the first one's Commit took 5.8 s to
/// arrive.
///
/// Would catch: a second Commit for the same joiners, whatever the way of the
/// first takes.
#[tokio::test]
async fn call_people_who_join_at_once_are_let_in_on_one_line() {
    for lag in [300, 1_500, 3_000, 6_000, 9_000, 11_000] {
        let w = world();
        w.seat_devices(&["alice", "bob", "carol", "dave"]);
        let a = device(&w, "alice").await;
        let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
        let b = device(&w, "bob").await;
        let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        let c = device(&w, "carol").await;
        let vc = c.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        let d = device(&w, "dave").await;
        let vd = d.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        let nodes = [&a, &b, &c, &d];
        let views = [&va, &vb, &vc, &vd];
        let commits = fills_up(&w, &nodes, &views, &[0, 0, 600, 1_200], 40_000, lag).await;
        for n in nodes {
            let counts = n.wire.counts.lock().unwrap().clone();
            assert_eq!(
                counts.get(MLS_CALL_FORK_DECIDED).copied().unwrap_or(0),
                0,
                "{lag} ms: no fork; {commits} Commits"
            );
        }
        let seed = seed_of(&va).unwrap_or_else(|| panic!("{lag} ms: a key"));
        for (n, v) in nodes.iter().zip(views) {
            assert_eq!(members_of(v).len(), 4, "{lag} ms: {}", n.name);
            assert_eq!(seed_of(v), Some(seed), "{lag} ms: {} hears them", n.name);
        }
    }
}

/// A member that hears that another is ahead waits for that Commit, for a join
/// and for a removal; it goes on by itself where none comes, and does not listen
/// to somebody who is being removed.
///
/// Would catch: a fork at every Commit slower than the wait; a call that lets
/// nobody in because one member said a number.
#[tokio::test]
async fn call_whoever_hears_of_a_commit_waits_for_it() {
    let w = world();
    let (_a, _va, others) = in_call(&w, &["bob", "carol"]).await;
    let ((b, vb), _) = (&others[0], &others[1]);
    let _d = device(&w, "dave").await;
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    let room = room();
    let ask = |at| b.wire.call_add(&room, &CALL, member_of("dave"), "dave", at);
    let hears = |r, at| b.wire.call_reach(&room, &CALL, r, at);
    // Alice is ahead, and her Commit does not come.
    hears(reached(&[("alice", 1), ("carol", 1)]), 9_000).await;
    ask(10_000).await.unwrap();
    hears(reached(&[("alice", 2), ("carol", 1)]), 10_500).await;
    b.tick(10_500).await;
    let until = 10_500 + calls::MLS_CALL_HEARD_MS;
    b.wire.on_timer(until - 1, NOW).await;
    assert_eq!(vb.borrow().epoch, 1, "her Commit is on its way");
    b.wire.on_timer(until, NOW).await;
    assert_eq!(vb.borrow().epoch, 2, "nobody waits for ever");
    // Alice says that she begins the next one: it is waited for as well, and
    // no longer once she says that she gave it up.
    let _e = device(&w, "erin").await;
    w.seat_devices(&["alice", "bob", "carol", "dave", "erin"]);
    hears(making(&[("alice", 2), ("carol", 1)], "alice"), 30_000).await;
    b.wire
        .call_add(&room, &CALL, member_of("erin"), "erin", 30_000)
        .await
        .unwrap();
    b.tick(30_000).await;
    b.wire.on_timer(36_000, NOW).await;
    assert_eq!(vb.borrow().epoch, 2, "she is making it");
    hears(reached(&[("alice", 2), ("carol", 1)]), 36_100).await;
    b.wire.on_timer(36_100, NOW).await;
    assert_eq!(vb.borrow().epoch, 3, "his turn came long ago");
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    // Carol says a number and is being removed: she holds up nothing.
    hears(reached(&[("carol", 99)]), 40_000).await;
    b.tick(40_000).await;
    removed(&w, &[b], &["alice", "bob", "dave"], "carol", 41_000).await;
    b.tick(41_000).await;
    assert_eq!(members_of(vb), vec!["alice", "bob", "dave"]);
}

/// Making a Commit takes seconds on a busy node (CIRISServer#1120: the first of
/// two took six, and the second had begun before there was a word of it). A
/// member says that it begins; it hears the others while it works, and leaves
/// the Commit to one before it that has begun too. The one before does not.
///
/// Would catch: a word that waits for the round it is meant for; two members
/// that each finish what they began; two that both give way.
#[tokio::test]
async fn call_whoever_has_begun_a_commit_listens_until_it_is_made() {
    for first in [false, true] {
        let w = world();
        let (a, va, others) = in_call(&w, &["bob"]).await;
        let (b, vb) = &others[0];
        let _d = device(&w, "dave").await;
        w.seat_devices(&["alice", "bob", "dave"]);
        // Alice is before bob in the tree. `first`: she is the one who works.
        let (n, v, other) = if first {
            (&a, &va, "bob")
        } else {
            (b, vb, "alice")
        };
        n.wire
            .call_reach(&room(), &CALL, reached(&[(other, 1)]), 9_000)
            .await;
        n.wire
            .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
            .await
            .unwrap();
        let before = call_commits(&w, CALL).len();
        let slow = Arc::new(Slow::default());
        *n.store.slow.lock().unwrap() = Some(Arc::clone(&slow));
        let word = async {
            slow.began.notified().await;
            assert!(v.borrow().making, "it says that it began");
            let here = room();
            let told = n.wire.call_reach(
                &here,
                &CALL,
                CallReach {
                    at: 1,
                    ..making(&[(other, 1)], other)
                },
                16_000,
            );
            tokio::pin!(told);
            // The word is left at once; the rest of it waits for the round.
            tokio::select! {
                biased;
                () = &mut told => panic!("the round holds the runtime"),
                () = std::future::ready(()) => {}
            }
            slow.go.notify_one();
            told.await;
        };
        let at = if first { 10_000 } else { 14_000 };
        tokio::join!(n.tick(at), word);
        let made = call_commits(&w, CALL).len() - before;
        assert_eq!(made, usize::from(first), "first: {first}");
        assert_eq!(n.wire.counted(MLS_CALL_GAVE_WAY), u64::from(!first));
        assert!(!v.borrow().making, "and says so when it is over");
        if first {
            continue;
        }
        // Hers does not come: bob goes on after the longest wait, from the round
        // that heard of it.
        let until = 16_100 + calls::MLS_CALL_HEARD_MS;
        for t in [16_100, 20_000, until - 1] {
            n.wire.on_timer(t, NOW).await;
            assert_eq!(call_commits(&w, CALL).len(), before, "{t}");
        }
        n.wire.on_timer(until, NOW).await;
        assert_eq!(call_commits(&w, CALL).len(), before + 1);
    }
}

/// Who moves up a place because somebody before it is gone waits anew from
/// there, and an attendee before it without a link yet is waited for.
///
/// Would catch: the second and the third committing in one moment when the
/// first one's link is given up, each having waited long enough.
#[tokio::test]
async fn call_whoever_moves_up_waits_anew_and_waits_for_who_is_coming() {
    let w = world();
    let (_a, _va, others) = in_call(&w, &["bob", "carol"]).await;
    let ((b, vb), (c, vc)) = (&others[0], &others[1]);
    let _d = device(&w, "dave").await;
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    let step = calls::hold_back(1, 0);
    c.wire
        .call_reach(&room(), &CALL, reached(&[("alice", 1), ("bob", 1)]), 9_000)
        .await;
    c.wire
        .call_add(&room(), &CALL, member_of("dave"), "dave", 10_000)
        .await
        .unwrap();
    c.tick(10_000).await;
    // Alice's link is given up when carol had waited for nearly both.
    let gone = 10_000 + 2 * step - 100;
    c.wire
        .call_reach(&room(), &CALL, reached(&[("bob", 1)]), gone)
        .await;
    for at in [gone, gone + 100, gone + step - 1] {
        c.wire.on_timer(at, NOW).await;
        assert_eq!(vc.borrow().epoch, 1, "it is bob's turn at {at}");
    }
    c.wire.on_timer(gone + step, NOW).await;
    assert_eq!(vc.borrow().epoch, 2);
    // Bob has no link to alice yet, and she is in the call.
    let coming = CallReach {
        coming: ["alice".to_owned()].into(),
        ..reached(&[("carol", 1)])
    };
    let theirs = call_commits(&w, CALL)[1].row;
    b.store.hidden.lock().unwrap().insert(theirs.0);
    b.wire.call_reach(&room(), &CALL, coming, 50_000).await;
    b.wire
        .call_add(&room(), &CALL, member_of("dave"), "dave", 50_000)
        .await
        .unwrap();
    b.tick(50_000).await;
    b.wire
        .on_timer(50_000 + calls::MLS_CALL_COMING_MS - 1, NOW)
        .await;
    assert_eq!(vb.borrow().epoch, 1, "she may be letting them in");
    b.wire
        .on_timer(50_000 + calls::MLS_CALL_COMING_MS, NOW)
        .await;
    assert_eq!(vb.borrow().epoch, 2);
}

/// Would catch: leaving a call costing the others a Commit, or a member that
/// comes back (or whose app restarted) waiting for a Welcome it needs not.
#[tokio::test]
async fn call_a_member_comes_back_on_its_own_leaf() {
    let w = world();
    let (a, va, mut others) = in_call(&w, &["bob", "carol"]).await;
    let (c, _vc) = others.pop().unwrap();
    let (mut b, vb) = others.pop().unwrap();
    b.wire.leave_call(&room(), &CALL).await;
    assert!(
        vb.borrow().seeds.is_empty(),
        "no key is kept for a left call"
    );
    a.tick(5_000).await;
    assert_eq!(call_commits(&w, CALL).len(), 1, "leaving makes no Commit");
    // The group moves on without him: carol is removed.
    w.seat_devices(&["alice", "bob"]);
    a.wire
        .note_roster(&room(), roster("alice", &[], &["carol"]), 5_000)
        .await
        .unwrap();
    a.tick(7_000).await;
    assert_eq!(va.borrow().epoch, 2);
    // His app restarts, and his host enters the call again.
    w.restart(&mut b, MlsVoice::Public).await;
    let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    assert_eq!(vb.borrow().state, CallGroupState::In, "his leaf is kept");
    b.tick(8_000).await;
    assert_eq!(vb.borrow().epoch, 2);
    assert_eq!(seed_of(&vb), seed_of(&va));
    assert_eq!(b.wire.counted(MLS_WELCOME_OPENED), 0);
    drop(c);
}

/// The one who opened the call leaves it and comes back while the one who answered is still
/// on the way in, before the Commit that lets him in was made and after it. Would catch: a
/// Welcome that is worth nothing then, a second group, and an opener who waits to be let in.
#[tokio::test]
async fn call_who_opened_it_comes_back_while_the_other_is_on_the_way_in() {
    for committed in [false, true] {
        let w = world();
        w.seat_devices(&["alice", "bob"]);
        let a = device(&w, "alice").await;
        a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
        let b = device(&w, "bob").await;
        let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        let (at, bob) = (room(), member_of("bob"));
        let add = || a.wire.call_add(&at, &CALL, bob, "bob", 0);
        add().await.unwrap();
        if committed {
            a.tick(0).await;
        }
        a.wire.leave_call(&room(), &CALL).await;
        a.tick(1_000).await;
        assert_eq!(call_commits(&w, CALL).len(), usize::from(committed));
        let va = a.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        assert_eq!(va.borrow().state, CallGroupState::In, "{committed}");
        // Her call names him again.
        add().await.unwrap();
        a.tick(2_000).await;
        b.tick(20_000).await;
        assert_eq!(vb.borrow().state, CallGroupState::In, "{committed}");
        assert_eq!(call_commits(&w, CALL).len(), 1, "{committed}");
        assert_eq!((va.borrow().epoch, vb.borrow().epoch), (1, 1));
        assert!(seed_of(&va).is_some() && seed_of(&va) == seed_of(&vb));
    }
}

/// Would catch: a call let in by anyone who asks: a device with no seat in the
/// room, or of a member whose removal is owed.
#[tokio::test]
async fn call_a_device_with_no_seat_is_not_added() {
    let w = world();
    let (a, va, _o) = in_call(&w, &["bob"]).await;
    let _m = device(&w, "mallory").await;
    a.wire
        .call_add(&room(), &CALL, member_of("mallory"), "mallory", 10_000)
        .await
        .unwrap();
    a.tick(10_000).await;
    assert_eq!(a.wire.counted(MLS_CALL_ADD_REFUSED), 1);
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
}

/// Would catch: two calls of one room sharing a group, a Commit or a seed; or a
/// member of one reading the other.
#[tokio::test]
async fn call_two_calls_of_a_room_are_two_groups() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    let (b, _vb) = &others[0];
    let v2 = b.wire.start_call_group(&room(), OTHER, NOW).await.unwrap();
    b.tick(1_000).await;
    assert_eq!(members_of(&v2), vec!["bob"]);
    assert_ne!(seed_of(&v2), seed_of(&va));
    a.tick(1_000).await;
    assert!(a.wire.group(&call_ref(OTHER)).await.unwrap().is_none());
    // An ended call leaves nothing behind.
    b.wire.forget_call(&room(), &OTHER).await;
    assert!(b.wire.group(&call_ref(OTHER)).await.unwrap().is_none());
    assert_eq!(b.wire.counted(MLS_CALL_GROUP_FORGOTTEN), 1);
    assert!(b.wire.group(&call_ref(CALL)).await.unwrap().is_some());
}

/// Would catch: a removal realised in the chat group and not in the call, or
/// the other way round: one roster rules both.
#[tokio::test]
async fn call_a_removal_is_realised_in_the_chat_group_and_in_the_call() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    w.seat_devices(&["alice", "bob"]);
    let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    a.wire
        .call_add(&room(), &CALL, member_of("bob"), "bob", 0)
        .await
        .unwrap();
    a.tick(0).await;
    b.tick(0).await;
    assert_eq!(vb.borrow().state, CallGroupState::In);
    w.seat_devices(&["alice"]);
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 10_000)
        .await
        .unwrap();
    a.tick(12_000).await;
    assert_eq!(a.members().await, vec!["alice"]);
    assert_eq!(members_of(&va), vec!["alice"]);
}

/// The record of a Commit alice owes in a call does not read. Would catch: the
/// room's chat group dropped for it; the record deleted.
#[tokio::test]
async fn call_an_owed_commit_that_does_not_read_costs_the_chat_group_nothing() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    w.seat_devices(&["alice", "bob", "carol"]);
    a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let c = device(&w, "carol").await;
    let _vc = c.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    a.tick(0).await;
    w.ledger.lock().unwrap().wait_commits = 1;
    a.wire
        .call_add(&room(), &CALL, member_of("carol"), "carol", 10_000)
        .await
        .unwrap();
    a.tick(10_000).await;
    let owed =
        a.kv.list(NS_INTENT, call_ref(CALL).slot().unwrap().as_bytes())
            .await
            .unwrap();
    assert_eq!(owed.len(), 1, "a Commit of the call is owed");
    a.kv.put(NS_INTENT, &owed[0].0, b"unreadable")
        .await
        .unwrap();
    a.tick(20_000).await;
    assert_eq!(a.members().await, vec!["alice", "bob"], "the chat group");
    assert_eq!(a.wire.counted(MLS_GROUP_STATE_UNREADABLE), 0);
    let beside = a.kv.list(NS_UNREAD, b"").await.unwrap();
    assert_eq!(beside.len(), 1);
    assert_eq!(beside[0].1, b"unreadable");
}

/// Would catch: an Add made inside a removal's window that leaves the removed
/// member's leaf in the tree. Such a Commit names a roster head whose removal
/// it does not realise, so it does not stand (CC 5.1).
#[tokio::test]
async fn chat_an_add_inside_the_removal_window_takes_the_removed_leaf_with_it() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &["bob"]), 10_000)
        .await
        .unwrap();
    a.tick(10_000).await;
    assert_eq!(a.members().await, vec!["alice", "carol"]);
    assert_eq!(w.commits().len(), 2, "one Commit did both");
}

/// A KeyPackage's key is for one use. Alice lets bob into her call with one of
/// his; carol, who is not in that call and so cannot tell that its Commit
/// stands, lets him into another with a different one.
///
/// Would catch: a package read as unused because no Commit this node states a
/// tree for cites it.
#[tokio::test]
async fn call_a_package_used_in_a_call_one_is_not_in_is_not_used_again() {
    let w = world();
    let (_a, _va, _others) = in_call(&w, &["bob"]).await;
    w.seat_devices(&["alice", "bob", "carol"]);
    let c = device(&w, "carol").await;
    c.wire.start_call_group(&room(), OTHER, NOW).await.unwrap();
    c.wire
        .call_add(&room(), &OTHER, member_of("bob"), "bob", 0)
        .await
        .unwrap();
    c.tick(0).await;
    let used = |call| -> Vec<RowId> {
        call_commits(&w, call)
            .iter()
            .flat_map(|c| c.spends.clone())
            .collect()
    };
    let (first, second) = (used(CALL), used(OTHER));
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first, second, "one package, one use");
}

/// Where the one package left is cited already, it is used again: a device that
/// put no more is let in rather than left out. Every device that runs this
/// version keeps a last-resort package, which comes before this.
#[tokio::test]
async fn call_a_cited_package_is_used_where_there_is_no_other() {
    let w = world();
    w.seat_devices(&["alice", "bob", "carol"]);
    let b = w.node("bob", MlsVoice::Public).await;
    let only = b.wire.accept_invitation(&room(), NOW).await.unwrap().row;
    let (a, c) = (device(&w, "alice").await, device(&w, "carol").await);
    for (n, call) in [(&a, CALL), (&c, OTHER)] {
        n.wire.start_call_group(&room(), call, NOW).await.unwrap();
        n.wire
            .call_add(&room(), &call, member_of("bob"), "bob", 0)
            .await
            .unwrap();
        n.tick(0).await;
        let made = call_commits(&w, call);
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].spends, vec![only]);
    }
}

/// A member whose app is older, or was not started since it was updated, left no
/// KeyPackage for the room: the runtime says so, where it says yes for one whose
/// host seated it and told it the roster, in a room with no chat group.
///
/// Would catch: a call in a room of before that needs the chat group first; a
/// member that cannot be let in and is not told apart.
#[tokio::test]
async fn call_a_device_that_left_no_key_package_is_told_apart() {
    let w = world();
    w.seat_devices(&["alice", "bob", "carol"]);
    let a = device(&w, "alice").await;
    let _b = device(&w, "bob").await;
    assert_eq!(
        a.wire.can_be_let_in(&room(), "bob", "bob").await,
        Some(true)
    );
    assert_eq!(
        a.wire.can_be_let_in(&room(), "carol", "carol").await,
        Some(false)
    );
    // Once she updates, her packages are there after her first round.
    let _c = device(&w, "carol").await;
    assert_eq!(
        a.wire.can_be_let_in(&room(), "carol", "carol").await,
        Some(true)
    );
}

/// A private room, bob with two devices: each Welcome is sealed to the key of the
/// device it is for, read from that device's room key record. The second device is
/// let in once its record is held, and a removal of bob takes both leaves. No host
/// says who joins: the room existed before any of them knew of MLS.
///
/// Would catch: a second device's Welcome sealed to the first one's key, which
/// nobody can open; a package charged for a key that had not come; one of two
/// leaves left behind by the removal.
#[tokio::test]
async fn call_a_private_rooms_second_device_is_welcomed_under_its_own_key() {
    let w = world();
    let voice = MlsVoice::Private(RowId([0x77; 32]));
    w.seat_devices(&["alice", "bob", "bob#2"]);
    let mut nodes = Vec::new();
    for name in ["alice", "bob", "bob#2"] {
        let n = w.node(name, voice).await;
        n.wire
            .note_roster(&room(), roster("alice", &[], &[]), 0)
            .await
            .unwrap();
        n.tick(0).await;
        nodes.push(n);
    }
    w.no_key_record("bob#2");
    let [a, b, b2] = &nodes[..] else {
        panic!("three nodes")
    };
    let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    let vb = b.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    let vb2 = b2.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    for device in ["bob", "bob#2"] {
        a.wire
            .call_add(&room(), &CALL, "bob", device, 0)
            .await
            .unwrap();
    }
    a.tick(0).await;
    b.tick(0).await;
    b2.tick(0).await;
    assert_eq!(members_of(&va), vec!["alice", "bob"]);
    assert_eq!(vb.borrow().state, CallGroupState::In);
    assert_eq!(vb2.borrow().state, CallGroupState::Waiting);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 0);
    w.key_record("bob#2", &b2.secret);
    a.tick(10_000).await;
    b.tick(10_000).await;
    b2.tick(10_000).await;
    assert_eq!(vb2.borrow().state, CallGroupState::In);
    for v in [&va, &vb, &vb2] {
        assert_eq!(members_of(v), vec!["alice", "bob", "bob"]);
    }
    let seed = seed_of(&va).expect("the epoch stands");
    assert_eq!((seed_of(&vb), seed_of(&vb2)), (Some(seed), Some(seed)));
    w.seat_devices(&["alice"]);
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 20_000)
        .await
        .unwrap();
    a.tick(20_000).await;
    assert_eq!(members_of(&va), vec!["alice"]);
}

/// A device seated in five rooms, none of which ever had a call: two pools are
/// filled in a second, in the order the host installed the seats, each with one
/// ordinary package and a last resort. A room this device has a call in holds the
/// full number, without waiting for a turn.
///
/// Would catch: a start that mints every room's packages in one round; a pool
/// that never gets its turn when the store stays as it is; a room that is called
/// in often and answers with its last resort.
#[tokio::test]
async fn call_pools_of_many_rooms_fill_in_turn_and_in_full_after_a_call() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    let mut rooms = vec![room()];
    rooms.extend(["two", "three", "four", "five"].map(room_ref));
    for r in &rooms[1..] {
        a.wire
            .install_seat(r, a.seat_of(MlsVoice::Public), NOW)
            .await
            .unwrap();
    }
    for r in &rooms {
        a.wire
            .note_roster(r, roster("alice", &[], &[]), 0)
            .await
            .unwrap();
    }
    let per_room = || {
        let l = w.ledger.lock().unwrap();
        rooms
            .iter()
            .map(|r| {
                l.held
                    .values()
                    .filter(|f| matches!(f, Facts::Kp(_, at, _) if at == r))
                    .count()
            })
            .collect::<Vec<_>>()
    };
    a.tick(0).await;
    assert_eq!(per_room(), [2, 2, 0, 0, 0]);
    a.wire.on_timer(500, NOW).await;
    assert_eq!(per_room(), [2, 2, 0, 0, 0], "not before the second is over");
    a.wire.on_timer(1_000, NOW).await;
    assert_eq!(per_room(), [2, 2, 2, 2, 0]);
    a.wire.on_timer(2_000, NOW).await;
    assert_eq!(per_room(), [2; 5]);
    a.wire.on_timer(3_000, NOW).await;
    a.tick(4_000).await;
    assert_eq!(per_room(), [2; 5], "a full pool is left alone");
    a.wire.start_call_group(&rooms[4], CALL, NOW).await.unwrap();
    a.tick(4_100).await;
    assert_eq!(per_room(), [2, 2, 2, 2, 5]);
}

/// Somebody comes into a call, and a device of it has not read their leaf yet. What it reads
/// before it does, and has the call's next key with it, does not grow with the rooms it is in.
///
/// Would catch: a round that goes through every room once before the call's turn comes again
/// (#1278).
#[tokio::test]
async fn call_the_key_waits_for_no_other_room() {
    let mut seen = Vec::new();
    for more in [0, 6] {
        let w = world();
        let (a, va, others) = in_call(&w, &["bob"]).await;
        let (b, vb) = &others[0];
        for n in 0..more {
            let r = room_ref(&format!("more-{n}"));
            let seat = b.seat_of(MlsVoice::Public);
            b.wire.install_seat(&r, seat, NOW).await.unwrap();
            let heads = roster("alice", &[], &[]);
            b.wire.note_roster(&r, heads, 0).await.unwrap();
        }
        for at in 1..10 {
            b.tick(at * 1_000).await;
        }
        w.seat_devices(&["alice", "bob", "carol"]);
        let c = device(&w, "carol").await;
        c.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        a.wire
            .call_add(&room(), &CALL, "carol", "carol", 20_000)
            .await
            .unwrap();
        a.tick(20_000).await;
        let next = va.borrow().epoch;
        assert_eq!(vb.borrow().epoch + 1, next, "bob has not read it yet");
        let (ledger, begun) = (Arc::clone(&w.ledger), w.reads());
        let first = Arc::new(Mutex::new(None));
        let at = Arc::clone(&first);
        w.door.read_late(move || {
            let reads = ledger.lock().unwrap().reads - begun;
            at.lock().unwrap().get_or_insert(reads);
        });
        b.tick(20_000).await;
        assert_eq!(vb.borrow().epoch, next);
        assert!(call_key(vb, next).is_some(), "with its key, in one round");
        let reads = first.lock().unwrap().expect("the leaf was read late");
        seen.push(reads);
    }
    println!("store reads until the leaf is read, in one room and in seven: {seen:?}");
    assert_eq!(seen[0], seen[1]);
}

/// **Somebody who comes into a call is let in by the round that reads its Welcome, whatever
/// the size of the call.** The call has 6, 15 or 49 people in it and one more comes. The door
/// of the one who comes has read no leaf of the call yet, so every leaf of the Welcome's tree
/// is a vouch it has to read. One round reads the Welcome and no row follows it: the one who
/// comes is in the call, and the round made the same number of passes for each size.
///
/// Would catch: a Welcome whose tree is checked up to the first leaf the door has not read.
/// The door then reads one vouch between two passes, a round has four passes, and whoever
/// came as the seventh or later held the Welcome and was not in the call until they pressed
/// again, 60 s later (CIRISEdge#1327).
#[tokio::test]
async fn call_a_welcome_of_any_size_is_read_in_one_round() {
    let mut passes = Vec::new();
    for leaves in [7usize, 16, 50] {
        let w = world();
        let names: Vec<String> = (0..leaves - 1).map(|i| format!("m{i:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (last, first) = names.split_last().unwrap();
        let (a, _va, _others) = in_call(&w, first).await;
        let mut seats = vec!["alice"];
        seats.extend(&names);
        w.seat_devices(&seats);
        let j = device(&w, last).await;
        let vj = j.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        // From here the door has read nothing, as the door of a device that is new to the
        // call: it answers each leaf with a wait and reads it between two passes.
        w.door.read_late(|| {});
        a.wire
            .call_add(&room(), &CALL, member_of(last), last, 20_000)
            .await
            .unwrap();
        a.tick(20_000).await;
        let before = j.wire.counted(MLS_DOOR_PASS_AGAIN);
        j.tick(20_000).await;
        assert_eq!(
            vj.borrow().state,
            CallGroupState::In,
            "a tree of {leaves} leaves, in the round that read its Welcome"
        );
        assert_eq!(vj.borrow().leaves.len(), leaves);
        passes.push(j.wire.counted(MLS_DOOR_PASS_AGAIN) - before);
    }
    println!("passes again in the round that read a Welcome of 7, 16 and 50 leaves: {passes:?}");
    assert!(
        passes.iter().all(|p| *p == passes[0]),
        "the passes grow with the tree: {passes:?}"
    );
}

/// **A Commit that lets many in is read in one round by those already in the call.** Two are
/// in a call and eight more are let in by one Commit. The door of the one who reads it has
/// read none of their leaves. One round reads the Commit, and the reader holds the call's
/// next key.
///
/// Would catch: a Commit whose new leaves are checked up to the first one the door has not
/// read: a pass for each person let in, of the four a round has (CIRISEdge#1327).
#[tokio::test]
async fn call_a_commit_that_lets_many_in_is_read_in_one_round() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    let (b, vb) = &others[0];
    let more = ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"];
    let mut seats = vec!["alice", "bob"];
    seats.extend(more);
    w.seat_devices(&seats);
    let mut nodes = Vec::new();
    for name in more {
        let n = device(&w, name).await;
        n.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        a.wire
            .call_add(&room(), &CALL, member_of(name), name, 20_000)
            .await
            .unwrap();
        nodes.push(n);
    }
    let before = va.borrow().epoch;
    a.tick(20_000).await;
    let head = va.borrow().epoch;
    assert_eq!(
        head,
        before + 1,
        "the premise: one Commit lets all eight in"
    );
    assert_eq!(va.borrow().leaves.len(), 10);
    w.door.read_late(|| {});
    b.tick(20_000).await;
    assert_eq!(vb.borrow().epoch, head, "in the round that read it");
    assert!(call_key(vb, head).is_some(), "with its key");
}

/// **A device that is several Commits behind catches up with no new row.** Six people come
/// into a call one after the other, a Commit each, and one device reads none of them
/// meanwhile. Its door has read none of their leaves. Each Commit can be judged only after
/// the one before it is applied, so each costs a pass, and a round has four. The round that
/// reads does not reach the last Commit. No row follows. The timer's rounds alone bring the
/// device to the call's last key.
///
/// Would catch: a round whose passes ran out while the door went on reading, and nothing
/// that said the room is due again. A Commit that waits for a leaf is fed again only by a
/// round that reads, and that round came with the next row: for the last one to come into a
/// call there is none (CIRISEdge#1327).
#[tokio::test]
async fn call_a_device_many_commits_behind_catches_up_with_no_new_row() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    let (b, vb) = &others[0];
    let more = ["m0", "m1", "m2", "m3", "m4", "m5"];
    let mut seats = vec!["alice", "bob"];
    seats.extend(more);
    w.seat_devices(&seats);
    let mut nodes = Vec::new();
    for (i, name) in more.iter().enumerate() {
        let n = device(&w, name).await;
        n.wire.enter_call(&room(), CALL, NOW).await.unwrap();
        // A Commit made for somebody who comes takes everybody who has asked by then, and
        // comes no sooner than the call's spacing after the one before it: ten seconds
        // apart, each has a Commit of their own. The second round reads it back.
        let at = 20_000 + 10_000 * u64::try_from(i).unwrap();
        a.wire
            .call_add(&room(), &CALL, member_of(name), name, at)
            .await
            .unwrap();
        a.tick(at).await;
        a.tick(at).await;
        nodes.push(n);
    }
    let head = va.borrow().epoch;
    assert_eq!(va.borrow().leaves.len(), 8, "all six are in");
    let behind = head - vb.borrow().epoch;
    assert!(
        behind >= 5,
        "more Commits than a round has passes: {behind}"
    );
    w.door.read_late(|| {});
    b.tick(100_000).await;
    let reached = vb.borrow().epoch;
    assert!(reached < head, "the premise: one round does not reach it");
    assert_eq!(b.wire.counted(MLS_DOOR_ROUND_AGAIN), 1, "the room is owed");
    // No row comes. The timer's rounds read the room that is owed.
    let mut rounds = 0;
    while vb.borrow().epoch < head && rounds < 4 {
        b.wire.on_timer(100_000, NOW).await;
        rounds += 1;
    }
    assert_eq!(
        vb.borrow().epoch,
        head,
        "after {rounds} rounds of the timer, from {reached}"
    );
    assert!(call_key(vb, head).is_some(), "with its key");
    // A room that is owed nothing is not read by the timer.
    let before = w.reads();
    b.wire.on_timer(100_000, NOW).await;
    assert_eq!(w.reads(), before, "nothing owed, nothing read");
}

/// The store reads a round makes for a running call do not grow with the calls the
/// room has had: after 1, 5 and 20 finished ones each device makes the same.
///
/// Would catch: a round that reads for every call group kept.
#[tokio::test]
async fn call_rounds_read_the_same_after_many_finished_calls() {
    let w = world();
    w.seat_devices(&["alice", "bob", "carol"]);
    let mut nodes = Vec::new();
    for name in ["alice", "bob", "carol"] {
        nodes.push(device(&w, name).await);
    }
    let mut now = 10_000;
    let mut calls = 0u8;
    let mut seen = Vec::new();
    for finished in [1u8, 5, 20] {
        loop {
            calls += 1;
            let call = CallId([calls; 32]);
            let v = nodes[0]
                .wire
                .start_call_group(&room(), call, NOW)
                .await
                .unwrap();
            for n in &nodes[1..] {
                n.wire.enter_call(&room(), call, NOW).await.unwrap();
                nodes[0]
                    .wire
                    .call_add(&room(), &call, &n.name, &n.name, now)
                    .await
                    .unwrap();
            }
            for n in &nodes {
                n.tick(now).await;
            }
            assert_eq!(members_of(&v), ["alice", "bob", "carol"], "call {calls}");
            now += 10_000;
            let over = calls <= finished;
            if !over {
                // This one runs: everybody has settled, and reads again.
                for n in &nodes {
                    n.tick(now).await;
                }
                let before = w.reads();
                for n in &nodes {
                    n.tick(now).await;
                }
                seen.push(w.reads() - before);
            }
            for n in &nodes {
                n.wire.leave_call(&room(), &call).await;
            }
            if !over {
                break;
            }
        }
    }
    println!("store reads of one round of three devices after 1, 5, 20 calls: {seen:?}");
    assert_eq!(seen, vec![seen[0]; 3]);
}

/// A room whose roster has two heads when the node starts: the packages go out, a
/// call is founded, and a member is let in by a Commit that names one of the two.
///
/// Would catch: a device that waits for one roster head and so leaves no package.
#[tokio::test]
async fn call_a_roster_of_two_heads_at_the_start_does_not_keep_anybody_out() {
    let w = world();
    w.seat_devices(&["alice", "bob"]);
    let heads = vec![RowId([0x22; 32]), head()];
    let mut nodes = Vec::new();
    for name in ["alice", "bob"] {
        let n = w.node(name, MlsVoice::Public).await;
        let note = RosterNote {
            heads: heads.clone(),
            ..roster("alice", &[], &[])
        };
        n.wire.note_roster(&room(), note, 0).await.unwrap();
        n.tick(0).await;
        nodes.push(n);
    }
    assert_eq!(w.key_package_rows().len(), 4, "a pool of two each");
    let va = nodes[0]
        .wire
        .start_call_group(&room(), CALL, NOW)
        .await
        .unwrap();
    let vb = nodes[1].wire.enter_call(&room(), CALL, NOW).await.unwrap();
    nodes[0]
        .wire
        .call_add(&room(), &CALL, "bob", "bob", 0)
        .await
        .unwrap();
    for n in &nodes {
        n.tick(0).await;
    }
    assert_eq!(vb.borrow().state, CallGroupState::In);
    assert_eq!(seed_of(&vb), seed_of(&va));
    assert!(seed_of(&va).is_some());
    let named = call_commits(&w, CALL)[0].head.expect("a head");
    assert!(heads.contains(&named));
}

const HEAD_A: RowId = RowId([0x31; 32]);
const HEAD_B: RowId = RowId([0x32; 32]);
/// The roster change that names both.
const HEAD_JOINED: RowId = RowId([0x33; 32]);

async fn note_heads(nodes: &[&Node], heads: &[RowId], gone: &[&str], now: u64) {
    for n in nodes {
        let note = RosterNote {
            heads: heads.to_vec(),
            ..roster("alice", &[], gone)
        };
        n.wire.note_roster(&room(), note, now).await.unwrap();
    }
}

/// What the host was told a Commit of the call waits for.
fn waits(out: &[MlsOut]) -> Vec<CommitWaitCause> {
    out.iter()
        .filter_map(|o| match o {
            MlsOut::CommitWaits { group, cause } => {
                assert_eq!(*group, call_ref(CALL));
                Some(cause.clone())
            }
            _ => None,
        })
        .collect()
}

/// `name` enters the call and `by` is asked to let it in.
async fn knocks(w: &World, by: &Node, name: &str, now: u64) -> (Node, View) {
    let n = device(w, name).await;
    let v = n.wire.enter_call(&room(), CALL, NOW).await.unwrap();
    by.wire
        .call_add(&room(), &CALL, member_of(name), name, now)
        .await
        .unwrap();
    (n, v)
}

/// Two members each admitted somebody at the same moment. One Commit names both heads
/// and lets both in; they, and Bob, who was there before, read one key.
///
/// Would catch: a Commit that names one head, at which the other newcomer has no
/// seat, so that no store takes it or one of the two stays out.
#[tokio::test]
async fn call_two_admitted_at_once_go_in_together_and_hear_each_other() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    let before = call_commits(&w, CALL).len();
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    w.head_without(HEAD_A, &["dave"]);
    w.head_without(HEAD_B, &["carol"]);
    note_heads(&[&a, &others[0].0], &[HEAD_B, HEAD_A], &[], 10_000).await;
    let (carol, vc) = knocks(&w, &a, "carol", 10_000).await;
    let (dave, vd) = knocks(&w, &a, "dave", 10_000).await;
    let told = waits(&a.tick(20_000).await);
    assert!(told.is_empty(), "nothing waits: {told:?}");
    assert_eq!(call_commits(&w, CALL).len(), before + 1, "one Commit");
    assert_eq!(w.last_named_heads(), [HEAD_A, HEAD_B]);
    for n in [&others[0].0, &carol, &dave] {
        n.tick(20_000).await;
    }
    let seed = seed_of(&va);
    assert!(seed.is_some());
    for v in [&others[0].1, &vc, &vd] {
        assert_eq!(v.borrow().state, CallGroupState::In);
        assert_eq!(members_of(v), ["alice", "bob", "carol", "dave"]);
        assert_eq!(seed_of(v), seed);
    }
}

/// The heads do not seat Dave, whom one change admits and the other removes: Carol goes
/// in without him, the host is told once by name which device waits, and the change that
/// names both heads lets him in.
///
/// Would catch: everybody kept out for one; a wait nobody hears of, or hears of every
/// round.
#[tokio::test]
async fn call_a_device_the_heads_do_not_seat_waits_by_name_and_the_rest_go_in() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob"]).await;
    w.seat_devices(&["alice", "bob", "carol", "dave"]);
    w.head_without(HEAD_A, &["dave"]);
    w.head_without(HEAD_B, &["dave"]);
    note_heads(&[&a, &others[0].0], &[HEAD_A, HEAD_B], &[], 10_000).await;
    let (carol, vc) = knocks(&w, &a, "carol", 10_000).await;
    let (dave, vd) = knocks(&w, &a, "dave", 10_000).await;
    let mut told = Vec::new();
    for now in [20_000, 20_001, 30_000] {
        told.extend(waits(&a.tick(now).await));
    }
    let want = CommitWaitCause::DeviceNotSeated {
        member: "dave".into(),
        device: "dave".into(),
    };
    assert_eq!(told, vec![want], "once");
    assert_eq!(a.wire.counted(MLS_ADD_WAITS_ROSTER_HEADS), 1);
    assert_eq!(members_of(&va), ["alice", "bob", "carol"]);
    carol.tick(30_000).await;
    assert_eq!(vc.borrow().state, CallGroupState::In);
    assert_eq!(vd.borrow().state, CallGroupState::Waiting);

    note_heads(&[&a], &[HEAD_JOINED], &[], 31_000).await;
    a.tick(31_000).await;
    dave.tick(31_000).await;
    assert_eq!(vd.borrow().state, CallGroupState::In);
    assert_eq!(members_of(&va), ["alice", "bob", "carol", "dave"]);
    assert_eq!(seed_of(&vd), seed_of(&va));
}

/// The heads are read over the rows the Commit names, no more and no fewer. Dave is
/// seated by neither head, and what seats Carol is only in the past of Dave's package:
/// the Commit leaves him out, so it does not seat her either, and lets in Erin alone.
/// Alice signs from a second device, whose row names the head of her key roster.
///
/// Would catch: the package of a device left out still read for the rest, or the row
/// the signer's voice stands on not read: a Commit that no store then takes.
#[tokio::test]
async fn call_the_heads_are_read_over_the_rows_the_commit_names() {
    let w = world();
    w.seat_devices(&["alice#2", "carol", "dave", "erin"]);
    let a = device(&w, "alice#2").await;
    let va = a.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    for head in [HEAD_A, HEAD_B] {
        w.head_without(head, &["dave"]);
    }
    w.seated_by_package_of("carol", "dave");
    note_heads(&[&a], &[HEAD_A, HEAD_B], &[], 10_000).await;
    let mut asked = Vec::new();
    for name in ["carol", "dave", "erin"] {
        asked.push(knocks(&w, &a, name, 10_000).await);
    }
    let told = waits(&a.tick(20_000).await);
    let left: BTreeSet<String> = told
        .iter()
        .map(|c| match c {
            CommitWaitCause::DeviceNotSeated { device, .. } => device.clone(),
            other => panic!("only devices wait: {other:?}"),
        })
        .collect();
    assert_eq!(left, names(&["carol", "dave"]));
    assert_eq!(members_of(&va), ["alice", "erin"]);
    let (read, named) = w.last_pasts();
    assert!(named.contains(&sha(b"alice")), "the voice's row is named");
    assert_eq!(read, named);
}

/// Dave is admitted while Carol is removed. The one Commit names both heads, lets Dave
/// in and takes Carol's leaf out.
///
/// Would catch: one head named, which does not seat Dave; a removal that waits for
/// the two heads to be joined.
#[tokio::test]
async fn call_somebody_admitted_while_another_is_removed_hears_and_is_heard() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
    w.seat_devices(&["alice", "bob", "dave"]);
    w.head_without(HEAD_A, &["carol", "dave"]);
    let nodes = [&a, &others[0].0, &others[1].0];
    note_heads(&nodes, &[HEAD_A, HEAD_B], &["carol"], 10_000).await;
    let (dave, vd) = knocks(&w, &a, "dave", 10_000).await;
    let mut told = Vec::new();
    for now in [10_000, 20_000] {
        told.extend(waits(&a.tick(now).await));
    }
    others[0].0.tick(20_000).await;
    dave.tick(20_000).await;
    assert!(told.is_empty(), "nothing waits: {told:?}");
    assert_eq!(members_of(&va), ["alice", "bob", "dave"]);
    assert_eq!(vd.borrow().state, CallGroupState::In);
    let seed = seed_of(&va);
    assert!(seed.is_some());
    assert_eq!(seed_of(&vd), seed, "Dave hears");
    assert_eq!(seed_of(&others[0].1), seed, "and is heard");
    assert_eq!(w.last_named_heads(), [HEAD_A, HEAD_B]);
}

/// Two versions of the roster made at once state different groups: no Commit, not
/// even for a removal, and the host hears why, once. The later version ends it.
///
/// Would catch: one of the two picked, whose Commits another member's store never
/// takes; silence about it.
#[tokio::test]
async fn call_two_versions_with_different_groups_hold_every_commit_and_say_so() {
    let w = world();
    let (a, va, others) = in_call(&w, &["bob", "carol"]).await;
    let before = call_commits(&w, CALL).len();
    w.seat_devices(&["alice", "bob"]);
    w.head_states(HEAD_A, 1, 77);
    w.head_states(HEAD_B, 2, 77);
    let nodes = [&a, &others[0].0];
    note_heads(&nodes, &[HEAD_A, HEAD_B], &["carol"], 10_000).await;
    let mut told = Vec::new();
    for now in [10_000, 20_000, 30_000] {
        told.extend(waits(&a.tick(now).await));
    }
    assert_eq!(told, vec![CommitWaitCause::VersionsDiffer]);
    assert_eq!(call_commits(&w, CALL).len(), before);

    note_heads(&nodes, &[HEAD_JOINED], &[], 31_000).await;
    a.tick(31_000).await;
    assert_eq!(members_of(&va), ["alice", "bob"]);
}

fn read_of(
    heads: &[(u8, Option<u64>)],
    seats: &[&str],
    versions: &[(u8, u64, u64)],
) -> MlsRosterHeads {
    MlsRosterHeads {
        heads: heads
            .iter()
            .map(|&(row, gen)| MlsRosterHead {
                row: RowId([row; 32]),
                gen,
            })
            .collect(),
        seats: names(seats),
        versions: versions
            .iter()
            .map(|&(row, gen, suite)| MlsVersion {
                row: RowId([row; 32]),
                gen,
                suite,
            })
            .collect(),
    }
}

fn names(of: &[&str]) -> BTreeSet<String> {
    of.iter().map(|m| (*m).to_owned()).collect()
}

/// The order the heads are named in, and when none are.
///
/// Would catch: two committers that name the same heads in two orders; a head that
/// states the group named after one that does not; one of two groups picked.
#[test]
fn call_heads_are_named_in_one_order() {
    let rows = |r: Result<Vec<RowId>, CommitWaitCause>| {
        r.map(|h| h.iter().map(|h| h.0[0]).collect::<Vec<_>>())
    };
    let both = names(&["alice", "bob"]);

    // The highest generation first, then the smallest row, then the plain changes.
    let heads = [
        (1, None),
        (5, Some(2)),
        (4, Some(2)),
        (2, Some(1)),
        (3, None),
    ];
    let one_group = [(4, 2, 77), (5, 2, 77)];
    let read = read_of(&heads, &["alice", "bob"], &one_group);
    assert_eq!(
        rows(heads::name_heads(&read, &both)),
        Ok(vec![4, 5, 2, 1, 3])
    );
    // Nobody who stays may be without a seat there.
    let read = read_of(&heads, &["alice"], &one_group);
    assert_eq!(
        rows(heads::name_heads(&read, &both)),
        Err(CommitWaitCause::MembersNotSeated)
    );
    // Two groups stated at once, by generation or by suite: neither.
    for other in [(2, 2, 77), (2, 1, 78)] {
        let read = read_of(
            &[(1, Some(1)), (2, Some(other.1))],
            &["alice", "bob"],
            &[(1, 1, 77), other],
        );
        assert_eq!(
            rows(heads::name_heads(&read, &both)),
            Err(CommitWaitCause::VersionsDiffer)
        );
    }
}
