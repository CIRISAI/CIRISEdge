//! A device that leaves a room (CIRISEdge#1202) over the store double of
//! [`super`]: what stays with it, and what the others do.

use super::*;

const CALL: CallId = CallId([0xC1; 32]);

/// Every record `n` keeps that names the room, its chat group or its call.
fn kept_of_the_room(n: &Node) -> Vec<String> {
    let refs = [
        GroupRef::Chat { room: room() },
        GroupRef::Call {
            room: room(),
            call: CALL,
        },
    ];
    let mut names = vec![room()];
    names.extend(refs.iter().map(|r| r.slot().unwrap()));
    n.kv.named(&names)
}

async fn three(w: &World) -> (Node, Node, Node) {
    let (a, mut o) = seated(w, &["bob", "carol"]).await;
    let c = o.pop().unwrap();
    let b = o.pop().unwrap();
    for n in [&a, &b, &c] {
        n.wire
            .note_roster(&room(), roster("alice", &[], &[]), 0)
            .await
            .unwrap();
    }
    w.seat_devices(&["alice", "bob", "carol"]);
    (a, b, c)
}

/// Would catch a person who leaves a room and whose device goes on holding it:
/// the seat's secret, the epochs of the chat or of a call, a leaf key or a
/// KeyPackage's secret kept at rest, a group that is back after a restart; and
/// a leaf that stays in the tree until somebody else acts, while the leaving
/// person's row is still on its way to the others.
#[tokio::test]
async fn leave_a_device_that_leaves_keeps_nothing_and_the_others_commit_it_out() {
    let w = world();
    let (a, mut b, c) = three(&w).await;
    b.wire.start_call_group(&room(), CALL, NOW).await.unwrap();
    b.tick(0).await;
    assert!(kept_of_the_room(&b).len() > 5, "{:?}", kept_of_the_room(&b));

    b.wire.leave_seat(&room(), NOW).await.unwrap();
    assert_eq!(kept_of_the_room(&b), Vec::<String>::new());
    assert_eq!(b.wire.counted(MLS_LEAVE_NOT_TOLD), 0);
    let out = b.tick(0).await;
    let left = |o: &MlsOut| matches!(o, MlsOut::Left { group } if group.call().is_none());
    assert!(out.iter().any(left), "{out:?}");
    assert!(matches!(
        b.wire
            .note_roster(&room(), roster("alice", &[], &[]), 0)
            .await,
        Err(MlsWireError::NoSeat)
    ));

    // The roster seats bob still: his withdrawn vouch is enough.
    let e = a.epoch().await.unwrap();
    a.tick(0).await;
    a.tick(10_000).await;
    c.tick(10_000).await;
    assert_eq!(a.members().await, ["alice", "carol"]);
    assert_eq!(c.members().await, ["alice", "carol"]);
    assert_eq!(a.epoch().await, Some(e + 1), "one Commit");

    // A restart brings nothing back, and nothing sent since is read.
    b.wire = w.open(&b.store, &b.kv).await;
    assert!(b.tick(0).await.is_empty());
    assert!(b.chat().await.is_none());
    assert_eq!(kept_of_the_room(&b), Vec::<String>::new());
}

/// Would catch a leave that a failing store turns into "not left", or one
/// that cannot be finished later: the second call clears what the first left.
#[tokio::test]
async fn leave_without_a_seat_clears_what_is_kept() {
    let w = world();
    let (_a, mut b, _c) = three(&w).await;
    // The app was closed before the host could leave: no seat after the start.
    b.wire = w.open(&b.store, &b.kv).await;
    assert!(!kept_of_the_room(&b).is_empty());
    b.wire.leave_seat(&room(), NOW).await.unwrap();
    assert_eq!(kept_of_the_room(&b), Vec::<String>::new());
    assert_eq!(b.wire.counted(MLS_SEAT_LEFT), 0, "there was no seat");
    b.wire.leave_seat(&room(), NOW).await.unwrap();
}

/// Would catch a device that drops a room on one roster head's word while the
/// store seats it still (another head may take the removal back), and one that
/// keeps the room though its member is out and the host never said so.
#[tokio::test]
async fn leave_a_removed_member_leaves_by_itself_once_the_store_reads_it_so() {
    let w = world();
    let (_a, b, _c) = three(&w).await;
    b.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    b.tick(0).await;
    assert!(b.chat().await.is_some(), "the store seats it");
    assert_eq!(b.wire.counted(MLS_SEAT_LEFT), 0);

    w.seat_devices(&["alice", "carol"]);
    b.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    let out = b.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_SEAT_LEFT), 1);
    assert_eq!(kept_of_the_room(&b), Vec::<String>::new());
}

/// Would catch a device that cannot come back after leaving: what it dropped
/// is made anew, and the marks of what it dropped do not stand in the way.
#[tokio::test]
async fn leave_a_device_that_left_can_be_invited_again() {
    let w = world();
    let (a, b, c) = three(&w).await;
    b.wire.leave_seat(&room(), NOW).await.unwrap();
    a.tick(0).await;
    a.tick(10_000).await;
    c.tick(10_000).await;
    assert_eq!(a.members().await, ["alice", "carol"]);
    b.seat(MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 20_000)
        .await
        .unwrap();
    a.tick(20_000).await;
    a.tick(30_000).await;
    b.tick(30_000).await;
    c.tick(30_000).await;
    assert_eq!(b.members().await, ["alice", "bob", "carol"]);
    assert_eq!(a.epoch().await, b.epoch().await);
}
