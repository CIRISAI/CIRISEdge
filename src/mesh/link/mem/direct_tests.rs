//! Tests of the scripted direct mode. Run with `-- mesh::link::mem::direct_tests`.

use std::time::Duration;

use super::*;
use crate::mesh::link::{DirectAnswer, DirectFailure, PathKind, REJECT_NOT_YET};

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

struct W {
    net: MemNet,
    a: Arc<MemLink>,
    b: Arc<MemLink>,
    ea: mpsc::Receiver<LinkEvent>,
    eb: mpsc::Receiver<LinkEvent>,
    la: LinkHandle,
    lb: LinkHandle,
}

async fn w() -> W {
    let net = MemNet::new(1);
    let a = net.node(A);
    let b = net.node(B);
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let la = a.dial(&Destination { hash: B }).await.unwrap();
    let LinkEvent::Up { link: lb, .. } = eb.recv().await.unwrap() else {
        panic!("Up at b");
    };
    ea.recv().await.unwrap();
    W {
        net,
        a,
        b,
        ea,
        eb,
        la,
        lb,
    }
}

async fn next(rx: &mut mpsc::Receiver<LinkEvent>) -> LinkEvent {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("an event")
        .expect("open")
}

/// An unscripted upgrade is unsupported by name, as on a layer with no direct
/// links.
#[tokio::test(start_paused = true)]
async fn an_unscripted_upgrade_is_unsupported() {
    let w = w().await;
    assert_eq!(
        w.a.propose_direct(w.la).await.unwrap_err(),
        LinkError::Unsupported
    );
    assert_eq!(LinkError::Unsupported.token(), "link_unsupported");
    assert!(w.b.retire_direct(w.lb).await.is_err());
}

/// An accepted upgrade moves both ends: `DirectUp` at both with the right
/// `proposed`, the new part size, `path_of` reads Direct, and retiring moves
/// both back with `DirectDown`. The link is never closed.
#[tokio::test(start_paused = true)]
async fn an_accepted_upgrade_moves_both_ends_and_retiring_moves_them_back() {
    let mut w = w().await;
    w.net.set_relayed(A, B, 2);
    assert_eq!(w.a.path_of(w.la, B), PathKind::Forwarded { hops: 2 });
    assert_eq!(w.a.part_size(w.la), MEM_PART_SIZE);
    w.net.script_direct(A, B, DirectScript::Accept, Some(1_321));
    w.a.propose_direct(w.la).await.unwrap();
    assert_eq!(
        next(&mut w.ea).await,
        LinkEvent::DirectUp {
            link: w.la,
            proposed: true,
            part_size: 1_321,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert_eq!(
        next(&mut w.eb).await,
        LinkEvent::DirectUp {
            link: w.lb,
            proposed: false,
            part_size: 1_321,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert_eq!(w.a.path_of(w.la, B), PathKind::Direct);
    assert_eq!(w.b.path_of(w.lb, A), PathKind::Direct);
    assert_eq!(w.a.part_size(w.la), 1_321);
    assert!(w.a.propose_direct(w.la).await.is_err(), "already direct");
    // Retire from either end.
    w.b.retire_direct(w.lb).await.unwrap();
    assert_eq!(next(&mut w.ea).await, LinkEvent::DirectDown { link: w.la });
    assert_eq!(next(&mut w.eb).await, LinkEvent::DirectDown { link: w.lb });
    assert_eq!(w.a.path_of(w.la, B), PathKind::Forwarded { hops: 2 });
    assert_eq!(w.a.part_size(w.la), MEM_PART_SIZE);
    // Data still flows on the same link.
    w.a.send(w.la, b"still here".to_vec()).await.unwrap();
    assert!(matches!(next(&mut w.eb).await, LinkEvent::Data { .. }));
    // A path that dies by itself is the same event.
    w.a.propose_direct(w.la).await.unwrap();
    next(&mut w.ea).await;
    next(&mut w.eb).await;
    w.net.direct_down(A, B);
    assert_eq!(next(&mut w.ea).await, LinkEvent::DirectDown { link: w.la });
}

/// A failed upgrade fails both ends with the scripted failure and leaves the
/// link relayed.
#[tokio::test(start_paused = true)]
async fn a_failed_upgrade_fails_both_ends_and_the_link_stays_relayed() {
    let mut w = w().await;
    w.net
        .script_direct(A, B, DirectScript::Fail(DirectFailure::PunchFailed), None);
    w.a.propose_direct(w.la).await.unwrap();
    assert_eq!(
        next(&mut w.ea).await,
        LinkEvent::DirectFailed {
            link: w.la,
            failure: DirectFailure::PunchFailed,
            proposed: true,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert_eq!(
        next(&mut w.eb).await,
        LinkEvent::DirectFailed {
            link: w.lb,
            failure: DirectFailure::PunchFailed,
            proposed: false,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert_eq!(w.a.path_of(w.la, B), PathKind::Unknown);
    assert_eq!(
        DirectFailure::PunchFailed.token(),
        "direct_failed_punch_failed"
    );
}

/// Both ends ask at once. The one that dialled the link asks on, and the other's gives way
/// and is asked, whichever was first.
#[tokio::test(start_paused = true)]
async fn of_two_that_ask_at_once_the_one_that_dialled_asks() {
    for first in [true, false] {
        let mut w = w().await;
        w.net.script_direct(A, B, DirectScript::Ask, None);
        if first {
            w.a.propose_direct(w.la).await.unwrap();
            w.b.propose_direct(w.lb).await.unwrap();
            assert_eq!(
                next(&mut w.eb).await,
                LinkEvent::DirectRequested { link: w.lb }
            );
            // Its host was proposing, and says so.
            w.b.answer_direct(w.lb, DirectAnswer::Reject).await.unwrap();
        } else {
            w.b.propose_direct(w.lb).await.unwrap();
            w.a.propose_direct(w.la).await.unwrap();
        }
        let gave = next(&mut w.eb).await;
        let glare = DirectFailure::Glare;
        assert!(
            matches!(gave, LinkEvent::DirectFailed { failure, .. } if failure == glare),
            "{gave:?}"
        );
        assert_eq!(
            next(&mut w.eb).await,
            LinkEvent::DirectRequested { link: w.lb }
        );
        w.b.answer_direct(w.lb, DirectAnswer::Accept).await.unwrap();
        assert!(matches!(next(&mut w.eb).await, LinkEvent::DirectUp { .. }));
    }
}

/// An asked upgrade raises `DirectRequested` at the peer and waits: an accept
/// moves both ends, a reject fails the proposer with `Rejected`, and an answer
/// with nothing waiting is refused.
#[tokio::test(start_paused = true)]
async fn an_asked_upgrade_waits_for_the_answer() {
    let mut w = w().await;
    w.net.script_direct(A, B, DirectScript::Ask, None);
    assert!(
        w.b.answer_direct(w.lb, DirectAnswer::Accept).await.is_err(),
        "nothing asked"
    );
    w.a.propose_direct(w.la).await.unwrap();
    assert_eq!(
        next(&mut w.eb).await,
        LinkEvent::DirectRequested { link: w.lb }
    );
    w.b.answer_direct(w.lb, DirectAnswer::Reject).await.unwrap();
    assert_eq!(
        next(&mut w.ea).await,
        LinkEvent::DirectFailed {
            link: w.la,
            failure: DirectFailure::Rejected(SCRIPTED_REJECT),
            proposed: true,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert!(
        w.b.answer_direct(w.lb, DirectAnswer::Accept).await.is_err(),
        "answered once"
    );
    // Asked again, accepted.
    w.a.propose_direct(w.la).await.unwrap();
    next(&mut w.eb).await;
    w.b.answer_direct(w.lb, DirectAnswer::Accept).await.unwrap();
    assert!(matches!(
        next(&mut w.ea).await,
        LinkEvent::DirectUp { proposed: true, .. }
    ));
    assert!(matches!(
        next(&mut w.eb).await,
        LinkEvent::DirectUp {
            proposed: false,
            ..
        }
    ));
}

/// The guard and the escalation the host sets are recorded per end, and a send
/// fails with `PathChanged` on demand without closing the link.
#[tokio::test(start_paused = true)]
async fn the_guard_and_escalation_are_recorded_and_path_changed_is_retryable() {
    let mut w = w().await;
    assert!(!w.net.upgrade_guard(A, w.la));
    assert_eq!(w.net.escalation(A, w.la), None);
    w.a.set_upgrade_guard(w.la, true);
    w.a.set_escalation(w.la, false);
    assert!(w.net.upgrade_guard(A, w.la));
    assert_eq!(w.net.escalation(A, w.la), Some(false));
    assert!(!w.net.upgrade_guard(B, w.lb), "per end");
    w.a.set_upgrade_guard(w.la, false);
    assert!(!w.net.upgrade_guard(A, w.la));
    w.net.fail_sends_with_path_changed(A, 1);
    let e = w.a.send(w.la, b"x".to_vec()).await.unwrap_err();
    assert_eq!(e, LinkError::PathChanged);
    assert_eq!(e.token(), "link_path_changed");
    w.a.send(w.la, b"x".to_vec()).await.unwrap();
    assert!(matches!(next(&mut w.eb).await, LinkEvent::Data { .. }));
    assert!(w.ea.try_recv().is_err(), "the link stayed open");
}

/// A not-yet answer reaches the proposer as `Rejected(REJECT_NOT_YET)`, which
/// is not the reason a reject carries, and the request is spent by it. Catches
/// a not-yet that goes out as a plain reject (the proposer would back off as
/// from a no).
#[tokio::test(start_paused = true)]
async fn a_not_yet_answer_reaches_the_proposer_as_its_own_reason_not_a_reject() {
    let mut w = w().await;
    w.net.script_direct(A, B, DirectScript::Ask, None);
    w.a.propose_direct(w.la).await.unwrap();
    next(&mut w.eb).await;
    w.b.answer_direct(w.lb, DirectAnswer::NotYet).await.unwrap();
    assert_eq!(
        next(&mut w.ea).await,
        LinkEvent::DirectFailed {
            link: w.la,
            failure: DirectFailure::Rejected(REJECT_NOT_YET),
            proposed: true,
            punch: crate::mesh::link::PunchStats::default()
        }
    );
    assert_ne!(REJECT_NOT_YET, SCRIPTED_REJECT);
    assert!(
        w.b.answer_direct(w.lb, DirectAnswer::Accept).await.is_err(),
        "answered once"
    );
    // The same request, asked again, can still be accepted.
    w.a.propose_direct(w.la).await.unwrap();
    next(&mut w.eb).await;
    w.b.answer_direct(w.lb, DirectAnswer::Accept).await.unwrap();
    assert!(matches!(
        next(&mut w.ea).await,
        LinkEvent::DirectUp { proposed: true, .. }
    ));
}

/// The layer's reason byte is the direct core's.
#[test]
fn the_not_yet_reason_is_the_direct_cores() {
    assert_eq!(REJECT_NOT_YET, crate::mesh::direct::REJECT_NOT_YET);
}
