//! Tests of the direct-link policy. Run with `-- mesh::direct`.

use super::*;
use crate::mesh::link::REJECT_BUSY;
use crate::store_port::WaitKind;

const FWD: PathKind = PathKind::Forwarded { hops: 2 };

fn peer(n: u32) -> PeerRef {
    PeerRef::new(&format!("urn:test:peer:{n}"))
}

fn h(n: u64) -> LinkHandle {
    LinkHandle(n)
}

fn cfg() -> DirectConfig {
    DirectConfig {
        seed: 7,
        ..DirectConfig::default()
    }
}

fn attr(link: u64, p: u32, initiator: bool, path: PathKind, now_ms: u64) -> DirectEvent {
    DirectEvent::LinkAttributed {
        link: h(link),
        peer: peer(p),
        initiator,
        path,
        now_ms,
    }
}

fn answer(p: u32, a: Standing, now_ms: u64) -> DirectEvent {
    DirectEvent::Standing {
        peer: peer(p),
        answer: a,
        now_ms,
    }
}

fn tick(now_ms: u64) -> DirectEvent {
    DirectEvent::Tick { now_ms }
}

fn asks(a: &[DirectAction]) -> Vec<PeerRef> {
    a.iter()
        .filter_map(|x| match x {
            DirectAction::AskStanding { peer } => Some(peer.clone()),
            _ => None,
        })
        .collect()
}

fn proposes(a: &[DirectAction]) -> Vec<LinkHandle> {
    a.iter()
        .filter_map(|x| match x {
            DirectAction::Propose { link } => Some(*link),
            _ => None,
        })
        .collect()
}

fn answers(a: &[DirectAction]) -> Vec<(LinkHandle, Verdict)> {
    a.iter()
        .filter_map(|x| match x {
            DirectAction::Answer { link, verdict, .. } => Some((*link, *verdict)),
            _ => None,
        })
        .collect()
}

fn count(a: &[DirectAction], token: &str) -> usize {
    a.iter()
        .filter(|x| matches!(x, DirectAction::Count { token: t } if *t == token))
        .count()
}

fn wake(a: &[DirectAction]) -> Option<u64> {
    a.iter().find_map(|x| match x {
        DirectAction::WakeAt { now_ms } => Some(*now_ms),
        _ => None,
    })
}

/// The actions that are neither a count nor a wake nor a path report.
fn acts(a: &[DirectAction]) -> Vec<DirectAction> {
    a.iter()
        .filter(|x| {
            !matches!(
                x,
                DirectAction::Count { .. }
                    | DirectAction::WakeAt { .. }
                    | DirectAction::PathIs { .. }
            )
        })
        .cloned()
        .collect()
}

fn until(d: &DirectLinks, p: u32) -> u64 {
    match d.state(&peer(p)) {
        Some(PeerDirect::BackingOff { until_ms }) => until_ms,
        other => panic!("expected BackingOff, got {other:?}"),
    }
}

/// Initiator link `link` to peer `p`, forwarded, asked, answered Yes, proposed.
fn proposing(d: &mut DirectLinks, link: u64, p: u32, now: u64) {
    let a = d.on(attr(link, p, true, FWD, now));
    assert_eq!(asks(&a), vec![peer(p)]);
    let a = d.on(answer(p, Standing::Yes, now));
    assert_eq!(proposes(&a), vec![h(link)]);
}

/// Fail the proposal on `link` at `now`, and return the delay it booked.
fn fail_at(d: &mut DirectLinks, link: u64, p: u32, f: DirectFailure, now: u64) -> u64 {
    d.on(DirectEvent::Failed {
        link: h(link),
        failure: f,
        proposed: true,
        now_ms: now,
    });
    until(d, p) - now
}

/// Run `n` failures of kind `f` in a row, each retry proposed when it fires,
/// and return the delay each one booked.
fn delays(f: DirectFailure, n: usize, seed: u64) -> Vec<u64> {
    let mut d = DirectLinks::new(DirectConfig { seed, ..cfg() });
    proposing(&mut d, 1, 1, 0);
    let mut now = 1_000;
    let mut out = Vec::new();
    for i in 0..n {
        let delay = fail_at(&mut d, 1, 1, f, now);
        out.push(delay);
        now += delay;
        let a = d.on(tick(now));
        assert_eq!(asks(&a), vec![peer(1)], "retry {i} asks the store first");
        assert!(proposes(&a).is_empty(), "retry {i} waits for the answer");
        let a = d.on(answer(1, Standing::Yes, now));
        assert_eq!(proposes(&a), vec![h(1)], "retry {i} proposes on Yes");
    }
    out
}

fn within(v: u64, centre: u64) -> bool {
    v >= centre * 75 / 100 && v <= centre * 125 / 100
}

/// D1, D8, D10. Catches a core that proposes before the store has answered, or
/// that raises the guard or hands escalation after the proposal instead of
/// before it. Models: `NoEscalationWhileFalse`, `NoProposalWhileAnonymous`.
#[test]
fn a_forwarded_attributed_link_at_the_initiator_asks_standing_then_escalates_guards_and_proposes_in_order(
) {
    let mut d = DirectLinks::new(cfg());
    d.on(DirectEvent::Start { now_ms: 0 });
    let a = d.on(attr(1, 1, true, FWD, 100));
    assert_eq!(asks(&a), vec![peer(1)]);
    assert!(proposes(&a).is_empty(), "nothing is proposed before Yes");
    assert!(!a
        .iter()
        .any(|x| matches!(x, DirectAction::SetEscalation { .. })));
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Asking));
    let a = d.on(answer(1, Standing::Yes, 110));
    assert_eq!(
        acts(&a),
        vec![
            DirectAction::SetEscalation {
                link: h(1),
                allowed: true
            },
            DirectAction::Guard {
                link: h(1),
                on: true
            },
            DirectAction::Propose { link: h(1) },
        ]
    );
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Proposing));
    assert!(d.guard_on(h(1)));
}

/// D2. Catches a core that proposes on a one-hop link, on a link already
/// direct, or on a link whose path the layer cannot tell.
#[test]
fn a_neighbour_link_and_a_direct_link_are_never_proposed_on() {
    let mut d = DirectLinks::new(cfg());
    for (i, path) in [PathKind::Neighbour, PathKind::Direct, PathKind::Unknown]
        .into_iter()
        .enumerate()
    {
        let n = u32::try_from(i).unwrap_or(0);
        let a = d.on(attr(u64::from(n) + 1, n, true, path, 10));
        assert!(asks(&a).is_empty(), "{path:?}: no question asked");
        assert!(proposes(&a).is_empty(), "{path:?}: nothing proposed");
        // Why nothing was proposed is counted by the kind of link.
        let seen = match path {
            PathKind::Neighbour => SEEN_NEIGHBOUR,
            PathKind::Direct => SEEN_DIRECT,
            _ => SEEN_UNKNOWN,
        };
        assert_eq!(count(&a, seen), 1, "{path:?}: its kind is counted");
        assert_eq!(count(&a, SEEN_FORWARDED), 0, "{path:?}");
        if path == PathKind::Neighbour {
            assert_eq!(wake(&a), None, "{path:?}: nothing pending");
        }
    }
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Direct));
    assert_eq!(d.state(&peer(0)), Some(PeerDirect::Idle));
    // A later standing change for them proposes nothing either.
    let a = d.on(DirectEvent::StandingChanged {
        peer: None,
        now_ms: 1_000_000,
    });
    assert!(proposes(&a).is_empty());
    assert_eq!(d.direct_count(), 1);
}

/// D3. Catches a responder that proposes at once (both ends would propose and
/// fail together), one that waits longer than the glare wait allows, and one
/// whose yield is not cleared by the initiator's REQUEST.
#[test]
fn the_responder_yields_and_proposes_only_after_the_glare_wait_within_jitter() {
    for seed in 1..40u64 {
        let mut d = DirectLinks::new(DirectConfig { seed, ..cfg() });
        let a = d.on(attr(1, 1, false, FWD, 1_000));
        assert!(asks(&a).is_empty(), "the responder asks nothing at once");
        assert_eq!(
            d.state(&peer(1)),
            Some(PeerDirect::Yielding { since_ms: 1_000 })
        );
        let at = wake(&a).expect("a yield has a timer");
        let waited = at - 1_000;
        assert!(
            (22_500..=37_500).contains(&waited),
            "seed {seed}: yielded {waited} ms, outside 30 s plus or minus 25 percent"
        );
        let a = d.on(tick(at - 1));
        assert!(asks(&a).is_empty(), "seed {seed}: not before the wait");
        let a = d.on(tick(at));
        assert_eq!(asks(&a), vec![peer(1)], "seed {seed}: asks at the wait");
        let a = d.on(answer(1, Standing::Yes, at));
        assert_eq!(proposes(&a), vec![h(1)]);
    }
}

/// D3. Catches a responder whose yield survives the initiator's REQUEST, so it
/// proposes on top of the upgrade it is accepting.
#[test]
fn a_request_from_the_initiator_cancels_the_responders_yield() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Accepting));
    let a = d.on(answer(1, Standing::Yes, 1_100));
    assert_eq!(answers(&a), vec![(h(1), Verdict::Accept)]);
    // Long past the glare wait: nothing proposes, nothing asks.
    let a = d.on(tick(50_000));
    assert!(proposes(&a).is_empty());
    assert!(asks(&a).is_empty());
    let a = d.on(DirectEvent::Up {
        link: h(1),
        proposed: false,
        now_ms: 51_000,
    });
    assert!(proposes(&a).is_empty());
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Direct));
}

/// Catches a responder that refuses a proposal as busy because it does not
/// know the path to the proposer yet (the first seconds of a link): the
/// proposer booked a refusal and doubled its backoff for a link that could go
/// direct. A request on an unknown path is counted and answered by the store;
/// a request on a link known to be a neighbour's is still busy.
#[test]
fn a_request_on_a_link_whose_path_is_unknown_is_answered_by_the_store_not_refused_as_busy() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, PathKind::Unknown, 0));
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 10,
    });
    assert_eq!(count(&a, REQUEST_BUSY), 0);
    assert_eq!(count(&a, REQUEST_PATH_UNKNOWN), 1);
    assert!(answers(&a).is_empty(), "held for the store's answer");
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, 20));
    assert_eq!(answers(&a), vec![(h(1), Verdict::Accept)]);
    // The store's No is still a refusal on such a link.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, PathKind::Unknown, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 10,
    });
    let a = d.on(answer(1, Standing::No, 20));
    assert!(answers(&a).is_empty(), "held to its deadline");
    let a = d.on(tick(10 + 4_000));
    assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
    assert_eq!(count(&a, REQUEST_REFUSED_NO_STANDING), 1);
    // A neighbour's link has nothing to move.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, PathKind::Neighbour, 0));
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 10,
    });
    assert_eq!(answers(&a), vec![(h(1), Verdict::Reject)]);
    assert_eq!(count(&a, REQUEST_BUSY), 1);
    assert_eq!(count(&a, REQUEST_PATH_UNKNOWN), 0);
}

/// D4. Catches a core that proposes a second time to a peer on another link
/// while one is in flight, and one that keeps a proposal with no outcome for
/// ever.
#[test]
fn a_peer_with_a_proposal_in_flight_is_not_proposed_to_again_and_a_stale_proposal_is_dropped() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    let a = d.on(attr(2, 1, true, FWD, 10));
    assert!(
        asks(&a).is_empty() && proposes(&a).is_empty(),
        "one in flight"
    );
    // A request on the second link is busy, not a second upgrade.
    let a = d.on(DirectEvent::Requested {
        link: h(2),
        now_ms: 20,
    });
    assert_eq!(answers(&a), vec![(h(2), Verdict::Reject)]);
    assert_eq!(count(&a, REQUEST_BUSY), 1);
    let a = d.on(tick(59_999));
    assert_eq!(count(&a, PROPOSAL_STALE), 0);
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Proposing));
    let a = d.on(tick(60_000));
    assert_eq!(count(&a, PROPOSAL_STALE), 1);
    assert!(matches!(
        d.state(&peer(1)),
        Some(PeerDirect::BackingOff { .. })
    ));
    assert!(!d.guard_on(h(1)));
}

/// D5. Catches a punch failure that doubles, a glare that doubles, and a
/// refusal that stops doubling short of the cap. A "not yet" is one: strangers
/// who share a room get no other answer (#1274).
#[test]
fn each_failure_kind_backs_off_by_its_rule() {
    for seed in [3u64, 11, 29] {
        for d in delays(DirectFailure::PunchFailed, 3, seed) {
            assert!(within(d, 3_600_000), "punch failed is 1 h flat, got {d}");
        }
        for d in delays(DirectFailure::Glare, 4, seed) {
            assert!(within(d, 60_000), "glare is the base, got {d}");
        }
        // Every other failure doubles to the cap.
        for f in [
            DirectFailure::Rejected(0x01),
            DirectFailure::Rejected(REJECT_NOT_YET),
            DirectFailure::Timeout,
            DirectFailure::ProbeFailed,
            DirectFailure::InterfaceLost,
            DirectFailure::HeldTooLong,
            DirectFailure::PeerFellBack,
        ] {
            let v = delays(f, 8, seed);
            for (i, d) in v.iter().enumerate() {
                let want = (60_000u64 << i).min(1_800_000);
                assert!(
                    within(*d, want),
                    "{f:?} failure {i}: {d}, wanted about {want}"
                );
            }
        }
    }
}

/// D5, `RetryIsEvidenceFunction`. Catches a pair left on the relay for an hour
/// after one unlucky draw, and one that draws for ever.
#[test]
fn a_missed_punch_is_tried_again_soon_and_not_for_ever() {
    for seed in [3u64, 11, 29] {
        let v = delays(DirectFailure::PunchMissed, 5, seed);
        for (i, d) in v.iter().enumerate() {
            let want = if i < 2 { 60_000 } else { 3_600_000 };
            assert!(within(*d, want), "miss {i}: {d}, wanted about {want}");
        }
    }
}

/// D5. Catches a glare that advances the doubling: two who propose at once are
/// no refusal.
#[test]
fn a_glare_between_refusals_does_not_advance_the_doubling() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    let mut now = 1_000;
    let mut seen = Vec::new();
    for f in [
        DirectFailure::Timeout,
        DirectFailure::Glare,
        DirectFailure::Glare,
        DirectFailure::Timeout,
    ] {
        let delay = fail_at(&mut d, 1, 1, f, now);
        seen.push(delay);
        now += delay;
        d.on(tick(now));
        d.on(answer(1, Standing::Yes, now));
    }
    assert!(within(seen[0], 60_000));
    assert!(within(seen[1], 60_000), "a glare is the base");
    assert!(within(seen[2], 60_000), "a glare is the base");
    assert!(
        within(seen[3], 120_000),
        "only one refusal came before, so the second doubles once: {}",
        seen[3]
    );
}

/// D5. Catches a lost direct path that keeps its failure count, so a path that
/// worked is retried as if it never had.
#[test]
fn a_lost_direct_path_backs_off_by_the_base_with_attempts_reset() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    // Two failures build the count up.
    let mut now = 1_000;
    for _ in 0..2 {
        let delay = fail_at(&mut d, 1, 1, DirectFailure::Timeout, now);
        now += delay;
        d.on(tick(now));
        d.on(answer(1, Standing::Yes, now));
    }
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: now + 10,
    });
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Direct));
    let lost = now + 5_000;
    let a = d.on(DirectEvent::Down {
        link: h(1),
        now_ms: lost,
    });
    assert!(a.contains(&DirectAction::PathIs {
        link: h(1),
        path: FWD
    }));
    assert!(within(until(&d, 1) - lost, 60_000), "the base");
    // The count is back to zero: the next refusal is the first.
    let at = until(&d, 1);
    d.on(tick(at));
    d.on(answer(1, Standing::Yes, at));
    let delay = fail_at(&mut d, 1, 1, DirectFailure::Timeout, at + 1);
    assert!(within(delay, 60_000), "attempts were reset, got {delay}");
}

/// D12. Catches a closed link that leaves its peer backing off (the 60 s gaps
/// of the field matrix), and one that frees its peer without bound, so a
/// flapping link is proposed on every time.
#[test]
fn a_closed_link_frees_its_peer_once_per_window_and_a_second_close_backs_off_by_the_base() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: 100,
    });
    d.on(DirectEvent::LinkClosed {
        link: h(1),
        now_ms: 10_000,
    });
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle), "free release");
    // The new link is proposed on at once.
    let a = d.on(attr(2, 1, true, FWD, 10_001));
    assert_eq!(asks(&a), vec![peer(1)]);
    d.on(answer(1, Standing::Yes, 10_002));
    d.on(DirectEvent::Up {
        link: h(2),
        proposed: true,
        now_ms: 10_100,
    });
    // A second close inside the window backs off by the base.
    d.on(DirectEvent::LinkClosed {
        link: h(2),
        now_ms: 20_000,
    });
    assert!(within(until(&d, 1) - 20_000, 60_000));
    let a = d.on(attr(3, 1, true, FWD, 20_001));
    assert!(asks(&a).is_empty(), "backing off: not proposed on yet");
    let at = until(&d, 1);
    let a = d.on(tick(at));
    assert_eq!(asks(&a), vec![peer(1)], "the retry asks first");
    d.on(answer(1, Standing::Yes, at));
    d.on(DirectEvent::Up {
        link: h(3),
        proposed: true,
        now_ms: at + 100,
    });
}

/// D12. The window itself: after the base has passed since the last free
/// release, a close frees the peer again.
#[test]
fn a_close_after_the_window_is_a_free_release_again() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::LinkClosed {
        link: h(1),
        now_ms: 1_000,
    });
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle));
    proposing(&mut d, 2, 1, 1_500);
    d.on(DirectEvent::LinkClosed {
        link: h(2),
        now_ms: 1_000 + 60_000,
    });
    assert_eq!(
        d.state(&peer(1)),
        Some(PeerDirect::Idle),
        "a full window has passed"
    );
}

/// D5, model variant `coreowns` against `coreowns-cached`. Catches a core that
/// retries on the answer cached at the failure instead of asking again, and a
/// retry that goes out for a peer that has lost standing.
#[test]
fn a_retry_whose_peer_has_lost_standing_is_dropped_not_proposed() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    let delay = fail_at(&mut d, 1, 1, DirectFailure::Timeout, 1_000);
    let at = 1_000 + delay;
    let a = d.on(tick(at));
    assert_eq!(asks(&a), vec![peer(1)], "asks again before the retry");
    assert!(
        proposes(&a).is_empty(),
        "never on the answer cached at the failure"
    );
    let a = d.on(answer(1, Standing::No, at + 5));
    assert!(proposes(&a).is_empty());
    assert_eq!(count(&a, RETRY_DROPPED_NO_STANDING), 1);
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle));
    assert_eq!(wake(&a), None, "no retry is left scheduled");
    // Standing returns: a change re-asks, and then it proposes.
    let a = d.on(DirectEvent::StandingChanged {
        peer: Some(peer(1)),
        now_ms: at + 10,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, at + 11));
    assert_eq!(proposes(&a), vec![h(1)]);
}

/// D9, D8. Catches a lost standing that leaves the link direct, leaves
/// escalation on, or leaves a retry scheduled that proposes it straight back.
/// The punched link is closed and a second link to the peer keeps the path
/// (CIRISEdge#1214). Catches a core that forgets the path with the first link:
/// a person blocked then would go on seeing this node's address in use, and the
/// next try would begin while the two are direct.
#[test]
fn a_second_link_on_the_path_keeps_it_and_loses_it_with_its_standing() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: 5_000,
    });
    d.on(attr(2, 1, false, PathKind::Direct, 5_100));
    let a = d.on(DirectEvent::LinkClosed {
        link: h(1),
        now_ms: 5_200,
    });
    assert!(proposes(&a).is_empty());
    assert_eq!(
        d.state(&peer(1)),
        Some(PeerDirect::Direct),
        "the path goes on"
    );
    let a = d.on(tick(5_200 + cfg().standing_recheck_ms));
    assert_eq!(asks(&a), vec![peer(1)], "asked on");
    let a = d.on(answer(1, Standing::No, 10_300));
    assert!(acts(&a).contains(&DirectAction::Retire {
        link: h(2),
        token: RETIRED_NO_STANDING
    }));
    // And when the last link on it is closed, the peer is free as before.
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: 5_000,
    });
    d.on(attr(2, 1, false, PathKind::Direct, 5_100));
    for link in [1, 2] {
        d.on(DirectEvent::LinkClosed {
            link: h(link),
            now_ms: 5_200 + link,
        });
    }
    assert_ne!(d.state(&peer(1)), Some(PeerDirect::Direct));
}

/// Models: `DirectBound`, `DirectSettled`, `NoReproposeWithheld`.
#[test]
fn a_standing_change_to_no_retires_the_direct_link_sets_escalation_false_and_cancels_its_retry() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: 5_000,
    });
    let a = d.on(DirectEvent::StandingChanged {
        peer: Some(peer(1)),
        now_ms: 6_000,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::No, 6_001));
    assert_eq!(
        acts(&a),
        vec![
            DirectAction::SetEscalation {
                link: h(1),
                allowed: false
            },
            DirectAction::Retire {
                link: h(1),
                token: RETIRED_NO_STANDING
            },
        ],
        "the gate is withdrawn before the retire"
    );
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle));
    // The layer reports the move back; the core reads the predicate again and
    // proposes nothing.
    let a = d.on(DirectEvent::Down {
        link: h(1),
        now_ms: 6_100,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::No, 6_101));
    assert!(proposes(&a).is_empty());
    assert_eq!(wake(&a), None, "no retry is scheduled");
    for t in [100_000u64, 10_000_000] {
        let a = d.on(tick(t));
        assert!(proposes(&a).is_empty() && asks(&a).is_empty());
    }
    // When standing returns, escalation is handed true again (it changed).
    d.on(DirectEvent::StandingChanged {
        peer: Some(peer(1)),
        now_ms: 11_000_000,
    });
    let a = d.on(answer(1, Standing::Yes, 11_000_001));
    assert_eq!(
        acts(&a),
        vec![
            DirectAction::SetEscalation {
                link: h(1),
                allowed: true
            },
            DirectAction::Guard {
                link: h(1),
                on: true
            },
            DirectAction::Propose { link: h(1) },
        ]
    );
}

/// Two add each other within a few seconds (#1274): the first proposes, this node's person
/// has not accepted yet, and the answer is "not yet". It lifts the cooldown of the peer's
/// transport.
///
/// Would catch: a node that waits out a cooldown nobody has any more, or yields to a peer
/// that waits: the first call of the two went over the relay.
#[test]
fn who_said_not_yet_proposes_as_soon_as_its_person_accepts() {
    for (first, initiator) in [
        (Standing::No, false),
        (Standing::Waiting, false),
        (Standing::No, true),
    ] {
        let mut d = DirectLinks::new(cfg());
        d.on(attr(1, 1, initiator, FWD, 0));
        if initiator {
            d.on(answer(1, first, 10));
        }
        d.on(DirectEvent::Requested {
            link: h(1),
            now_ms: 1_000,
        });
        d.on(answer(1, first, 1_010));
        let a = d.on(tick(5_000));
        assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
        assert_eq!(count(&a, WAIT_PEER_COOLDOWN), 0);
        let a = d.on(answer(1, first, 5_010));
        assert!(proposes(&a).is_empty(), "never without a yes");
        let a = d.on(DirectEvent::StandingChanged {
            peer: Some(peer(1)),
            now_ms: 7_000,
        });
        assert_eq!(asks(&a), vec![peer(1)]);
        let a = d.on(answer(1, Standing::Yes, 7_005));
        assert_eq!(proposes(&a), vec![h(1)], "{first:?} {initiator}");
    }
}

/// A proposal comes before the link is attributed here, as on a slow device (#1240).
///
/// Would catch: a "no" for it, which held the link at both ends for a minute; and a node that
/// does not remember it and yields to the peer that waits.
#[test]
fn a_proposal_before_the_link_is_attributed_is_made_good_once_it_is() {
    for path in [FWD, PathKind::Unknown] {
        let mut d = DirectLinks::new(cfg());
        let a = d.on(DirectEvent::Requested {
            link: h(1),
            now_ms: 100,
        });
        assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
        let a = d.on(attr(1, 1, false, path, 400));
        assert_eq!(asks(&a), vec![peer(1)], "{path:?}: at once");
        let a = d.on(answer(1, Standing::Yes, 405));
        assert_eq!(proposes(&a), vec![h(1)], "{path:?}");
    }
    // One that closed meanwhile leaves nothing behind.
    let mut d = DirectLinks::new(cfg());
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 100,
    });
    d.on(DirectEvent::LinkClosed {
        link: h(1),
        now_ms: 200,
    });
    let a = d.on(attr(1, 1, false, FWD, 400));
    assert!(asks(&a).is_empty(), "it yields as on any other link");
}

/// The other end of the same: whoever was told "not yet" proposes again at once where its own
/// answer turns, for its transport has no cooldown either. A "no" of an older version leaves
/// one.
#[test]
fn who_was_told_not_yet_is_not_held_by_its_own_cooldown() {
    for (reason, soon) in [(REJECT_NOT_YET, true), (0x10, false)] {
        let mut d = DirectLinks::new(cfg());
        proposing(&mut d, 1, 1, 0);
        fail_at(&mut d, 1, 1, DirectFailure::Rejected(reason), 1_000);
        d.on(answer(1, Standing::No, 2_000));
        d.on(answer(1, Standing::Yes, 3_000));
        let state = d.state(&peer(1));
        match (soon, state) {
            (true, Some(PeerDirect::Asking)) => {}
            (false, Some(PeerDirect::BackingOff { .. })) => assert!(until(&d, 1) >= 60_000),
            _ => panic!("{reason}: {state:?}"),
        }
    }
}

/// The peer proposed, this node took it, and the try failed: the cooldown of the peer's
/// transport stands, and it refuses every proposal on the link for 60 s after its own.
///
/// Would catch: a node that proposes into it when its network changes, is refused as busy, and
/// backs off again.
#[test]
fn after_a_try_of_the_peers_that_failed_its_cooldown_is_waited_out() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    let a = d.on(answer(1, Standing::Yes, 1_010));
    assert_eq!(answers(&a), vec![(h(1), Verdict::Accept)]);
    d.on(DirectEvent::Failed {
        link: h(1),
        failure: DirectFailure::PunchMissed,
        proposed: false,
        now_ms: 3_000,
    });
    d.on(DirectEvent::NetworkChanged { now_ms: 4_000 });
    let soon = until(&d, 1);
    assert!(soon <= 7_000, "{soon}");
    let a = d.on(tick(soon));
    assert_eq!(count(&a, WAIT_PEER_COOLDOWN), 1, "the wait is counted");
    let not_before = 1_000 + 60_000 + COOLDOWN_MARGIN_MS;
    assert_eq!(wake(&a), Some(not_before));
    let a = d.on(tick(not_before - 1));
    assert!(asks(&a).is_empty(), "still inside the peer's cooldown");
    // At its end the store is asked and the link is proposed on at once.
    let a = d.on(tick(not_before));
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, not_before + 5));
    assert_eq!(proposes(&a), vec![h(1)]);
}

/// Catches a responder that, accepting long after the peer's last proposal,
/// still waits the 30 s glare wait: the peer is backing off, not proposing,
/// so the wait only delays the link.
#[test]
fn a_responder_past_the_peers_cooldown_proposes_without_the_glare_wait() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    d.on(answer(1, Standing::No, 1_010));
    d.on(tick(5_000));
    let a = d.on(answer(1, Standing::No, 5_005));
    assert!(proposes(&a).is_empty(), "still no standing");
    // Accepted later: asked at once, proposed at once.
    let a = d.on(DirectEvent::StandingChanged {
        peer: Some(peer(1)),
        now_ms: 200_000,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    assert_eq!(count(&a, WAIT_PEER_COOLDOWN), 0);
    let a = d.on(answer(1, Standing::Yes, 200_005));
    assert_eq!(proposes(&a), vec![h(1)]);
}

/// Catches a proposer that reads the peer's busy ("not now": an upgrade in
/// flight or the link's proposal cooldown) as a refusal and doubles its
/// backoff toward 30 minutes.
#[test]
fn a_busy_rejection_is_retried_at_the_base_without_doubling() {
    for (i, delay) in delays(DirectFailure::Rejected(REJECT_BUSY), 4, 3)
        .into_iter()
        .enumerate()
    {
        assert!(within(delay, 60_000), "busy {i}: {delay} is the base");
    }
    assert_eq!(
        DirectFailure::Rejected(REJECT_BUSY).token(),
        "direct_failed_rejected_busy"
    );
}

/// D8. Catches a core that hands escalation on every proposal instead of only
/// when it changes.
#[test]
fn escalation_is_handed_only_when_it_changes() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    let delay = fail_at(&mut d, 1, 1, DirectFailure::Timeout, 1_000);
    let at = 1_000 + delay;
    d.on(tick(at));
    let a = d.on(answer(1, Standing::Yes, at));
    assert_eq!(proposes(&a), vec![h(1)]);
    assert!(
        !a.iter()
            .any(|x| matches!(x, DirectAction::SetEscalation { .. })),
        "already true: not handed again"
    );
}

/// D7. Catches a core that holds a request on a link no one has attributed (it
/// has no peer to ask about), or that accepts it.
#[test]
fn a_request_on_an_unattributed_link_is_answered_not_yet_at_once() {
    let mut d = DirectLinks::new(cfg());
    let a = d.on(DirectEvent::Requested {
        link: h(99),
        now_ms: 5,
    });
    assert_eq!(answers(&a), vec![(h(99), Verdict::NotYet)]);
    assert_eq!(count(&a, REQUEST_UNATTRIBUTED), 1);
    assert!(asks(&a).is_empty());
    assert_eq!(d.held_count(), 0);
    assert_eq!(wake(&a), None);
}

/// D7. Catches a request from a peer whose standing is `Waiting` that is
/// refused at once (two members never join a call at the same instant), one
/// that is never asked again, and one that outlives the 4 s window.
#[test]
fn a_request_from_a_peer_whose_standing_is_waiting_is_held_and_accepted_when_yes_arrives_within_4s()
{
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    assert!(answers(&a).is_empty(), "held, not answered");
    d.on(answer(1, Standing::Waiting, 1_010));
    let a = d.on(tick(1_250));
    assert_eq!(asks(&a), vec![peer(1)], "asked again every 250 ms");
    let a = d.on(answer(1, Standing::Yes, 4_999));
    assert_eq!(
        acts(&a),
        vec![
            DirectAction::SetEscalation {
                link: h(1),
                allowed: true
            },
            DirectAction::Guard {
                link: h(1),
                on: true
            },
            DirectAction::Answer {
                link: h(1),
                verdict: Verdict::Accept,
                why: None
            },
        ]
    );
    assert_eq!(d.held_count(), 0);
    assert!(d.guard_on(h(1)));
}

/// D7, `WaitNotBackedOffAsRefusal`. Catches a held request whose store never
/// said, answered with a plain rejection: the cooldown on the link would hold the proposal
/// this node makes once it can say yes. And an answer that tells a stranger whether they are
/// blocked or not known: a no is answered alike, and only counted by its own name.
#[test]
fn a_held_request_not_answered_by_4s_is_answered_not_yet_and_so_is_a_no() {
    // The store never said.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    d.on(answer(1, Standing::Waiting, 1_100));
    let a = d.on(tick(4_999));
    assert!(answers(&a).is_empty(), "inside the window");
    let a = d.on(tick(5_000));
    assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
    assert_eq!(count(&a, REQUEST_NOT_YET), 1);
    assert_eq!(d.held_count(), 0);
    // The store said No.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    d.on(answer(1, Standing::No, 1_100));
    let a = d.on(tick(4_999));
    assert!(answers(&a).is_empty(), "after the same time as well");
    let a = d.on(tick(5_000));
    assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
    assert_eq!(count(&a, REQUEST_REFUSED_NO_STANDING), 1);
    // A store that never answered at all reads as waiting.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 0,
    });
    let a = d.on(tick(4_000));
    assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
}

/// D10. Catches a guard that outlives its bound whatever happens, one that
/// ends before the outcome, and one that an outcome leaves on. Covers the
/// propose side, the accept side, and each outcome.
#[test]
fn the_guard_is_on_from_propose_or_accept_until_the_outcome_and_off_by_54s_whatever_happens() {
    // Propose side, no outcome: off at exactly 54 s.
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 1_000);
    assert!(d.guard_on(h(1)));
    let a = d.on(tick(1_000 + 53_999));
    assert!(d.guard_on(h(1)) && count(&a, GUARD_EXPIRED) == 0);
    let a = d.on(tick(1_000 + 54_000));
    assert!(a.contains(&DirectAction::Guard {
        link: h(1),
        on: false
    }));
    assert_eq!(count(&a, GUARD_EXPIRED), 1);
    assert!(!d.guard_on(h(1)));
    // Accept side.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 100,
    });
    d.on(answer(1, Standing::Yes, 110));
    assert!(d.guard_on(h(1)));
    let a = d.on(tick(110 + 54_000));
    assert!(!d.guard_on(h(1)));
    assert_eq!(count(&a, GUARD_EXPIRED), 1);
    // Each outcome turns it off at once.
    for outcome in 0..3 {
        let mut d = DirectLinks::new(cfg());
        proposing(&mut d, 1, 1, 0);
        let ev = match outcome {
            0 => DirectEvent::Up {
                link: h(1),
                proposed: true,
                now_ms: 500,
            },
            1 => DirectEvent::Failed {
                link: h(1),
                failure: DirectFailure::Timeout,
                proposed: true,
                now_ms: 500,
            },
            _ => DirectEvent::ProposeRefused {
                link: h(1),
                now_ms: 500,
            },
        };
        let a = d.on(ev);
        assert!(
            a.contains(&DirectAction::Guard {
                link: h(1),
                on: false
            }),
            "outcome {outcome}"
        );
        assert!(!d.guard_on(h(1)));
    }
}

/// D1, D5. A store that cannot answer reads as `Waiting`, never `No` and never
/// `Yes`. Catches a driver that books an unavailable store as a refusal, and a
/// core that treats `Waiting` as either.
#[test]
fn a_store_that_is_unavailable_reads_as_waiting_and_never_as_no() {
    assert_eq!(
        standing_of(&Err(PortError::Unavailable("busy".into()))),
        Standing::Waiting
    );
    assert_eq!(
        standing_of(&Err(PortError::Corrupt("bad".into()))),
        Standing::Waiting
    );
    assert_eq!(standing_of(&Ok(MayShow::Yes)), Standing::Yes);
    assert_eq!(standing_of(&Ok(MayShow::No)), Standing::No);
    assert_eq!(
        standing_of(&Ok(MayShow::Waiting(WaitKind::Other("room".into())))),
        Standing::Waiting
    );
    // In the core: Waiting proposes nothing, counts no refusal, and is asked
    // again at the recheck cadence until the store says.
    let mut d = DirectLinks::new(cfg());
    let a = d.on(attr(1, 1, true, FWD, 0));
    assert_eq!(count(&a, SEEN_FORWARDED), 1, "a forwarded link is counted");
    // The same link attributed again is not a second link.
    let a = d.on(attr(1, 1, true, FWD, 5));
    assert_eq!(count(&a, SEEN_FORWARDED), 0);
    let a = d.on(answer(1, Standing::Waiting, 10));
    assert!(proposes(&a).is_empty());
    assert_eq!(count(&a, STANDING_WAITING), 1, "a wait is counted");
    assert_eq!(count(&a, SKIPPED_NO_STANDING), 0);
    assert_eq!(count(&a, RETRY_DROPPED_NO_STANDING), 0);
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Asking));
    assert_eq!(wake(&a), Some(10 + 5_000));
    let a = d.on(tick(5_010));
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, 5_020));
    assert_eq!(proposes(&a), vec![h(1)]);
}

/// D1. A `No` is final for the ask: counted, nothing proposed, left idle, and a
/// standing change asks again.
#[test]
fn a_no_skips_the_proposal_and_a_standing_change_asks_again() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, true, FWD, 0));
    let a = d.on(answer(1, Standing::No, 10));
    assert_eq!(count(&a, SKIPPED_NO_STANDING), 1);
    assert!(proposes(&a).is_empty());
    assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle));
    assert_eq!(wake(&a), None);
    let a = d.on(DirectEvent::StandingChanged {
        peer: Some(peer(1)),
        now_ms: 20,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
}

/// D18. Catches a peer table that grows without bound, one that evicts a peer
/// that has a link, and held requests past 64.
#[test]
fn the_peer_table_never_exceeds_4096_the_held_requests_never_exceed_64_and_the_65th_is_rejected() {
    // Peers: with links they are never evicted, so the 4,097th is refused.
    let mut d = DirectLinks::new(DirectConfig {
        max_links: 10_000,
        proposing: false,
        ..cfg()
    });
    for i in 0..4_096u32 {
        d.on(attr(u64::from(i) + 1, i, true, FWD, 1));
    }
    assert_eq!(d.peer_count(), 4_096);
    let a = d.on(attr(9_000, 5_000, true, FWD, 2));
    assert_eq!(count(&a, PEERS_FULL), 1);
    assert_eq!(d.peer_count(), 4_096);
    // Peers with no link are evicted, least recently touched first.
    let mut d = DirectLinks::new(DirectConfig {
        proposing: false,
        ..cfg()
    });
    for i in 0..4_200u32 {
        let l = u64::from(i) + 1;
        d.on(attr(l, i, true, FWD, 1));
        d.on(DirectEvent::LinkClosed {
            link: h(l),
            now_ms: 2,
        });
        assert!(d.peer_count() <= 4_096, "peer {i}");
    }
    assert_eq!(d.peer_count(), 4_096);
    assert_eq!(d.state(&peer(0)), None, "the oldest was evicted");
    assert!(d.state(&peer(4_199)).is_some());
    // Links.
    let mut d = DirectLinks::new(DirectConfig {
        max_links: 3,
        ..cfg()
    });
    for i in 0..3u32 {
        d.on(attr(u64::from(i) + 1, i, false, FWD, 1));
    }
    let a = d.on(attr(10, 10, false, FWD, 1));
    assert_eq!(count(&a, LINKS_FULL), 1);
    // Held requests.
    let mut d = DirectLinks::new(cfg());
    for i in 0..65u32 {
        d.on(attr(u64::from(i) + 1, i, false, FWD, 0));
    }
    for i in 0..64u32 {
        let a = d.on(DirectEvent::Requested {
            link: h(u64::from(i) + 1),
            now_ms: 10,
        });
        assert!(answers(&a).is_empty(), "request {i} is held");
    }
    assert_eq!(d.held_count(), 64);
    let a = d.on(DirectEvent::Requested {
        link: h(65),
        now_ms: 10,
    });
    assert_eq!(answers(&a), vec![(h(65), Verdict::Reject)]);
    assert_eq!(count(&a, HELD_FULL), 1);
    assert_eq!(d.held_count(), 64);
}

/// The one-wake rule. Catches a call that returns two wakes, a wake that is not
/// in the future, a missing wake while something is pending, and a wake when
/// nothing is.
#[test]
fn every_call_returns_exactly_one_wake_for_the_earliest_timer_and_none_when_nothing_is_pending() {
    let mut d = DirectLinks::new(cfg());
    let check = |d: &mut DirectLinks, ev: DirectEvent, now: u64, want: Option<u64>| {
        let a = d.on(ev);
        let wakes: Vec<u64> = a
            .iter()
            .filter_map(|x| match x {
                DirectAction::WakeAt { now_ms } => Some(*now_ms),
                _ => None,
            })
            .collect();
        assert!(wakes.len() <= 1, "at most one wake: {wakes:?}");
        assert!(
            wakes.is_empty() || matches!(a.last(), Some(DirectAction::WakeAt { .. })),
            "the wake is last"
        );
        for w in &wakes {
            assert!(*w > now, "wake {w} is in the future of {now}");
        }
        assert_eq!(wakes.first().copied(), want);
        a
    };
    check(&mut d, DirectEvent::Start { now_ms: 0 }, 0, None);
    check(&mut d, attr(1, 0, true, PathKind::Neighbour, 0), 0, None);
    // Asking has no timer; Yes starts the guard (54 s) and the stale bound (60 s).
    check(&mut d, attr(2, 1, true, FWD, 100), 100, None);
    let now = 110;
    check(
        &mut d,
        answer(1, Standing::Yes, now),
        now,
        Some(110 + 54_000),
    );
    // The guard ends: the stale bound is next.
    check(&mut d, tick(110 + 54_000), 110 + 54_000, Some(110 + 60_000));
    // Up: the standing recheck is the only timer.
    let now = 60_000;
    check(
        &mut d,
        DirectEvent::Up {
            link: h(2),
            proposed: true,
            now_ms: now,
        },
        now,
        Some(now + 5_000),
    );
    // The recheck asks again and re-arms.
    let now = now + 5_000;
    check(&mut d, tick(now), now, Some(now + 5_000));
    // Closing the only direct link leaves nothing pending.
    let now = now + 1;
    check(
        &mut d,
        DirectEvent::LinkClosed {
            link: h(2),
            now_ms: now,
        },
        now,
        None,
    );
    // Two timers: the earlier wins.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 100,
    });
    let a = d.on(tick(100));
    assert_eq!(wake(&a), Some(350), "the poll comes before the deadline");
}

/// D11. Catches a stalled direct link that is not retired, one that is
/// proposed on again at once, and a stall on a link that is not direct that
/// the core tries to retire (the stall guard closes those).
#[test]
fn a_stalled_direct_link_is_retired_to_the_relay_and_backs_off_by_the_base() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: true,
        now_ms: 100,
    });
    let a = d.on(DirectEvent::StalledDirect {
        link: h(1),
        now_ms: 40_000,
    });
    assert!(a.contains(&DirectAction::Retire {
        link: h(1),
        token: RETIRED_STALLED
    }));
    assert!(within(until(&d, 1) - 40_000, 60_000));
    let a = d.on(DirectEvent::Down {
        link: h(1),
        now_ms: 40_100,
    });
    assert!(asks(&a).is_empty(), "the backoff holds after the move back");
    // A stall on a relayed link is not the core's to retire.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, true, FWD, 0));
    let a = d.on(DirectEvent::StalledDirect {
        link: h(1),
        now_ms: 5,
    });
    assert!(!a.iter().any(|x| matches!(x, DirectAction::Retire { .. })));
    assert_eq!(count(&a, STALL_NOT_DIRECT), 1);
}

/// D14. Catches a core that proposes with no facilitator, or answers a request
/// it cannot probe for, or fails to say so by name.
#[test]
fn proposing_with_no_facilitator_proposes_nothing_and_counts_it_by_name() {
    let mut d = DirectLinks::new(DirectConfig {
        has_facilitator: false,
        ..cfg()
    });
    let a = d.on(attr(1, 1, true, FWD, 0));
    assert_eq!(count(&a, OFF_NO_FACILITATOR), 1);
    assert!(asks(&a).is_empty() && proposes(&a).is_empty());
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1,
    });
    assert_eq!(answers(&a), vec![(h(1), Verdict::Reject)]);
    assert_eq!(count(&a, REQUEST_NO_FACILITATOR), 1);
}

/// D7. Proposing and accepting are switches of their own.
#[test]
fn proposing_off_proposes_nothing_and_accepting_off_refuses_every_request() {
    let mut d = DirectLinks::new(DirectConfig {
        proposing: false,
        accepting: false,
        ..cfg()
    });
    let a = d.on(attr(1, 1, true, FWD, 0));
    assert!(asks(&a).is_empty() && proposes(&a).is_empty());
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1,
    });
    assert_eq!(answers(&a), vec![(h(1), Verdict::Reject)]);
    assert_eq!(count(&a, REQUEST_REFUSED_OFF), 1);
    // Accepting on, proposing off: still answers.
    let mut d = DirectLinks::new(DirectConfig {
        proposing: false,
        ..cfg()
    });
    d.on(attr(1, 1, false, FWD, 0));
    let a = d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
}

/// D5. A refused `propose_direct` (the layer's cooldown or busy) is not a
/// failure of the peer: the base, no doubling.
#[test]
fn a_proposal_the_layer_refuses_is_retried_at_the_base_without_doubling() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    let mut now = 100;
    for _ in 0..3 {
        d.on(DirectEvent::ProposeRefused {
            link: h(1),
            now_ms: now,
        });
        let delay = until(&d, 1) - now;
        assert!(within(delay, 60_000), "got {delay}");
        now += delay;
        d.on(tick(now));
        d.on(answer(1, Standing::Yes, now));
    }
}

/// D4, D7. A request whose upgrade fails is retried by the rules of the
/// failure, and the responder yields again before it proposes.
#[test]
fn a_failed_accept_backs_off_and_the_responder_yields_again_before_it_retries() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 10,
    });
    d.on(answer(1, Standing::Yes, 20));
    d.on(DirectEvent::Failed {
        link: h(1),
        failure: DirectFailure::PunchFailed,
        proposed: false,
        now_ms: 5_000,
    });
    assert!(within(until(&d, 1) - 5_000, 3_600_000));
    let at = until(&d, 1);
    let a = d.on(tick(at));
    assert!(asks(&a).is_empty(), "the responder yields first");
    assert!(matches!(
        d.state(&peer(1)),
        Some(PeerDirect::Yielding { .. })
    ));
}

/// An event for a link the core does not track is counted, never a panic and
/// never a state change.
#[test]
fn events_for_an_unknown_link_are_counted_and_change_nothing() {
    let mut d = DirectLinks::new(cfg());
    for ev in [
        DirectEvent::Up {
            link: h(9),
            proposed: true,
            now_ms: 1,
        },
        DirectEvent::Failed {
            link: h(9),
            failure: DirectFailure::Timeout,
            proposed: true,
            now_ms: 1,
        },
        DirectEvent::Down {
            link: h(9),
            now_ms: 1,
        },
        DirectEvent::StalledDirect {
            link: h(9),
            now_ms: 1,
        },
    ] {
        let a = d.on(ev);
        assert_eq!(count(&a, EVENT_UNKNOWN_LINK), 1);
    }
    assert_eq!(d.peer_count(), 0);
    d.on(DirectEvent::LinkClosed {
        link: h(9),
        now_ms: 2,
    });
    d.on(DirectEvent::ProposeRefused {
        link: h(9),
        now_ms: 2,
    });
}

/// D3, D4. Two ends that both want the link direct: the initiator proposes at
/// once, the responder asks nothing for the glare wait, so exactly one
/// proposal exists in the first half minute.
#[test]
fn simultaneous_wants_produce_one_proposal_from_the_initiator() {
    let mut init = DirectLinks::new(cfg());
    let mut resp = DirectLinks::new(DirectConfig { seed: 9, ..cfg() });
    let a = init.on(attr(1, 1, true, FWD, 0));
    let b = resp.on(attr(7, 2, false, FWD, 0));
    assert_eq!(asks(&a).len(), 1);
    assert!(asks(&b).is_empty());
    let a = init.on(answer(1, Standing::Yes, 0));
    assert_eq!(proposes(&a).len(), 1);
    // The responder is idle for at least 22.5 s.
    let b = resp.on(tick(22_499));
    assert!(proposes(&b).is_empty() && asks(&b).is_empty());
}

/// D6 and the model's `RetryOffBeforeRetire`. The core owns every proposal:
/// the only `Propose` it ever emits follows a `Standing` it was just given, so
/// no timer alone proposes (leviculum's background retry is off).
#[test]
fn no_timer_ever_proposes_without_a_fresh_standing_answer() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::Failed {
        link: h(1),
        failure: DirectFailure::Timeout,
        proposed: true,
        now_ms: 500,
    });
    let mut now = 500;
    for _ in 0..200 {
        now += 30_000;
        let a = d.on(tick(now));
        assert!(proposes(&a).is_empty(), "a tick proposed at {now}");
        if !asks(&a).is_empty() {
            let a = d.on(answer(1, Standing::No, now));
            assert!(proposes(&a).is_empty());
            return;
        }
    }
    panic!("the retry never asked within 200 ticks");
}

/// Catches a pair left relayed after the second person accepts (#1149): the
/// refusing node is the link's responder and holds no path to the proposer,
/// so it never proposed, and the pair waited out the proposer's doubled
/// backoff. The peer's request is its word that the link is forwarded: once
/// the store turns to Yes this node asks and proposes. A link nobody asked about stays unproposed, and a No still
/// proposes nothing.
#[test]
fn a_responder_that_refused_on_an_unknown_path_proposes_when_its_answer_turns_to_yes() {
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, PathKind::Unknown, 0));
    assert_eq!(d.why(&peer(1)), Some(NotDirect::PathUnknown));
    d.on(DirectEvent::StandingChanged {
        peer: None,
        now_ms: 500,
    });
    let a = d.on(tick(900));
    assert!(asks(&a).is_empty(), "nobody asked: not proposed on");
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 1_000,
    });
    d.on(answer(1, Standing::No, 1_010));
    let a = d.on(tick(5_000));
    assert_eq!(answers(&a), vec![(h(1), Verdict::NotYet)]);
    assert_eq!(d.why(&peer(1)), Some(NotDirect::NoStanding));
    // Asked once more, and still No: nothing is proposed.
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::No, 5_005));
    assert!(proposes(&a).is_empty());
    // The person accepts: asked and proposed at once.
    let a = d.on(DirectEvent::StandingChanged {
        peer: None,
        now_ms: 90_000,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, 90_005));
    assert_eq!(proposes(&a), vec![h(1)]);
    assert_eq!(d.why(&peer(1)), Some(NotDirect::InProgress));
}

/// Catches a status that hides which side said no: the peer's refusal reads as
/// a booked retry with the peer's reason, this node's own No or wait as its
/// own standing, and a direct peer gives no reason.
#[test]
fn why_names_the_side_and_the_reason_a_peer_is_not_direct() {
    let mut d = DirectLinks::new(cfg());
    assert_eq!(d.why(&peer(1)), Some(NotDirect::NoLink));
    d.on(attr(1, 1, true, FWD, 0));
    assert_eq!(d.why(&peer(1)), Some(NotDirect::Starting));
    d.on(answer(1, Standing::Waiting, 5));
    assert_eq!(d.why(&peer(1)), Some(NotDirect::StandingWaiting));
    d.on(tick(5_005));
    d.on(answer(1, Standing::Yes, 5_010));
    let delay = fail_at(&mut d, 1, 1, DirectFailure::Rejected(1), 6_000);
    assert_eq!(
        d.why(&peer(1)),
        Some(NotDirect::BackingOff {
            failure: Some(DirectFailure::Rejected(1)),
            retry_in_ms: delay,
        })
    );
    d.on(DirectEvent::Up {
        link: h(1),
        proposed: false,
        now_ms: 7_000,
    });
    assert_eq!(d.why(&peer(1)), None);
    // Near, and without a facilitator.
    d.on(attr(2, 2, true, PathKind::Neighbour, 7_000));
    assert_eq!(d.why(&peer(2)), Some(NotDirect::Neighbour));
    let mut d = DirectLinks::new(DirectConfig {
        has_facilitator: false,
        ..cfg()
    });
    d.on(attr(1, 1, true, FWD, 0));
    assert_eq!(d.why(&peer(1)), Some(NotDirect::NoFacilitator));
}

fn changed(p: u32, now_ms: u64) -> DirectEvent {
    DirectEvent::StandingChanged {
        peer: Some(peer(p)),
        now_ms,
    }
}

/// CIRISEdge#1149. Catches a peer left in the hour of a failed punch after its
/// person accepted the contact: a turn to Yes ends the wait, as soon as this
/// node's own transport takes another proposal, and the store is asked again
/// before anything is proposed. An answer that was Yes all along ends nothing.
#[test]
fn a_turn_to_yes_ends_a_wait_and_an_unchanged_yes_does_not() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    fail_at(&mut d, 1, 1, DirectFailure::PunchFailed, 1_000);
    let hour = until(&d, 1);
    let a = d.on(changed(1, 2_000));
    assert_eq!(asks(&a), vec![peer(1)], "a change is read in a wait too");
    d.on(answer(1, Standing::Yes, 2_001));
    assert_eq!(until(&d, 1), hour, "Yes before and Yes now: nothing turned");
    d.on(changed(1, 3_000));
    d.on(answer(1, Standing::No, 3_001));
    assert_eq!(until(&d, 1), hour);
    d.on(changed(1, 4_000));
    let a = d.on(answer(1, Standing::Yes, 4_001));
    assert_eq!(count(&a, WAKE_STANDING), 1);
    assert!(proposes(&a).is_empty(), "never on the answer that woke it");
    let cooled = d.cfg.peer_cooldown_ms + COOLDOWN_MARGIN_MS;
    assert!(until(&d, 1) <= cooled + 10, "{}", until(&d, 1));
    let a = d.on(tick(until(&d, 1)));
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, cooled + 100));
    assert_eq!(proposes(&a), vec![h(1)]);
}

/// Catches a wait that is never shown to be one: from every phase a Waiting
/// answer neither proposes nor accepts.
#[test]
fn a_waiting_answer_never_proposes_and_never_accepts() {
    // Before a proposal, and again on every re-ask.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, true, FWD, 0));
    let mut now = 1;
    for _ in 0..200 {
        let a = d.on(answer(1, Standing::Waiting, now));
        assert!(proposes(&a).is_empty() && answers(&a).is_empty());
        now = wake(&a).expect("it is asked again");
        let a = d.on(tick(now));
        assert!(proposes(&a).is_empty() && answers(&a).is_empty());
    }
    // On the peer's request.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, false, FWD, 0));
    d.on(DirectEvent::Requested {
        link: h(1),
        now_ms: 10,
    });
    for t in (20..6_000).step_by(100) {
        let mut a = d.on(answer(1, Standing::Waiting, t));
        a.extend(d.on(tick(t)));
        assert!(proposes(&a).is_empty());
        assert!(answers(&a).iter().all(|(_, v)| *v == Verdict::NotYet));
    }
    // In a wait, after a No.
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    fail_at(&mut d, 1, 1, DirectFailure::PunchFailed, 1_000);
    let hour = until(&d, 1);
    d.on(answer(1, Standing::No, 2_000));
    let a = d.on(answer(1, Standing::Waiting, 3_000));
    assert!(proposes(&a).is_empty());
    assert_eq!(until(&d, 1), hour, "a Waiting is no turn to Yes");
}

/// Catches a direct link that lives on for good on a store that can no longer
/// say Yes, a clock that repeated questions, a lost path or a No restart, and a
/// wait read as a No.
#[test]
fn a_direct_link_outlives_its_last_yes_by_the_bound_and_goes_under_its_own_name() {
    let retired = |a: &[DirectAction]| -> Vec<&'static str> {
        a.iter()
            .filter_map(|x| match x {
                DirectAction::Retire { token, .. } => Some(*token),
                _ => None,
            })
            .collect()
    };
    let direct = || {
        let mut d = DirectLinks::new(cfg());
        proposing(&mut d, 1, 1, 0);
        d.on(DirectEvent::Up {
            link: h(1),
            proposed: true,
            now_ms: 100,
        });
        d
    };
    let max = cfg().waiting_max_ms;
    let mut d = direct();
    // The first Waiting starts the clock; none after it starts it again.
    let mut t = 1_000;
    while t < 1_000 + max {
        let a = d.on(answer(1, Standing::Waiting, t));
        assert!(retired(&a).is_empty(), "at {t}");
        assert_eq!(d.state(&peer(1)), Some(PeerDirect::Direct));
        d.on(changed(1, t + 1));
        t += 4_999;
    }
    let a = d.on(tick(1_000 + max));
    assert_eq!(retired(&a), [RETIRED_STANDING_WAITING]);
    // Back on the relay it is asked about on, and not proposed on until Yes.
    let now = 1_000 + max + 10;
    let a = d.on(DirectEvent::Down {
        link: h(1),
        now_ms: now,
    });
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Waiting, now + 1));
    assert!(proposes(&a).is_empty());
    assert_eq!(d.why(&peer(1)), Some(NotDirect::StandingWaiting));
    let a = d.on(answer(1, Standing::Yes, now + 2));
    assert_eq!(proposes(&a), vec![h(1)]);

    // A Yes in between clears the clock.
    let mut d = direct();
    d.on(answer(1, Standing::Waiting, 1_000));
    d.on(answer(1, Standing::Yes, max));
    d.on(answer(1, Standing::Waiting, max + 1_000));
    assert!(retired(&d.on(tick(max + 2_000))).is_empty());
    assert_eq!(
        retired(&d.on(tick(max * 2 + 1_000))),
        [RETIRED_STANDING_WAITING]
    );

    // A No is not waited out.
    let mut d = direct();
    d.on(answer(1, Standing::Waiting, 1_000));
    let a = d.on(answer(1, Standing::No, 1_001));
    assert_eq!(retired(&a), [RETIRED_NO_STANDING]);
}

/// Catches a node that moved to another network and waits out the failures of
/// the old one, and one whose flapping network punches every time.
#[test]
fn a_network_change_ends_the_waits_once_per_window() {
    let mut d = DirectLinks::new(cfg());
    for p in 1..=20u32 {
        proposing(&mut d, u64::from(p), p, 0);
        fail_at(&mut d, u64::from(p), p, DirectFailure::PunchFailed, 1_000);
    }
    // Long after the cooldown of those proposals.
    let t = 600_000;
    d.on(DirectEvent::NetworkChanged { now_ms: t });
    let spread = d.cfg.network_spread_ms;
    let at: std::collections::BTreeSet<u64> = (1..=20).map(|p| until(&d, p)).collect();
    assert!(at.iter().all(|u| (t..t + spread).contains(u)), "{at:?}");
    assert!(at.len() > 10, "they do not all start together: {at:?}");
    // The network flaps every second for ten minutes: peer 1 is proposed to
    // once a window, and each proposal fails.
    let (mut now, mut proposals) = (t, 0u32);
    while now < t + 600_000 {
        now += 1_000;
        let mut a = d.on(DirectEvent::NetworkChanged { now_ms: now });
        a.extend(d.on(tick(now)));
        if asks(&a).contains(&peer(1)) {
            let a = d.on(answer(1, Standing::Yes, now));
            if proposes(&a).contains(&h(1)) {
                proposals += 1;
                d.on(DirectEvent::Failed {
                    link: h(1),
                    failure: DirectFailure::PunchFailed,
                    proposed: true,
                    now_ms: now,
                });
            }
        }
    }
    assert!((8..=11).contains(&proposals), "{proposals} in ten windows");
}

/// Catches the far end of a network change waiting out its hour: it sees only
/// that the peer is back on a new link. And a punch that the change itself
/// broke being held against the new network.
#[test]
fn a_peer_back_on_a_new_link_and_a_try_the_change_broke_start_afresh() {
    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    fail_at(&mut d, 1, 1, DirectFailure::PunchFailed, 1_000);
    let t = 600_000;
    d.on(DirectEvent::LinkClosed {
        link: h(1),
        now_ms: t,
    });
    d.on(attr(2, 1, true, FWD, t + 10));
    assert!(until(&d, 1) < t + 10 + d.cfg.network_spread_ms);

    let mut d = DirectLinks::new(cfg());
    proposing(&mut d, 1, 1, 0);
    d.on(DirectEvent::NetworkChanged { now_ms: 500 });
    let a = d.on(DirectEvent::Failed {
        link: h(1),
        failure: DirectFailure::PunchFailed,
        proposed: true,
        now_ms: 1_000,
    });
    assert_eq!(count(&a, WAKE_NETWORK), 1);
    let cooled = d.cfg.peer_cooldown_ms + COOLDOWN_MARGIN_MS;
    assert!(until(&d, 1) <= cooled + 10, "{}", until(&d, 1));
}

/// CIRISEdge#1149. Catches a link whose path was unknown when it came up and
/// that is never proposed on: the route lands later, and the path is read once
/// and for all only at attribution.
#[test]
fn a_link_whose_path_is_learned_later_is_proposed_on() {
    let mut d = DirectLinks::new(cfg());
    let a = d.on(attr(1, 1, true, PathKind::Unknown, 0));
    assert!(asks(&a).is_empty());
    assert_eq!(d.why(&peer(1)), Some(NotDirect::PathUnknown));
    let read = |path, now_ms| DirectEvent::PathRead {
        link: h(1),
        path,
        now_ms,
    };
    let a = d.on(read(PathKind::Unknown, 2_000));
    assert_eq!(count(&a, PATH_LEARNED), 0);
    let a = d.on(read(FWD, 4_000));
    assert_eq!(count(&a, PATH_LEARNED), 1);
    assert_eq!(asks(&a), vec![peer(1)]);
    let a = d.on(answer(1, Standing::Yes, 4_001));
    assert_eq!(proposes(&a), vec![h(1)]);
    // Known, it is never overwritten by a later read.
    assert_eq!(
        count(&d.on(read(PathKind::Neighbour, 5_000)), PATH_LEARNED),
        0
    );
    // A neighbour's link has nothing to move.
    let mut d = DirectLinks::new(cfg());
    d.on(attr(1, 1, true, PathKind::Unknown, 0));
    assert!(asks(&d.on(read(PathKind::Neighbour, 2_000))).is_empty());
    assert_eq!(d.why(&peer(1)), Some(NotDirect::Neighbour));
}

/// A No that arrives while an attempt runs ends it, whichever end proposed, and
/// nothing is tried until the store says otherwise. Catches a probe that goes
/// on for a peer who no longer has standing.
#[test]
fn a_no_ends_a_running_attempt() {
    for by_us in [true, false] {
        let mut d = DirectLinks::new(cfg());
        if by_us {
            proposing(&mut d, 1, 1, 0);
        } else {
            d.on(attr(1, 1, false, FWD, 0));
            d.on(DirectEvent::Requested {
                link: h(1),
                now_ms: 0,
            });
            d.on(answer(1, Standing::Yes, 1));
        }
        let a = d.on(answer(1, Standing::No, 1_000));
        assert!(a.contains(&DirectAction::End { link: h(1) }), "{by_us}");
        assert_eq!(count(&a, ENDED_NO_STANDING), 1);
        let a = d.on(DirectEvent::Failed {
            link: h(1),
            failure: DirectFailure::Ended(0x10),
            proposed: by_us,
            now_ms: 1_001,
        });
        assert!(proposes(&a).is_empty());
        assert_eq!(d.state(&peer(1)), Some(PeerDirect::Idle));
        assert_eq!(d.why(&peer(1)), Some(NotDirect::NoStanding));
    }
}
