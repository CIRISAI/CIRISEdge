//! Tests of the dial policy. Run with `-- mesh::dialer`.

#![allow(clippy::many_single_char_names)]

use super::*;

const fn d(n: u8) -> [u8; 16] {
    [n; 16]
}

fn dials(a: &[DialAction]) -> Vec<[u8; 16]> {
    a.iter()
        .filter_map(|x| match x {
            DialAction::Dial { destination } => Some(*destination),
            _ => None,
        })
        .collect()
}

fn closes(a: &[DialAction]) -> Vec<(LinkHandle, &'static str)> {
    a.iter()
        .filter_map(|x| match x {
            DialAction::CloseLink { link, token } => Some((*link, *token)),
            _ => None,
        })
        .collect()
}

fn wake(a: &[DialAction]) -> Option<u64> {
    a.iter().find_map(|x| match x {
        DialAction::WakeAt { now_ms } => Some(*now_ms),
        _ => None,
    })
}

fn count(a: &[DialAction], token: &str) -> usize {
    a.iter()
        .filter(|x| matches!(x, DialAction::Count { token: t } if *t == token))
        .count()
}

fn announces(a: &[DialAction]) -> usize {
    a.iter()
        .filter(|x| matches!(x, DialAction::AnnounceNow))
        .count()
}

fn cfg() -> DialerConfig {
    DialerConfig {
        seed: 7,
        ..DialerConfig::default()
    }
}

fn attr(dest: u8, link: u64, initiator: bool, now_ms: u64) -> DialEvent {
    attr_id(
        dest,
        link,
        [u8::try_from(link).unwrap_or(0); 16],
        initiator,
        now_ms,
    )
}

fn attr_id(dest: u8, link: u64, link_id: [u8; 16], initiator: bool, now_ms: u64) -> DialEvent {
    DialEvent::LinkAttributed {
        destination: d(dest),
        link: LinkHandle(link),
        link_id,
        initiator,
        now_ms,
    }
}

fn heard(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::Announce {
        destination: d(dest),
        now_ms,
    }
}

fn fail(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::DialResult {
        destination: d(dest),
        ok: false,
        now_ms,
    }
}

/// Catches two ends that keep different links when both dial at once. The two
/// dialers are fed mirrored events, in both arrival orders.
#[test]
fn both_ends_keep_the_same_link_when_both_dialled() {
    for order in [[0usize, 1], [1, 0]] {
        // Node 1 dialled link X, node 2 dialled link Y.
        let mut a = Dialer::new(d(1), cfg());
        let mut b = Dialer::new(d(2), cfg());
        // At A: X is handle 10 (initiator), Y is handle 11. At B: X is 20, Y is 21.
        let a_evs = [attr(2, 10, true, 5), attr(2, 11, false, 5)];
        let b_evs = [attr(1, 20, false, 5), attr(1, 21, true, 5)];
        let mut closed_a = Vec::new();
        let mut closed_b = Vec::new();
        for i in order {
            closed_a.extend(closes(&a.on(a_evs[i])));
            closed_b.extend(closes(&b.on(b_evs[i])));
        }
        // Node 1 has the lower hash, so X (dialled by 1) is kept.
        assert_eq!(closed_a, vec![(LinkHandle(11), DUPLICATE_LINK)]);
        assert_eq!(closed_b, vec![(LinkHandle(21), DUPLICATE_LINK)]);
        assert_eq!(a.links(), vec![(LinkHandle(10), d(2))]);
        assert_eq!(b.links(), vec![(LinkHandle(20), d(1))]);
    }
}

/// Catches a dialler that dials itself, a peer it holds a link to, or a peer
/// it is already dialling.
#[test]
fn it_never_dials_itself_or_a_peer_with_a_link_or_a_dial() {
    let mut x = Dialer::new(d(1), cfg());
    assert!(dials(&x.on(heard(1, 0))).is_empty());
    assert!(dials(&x.on(DialEvent::WantPeer { destination: d(1) })).is_empty());
    assert_eq!(dials(&x.on(heard(2, 0))), vec![d(2)]);
    assert!(dials(&x.on(heard(2, 1))).is_empty(), "already in flight");
    assert!(dials(&x.on(DialEvent::WantPeer { destination: d(2) })).is_empty());
    x.on(DialEvent::DialResult {
        destination: d(2),
        ok: true,
        now_ms: 2,
    });
    x.on(attr(2, 1, true, 3));
    let later = x.on(DialEvent::Tick { now_ms: 1_000_000 });
    assert!(
        dials(&later).is_empty(),
        "a peer with a link is not dialled"
    );
}

/// Catches a dialler that exceeds its dial limit or dials in the wrong order:
/// preferred first, then wanted, then announced, oldest request first.
#[test]
fn dials_are_capped_and_ordered_prefer_then_want_then_announced() {
    let mut c = cfg();
    c.prefer = vec![d(9), d(8)];
    c.max_dials_in_flight = 3;
    let mut c = cfg();
    c.prefer = vec![d(9), d(8)];
    c.max_dials_in_flight = 3;
    let mut y = Dialer::new(d(1), c);
    let mut order = Vec::new();
    let mut a = y.on(DialEvent::Start { now_ms: 0 });
    order.extend(dials(&a));
    assert_eq!(order, vec![d(9), d(8)], "preferred, in the order listed");
    for ev in [heard(20, 1), heard(21, 1)] {
        a = y.on(ev);
        order.extend(dials(&a));
    }
    assert_eq!(order, vec![d(9), d(8), d(20)], "capped at three in flight");
    assert_eq!(y.dials_in_flight(), 3);
    // A slot frees: the WANTED peer jumps the announced one waiting.
    y.on(DialEvent::WantPeer { destination: d(30) });
    let a = y.on(DialEvent::DialResult {
        destination: d(9),
        ok: true,
        now_ms: 2,
    });
    assert_eq!(dials(&a), vec![d(30)]);
}

/// Catches a backoff that does not double, does not cap, or is not reset by
/// attribution; and a preferred peer that is ever given up on.
#[test]
fn backoff_doubles_caps_resets_and_gives_up_only_on_non_preferred() {
    let mut c = cfg();
    c.prefer = vec![d(9)];
    c.redial_min_ms = 1_000;
    c.redial_max_ms = 8_000;
    let mut x = Dialer::new(d(1), c);
    x.on(DialEvent::Start { now_ms: 0 });
    let mut now = 0u64;
    let mut waits = Vec::new();
    for _ in 0..6 {
        let a = x.on(fail(9, now));
        let w = wake(&a).expect("a redial is pending");
        waits.push(w - now);
        now = w;
        assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: now })), vec![d(9)]);
    }
    // Each wait within +-20 % of 1000, 2000, 4000, 8000, 8000, 8000.
    for (w, base) in waits
        .iter()
        .zip([1_000u64, 2_000, 4_000, 8_000, 8_000, 8_000])
    {
        assert!(*w >= base * 8 / 10 && *w <= base * 12 / 10, "{waits:?}");
    }
    // Attribution resets the count: the next failure waits the minimum again.
    x.on(attr(9, 1, true, now));
    x.on(DialEvent::LinkClosed {
        link: LinkHandle(1),
        now_ms: now,
    });
    let a = x.on(DialEvent::Tick {
        now_ms: now + 100_000,
    });
    assert_eq!(dials(&a), vec![d(9)]);
    let a = x.on(fail(9, now + 100_000));
    assert!(wake(&a).unwrap() - (now + 100_000) <= 1_200);
    // Forever for a preferred one.
    let mut t = now + 100_000;
    for _ in 0..30 {
        let a = x.on(fail(9, t));
        t = wake(&a).expect("preferred is never given up on");
        x.on(DialEvent::Tick { now_ms: t });
    }
    // A wanted one is given up on after 8 consecutive failures.
    let mut y = Dialer::new(d(1), cfg());
    y.on(DialEvent::WantPeer { destination: d(5) });
    let mut gave_up = 0;
    let mut t = 0;
    for _ in 0..8 {
        let a = y.on(fail(5, t));
        gave_up += count(&a, GIVEN_UP);
        if let Some(w) = wake(&a) {
            t = w;
            y.on(DialEvent::Tick { now_ms: t });
        }
    }
    assert_eq!(gave_up, 1);
    assert!(wake(&y.on(DialEvent::Tick {
        now_ms: t + 10_000_000
    }))
    .is_none());
    // Wanted again: dialled again.
    let a = y.on(DialEvent::WantPeer { destination: d(5) });
    assert_eq!(dials(&a), vec![d(5)]);
}

/// Catches jitter that is not seeded: two seeds must differ, one must repeat.
#[test]
fn jitter_is_seeded_reproducible_and_different_across_seeds() {
    let run = |seed: u64| {
        let mut c = cfg();
        c.seed = seed;
        c.prefer = vec![d(9)];
        let mut x = Dialer::new(d(1), c);
        x.on(DialEvent::Start { now_ms: 0 });
        (0..5)
            .map(|i| wake(&x.on(fail(9, i * 1_000_000))).unwrap() - i * 1_000_000)
            .collect::<Vec<u64>>()
    };
    assert_eq!(run(1), run(1));
    assert_ne!(run(1), run(2));
}

/// Catches a full node that still dials announced strangers, an eviction that
/// takes a preferred link or the link just attributed, and one that does not
/// take the least recently wanted.
#[test]
fn at_capacity_announced_peers_wait_and_wanted_ones_evict_the_stalest() {
    let mut c = cfg();
    c.max_links = 3;
    c.prefer = vec![d(9)];
    let mut x = Dialer::new(d(1), c);
    // Three links: preferred 9, then 2 and 3 (wanted in that order).
    x.on(DialEvent::WantPeer { destination: d(2) });
    x.on(attr(9, 90, true, 1));
    x.on(attr(2, 20, true, 1));
    x.on(DialEvent::WantPeer { destination: d(3) });
    x.on(attr(3, 30, true, 2));
    assert_eq!(x.links().len(), 3);
    // A stranger announces: not dialled.
    assert!(dials(&x.on(heard(4, 3))).is_empty());
    // A wanted peer is dialled (capacity does not stop it) and evicts the
    // least recently wanted non-preferred link (2), never 9, never the new one.
    let a = x.on(DialEvent::WantPeer { destination: d(5) });
    assert_eq!(dials(&a), vec![d(5)]);
    let a = x.on(attr(5, 50, true, 4));
    assert_eq!(closes(&a), vec![(LinkHandle(20), EVICTED)]);
    let kept: Vec<u64> = x.links().iter().map(|(h, _)| h.0).collect();
    assert_eq!(kept, vec![30, 50, 90]);
    // A stranger dialling in at capacity is closed, not admitted.
    let a = x.on(attr(7, 70, false, 5));
    assert_eq!(closes(&a), vec![(LinkHandle(70), FULL)]);
    // The evicted peer is not redialled on its own.
    let a = x.on(DialEvent::Tick { now_ms: 10_000_000 });
    assert!(!dials(&a).contains(&d(2)));
}

/// Catches an announce schedule that is late, too frequent, or that sends one
/// per change instead of coalescing.
#[test]
fn announces_at_start_periodically_and_coalesced_after_a_change() {
    let mut c = cfg();
    c.announce_every_ms = 100_000;
    c.announce_min_gap_ms = 10_000;
    let mut x = Dialer::new(d(1), c);
    let a = x.on(DialEvent::Start { now_ms: 0 });
    assert_eq!(announces(&a), 1);
    assert_eq!(wake(&a), Some(100_000));
    // A change inside the gap is deferred to the gap's end.
    let a = x.on(DialEvent::OwnRouteChanged { now_ms: 3_000 });
    assert_eq!(announces(&a), 0);
    assert_eq!(wake(&a), Some(10_000));
    // More changes coalesce.
    x.on(DialEvent::OwnRouteChanged { now_ms: 4_000 });
    x.on(DialEvent::OwnRouteChanged { now_ms: 5_000 });
    let a = x.on(DialEvent::Tick { now_ms: 9_999 });
    assert_eq!(announces(&a), 0);
    let a = x.on(DialEvent::Tick { now_ms: 10_000 });
    assert_eq!(announces(&a), 1);
    assert_eq!(wake(&a), Some(110_000), "the periodic clock restarts");
    // Outside the gap a change announces at once, once.
    let a = x.on(DialEvent::OwnRouteChanged { now_ms: 50_000 });
    assert_eq!(announces(&a), 1);
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 50_001 })), 0);
    // And the periodic one still fires.
    let a = x.on(DialEvent::Tick { now_ms: 150_000 });
    assert_eq!(announces(&a), 1);
}

/// Catches a seen table that grows without bound, drops the wrong entry, or
/// counts a flood as many entries.
#[test]
fn the_seen_table_is_bounded_oldest_first_and_a_flood_is_one_entry() {
    let mut c = cfg();
    c.seen_cap = 8;
    c.max_dials_in_flight = 0;
    c.prefer = vec![d(200)];
    let mut x = Dialer::new(d(1), c);
    for i in 0..8u8 {
        x.on(heard(10 + i, u64::from(i)));
    }
    assert_eq!(x.seen_len(), 8);
    // A flood from one destination stays one entry and drops nobody.
    let mut evicted = 0;
    for t in 100..300 {
        evicted += count(&x.on(heard(10, t)), SEEN_EVICTED);
    }
    assert_eq!((x.seen_len(), evicted), (8, 0));
    // A newcomer drops the oldest-heard (11: 10 was just refreshed).
    let a = x.on(heard(99, 400));
    assert_eq!(count(&a, SEEN_EVICTED), 1);
    assert_eq!(x.seen_len(), 8);
    assert!(!x.knows(d(11)) && x.knows(d(10)) && x.knows(d(99)));
    // A wanted entry outlives unwanted churn.
    x.on(DialEvent::WantPeer { destination: d(11) });
    for i in 0..1000u32 {
        x.on(heard(
            u8::try_from(100 + i % 100).unwrap(),
            500 + u64::from(i),
        ));
        assert!(x.seen_len() <= 8);
    }
    assert!(x.knows(d(11)), "a wanted destination is dropped last");
}

/// Catches a wake time that is missing when something is pending, present
/// when nothing is, or later than the earliest timer.
#[test]
fn every_call_names_the_earliest_pending_timer_and_none_when_idle() {
    let mut c = cfg();
    c.announce_every_ms = u64::MAX / 4;
    let mut x = Dialer::new(d(1), c);
    // Before Start there is nothing to wait for.
    assert_eq!(wake(&x.on(DialEvent::Tick { now_ms: 5 })), None);
    // Started: the periodic announce is the timer.
    let a = x.on(DialEvent::Start { now_ms: 0 });
    assert_eq!(wake(&a), Some(u64::MAX / 4));
    // A pending redial comes earlier.
    x.on(DialEvent::WantPeer { destination: d(5) });
    let a = x.on(fail(5, 10));
    let w = wake(&a).unwrap();
    assert!((10..=10 + 1_200).contains(&w), "{w}");
    // The earliest of several: a change deferral beats the redial.
    x.on(DialEvent::OwnRouteChanged { now_ms: 11 });
    let a = x.on(DialEvent::Tick { now_ms: 12 });
    assert_eq!(wake(&a), Some(w.min(10_000)));
    // Once the redial is in flight and the announce is far off, one timer.
    let a = x.on(DialEvent::Tick {
        now_ms: w.max(10_000),
    });
    assert!(wake(&a).is_some());
}

/// Catches two ends that disagree when the SAME end dialled both links: the
/// lower link id, known to both, is kept at both ends, in both orders.
#[test]
fn two_links_dialled_by_the_same_end_keep_the_lower_link_id_at_both_ends() {
    let (low, high) = ([1u8; 16], [2u8; 16]);
    for order in [[0usize, 1], [1, 0]] {
        // Node 1 dialled both. At node 1 the handles are 10 (low id), 11 (high).
        // At node 2 they are 20 (low id), 21 (high).
        let mut a = Dialer::new(d(1), cfg());
        let mut b = Dialer::new(d(2), cfg());
        let a_evs = [attr_id(2, 10, low, true, 5), attr_id(2, 11, high, true, 5)];
        let b_evs = [
            attr_id(1, 20, low, false, 5),
            attr_id(1, 21, high, false, 5),
        ];
        for i in order {
            a.on(a_evs[i]);
            b.on(b_evs[i]);
        }
        assert_eq!(a.links(), vec![(LinkHandle(10), d(2))], "{order:?}");
        assert_eq!(b.links(), vec![(LinkHandle(20), d(1))], "{order:?}");
    }
}

/// Catches the trace that killed both links: a dial whose bring-up outlasts
/// every timer must never be dialled a second time.
#[test]
fn a_raw_link_is_never_dialled_again_however_long_bring_up_takes() {
    let mut x = Dialer::new(d(1), cfg());
    assert_eq!(dials(&x.on(heard(2, 0))), vec![d(2)]);
    x.on(DialEvent::DialResult {
        destination: d(2),
        ok: true,
        now_ms: 10,
    });
    // Far past the redial delay, the announce interval and the backoff cap.
    for t in [2_000, 100_000, 400_000, 10_000_000, 1_000_000_000] {
        let a = x.on(DialEvent::Tick { now_ms: t });
        assert!(dials(&a).is_empty(), "dialled again at {t}");
        x.on(heard(2, t));
        let a = x.on(DialEvent::WantPeer { destination: d(2) });
        assert!(dials(&a).is_empty(), "dialled again at {t} after a want");
    }
    // No timer waits on a raw destination.
    let a = x.on(DialEvent::Tick {
        now_ms: 1_000_000_001,
    });
    assert!(wake(&a).is_none_or(|w| w > 1_000_000_001));
    // Attribution ends the raw state.
    x.on(attr(2, 1, true, 1_000_000_002));
    assert!(dials(&x.on(DialEvent::Tick {
        now_ms: 2_000_000_000
    }))
    .is_empty());
}

/// Catches a raw link that closes before attribution and is either never
/// redialled or redialled at once.
#[test]
fn a_raw_link_closed_before_attribution_is_a_failed_dial_with_a_backed_off_redial() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    x.on(DialEvent::DialResult {
        destination: d(2),
        ok: true,
        now_ms: 10,
    });
    let a = x.on(DialEvent::RawLinkClosed {
        destination: d(2),
        now_ms: 5_000,
    });
    assert!(dials(&a).is_empty());
    let w = wake(&a).expect("a redial is pending");
    assert!((5_000 + 800..=5_000 + 1_200).contains(&w), "{w}");
    assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: w })), vec![d(2)]);
    // A second one backs off longer; a stray close with no raw link does nothing.
    x.on(DialEvent::DialResult {
        destination: d(2),
        ok: true,
        now_ms: w,
    });
    let a = x.on(DialEvent::RawLinkClosed {
        destination: d(2),
        now_ms: w,
    });
    assert!(wake(&a).unwrap() - w >= 1_600);
    let a = x.on(DialEvent::RawLinkClosed {
        destination: d(2),
        now_ms: w + 1,
    });
    assert!(dials(&a).is_empty());
}

/// Catches a closed link that is never redialled, or redialled with no wait.
#[test]
fn a_closed_link_to_a_wanted_peer_is_redialled_after_a_delay() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(DialEvent::WantPeer { destination: d(2) });
    x.on(attr(2, 10, true, 1_000));
    let a = x.on(DialEvent::LinkClosed {
        link: LinkHandle(10),
        now_ms: 2_000,
    });
    assert!(dials(&a).is_empty());
    let w = wake(&a).expect("a redial is pending");
    assert!(w > 2_000);
    assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: w })), vec![d(2)]);
}
