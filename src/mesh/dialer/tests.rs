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

/// The links rule 1 held (survivor dialled here), with the survivor named.
fn held(a: &[DialAction]) -> Vec<(LinkHandle, LinkHandle)> {
    a.iter()
        .filter_map(|x| match x {
            DialAction::HoldDuplicate { link, kept } => Some((*link, *kept)),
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
/// dialers are fed mirrored events, in both arrival orders. Node 1 has the
/// lower hash, so X (dialled by 1) is kept at both ends. Node 2, dialled on X,
/// closes Y; node 1 dialled X, so it names X the survivor and holds (rule 1):
/// it is left with X when node 2's close of Y reaches it.
#[test]
fn both_ends_keep_the_same_link_when_both_dialled() {
    for order in [[0usize, 1], [1, 0]] {
        // Node 1 dialled link X, node 2 dialled link Y.
        let mut a = Dialer::new(d(1), cfg());
        let mut b = Dialer::new(d(2), cfg());
        // At A: X is handle 10 (initiator), Y is handle 11. At B: X is 20, Y is 21.
        let a_evs = [attr(2, 10, true, 5), attr(2, 11, false, 5)];
        let b_evs = [attr(1, 20, false, 5), attr(1, 21, true, 5)];
        let (mut out_a, mut closed_b) = (Vec::new(), Vec::new());
        for i in order {
            out_a.extend(a.on(a_evs[i]));
            closed_b.extend(closes(&b.on(b_evs[i])));
        }
        assert!(closes(&out_a).is_empty(), "{order:?}");
        assert_eq!(
            held(&out_a).iter().map(|h| h.1).collect::<Vec<_>>(),
            vec![LinkHandle(10)],
            "{order:?}: node 1 names X the survivor"
        );
        assert_eq!(closed_b, vec![(LinkHandle(21), DUPLICATE_LINK)]);
        a.on(closed(11, 6));
        assert_eq!(a.links(), vec![(LinkHandle(10), d(2))]);
        assert_eq!(b.links(), vec![(LinkHandle(20), d(1))]);
    }
}

/// Catches a fold that leaves a pair with no link (run 10 of the persist
/// adapter's loaded runs). Node 1 has the lower hash, so X (dialled by node 1)
/// is the ruled survivor. Node 1 attributes X at its `Keyed` step, before its
/// confirmation has reached node 2; node 2 attributes X only when that
/// confirmation arrives. If node 1 closes Y the moment X is attributed and the
/// confirmation never arrives (node 2's handshake on X times out), both links
/// are gone. So node 1, which cannot know node 2 finished X, closes nothing:
/// node 2, which attributes X only after node 1 did, closes Y; or X dies at
/// node 2's deadline and node 1 still holds Y. Both arrival orders at node 1.
#[test]
fn a_fold_onto_a_link_the_far_end_has_not_finished_never_leaves_the_pair_without_one() {
    for x_first in [false, true] {
        let mut a = Dialer::new(d(1), cfg());
        let (x, y) = (attr(2, 10, true, 5), attr(2, 11, false, 5));
        let mut out = Vec::new();
        for ev in if x_first { [x, y] } else { [y, x] } {
            out.extend(a.on(ev));
        }
        assert!(
            closes(&out).is_empty(),
            "x_first={x_first}: node 1 closed a link before node 2 finished X: {:?}",
            closes(&out)
        );
        // Node 2's handshake on X times out: X closes at node 1.
        let out = a.on(closed(10, 15_005));
        assert!(closes(&out).is_empty(), "x_first={x_first}");
        assert_eq!(
            a.links(),
            vec![(LinkHandle(11), d(2))],
            "x_first={x_first}: the pair keeps Y"
        );
        // And had the confirmation arrived, node 2 closes Y (its fold, X
        // proven there): node 1 is left with X, the same link as node 2.
        let mut a = Dialer::new(d(1), cfg());
        a.on(attr(2, 10, true, 5));
        a.on(attr(2, 11, false, 5));
        a.on(closed(11, 6));
        assert_eq!(a.links(), vec![(LinkHandle(10), d(2))]);
    }
    // Node 2's view: X is the link it was dialled on, attributed after node 1
    // had: it closes Y (its own dial) at once, as before.
    let mut b = Dialer::new(d(2), cfg());
    b.on(attr(1, 21, true, 5));
    let out = b.on(attr(1, 20, false, 6));
    assert_eq!(closes(&out), vec![(LinkHandle(21), DUPLICATE_LINK)]);
}

fn released(a: &[DialAction]) -> Vec<LinkHandle> {
    a.iter()
        .filter_map(|x| match x {
            DialAction::Release { link } => Some(*link),
            _ => None,
        })
        .collect()
}

/// Would catch a fold that holds a third link to a peer (issue 1076, item 3):
/// node 1 dialled X, the survivor; node 2 dials again and again while X is
/// up (a restarted peer whose old link this end cannot yet prove dead). Each
/// new dial is held beside X, but only one waits: of a held link and a new
/// one, the one rule 1 ranks lower (same dialler: the higher link id) is
/// closed, so the table never holds more than two links to node 2. When X
/// goes, the one held link is released.
#[test]
fn a_fold_never_holds_more_than_two_links_to_a_peer() {
    let mut a = Dialer::new(d(1), cfg());
    a.on(attr(2, 10, true, 5));
    // The far end's dials, by link id: 11 ranks highest, then 13, 12, 14.
    let dials = [
        (11u64, [0x30u8; 16]),
        (12, [0x50; 16]),
        (13, [0x40; 16]),
        (14, [0x60; 16]),
    ];
    let mut replaced = Vec::new();
    for (h, id) in dials {
        let out = a.on(attr_id(2, h, id, false, 6));
        replaced.extend(closes(&out));
        assert!(a.links().len() <= 2, "after {h}: {:?}", a.links());
        assert!(released(&out).is_empty(), "X is still up");
    }
    // 12, 13 and 14 each lost to the held 11 on its link id.
    assert_eq!(
        replaced,
        vec![
            (LinkHandle(12), HELD_REPLACED),
            (LinkHandle(13), HELD_REPLACED),
            (LinkHandle(14), HELD_REPLACED),
        ]
    );
    assert_eq!(
        a.links(),
        vec![(LinkHandle(10), d(2)), (LinkHandle(11), d(2))]
    );
    // A newer dial that ranks higher replaces the held one.
    let out = a.on(attr_id(2, 15, [0x10; 16], false, 7));
    assert_eq!(closes(&out), vec![(LinkHandle(11), HELD_REPLACED)]);
    assert_eq!(held(&out), vec![(LinkHandle(15), LinkHandle(10))]);
    assert_eq!(a.links().len(), 2);
    // X goes: the one held link is the peer's only link, and is kept.
    let out = a.on(closed(10, 8));
    assert_eq!(released(&out), vec![LinkHandle(15)]);
    assert_eq!(a.links(), vec![(LinkHandle(15), d(2))]);
}

/// Would catch a survivor whose far end is gone (a restarted peer) keeping
/// the peer's new link out: told the far end left X, the dialler closes X
/// ([`STALE_LINK`]) and releases the link it held, at once and with no timer.
/// A link it does not hold is ignored.
#[test]
fn a_link_the_far_end_left_is_closed_and_the_held_link_released() {
    let mut a = Dialer::new(d(1), cfg());
    a.on(attr(2, 10, true, 5));
    let out = a.on(attr(2, 11, false, 6));
    assert_eq!(held(&out), vec![(LinkHandle(11), LinkHandle(10))]);
    let out = a.on(DialEvent::FarEndLeft {
        link: LinkHandle(10),
        now_ms: 6,
    });
    assert_eq!(closes(&out), vec![(LinkHandle(10), STALE_LINK)]);
    assert_eq!(released(&out), vec![LinkHandle(11)]);
    assert_eq!(a.links(), vec![(LinkHandle(11), d(2))]);
    // The close comes back as this node's own: nothing to redial, no backoff.
    let out = a.on(DialEvent::LinkClosedClean {
        link: LinkHandle(10),
        now_ms: 7,
    });
    assert!(dials(&out).is_empty() && closes(&out).is_empty());
    let out = a.on(DialEvent::FarEndLeft {
        link: LinkHandle(99),
        now_ms: 8,
    });
    assert!(closes(&out).is_empty());
    assert_eq!(a.links(), vec![(LinkHandle(11), d(2))]);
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

fn relayed(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::AnnounceRelayed {
        destination: d(dest),
        now_ms,
    }
}

/// Catches the relay storm (a seat that runs as a transport node forwards
/// every node's announce; every node then dialled every other, up to
/// `max_links` relayed links each, and the seat carried a replication session
/// for every pair): a destination heard through a transport node is not
/// dialled on its announce. It is counted once, and dialled when it is wanted
/// or heard directly. A direct neighbour is dialled as before, which is how a
/// node finds its seat.
#[test]
fn a_destination_heard_through_a_relay_is_not_dialled_unless_wanted_or_heard_directly() {
    let mut x = Dialer::new(d(1), cfg());
    // Ten strangers announced through the relay: none is dialled.
    let mut skipped = 0;
    for n in 10..20u8 {
        let a = x.on(relayed(n, u64::from(n)));
        assert!(dials(&a).is_empty(), "stranger {n} dialled: {a:?}");
        skipped += count(&a, ANNOUNCED_NOT_DIALLED);
    }
    assert_eq!(skipped, 10, "each counted once");
    // Heard again, and time passing: still not dialled, not counted again.
    let a = x.on(relayed(10, 50));
    assert!(dials(&a).is_empty());
    assert_eq!(count(&a, ANNOUNCED_NOT_DIALLED), 0);
    let a = x.on(DialEvent::Tick { now_ms: 1_000_000 });
    assert!(dials(&a).is_empty(), "{a:?}");
    // The seat, heard directly, is dialled.
    assert_eq!(dials(&x.on(heard(2, 1_000_001))), vec![d(2)]);
    // A relayed destination the host wants (a contact, a room member, the
    // person's own device) is dialled.
    assert_eq!(
        dials(&x.on(DialEvent::WantPeer { destination: d(11) })),
        vec![d(11)]
    );
    // One later heard directly is dialled.
    assert_eq!(dials(&x.on(heard(12, 1_000_002))), vec![d(12)]);
    // And one first heard directly, then only through the relay, is no longer
    // dialled on its announce.
    let mut y = Dialer::new(d(1), cfg());
    assert_eq!(dials(&y.on(heard(30, 0))), vec![d(30)]);
    y.on(DialEvent::DialResult {
        destination: d(30),
        ok: false,
        now_ms: 1,
    });
    y.on(relayed(30, 2));
    let a = y.on(DialEvent::Tick { now_ms: 10_000_000 });
    assert!(dials(&a).is_empty(), "{a:?}");
}

/// Catches a rule that is not the host's to set: `All` dials relayed
/// strangers as 47.1.2 did, `Never` dials no announced destination at all,
/// and a preferred destination is dialled under every rule.
#[test]
fn the_announced_dial_rule_is_the_hosts_and_a_preferred_destination_is_always_dialled() {
    let all = DialerConfig {
        dial_announced: DialAnnounced::All,
        ..cfg()
    };
    let mut x = Dialer::new(d(1), all);
    assert_eq!(dials(&x.on(relayed(10, 0))), vec![d(10)]);
    let never = DialerConfig {
        dial_announced: DialAnnounced::Never,
        prefer: vec![d(3)],
        ..cfg()
    };
    let mut x = Dialer::new(d(1), never);
    let a = x.on(DialEvent::Start { now_ms: 0 });
    assert_eq!(dials(&a), vec![d(3)], "the preferred seat");
    let a = x.on(heard(10, 1));
    assert!(dials(&a).is_empty(), "{a:?}");
    assert_eq!(count(&a, ANNOUNCED_NOT_DIALLED), 1);
    assert_eq!(
        dials(&x.on(DialEvent::WantPeer { destination: d(10) })),
        vec![d(10)]
    );
    assert_eq!(
        DialerConfig::default().dial_announced,
        DialAnnounced::DirectOnly
    );
}

/// Catches a want that cannot be taken back: a relayed destination the host
/// wanted is dialled; once unwanted, a failed dial is not tried again.
#[test]
fn an_unwanted_relayed_destination_is_not_dialled_again() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(relayed(10, 0));
    assert_eq!(
        dials(&x.on(DialEvent::WantPeer { destination: d(10) })),
        vec![d(10)]
    );
    x.on(DialEvent::UnwantPeer { destination: d(10) });
    x.on(DialEvent::DialResult {
        destination: d(10),
        ok: false,
        now_ms: 1,
    });
    let a = x.on(DialEvent::Tick { now_ms: 10_000_000 });
    assert!(dials(&a).is_empty(), "{a:?}");
    // Wanted again: dialled again.
    assert_eq!(
        dials(&x.on(DialEvent::WantPeer { destination: d(10) })),
        vec![d(10)]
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
    // A link that stays attributed past `stable_ms` forgives: the next
    // failure waits the minimum again.
    x.on(attr(9, 1, true, now));
    x.on(DialEvent::LinkClosed {
        link: LinkHandle(1),
        now_ms: now + 61_000,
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

/// Would catch a contact, or a node dialled by its code, that is given up on
/// because it could not be reached for a while: one the host named is retried
/// until the host unwants it.
#[test]
fn a_peer_the_host_named_is_never_given_up_on_until_it_is_unwanted() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(DialEvent::KeepPeer { destination: d(5) });
    let (mut t, mut gave_up) = (0, 0);
    for _ in 0..30 {
        let a = x.on(fail(5, t));
        gave_up += count(&a, GIVEN_UP);
        t = wake(&a).expect("a redial is pending");
        assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: t })), vec![d(5)]);
    }
    assert_eq!(gave_up, 0);
    // A plain want by another part of the node does not make it less.
    x.on(DialEvent::WantPeer { destination: d(5) });
    let a = x.on(fail(5, t));
    assert_eq!(count(&a, GIVEN_UP), 0);
    t = wake(&a).expect("a redial is pending");
    x.on(DialEvent::Tick { now_ms: t });
    x.on(DialEvent::UnwantPeer { destination: d(5) });
    assert_eq!(count(&x.on(fail(5, t)), GIVEN_UP), 1);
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
        let (mut out_a, mut closed_b) = (Vec::new(), Vec::new());
        for i in order {
            out_a.extend(a.on(a_evs[i]));
            closed_b.extend(closes(&b.on(b_evs[i])));
        }
        // Node 2, dialled on both, closes the higher id; node 1 dialled both,
        // names the lower id the survivor and holds (rule 1) until node 2's
        // close of the other reaches it.
        assert!(closes(&out_a).is_empty(), "{order:?}");
        assert_eq!(
            held(&out_a).iter().map(|h| h.1).collect::<Vec<_>>(),
            vec![LinkHandle(10)],
            "{order:?}"
        );
        assert_eq!(
            closed_b,
            vec![(LinkHandle(21), DUPLICATE_LINK)],
            "{order:?}"
        );
        a.on(closed(11, 6));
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

fn closed(link: u64, now_ms: u64) -> DialEvent {
    DialEvent::LinkClosed {
        link: LinkHandle(link),
        now_ms,
    }
}

fn dial_ok(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::DialResult {
        destination: d(dest),
        ok: true,
        now_ms,
    }
}

/// H1 test 1, property `AnnounceNotSuppressed`: a node with its seat pinned
/// announces at start and every period like any other. Catches an announce
/// gated on seat, owner or pin state.
#[test]
fn a_pinned_seat_announces_at_start_and_every_period() {
    let mut c = cfg();
    c.prefer = vec![d(9)];
    c.announce_every_ms = 100_000;
    let mut x = Dialer::new(d(1), c);
    assert_eq!(announces(&x.on(DialEvent::Start { now_ms: 0 })), 1);
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 100_000 })), 1);
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 200_000 })), 1);
}

/// H1 test 2, property `AnnounceNotSuppressed`: an attributed link triggers
/// one announce, and ten link-ups inside ten seconds trigger one. Catches no
/// link-up announce, and one announce per link-up.
#[test]
fn an_attributed_link_triggers_one_announce_and_ten_link_ups_one() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(DialEvent::Start { now_ms: 0 });
    let a = x.on(attr(2, 1, false, 20_000));
    assert_eq!(announces(&a), 1, "a link-up announces outside the gap");
    let mut n = 0;
    for i in 0..10u8 {
        n += announces(&x.on(attr(
            10 + i,
            100 + u64::from(i),
            false,
            21_000 + u64::from(i),
        )));
    }
    assert_eq!(n, 0, "inside the gap they coalesce");
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 29_999 })), 0);
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 30_000 })), 1);
    assert_eq!(announces(&x.on(DialEvent::Tick { now_ms: 30_001 })), 0);
}

/// H6 test 3, property `NoDialWithRawLink`: a raw link from a successful
/// dial is not dialled again until it attributes or closes.
#[test]
fn a_destination_with_a_raw_link_is_not_dialled_until_it_attributes_or_closes() {
    let mut x = Dialer::new(d(1), cfg());
    assert_eq!(dials(&x.on(heard(2, 0))), vec![d(2)]);
    x.on(dial_ok(2, 1));
    for t in [10_000, 500_000, 50_000_000] {
        assert!(dials(&x.on(DialEvent::Tick { now_ms: t })).is_empty());
    }
    x.on(attr(2, 1, true, 50_000_001));
    assert!(dials(&x.on(DialEvent::Tick { now_ms: 99_000_000 })).is_empty());
}

/// H6 test 4, property `RawFailureBacksOff`: a raw link that closes before
/// attribution counts as a failed dial and backs off exponentially. Catches a
/// raw close that leaves the failure count alone.
#[test]
fn a_raw_close_before_attribution_is_a_failure_that_backs_off_exponentially() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    let mut now = 0u64;
    let mut waits = Vec::new();
    for _ in 0..4 {
        x.on(dial_ok(2, now));
        let a = x.on(DialEvent::RawLinkClosed {
            destination: d(2),
            now_ms: now,
        });
        let w = wake(&a).expect("a redial is pending");
        waits.push(w - now);
        now = w;
        assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: now })), vec![d(2)]);
    }
    for (w, base) in waits.iter().zip([1_000u64, 2_000, 4_000, 8_000]) {
        assert!(*w >= base * 8 / 10 && *w <= base * 12 / 10, "{waits:?}");
    }
}

/// H7 test 5, property `FlappingPeerBacksOff`: a link that attributes and
/// closes within sixty seconds, repeatedly, is redialled at a doubling delay
/// up to the cap, and a non-preferred peer is given up after eight. This was a
/// real link storm: forgiving at attribution redialled about once a second.
#[test]
fn a_flapping_link_backs_off_and_a_non_preferred_peer_is_given_up_after_eight() {
    let mut c = cfg();
    c.redial_max_ms = 64_000;
    let mut x = Dialer::new(d(1), c);
    x.on(heard(2, 0));
    let mut now = 0u64;
    let mut waits = Vec::new();
    let mut gave_up = 0;
    for i in 0..8u64 {
        x.on(dial_ok(2, now));
        x.on(attr(2, i + 1, true, now));
        let a = x.on(closed(i + 1, now + 500));
        now += 500;
        gave_up += count(&a, GIVEN_UP);
        if let Some(w) = wake(&a) {
            waits.push(w - now);
            now = w;
            assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: now })), vec![d(2)]);
        }
    }
    assert_eq!(gave_up, 1, "{waits:?}");
    assert_eq!(waits.len(), 7);
    assert!(
        waits.windows(2).all(|w| w[1] + w[1] / 4 >= w[0]),
        "non-decreasing up to jitter: {waits:?}"
    );
    assert!(waits[6] >= 64_000 * 8 / 10, "reaches the cap: {waits:?}");
    // A preferred peer is never given up on.
    let mut c = cfg();
    c.prefer = vec![d(9)];
    let mut p = Dialer::new(d(1), c);
    let mut now = 0u64;
    for i in 0..20u64 {
        p.on(dial_ok(9, now));
        p.on(attr(9, i + 1, true, now));
        let a = p.on(closed(i + 1, now + 100));
        now = wake(&a).expect("preferred is redialled forever");
        assert_eq!(dials(&p.on(DialEvent::Tick { now_ms: now })), vec![d(9)]);
    }
}

/// H7 test 6, property `FlappingPeerBacksOff`: a link that stayed attributed
/// for sixty seconds and then closed is redialled after the base delay with
/// its failures forgiven.
#[test]
fn a_link_that_stayed_up_sixty_seconds_is_redialled_at_the_base_delay_and_forgiven() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    // Three young deaths push the count up.
    let mut now = 0u64;
    for i in 0..3u64 {
        x.on(dial_ok(2, now));
        x.on(attr(2, i + 1, true, now));
        let a = x.on(closed(i + 1, now + 10));
        now = wake(&a).unwrap();
        x.on(DialEvent::Tick { now_ms: now });
    }
    // Then one that lives.
    x.on(dial_ok(2, now));
    x.on(attr(2, 10, true, now));
    let a = x.on(closed(10, now + 60_000));
    let w = wake(&a).unwrap() - (now + 60_000);
    assert!((800..=1_200).contains(&w), "base delay, got {w}");
    // And the next young death starts from the base again.
    let t = now + 60_000 + w;
    x.on(DialEvent::Tick { now_ms: t });
    x.on(dial_ok(2, t));
    x.on(attr(2, 11, true, t));
    let a = x.on(closed(11, t + 10));
    let w2 = wake(&a).unwrap() - (t + 10);
    assert!(
        (800..=1_200).contains(&w2),
        "failures were forgiven, got {w2}"
    );
}

/// Would catch a redial delay that runs from the death of a link: a peer
/// whose node restarts every forty seconds was redialled 1, 2, 4, 8, 16, 32
/// seconds after each restart, and its first message waited that long. Each
/// link here outlives the delay it is owed, so every redial comes after the
/// base delay.
#[test]
fn a_peer_that_restarts_every_forty_seconds_is_redialled_after_the_base_delay() {
    let mut c = cfg();
    c.redial_max_ms = 300_000;
    c.prefer = vec![d(9)];
    let mut x = Dialer::new(d(1), c);
    let mut now = 0u64;
    let mut waits = Vec::new();
    for i in 0..6u64 {
        x.on(dial_ok(9, now));
        x.on(attr(9, i + 1, true, now));
        now += 40_000;
        let at = wake(&x.on(closed(i + 1, now))).expect("preferred is redialled");
        waits.push(at - now);
        now = at;
        assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: now })), vec![d(9)]);
    }
    assert!(
        waits.iter().all(|w| (800..=1_200).contains(w)),
        "base delay each time: {waits:?}"
    );
}

/// Would catch the rule above opening a storm: whatever a young link's life,
/// the k-th redial in a row comes no sooner than the k-th delay after the link
/// before it was attributed, and never sooner than the base delay after its
/// death.
#[test]
fn redials_of_young_links_stay_the_backoff_apart_whatever_their_life() {
    for life in [0u64, 100, 3_000, 9_000, 30_000, 59_999] {
        let mut c = cfg();
        c.redial_max_ms = 300_000;
        c.prefer = vec![d(9)];
        let mut x = Dialer::new(d(1), c);
        let mut now = 0u64;
        for i in 0..9u32 {
            let up = now;
            let link = u64::from(i) + 1;
            x.on(dial_ok(9, up));
            x.on(attr(9, link, true, up));
            now += life;
            let at = wake(&x.on(closed(link, now))).expect("preferred is redialled");
            let owed = (1_000u64 << i).min(300_000) * 8 / 10;
            assert!(at - up >= owed, "life {life}, redial {i}: {} ms", at - up);
            assert!(at - now >= 800, "life {life}, redial {i}: {} ms", at - now);
            now = at;
            assert_eq!(dials(&x.on(DialEvent::Tick { now_ms: now })), vec![d(9)]);
        }
    }
}

/// Would catch the seconds a message waited after a bootstrap server was back
/// (#1214): dials to it had failed meanwhile, and the next one was put off for
/// as long as after any other failure. The connection's return is acted on at
/// once, without an announce of its own, and once per ten seconds: a server
/// that comes and goes does not make a dial storm.
#[test]
fn a_connection_that_is_back_ends_the_wait_once_per_gap() {
    let mut c = cfg();
    c.prefer = vec![d(9)];
    let mut x = Dialer::new(d(1), c);
    x.on(DialEvent::Start { now_ms: 0 });
    for t in 1..=5 {
        x.on(fail(9, t));
    }
    x.on(attr(3, 77, true, 6));
    assert!(
        dials(&x.on(DialEvent::Tick { now_ms: 7 })).is_empty(),
        "it waits"
    );
    let a = x.on(DialEvent::CarrierBack { now_ms: 8 });
    assert_eq!(dials(&a), vec![d(9)], "and the one with a link is let be");
    assert_eq!(announces(&a), 0);
    x.on(fail(9, 9));
    for t in 10..200 {
        assert!(dials(&x.on(DialEvent::CarrierBack { now_ms: t })).is_empty());
    }
    let a = x.on(DialEvent::CarrierBack { now_ms: 10_008 });
    assert_eq!(dials(&a), vec![d(9)]);
    // Suspended, nothing is dialled.
    x.on(fail(9, 10_009));
    x.on(DialEvent::Suspend { now_ms: 10_010 });
    assert!(dials(&x.on(DialEvent::CarrierBack { now_ms: 30_000 })).is_empty());
}

/// Would catch a second's wait after a server restarted (CIRISEdge#1214): the
/// links that ran through it end when the connection is back, a moment after
/// that is told, and each was redialled after the base delay, as if its peer
/// had gone.
#[test]
fn a_link_that_ends_with_its_lost_connection_is_redialled_at_once() {
    let mut c = cfg();
    c.prefer = vec![d(3)];
    let mut x = Dialer::new(d(1), c);
    x.on(DialEvent::Start { now_ms: 0 });
    x.on(attr(3, 77, true, 6));
    x.on(DialEvent::CarrierBack { now_ms: 30_000 });
    let a = x.on(DialEvent::LinkClosed {
        link: LinkHandle(77),
        now_ms: 30_050,
    });
    assert_eq!(dials(&a), vec![d(3)]);
    // One that ends later is an ordinary close: it waits.
    x.on(attr(3, 78, true, 30_100));
    let a = x.on(DialEvent::LinkClosed {
        link: LinkHandle(78),
        now_ms: 40_000,
    });
    assert!(dials(&a).is_empty());
}

/// H3 test 7, property `NetworkChangeRedialsOncePerGap` (and
/// `BackoffNotBypassed` for announces): a network change announces at once
/// inside the announce gap and clears every backoff of a peer with no link;
/// it is coalesced to once per ten seconds, so a flood is not a dial storm; an
/// announce from the peer never clears a pending backoff.
#[test]
fn a_network_change_announces_clears_backoffs_once_per_gap_and_an_announce_does_not() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(DialEvent::Start { now_ms: 0 });
    x.on(heard(2, 0));
    x.on(fail(2, 0));
    x.on(fail(2, 1));
    // An announce from the peer leaves the backoff alone.
    let a = x.on(heard(2, 2));
    assert!(dials(&a).is_empty());
    assert!(dials(&x.on(DialEvent::Tick { now_ms: 3 })).is_empty());
    // A network change inside the announce gap: announces, redials at once.
    let a = x.on(DialEvent::NetworkChanged { now_ms: 5 });
    assert_eq!(announces(&a), 1);
    assert_eq!(dials(&a), vec![d(2)]);
    // A flood of changes inside ten seconds does nothing more.
    for t in 6..200 {
        let a = x.on(DialEvent::NetworkChanged { now_ms: t });
        assert_eq!(announces(&a), 0);
        assert!(dials(&a).is_empty());
    }
    x.on(fail(2, 300));
    let a = x.on(DialEvent::NetworkChanged { now_ms: 400 });
    assert!(dials(&a).is_empty(), "still inside the ten seconds");
    let a = x.on(DialEvent::NetworkChanged { now_ms: 10_005 });
    assert_eq!(announces(&a), 1);
    assert_eq!(dials(&a), vec![d(2)]);
}

/// Would catch a move to another network swallowed because the node woke just
/// before it: the links are closed and their peers wait out a backoff.
#[test]
fn a_move_to_another_network_is_never_inside_a_gap() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(DialEvent::Start { now_ms: 0 });
    x.on(heard(2, 0));
    x.on(fail(2, 1));
    x.on(DialEvent::NetworkChanged { now_ms: 5 });
    x.on(fail(2, 6));
    let a = x.on(DialEvent::NetworkMoved { now_ms: 7 });
    assert_eq!(announces(&a), 1);
    assert_eq!(dials(&a), vec![d(2)]);
}

/// H3 with a linked peer: a network change leaves a peer that has a link, or a
/// raw one, alone. Catches a redial of a live peer.
#[test]
fn a_network_change_leaves_a_peer_with_a_link_alone() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    x.on(dial_ok(2, 1));
    x.on(attr(2, 1, true, 2));
    x.on(heard(3, 3));
    x.on(dial_ok(3, 4));
    let a = x.on(DialEvent::NetworkChanged { now_ms: 10 });
    assert!(dials(&a).is_empty());
}

fn path(link: u64, path: PathKind, now_ms: u64) -> DialEvent {
    DialEvent::PathChanged {
        link: LinkHandle(link),
        path,
        now_ms,
    }
}

/// Rule 8, D16 (model: `NoMutualDuplicateClose` stays true): a path move,
/// including `DirectDown`, is NOT a close. The link stays, nothing is
/// redialled, no backoff starts, and a later real close backs off from a clean
/// count.
#[test]
fn a_path_move_and_direct_down_are_not_a_close() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    x.on(dial_ok(2, 1));
    x.on(attr(2, 10, true, 2));
    let a = x.on(path(10, PathKind::Direct, 100));
    assert!(closes(&a).is_empty() && dials(&a).is_empty());
    let a = x.on(path(10, PathKind::Forwarded { hops: 2 }, 200));
    assert!(closes(&a).is_empty() && dials(&a).is_empty(), "DirectDown");
    for t in [1_000, 100_000, 10_000_000] {
        assert!(dials(&x.on(DialEvent::Tick { now_ms: t })).is_empty());
    }
    assert_eq!(x.links(), vec![(LinkHandle(10), d(2))]);
    // A path event for a link nobody holds is ignored.
    assert!(closes(&x.on(path(99, PathKind::Direct, 300))).is_empty());
    // No backoff was started by any of it: a real close after a stable run
    // redials at the base delay.
    let a = x.on(closed(10, 10_000_000));
    let w = wake(&a).unwrap() - 10_000_000;
    assert!((800..=1_200).contains(&w), "{w}");
}

/// Rule 8, D16 (model: `BothEndsKeepTheSameLink`): the ruled tie-breaks stay
/// whatever the paths: a direct link does not beat a lower dialler hash, and
/// does not beat a lower link id from the same dialler.
#[test]
fn a_direct_path_does_not_override_the_ruled_tie_breaks() {
    // Different diallers: node 1 dialled X (relayed), node 2 dialled Y
    // (direct). The lower dialler is node 1, so X is kept at node 1.
    let mut a = Dialer::new(d(1), cfg());
    a.on(attr(2, 10, true, 5));
    a.on(path(10, PathKind::Forwarded { hops: 2 }, 6));
    let out = a.on(attr(2, 11, false, 7));
    // Node 1 dialled X: it names X the survivor and holds (rule 1); node 2's
    // close of Y leaves it X.
    assert!(closes(&out).is_empty());
    assert_eq!(held(&out), vec![(LinkHandle(11), LinkHandle(10))]);
    a.on(closed(11, 8));
    assert_eq!(a.links(), vec![(LinkHandle(10), d(2))]);
    // And at node 2, which holds the direct one as its own dial: still X.
    let mut b = Dialer::new(d(2), cfg());
    b.on(attr(1, 21, true, 5));
    b.on(path(21, PathKind::Direct, 6));
    let out = b.on(attr(1, 20, false, 7));
    assert_eq!(
        closes(&out),
        vec![(LinkHandle(21), DUPLICATE_LINK)],
        "the direct link loses to the lower dialler"
    );
    assert_eq!(b.links(), vec![(LinkHandle(20), d(1))]);
    // Same dialler: the lower link id wins even when the other is direct.
    let (low, high) = ([1u8; 16], [2u8; 16]);
    let mut c = Dialer::new(d(1), cfg());
    c.on(attr_id(2, 30, high, true, 5));
    c.on(path(30, PathKind::Direct, 6));
    let out = c.on(attr_id(2, 31, low, true, 7));
    assert!(closes(&out).is_empty(), "node 1 dialled both: it holds");
    assert_eq!(held(&out), vec![(LinkHandle(31), LinkHandle(31))]);
    // At node 2, dialled on both, the lower id is kept and the direct one goes.
    let mut e = Dialer::new(d(2), cfg());
    e.on(attr_id(1, 40, high, false, 5));
    e.on(path(40, PathKind::Direct, 6));
    let out = e.on(attr_id(1, 41, low, false, 7));
    assert_eq!(closes(&out), vec![(LinkHandle(40), DUPLICATE_LINK)]);
}

/// Rule 8, D16: only where the ruled rules leave a tie does a direct link win;
/// a tie between two links with nothing to tell them keeps the first.
#[test]
fn a_direct_link_wins_only_a_tie_the_ruled_rules_leave() {
    let id = [5u8; 16];
    let mut x = Dialer::new(d(1), cfg());
    x.on(attr_id(2, 10, id, true, 5));
    x.on(path(10, PathKind::Direct, 6));
    let out = x.on(attr_id(2, 11, id, true, 7));
    // This end dialled both: it names the survivor and holds (rule 1).
    assert!(closes(&out).is_empty());
    assert_eq!(
        held(&out),
        vec![(LinkHandle(11), LinkHandle(10))],
        "direct stays"
    );
    let mut y = Dialer::new(d(1), cfg());
    y.on(attr_id(2, 10, id, true, 5));
    let out = y.on(attr_id(2, 11, id, true, 7));
    assert!(closes(&out).is_empty());
    assert_eq!(
        held(&out),
        vec![(LinkHandle(11), LinkHandle(10))],
        "first stays"
    );
    // The dialled end, which closes: the same two survivors.
    let mut z = Dialer::new(d(2), cfg());
    z.on(attr_id(1, 20, id, false, 5));
    z.on(path(20, PathKind::Direct, 6));
    let out = z.on(attr_id(1, 21, id, false, 7));
    assert_eq!(
        closes(&out),
        vec![(LinkHandle(21), DUPLICATE_LINK)],
        "direct stays"
    );
    let mut w = Dialer::new(d(2), cfg());
    w.on(attr_id(1, 20, id, false, 5));
    let out = w.on(attr_id(1, 21, id, false, 7));
    assert_eq!(
        closes(&out),
        vec![(LinkHandle(21), DUPLICATE_LINK)],
        "first stays"
    );
}

/// Rule 8: at capacity an unwanted link goes before a wanted one, and among
/// the wanted a relayed link goes before a direct one even when the direct
/// one was wanted less recently. A preferred link is never evicted.
#[test]
fn at_capacity_a_relayed_link_is_evicted_before_a_direct_one_of_the_same_want() {
    let mut c = cfg();
    c.max_links = 4;
    c.prefer = vec![d(9)];
    let mut x = Dialer::new(d(1), c);
    x.on(attr(9, 90, true, 1));
    // Wanted 2 first (the stalest), direct; wanted 3 later, relayed.
    x.on(DialEvent::WantPeer { destination: d(2) });
    x.on(attr(2, 20, true, 2));
    x.on(path(20, PathKind::Direct, 3));
    x.on(DialEvent::WantPeer { destination: d(3) });
    x.on(attr(3, 30, true, 4));
    x.on(path(30, PathKind::Forwarded { hops: 2 }, 5));
    // An unwanted inbound link, under capacity.
    x.on(attr(7, 70, false, 6));
    assert_eq!(x.links().len(), 4);
    // A wanted peer arrives: the unwanted link goes first.
    x.on(DialEvent::WantPeer { destination: d(5) });
    let out = x.on(attr(5, 50, true, 7));
    assert_eq!(closes(&out), vec![(LinkHandle(70), EVICTED)]);
    // Another: now the relayed one goes, not the stale direct one.
    x.on(DialEvent::WantPeer { destination: d(6) });
    let out = x.on(attr(6, 60, true, 8));
    assert_eq!(closes(&out), vec![(LinkHandle(30), EVICTED)]);
    let kept: Vec<u64> = x.links().iter().map(|(h, _)| h.0).collect();
    assert_eq!(kept, vec![20, 50, 60, 90]);
}

/// A link the layer's reaper (or this node) closed is not a failure, however
/// young: after three young failures a clean close redials at the base delay,
/// with the count forgiven (the next young death starts from the base).
#[test]
fn a_clean_close_of_a_young_link_is_no_failure_and_starts_no_backoff() {
    let mut x = Dialer::new(d(1), cfg());
    x.on(heard(2, 0));
    let mut now = 0u64;
    for i in 0..3u64 {
        x.on(dial_ok(2, now));
        x.on(attr(2, i + 1, true, now));
        let a = x.on(closed(i + 1, now + 10));
        now = wake(&a).unwrap();
        x.on(DialEvent::Tick { now_ms: now });
    }
    x.on(dial_ok(2, now));
    x.on(attr(2, 10, true, now));
    let a = x.on(DialEvent::LinkClosedClean {
        link: LinkHandle(10),
        now_ms: now + 10,
    });
    let w = wake(&a).unwrap() - (now + 10);
    assert!((800..=1_200).contains(&w), "base delay, got {w}");
}

/// Catches a dial that starts with no stated reason: a heard announce is
/// named so, and the redial after a failure says it is one.
#[test]
fn a_dial_names_why_it_started_and_a_redial_says_so() {
    let mut a = Dialer::new(d(1), cfg());
    a.on(DialEvent::Start { now_ms: 0 });
    let acts = a.on(heard(2, 10));
    assert_eq!(dials(&acts), vec![d(2)]);
    assert_eq!(a.dial_reason(&d(2)), ("heard_announce", false, 0));
    a.on(fail(2, 20));
    let acts = a.on(DialEvent::Tick { now_ms: 100_000 });
    assert_eq!(dials(&acts), vec![d(2)]);
    assert_eq!(a.dial_reason(&d(2)), ("heard_announce", true, 1));
    assert_eq!(a.dial_reason(&d(9)).0, "unknown");
}

fn raw_closed(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::RawLinkClosed {
        destination: d(dest),
        now_ms,
    }
}

fn ok(dest: u8, now_ms: u64) -> DialEvent {
    DialEvent::DialResult {
        destination: d(dest),
        ok: true,
        now_ms,
    }
}

/// A dial that ended with the proven "no anchor" cause: heard, dialled, link
/// up raw, no route and no plain Hello, closed at the deadline.
fn held_after_timeout(a: &mut Dialer, dest: u8, t: u64) -> Vec<DialAction> {
    let acts = a.on(heard(dest, t));
    assert_eq!(dials(&acts), vec![d(dest)]);
    a.on(ok(dest, t + 1));
    let mut out = a.on(DialEvent::NoAnchor {
        destination: d(dest),
        now_ms: t + 15_000,
    });
    out.extend(a.on(raw_closed(dest, t + 15_000)));
    out
}

/// Catches a fixed-beat redial and a permanent wedge: after the proven cause
/// the destination is not dialled on any timer, nor by an announce heard before
/// its hold delay has passed; one announce heard after it gives exactly one
/// dial; the next no-anchor outcome doubles the delay.
#[test]
fn a_held_destination_is_dialled_once_per_announce_heard_after_its_growing_delay() {
    let mut a = Dialer::new(d(1), cfg());
    a.on(DialEvent::Start { now_ms: 0 });
    let acts = held_after_timeout(&mut a, 2, 10);
    assert_eq!(count(&acts, HELD_NO_ANCHOR), 1);
    assert_eq!(a.held(), vec![d(2)]);
    // Delay 60 s with jitter of 20 percent: the hold lasts until 63 s at least
    // and 87.1 s at most (it began at 15.01 s).
    assert!(
        dials(&a.on(heard(2, 20_000))).is_empty(),
        "before the delay"
    );
    for t in [30_000u64, 400_000, 4_000_000] {
        assert!(
            dials(&a.on(DialEvent::Tick { now_ms: t })).is_empty(),
            "no timer dials"
        );
    }
    // Heard after the delay (the 4 000 s tick above is past it): one dial.
    let acts = a.on(heard(2, 4_000_001));
    assert_eq!(dials(&acts), vec![d(2)]);
    assert!(
        dials(&a.on(heard(2, 4_000_002))).is_empty(),
        "one per announce"
    );
    // It ends with no anchor again: the delay doubles (96 s to 144 s).
    a.on(ok(2, 4_000_010));
    let t0 = 4_015_000;
    let acts = a.on(DialEvent::NoAnchor {
        destination: d(2),
        now_ms: t0,
    });
    assert_eq!(count(&acts, HELD_NO_ANCHOR), 1);
    a.on(raw_closed(2, t0));
    let until = a.peers.get(&d(2)).map_or(0, |p| p.hold_until);
    assert!(
        until >= t0 + 96_000 && until <= t0 + 144_000,
        "{}",
        until - t0
    );
    assert!(dials(&a.on(heard(2, t0 + 95_000))).is_empty());
    assert_eq!(dials(&a.on(heard(2, t0 + 145_000))), vec![d(2)]);
}

/// The delay stops doubling at the longest, jitter included.
#[test]
fn the_hold_delay_is_capped_at_the_longest() {
    let mut a = Dialer::new(
        d(1),
        DialerConfig {
            no_anchor_hold_min_ms: 1_000,
            no_anchor_hold_max_ms: 4_000,
            ..cfg()
        },
    );
    a.on(DialEvent::Start { now_ms: 0 });
    let mut t = 10;
    held_after_timeout(&mut a, 2, t);
    for _ in 0..8 {
        t += 100_000;
        assert_eq!(dials(&a.on(heard(2, t))), vec![d(2)]);
        a.on(ok(2, t + 1));
        t += 15_000;
        a.on(DialEvent::NoAnchor {
            destination: d(2),
            now_ms: t,
        });
        a.on(raw_closed(2, t));
        let p = a.peers.get(&d(2)).unwrap();
        assert!(p.hold_until - t <= 4_800, "{}", p.hold_until - t);
    }
    assert!(a.peers.get(&d(2)).unwrap().holds >= 8);
}

/// A network change clears the hold delay (not the count) at most once per
/// gap, as it clears backoff; an announce is still needed.
#[test]
fn a_network_change_clears_the_hold_delay_once_per_gap_and_not_the_count() {
    let mut a = Dialer::new(d(1), cfg());
    a.on(DialEvent::Start { now_ms: 0 });
    held_after_timeout(&mut a, 2, 10);
    assert!(dials(&a.on(heard(2, 20_000))).is_empty());
    a.on(DialEvent::NetworkChanged { now_ms: 20_000 });
    assert_eq!(a.peers.get(&d(2)).unwrap().holds, 1, "count kept");
    assert!(
        dials(&a.on(DialEvent::Tick { now_ms: 20_500 })).is_empty(),
        "announce needed"
    );
    assert_eq!(dials(&a.on(heard(2, 21_000))), vec![d(2)]);
    // A second change inside the gap changes nothing.
    let mut a2 = Dialer::new(d(1), cfg());
    a2.on(DialEvent::Start { now_ms: 0 });
    held_after_timeout(&mut a2, 2, 10);
    a2.on(DialEvent::NetworkChanged { now_ms: 20_000 });
    let until = a2.peers.get(&d(2)).unwrap().hold_until;
    assert_eq!(until, 20_000);
    a2.on(heard(2, 20_001));
    a2.on(ok(2, 20_002));
    a2.on(DialEvent::NoAnchor {
        destination: d(2),
        now_ms: 21_000,
    });
    let held_until = a2.peers.get(&d(2)).unwrap().hold_until;
    a2.on(DialEvent::NetworkChanged { now_ms: 22_000 });
    assert_eq!(
        a2.peers.get(&d(2)).unwrap().hold_until,
        held_until,
        "a second change inside the gap does nothing"
    );
}

/// Catches a hold that can never end: each change the dialler is told of
/// releases it and dials at once, counted once. This is the recovery from a
/// first attempt that lost its Hello.
#[test]
fn a_held_destination_is_dialled_again_when_the_host_asks_or_a_record_lands() {
    for release in 0..3 {
        let mut a = Dialer::new(d(1), cfg());
        a.on(DialEvent::Start { now_ms: 0 });
        held_after_timeout(&mut a, 2, 10);
        assert!(dials(&a.on(DialEvent::Tick { now_ms: 60_000 })).is_empty());
        let acts = match release {
            0 => a.on(DialEvent::WantPeer { destination: d(2) }),
            1 => a.on(DialEvent::AnchorFound {
                destination: d(2),
                now_ms: 60_000,
            }),
            _ => {
                // An inbound link from it: the hold is over, no dial needed.
                let acts = a.on(attr(2, 5, false, 60_000));
                assert!(a.held().is_empty());
                assert_eq!(a.peers.get(&d(2)).unwrap().holds, 0);
                assert_eq!(count(&acts, HELD_RELEASED), 1);
                continue;
            }
        };
        assert_eq!(dials(&acts), vec![d(2)], "release {release}");
        assert_eq!(count(&acts, HELD_RELEASED), 1);
        assert!(a.held().is_empty());
        assert_eq!(a.peers.get(&d(2)).unwrap().holds, 0, "the count is reset");
    }
}

/// A preferred destination is named by the host: never held.
#[test]
fn a_preferred_destination_is_never_held() {
    let mut a = Dialer::new(
        d(1),
        DialerConfig {
            prefer: vec![d(2)],
            ..cfg()
        },
    );
    let acts = a.on(DialEvent::Start { now_ms: 0 });
    assert_eq!(dials(&acts), vec![d(2)]);
    a.on(ok(2, 1));
    let acts = a.on(DialEvent::NoAnchor {
        destination: d(2),
        now_ms: 15_000,
    });
    assert_eq!(count(&acts, HELD_NO_ANCHOR), 0);
    assert!(a.held().is_empty());
}

/// The hold is a flag in the bounded table: it adds no entries, and at the
/// cap the non-held entry goes first, then the oldest held one.
#[test]
fn held_destinations_stay_inside_the_seen_cap_and_are_evicted_last() {
    let mut a = Dialer::new(
        d(1),
        DialerConfig {
            seen_cap: 2,
            ..cfg()
        },
    );
    a.on(DialEvent::Start { now_ms: 0 });
    held_after_timeout(&mut a, 2, 10);
    held_after_timeout(&mut a, 3, 20);
    assert_eq!(a.held().len(), 2);
    // A third heard destination makes room: a held one goes (all are held),
    // and the table stays at the cap.
    let acts = a.on(heard(4, 100_000));
    assert_eq!(count(&acts, SEEN_EVICTED), 1);
    assert_eq!(a.held().len(), 1, "the oldest held entry was forgotten");
}

// ---------------------------------------------------------------- lifecycle

/// A suspended dialler dials nothing and announces nothing however long it
/// waits, and resuming redials what had a link or a preference at once (a
/// stranger that never had a link keeps its own timers).
#[test]
fn suspend_parks_the_dialler_and_resume_redials_what_it_remembered() {
    let mut x = Dialer::new(
        d(0),
        DialerConfig {
            prefer: vec![d(1)],
            ..cfg()
        },
    );
    x.on(DialEvent::Start { now_ms: 0 });
    x.on(DialEvent::DialResult {
        destination: d(1),
        ok: false,
        now_ms: 1,
    });
    // d(2) is linked; d(3) was only heard and is backing off.
    x.on(heard(2, 2));
    x.on(attr(2, 7, true, 3));
    // d(3) was heard, dialled and failed: it is backing off.
    x.on(heard(3, 4));
    x.on(DialEvent::DialResult {
        destination: d(3),
        ok: false,
        now_ms: 5,
    });
    let a = x.on(DialEvent::Suspend { now_ms: 10 });
    assert!(a.is_empty(), "suspend asks nothing: {a:?}");
    for t in [20, 40, 60] {
        let a = x.on(DialEvent::Tick { now_ms: t });
        assert!(dials(&a).is_empty() && announces(&a) == 0, "parked: {a:?}");
        assert!(wake(&a).is_none(), "no timer while parked");
    }
    assert!(x.links().is_empty(), "the link table is empty");
    let a = x.on(DialEvent::Resume { now_ms: 100 });
    assert_eq!(announces(&a), 1, "resume announces: {a:?}");
    let got = dials(&a);
    assert!(
        got.contains(&d(1)) && got.contains(&d(2)),
        "the preferred peer and the one that had a link are redialled: {got:?}"
    );
    assert!(
        !got.contains(&d(3)),
        "a stranger still backing off keeps its own timer: {got:?}"
    );
    // A second resume while running is nothing.
    let a = x.on(DialEvent::Resume { now_ms: 101 });
    assert!(announces(&a) == 0 && dials(&a).is_empty(), "{a:?}");
}

/// While the ladder holds announcing off an announce that comes due is
/// counted once and goes out when the hold lifts; strangers are held the
/// same way, and a preferred peer is dialled throughout.
#[test]
fn shed_holds_announces_and_strangers_and_lifting_releases_them() {
    let mut x = Dialer::new(
        d(0),
        DialerConfig {
            prefer: vec![d(1)],
            announce_every_ms: 1_000,
            announce_min_gap_ms: 100,
            ..cfg()
        },
    );
    x.on(DialEvent::Start { now_ms: 0 });
    x.on(DialEvent::DialResult {
        destination: d(1),
        ok: false,
        now_ms: 1,
    });
    x.on(DialEvent::Shed {
        announce: true,
        strangers: true,
        now_ms: 2,
    });
    // The periodic announce comes due, twice: held, counted once.
    let a = x.on(DialEvent::Tick { now_ms: 1_500 });
    assert_eq!(announces(&a), 0);
    assert_eq!(count(&a, HELD_ANNOUNCE), 1, "{a:?}");
    let a = x.on(DialEvent::Tick { now_ms: 1_600 });
    assert_eq!(count(&a, HELD_ANNOUNCE), 0, "once per episode: {a:?}");
    // A stranger is heard and due: held, counted once; the preferred peer is
    // not held (its backoff has run).
    let a = x.on(heard(5, 1_700));
    assert!(!dials(&a).contains(&d(5)), "{a:?}");
    assert_eq!(count(&a, HELD_STRANGER), 1, "{a:?}");
    // The preferred peer's dial came due at 1_500 (not held); it failed.
    x.on(DialEvent::DialResult {
        destination: d(1),
        ok: false,
        now_ms: 1_800,
    });
    let a = x.on(DialEvent::Tick { now_ms: 400_000 });
    assert!(
        dials(&a).contains(&d(1)) && !dials(&a).contains(&d(5)),
        "preferred dials on, the stranger waits: {a:?}"
    );
    // Lifting the hold: the held announce goes out, the stranger is dialled.
    let a = x.on(DialEvent::Shed {
        announce: false,
        strangers: false,
        now_ms: 400_100,
    });
    assert_eq!(announces(&a), 1, "the held announce is sent: {a:?}");
    assert!(dials(&a).contains(&d(5)), "{a:?}");
}
