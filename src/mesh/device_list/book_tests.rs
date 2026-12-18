//! When the book asks. Each test says what it would catch.

#![allow(clippy::unwrap_used)]

use super::*;

const MINUTE: u64 = 60_000;

fn peer(n: u8) -> PeerRef {
    PeerRef::new(&ciris_verify_core::edition2::identity_ref(&[n; 32]))
}

fn lacking(person: u8, rows: &[u8]) -> DeviceListMissing {
    DeviceListMissing {
        person: peer(person),
        rows: rows.iter().map(|r| RowId([*r; 32])).collect(),
    }
}

/// A book with the nodes `nodes` linked.
fn book(nodes: &[u8]) -> AskBook {
    let mut b = AskBook::new(BookConfig::default());
    let up = nodes
        .iter()
        .map(|n| (peer(*n), LinkHandle(u64::from(*n))))
        .collect();
    assert_eq!(b.linked(&up).len(), nodes.len());
    b
}

fn names(n: &[u8]) -> Vec<Arc<str>> {
    n.iter().map(|n| peer(*n).0).collect()
}

fn done(list: Option<u8>, kept: bool) -> End {
    End::Done {
        list: list.map(|l| [l; 32]),
        kept,
    }
}

fn lost() -> End {
    End::Short {
        resume: Box::default(),
        got: false,
    }
}

/// Runs the book from `from` to `to`, ending every ask `took` ms after its
/// start with `end`; `each` runs before every step of 100 ms. Returns the
/// asks' times.
fn run(
    b: &mut AskBook,
    (from, to): (u64, u64),
    took: u64,
    mut end: impl FnMut() -> End,
    mut each: impl FnMut(&mut AskBook, u64),
) -> Vec<(u64, Option<[u8; 32]>)> {
    let (mut out, mut open) = (Vec::new(), Vec::<(u64, u64)>::new());
    for now in (from..to).step_by(100) {
        each(b, now);
        while let Some(i) = open.iter().position(|(at, _)| *at <= now) {
            let (_, id) = open.remove(i);
            b.end(id, end(), now);
        }
        while let Some(s) = b.start(now) {
            out.push((now, s.seen));
            open.push((now + took, s.id));
        }
    }
    out
}

/// Catches an ask per notice: ten minutes of a notice every second cost a
/// doubling number of asks, then one a minute; after a quiet spell the next
/// notice is answered at once again.
#[test]
fn many_notices_cost_a_bounded_number_of_device_list_asks() {
    let mut b = book(&[5]);
    let asks = run(
        &mut b,
        (0, 10 * MINUTE),
        100,
        || done(Some(1), true),
        |b, now| {
            if now % 1_000 == 0 {
                b.notice(&peer(5), &peer(1), true, now);
            }
        },
    );
    assert_eq!(asks[0].0, 0, "the first at once");
    assert_eq!(asks[1].0, 2_000);
    assert!(asks.len() <= 6 + 10, "{asks:?}");
    assert!(asks.len() >= 10, "never silent: {asks:?}");
    // Every ask after the first names the list already taken.
    assert!(asks[1..].iter().all(|(_, seen)| *seen == Some([1; 32])));
    let later = 20 * MINUTE;
    b.notice(&peer(5), &peer(1), true, later);
    assert!(b.start(later).is_some());
}

/// Catches a failed ask that is dropped, or repeated with no bound.
#[test]
fn an_unanswered_device_list_ask_is_repeated_at_a_doubling_gap() {
    let mut b = book(&[5]);
    b.notice(&peer(5), &peer(1), true, 0);
    let asks = run(&mut b, (0, 60 * MINUTE), 0, lost, |_, _| {});
    let gaps: Vec<u64> = asks.windows(2).map(|w| w[1].0 - w[0].0).collect();
    assert!(gaps[0] >= 2_000 && gaps[0] <= 2_200, "{gaps:?}");
    assert!(gaps.windows(2).all(|g| g[1] >= g[0]), "{gaps:?}");
    assert!(gaps.iter().all(|g| *g <= 15 * MINUTE + 200), "{gaps:?}");
    assert!(asks.len() < 14, "{asks:?}");
}

/// Catches rows lacking that nobody is asked about, a person asked of a node
/// that is not theirs, and a list fetched whole again and again because the
/// node cannot give the row lacking.
#[test]
fn rows_lacking_ask_the_tied_nodes_and_name_what_was_taken() {
    let mut b = book(&[5, 6]);
    assert!(b.set_missing(&[lacking(1, &[7])], 0));
    assert!(!b.set_missing(&[lacking(1, &[7])], 0));
    assert!(b.unasked());
    b.tie(&peer(6), &names(&[6, 2]), true, 0);
    assert!(b.start(0).is_none());
    b.tie(&peer(5), &names(&[5, 1]), true, 0);
    assert!(!b.unasked());
    let s = b.start(0).unwrap();
    assert_eq!((s.peer, s.seen), (peer(5), None));
    b.end(s.id, done(Some(1), true), 10);
    // The row is lacking still: asked again later, naming the list.
    assert!(b.start(MINUTE).is_none());
    let s = b.start(MINUTE + 10).unwrap();
    assert_eq!(s.seen, Some([1; 32]));
    b.end(s.id, done(None, true), MINUTE + 20);
    // Another row lacking: the whole list again.
    assert!(b.set_missing(&[lacking(1, &[7, 8])], 2 * MINUTE));
    let s = b.start(5 * MINUTE).unwrap();
    assert_eq!(s.seen, None);
    b.end(s.id, done(Some(2), true), 5 * MINUTE);
    // Nothing lacking: nothing asked, no timer.
    b.set_missing(&[], 5 * MINUTE);
    assert_eq!(b.next_due(), None);
}

/// Catches `seen` kept per person alone: a removed device with the old list
/// and a server with the new one would each undo what the other gave.
#[test]
fn what_was_seen_is_kept_per_serving_node() {
    let mut b = book(&[5, 6]);
    for (node, list) in [(5, 1), (6, 2)] {
        b.notice(&peer(node), &peer(1), true, 0);
        let s = b.start(0).unwrap();
        b.end(s.id, done(Some(list), true), 0);
    }
    for (node, list) in [(5, 1), (6, 2)] {
        b.notice(&peer(node), &peer(1), true, 10 * MINUTE);
        let s = b.start(10 * MINUTE).unwrap();
        assert_eq!(s.seen, Some([list; 32]));
        b.end(s.id, done(None, true), 10 * MINUTE);
    }
    // A list that was not kept whole is never named.
    b.notice(&peer(5), &peer(3), true, 20 * MINUTE);
    let s = b.start(20 * MINUTE).unwrap();
    b.end(s.id, done(Some(3), false), 20 * MINUTE);
    let s = b.start(20 * MINUTE + 2_000).unwrap();
    assert_eq!((s.person, s.seen), (peer(3), None));
}

/// Catches a probe: a node the store does not tie to the person it names
/// must not be able to tell from the asks whether that person is known here,
/// rows of theirs lacking, or their list taken before.
#[test]
fn an_untied_notice_is_answered_the_same_for_a_known_and_an_unknown_person() {
    let schedule = |person: u8, end: fn() -> End| {
        let mut b = book(&[5, 6]);
        // Person 1 is known: taken from its own node 6, rows lacking again.
        b.notice(&peer(6), &peer(1), true, 0);
        let s = b.start(0).unwrap();
        b.end(s.id, done(Some(1), true), 0);
        b.set_missing(&[lacking(1, &[7])], 0);
        b.tie(&peer(5), &names(&[5]), false, 0);
        let mut out = Vec::new();
        for (from, to) in [(10, 5 * MINUTE), (5 * MINUTE + 10, 10 * MINUTE)] {
            assert!(b.notice(&peer(5), &peer(person), false, from));
            out.extend(run(&mut b, (from, to), 100, end, |_, _| {}));
        }
        out
    };
    for end in [
        (|| done(Some(9), true)) as fn() -> End,
        || done(None, true),
        lost,
    ] {
        let known = schedule(1, end);
        assert_eq!(known, schedule(2, end));
        assert!(!known.is_empty());
        assert!(known.iter().all(|(_, seen)| seen.is_none()));
    }
    assert_eq!(schedule(1, lost).len(), 2 * 3, "three tries a notice");
}

/// Catches a list sent twice to a contact that learned it from a node it could
/// not tie to the person yet: what that ask took is named once it can.
#[test]
fn what_an_untied_ask_took_is_named_once_the_node_is_tied() {
    let mut b = book(&[5]);
    b.notice(&peer(5), &peer(1), false, 0);
    let s = b.start(0).unwrap();
    b.end(s.id, done(Some(1), true), 0);
    b.notice(&peer(5), &peer(1), false, MINUTE);
    let s = b.start(MINUTE).unwrap();
    assert_eq!(s.seen, None, "never in an untied ask");
    b.end(s.id, done(Some(1), true), MINUTE);
    b.notice(&peer(5), &peer(1), true, 2 * MINUTE);
    assert_eq!(b.start(2 * MINUTE).unwrap().seen, Some([1; 32]));
}

/// Catches strangers crowding out contacts: untied asks, and asks to nodes of
/// people who are no contacts, share a few places and a few asks a minute, and
/// an ask to a contact's node begins while they are stuck.
#[test]
fn asks_to_others_than_contacts_share_a_small_budget() {
    let nodes: Vec<u8> = (10..60).collect();
    let mut b = book(&nodes);
    for n in &nodes[1..] {
        b.notice(&peer(*n), &peer(1), false, 0);
        // A newer name takes the older one's place.
        b.notice(&peer(*n), &peer(2), false, 0);
    }
    let first = b.start(0).unwrap();
    let second = b.start(0).unwrap();
    assert_eq!((&first.person, first.tied), (&peer(2), false));
    assert!(b.start(0).is_none(), "two at once");
    b.notice(&peer(11), &peer(3), true, 0);
    assert!(b.start(0).is_none(), "tied, but no contact");
    b.tie(&peer(10), &names(&[10, 1]), true, 0);
    b.notice(&peer(10), &peer(1), true, 0);
    assert!(b.start(0).unwrap().tied);
    b.end(first.id, done(None, true), 0);
    b.end(second.id, done(None, true), 0);
    let asks = run(&mut b, (0, 3 * MINUTE), 100, || done(None, true), |_, _| {});
    for m in 0..3u64 {
        let in_minute = asks
            .iter()
            .filter(|(t, _)| (m * MINUTE..(m + 1) * MINUTE).contains(t))
            .count();
        assert!(in_minute <= 6, "minute {m}: {asks:?}");
    }
    assert!(asks.len() >= 14, "and they do go on: {asks:?}");
}

/// Catches strangers filling the list of persons with rows lacking until a
/// contact falls out of it: whoever a linked contact's node stands for is
/// kept, last in the store's list or not, and asked first.
#[test]
fn a_contact_is_kept_among_any_number_of_strangers_with_rows_lacking() {
    let mut b = book(&[5, 6]);
    let stranger = |n: u16| {
        let mut id = [0xee; 32];
        id[..2].copy_from_slice(&n.to_be_bytes());
        DeviceListMissing {
            person: PeerRef::new(&ciris_verify_core::edition2::identity_ref(&id)),
            rows: vec![RowId([7; 32])],
        }
    };
    let mut all: Vec<_> = (0..2_000).map(stranger).collect();
    all.push(lacking(1, &[7]));
    b.tie(&peer(6), &[Arc::clone(&all[1_999].person.0)], false, 0);
    b.set_missing(&all, 0);
    assert!(b.cut());
    // The contact's node becomes known; the next reading keeps its person.
    b.tie(&peer(5), &names(&[5, 1]), true, 10);
    all.push(stranger(3_000));
    b.set_missing(&all, 20);
    let asked: Vec<PeerRef> = std::iter::from_fn(|| b.start(20))
        .map(|s| s.person)
        .collect();
    assert!(asked.contains(&peer(1)), "the contact");
    assert!(asked.contains(&all[1_999].person), "the linked stranger");
    assert_eq!(asked.len(), 2);
}

/// Catches an older node asked again and again: it is left alone for that
/// link's life, and tried on the next link.
#[test]
fn a_node_without_the_handler_is_left_alone_until_its_next_link() {
    let mut b = book(&[5]);
    b.set_missing(&[lacking(1, &[7])], 0);
    b.tie(&peer(5), &names(&[5, 1]), true, 0);
    let s = b.start(0).unwrap();
    b.end(s.id, End::NoHandler, 10);
    b.tie(&peer(5), &names(&[5, 1]), true, 20);
    b.set_missing(&[lacking(1, &[7, 8])], 20);
    assert!(!b.notice(&peer(5), &peer(1), true, 20));
    assert_eq!(b.next_due(), None);
    let up = HashMap::from([(peer(5), LinkHandle(99))]);
    assert_eq!(b.linked(&up), vec![peer(5)]);
    b.tie(&peer(5), &names(&[5, 1]), true, 30);
    assert!(b.start(30).is_some());
}

/// Catches a notice swallowed because an ask was already under way: the ask
/// may have read the list before the change.
#[test]
fn a_notice_during_an_ask_is_owed_one_more() {
    for tied in [true, false] {
        let mut b = book(&[5]);
        b.notice(&peer(5), &peer(1), tied, 0);
        let s = b.start(0).unwrap();
        for now in [100, 200, 300] {
            b.notice(&peer(5), &peer(1), tied, now);
        }
        assert!(b.start(5_000).is_none(), "one at a time");
        b.end(s.id, done(Some(1), true), 5_000);
        let s = b.start(5_000).unwrap();
        b.end(s.id, done(None, true), 5_100);
        assert_eq!(b.next_due(), None, "one more, not three");
    }
}
