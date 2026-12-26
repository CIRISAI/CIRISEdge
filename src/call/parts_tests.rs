#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

fn whole(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// An end that has heard everything before `seq`.
fn heard_until(seq: u32) -> Heard {
    Heard {
        newest: Some(u64::from(seq) + (1 << 32) - 1),
        ..Heard::default()
    }
}

/// Hand `d` to `h` as the link's datagram `seq`.
fn hear(h: &mut Heard, now: u64, seq: u32, d: &[u8]) -> Option<Vec<u8>> {
    h.number(now, seq, 1_000);
    match parse(d).unwrap() {
        Datagram::Part {
            again,
            unit,
            index,
            count,
            bytes,
        } => h.part(now, again, unit, index, count, bytes),
        Datagram::Ask(_) | Datagram::Report(_) => None,
    }
}

#[test]
fn a_whole_goes_through_links_of_every_size_in_any_order() {
    for mtu in [401, 1_297, 262_000] {
        for n in [1, 145, 401, MAX_PIECE_LEN] {
            let w = whole(n);
            let mut ds = divide(7, &w, mtu).unwrap();
            assert!(ds.iter().all(|d| d.len() + 4 <= mtu), "room to repeat it");
            ds.reverse();
            let mut h = Heard::default();
            let got: Vec<_> = (0..)
                .zip(&ds)
                .filter_map(|(s, d)| hear(&mut h, 0, s, d))
                .collect();
            assert_eq!(got, [w]);
            assert!(hear(&mut h, 0, 99, &ds[0]).is_none(), "once only");
        }
    }
    assert_eq!(divide(0, &whole(MAX_PIECE_LEN), 401).unwrap().len(), 22);
    assert!(divide(0, &whole(MAX_PIECE_LEN + 1), 1_297).is_none());
    assert!(divide(0, &whole(8_000), 100).is_none(), "too many parts");
    assert!(divide(0, &whole(5), PART_OVERHEAD).is_none());
}

#[test]
fn what_is_lost_is_asked_for_and_comes_again() {
    let w = whole(8_000);
    let ds = divide(3, &w, 1_297).unwrap();
    // The link's numbers wrap in the middle of it.
    let first = u32::MAX - 2;
    let (mut s, mut h) = (Sent::default(), heard_until(first));
    for (k, d) in (0..).zip(&ds) {
        let seq = first.wrapping_add(k);
        s.note(0, seq, 800, d.clone());
        if k != 1 && k != 4 {
            assert!(hear(&mut h, 0, seq, d).is_none());
        }
    }
    assert!(
        h.due(ASK_AFTER_MS - 1, 10).is_empty(),
        "it may only be late"
    );
    assert_eq!(h.next_due(10), Some(ASK_AFTER_MS));
    let asks = h.due(ASK_AFTER_MS, 10);
    assert_eq!(asks.len(), 1);
    let Datagram::Ask(seqs) = parse(&asks[0]).unwrap() else {
        panic!("an ask")
    };
    assert_eq!(seqs, [first.wrapping_add(1), first.wrapping_add(4)]);
    assert!(h.due(ASK_AFTER_MS + 1, 10).is_empty(), "not at once again");
    let (again, over) = s.again(12, &seqs);
    assert_eq!((again.len(), over), (2, 0));
    let next = first.wrapping_add(u32::try_from(ds.len()).unwrap());
    assert!(hear(&mut h, 12, next, &again[0]).is_none());
    assert_eq!(hear(&mut h, 12, next.wrapping_add(1), &again[1]), Some(w));
    assert!(!h.any_missing());
    assert_eq!((h.take_repaired(), h.take_lost()), (2, 0));
    // From now on it is known how long an answer takes: 7 ms.
    assert_eq!(h.repair_ms(200), ASK_AFTER_MS + 7 * ASK_AGAIN_MIN_MS);
}

#[test]
fn a_datagram_that_is_only_late_is_not_asked_for() {
    let mut h = heard_until(5);
    for seq in [5, 7, 6, 8] {
        h.number(0, seq, 1_000);
    }
    assert!(!h.any_missing());
    assert!(h.due(1_000, 10).is_empty());
}

/// Would catch: the first picture of a call broken, for of the first burst another
/// datagram came first than was sent first, and one before it was lost.
#[test]
fn what_is_lost_before_the_first_that_comes_is_asked_for_too() {
    let mut h = Heard::default();
    for seq in [3, 0, 2] {
        h.number(0, seq, 1_000);
    }
    let asks = h.due(ASK_AFTER_MS, 10);
    assert_eq!(parse(&asks[0]), Some(Datagram::Ask(vec![1])));
    // Of a call before this one, for all that is known: no loss of this one.
    h.due(MISSING_MS, 10);
    assert_eq!((h.take_lost(), h.gaps), (0, 0));
    let mut h = Heard::default();
    h.number(0, 5_000, 1_000);
    assert_eq!(h.missing.len(), 64);
}

#[test]
fn asking_ends_and_what_never_came_is_counted() {
    let mut h = Heard::default();
    h.number(0, 1, 1_000);
    h.number(0, 4, 1_000);
    let mut asked = 0;
    for now in 0..=MISSING_MS {
        asked += h.due(now, 10).len();
    }
    assert_eq!(asked, usize::from(ASK_AT_MOST));
    assert!(!h.any_missing());
    assert_eq!(h.next_due(10), None);
    assert_eq!(h.take_lost(), 2);
    // Of wholes of several parts a loss is told in wholes.
    for unit in 0..10 {
        for d in divide(unit, &whole(8_000), 1_297).unwrap() {
            if let Some(Datagram::Part {
                index,
                count,
                bytes,
                ..
            }) = parse(&d)
            {
                h.part(500, None, unit, index, count, bytes);
            }
        }
    }
    h.number(500, 5, 1_000);
    h.number(500, 19, 1_000);
    h.due(500 + MISSING_MS, 10);
    assert_eq!(h.take_lost(), 1, "13 datagrams at 7 each");
    let mut h = Heard::default();
    h.number(0, 4, 1_000);
    // A jump past all bounds stays within them.
    h.number(1_000, 1_000_000, 1_000);
    assert_eq!(h.missing.len(), MAX_MISSING);
    assert_eq!(h.take_lost(), 1_000_000 - 5 - MAX_MISSING as u64);
}

#[test]
fn what_is_too_late_or_too_much_is_not_sent_again() {
    let mut s = Sent::default();
    let d = divide(0, &whole(1_200), 1_297).unwrap().remove(0);
    s.note(0, 1, 400, d.clone());
    assert_eq!(s.again(400, &[1, 2]).0.len(), 0);
    // Asked for everything, over and over: a fifth of it at most, and the burst.
    let (mut again, mut over) = (0, 0);
    for seq in 2..4_000u32 {
        s.note(1, seq, 400, d.clone());
        let (a, o) = s.again(1, &[seq, seq]);
        again += a.len();
        over += o;
    }
    let most = 4_000 / AGAIN_SHARE + AGAIN_BURST / d.len() + 1;
    assert!(again <= most && again > 800, "{again} of at most {most}");
    assert!(over > 5_000);
    // And only the last second is kept, within its bytes.
    assert!(s.bytes <= KEEP_BYTES);
    s.note(1_001, 4_000, 9_000, d);
    assert_eq!(s.kept.len(), 1);
}

#[test]
fn malformed_datagrams_are_refused() {
    let d = divide(1, &whole(500), 401).unwrap().remove(1);
    for cut in 0..15 {
        assert_eq!(parse(&d[..cut]), None, "cut at {cut}");
    }
    let mut bad = d.clone();
    bad[13] = 2;
    assert_eq!(parse(&bad), None, "index not under count");
    let mut bad = d.clone();
    bad[14] = 65;
    assert_eq!(parse(&bad), None, "too many parts");
    let mut bad = d;
    bad[4] = 9;
    assert_eq!(parse(&bad), None, "unknown kind");
    let mut ask = asks(&[1, 2, 9]).remove(0);
    assert_eq!(parse(&ask), Some(Datagram::Ask(vec![1, 2, 9])));
    ask.push(0);
    assert_eq!(parse(&ask), None);
}

/// A line of 1 datagram a millisecond that is handed `each` a millisecond, `least`
/// long, whose far end has a clock of its own. What the sender reads off its
/// reports, and how long the queue is in truth, at the end of `ms`.
fn read_a_line(each: u32, least: u64, ms: u64, lose: u32) -> (Option<u64>, u64) {
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let theirs = |now: u64| now + 4_294_967_000;
    let mut line: VecDeque<(u64, u32)> = VecDeque::new();
    let mut back: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let (mut free, mut seq) = (0, 0u32);
    for now in 0..ms {
        for _ in 0..each {
            s.note(now, seq, u64::MAX, d.clone());
            free = now.max(free) + 1;
            if lose == 0 || seq % lose != 0 {
                line.push_back((free + least, seq));
            }
            seq += 1;
        }
        while line.front().is_some_and(|(at, _)| *at <= now) {
            let (_, seq) = line.pop_front().unwrap();
            hear(&mut h, theirs(now), seq, &d);
        }
        if let Some(r) = h.report(theirs(now)) {
            back.push_back((now + least, r));
        }
        while back.front().is_some_and(|(at, _)| *at <= now) {
            let Some(Datagram::Report(r)) = parse(&back.pop_front().unwrap().1) else {
                panic!("a report")
            };
            s.reported(now, &r);
        }
    }
    (s.queue_ms(ms), free.saturating_sub(ms))
}

#[test]
fn the_sender_reads_the_queue_on_its_line_off_the_reports() {
    // A line that has room, however long it is, has no queue.
    for least in [2, 150] {
        assert_eq!(
            read_a_line(1, least, 3_000, 0).0,
            Some(0),
            "{least} ms long"
        );
    }
    // One that is handed twice what it carries: the reading follows the queue, as
    // late as a report is.
    let (read, is) = read_a_line(2, 5, 1_000, 0);
    let read = read.unwrap() / QUEUE_COUNTS;
    assert!(
        is >= 900 && read + 600 >= is && read <= is,
        "{read} of {is}"
    );
    assert!(read > 100, "past the bound that the budget cuts at");
    // Loss alone says it too, where the queue is short.
    assert_eq!(read_a_line(1, 5, 3_000, 5).0, Some(LOSS_FULL_MS));
    assert_eq!(read_a_line(1, 5, 3_000, 20).0, Some(LOSS_TIGHT_MS));
    assert_eq!(read_a_line(1, 5, 3_000, 50).0, Some(0));
}

#[test]
fn a_line_that_falls_silent_is_not_a_full_one() {
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    assert_eq!((s.queue_ms(0), s.delivered_bps(0)), (None, None));
    for now in 0..1_000u32 {
        let at = u64::from(now);
        s.note(at, now, u64::MAX, d.clone());
        hear(&mut h, at, now, &d);
        if let Some(Datagram::Report(r)) = h.report(at).as_deref().and_then(parse) {
            s.reported(at, &r);
        }
    }
    assert_eq!(s.queue_ms(1_000), Some(0));
    // 1,015 bytes a millisecond and what carries them.
    let through = s.delivered_bps(1_000).unwrap();
    assert!((through - 8_896_000.0).abs() < 200_000.0, "{through}");
    // Nobody knows: the budget holds. Then the path is gone, and that is no reason
    // to send less on the next.
    for now in 1_000..3_500u32 {
        s.note(u64::from(now), now, u64::MAX, d.clone());
    }
    assert_eq!(s.queue_ms(1_700), Some(LOSS_TIGHT_MS));
    // What only a report came on says nothing back.
    let mut quiet = Heard::default();
    quiet.number(0, 0, 100);
    assert_eq!((quiet.report(9_000), quiet.next_due(10)), (None, None));
    assert_eq!(s.queue_ms(3_500), None);
}
