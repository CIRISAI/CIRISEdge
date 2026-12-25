#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

fn whole(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// Hand `d` to `h` as the link's datagram `seq`.
fn hear(h: &mut Heard, now: u64, seq: u32, d: &[u8]) -> Option<Vec<u8>> {
    h.number(now, seq);
    match parse(d).unwrap() {
        Datagram::Part {
            again,
            unit,
            index,
            count,
            bytes,
        } => h.part(now, again, unit, index, count, bytes),
        Datagram::Ask(_) => None,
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
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let w = whole(8_000);
    let ds = divide(3, &w, 1_297).unwrap();
    // The link's numbers wrap in the middle of it.
    let first = u32::MAX - 2;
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
    let mut h = Heard::default();
    for seq in [5, 7, 6, 8] {
        h.number(0, seq);
    }
    assert!(!h.any_missing());
    assert!(h.due(1_000, 10).is_empty());
}

#[test]
fn asking_ends_and_what_never_came_is_counted() {
    let mut h = Heard::default();
    h.number(0, 1);
    h.number(0, 4);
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
    h.number(500, 5);
    h.number(500, 19);
    h.due(500 + MISSING_MS, 10);
    assert_eq!(h.take_lost(), 1, "13 datagrams at 7 each");
    let mut h = Heard::default();
    h.number(0, 4);
    // A jump past all bounds stays within them.
    h.number(1_000, 1_000_000);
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
