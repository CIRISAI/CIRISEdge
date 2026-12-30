#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::mesh::budget::{LINE_FULL_MS, LINE_ROOM_MS};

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
        s.note(0, seq, false, 800, d.clone());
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
    assert_eq!(h.ask_after(), ASK_AFTER_MS, "they were lost, not late");
}

/// Hand `h` the link's datagram `seq`: part `index` of the `count` of whole
/// `unit`, as it was first sent.
fn first(h: &mut Heard, now: u64, seq: u32, unit: u64, index: u8, count: u8) {
    h.number(now, seq, 1_000);
    h.part(now, None, unit, index, count, &[0; 8]);
}

/// Part `i` of whole 7, which has forty, one to a datagram: it has the link's
/// number `6 + i`.
fn part_of_forty(h: &mut Heard, now: u64, i: u8) {
    first(h, now, 6 + u32::from(i), 7, i, 40);
}

/// A line that hands datagrams out of order has not lost them. Would catch: an end
/// that asks for each of them after 5 ms all the same. The sender then sends every
/// one twice, out of the share it has for what was really lost, and a picture
/// that did lose a part does not get it in time. (A machine whose timer wakes only
/// every 15 ms makes such a line out of one with 3 ms of jitter.)
#[test]
fn a_line_that_disorders_is_given_longer_before_it_is_asked() {
    let mut h = heard_until(6);
    assert_eq!(h.ask_after(), ASK_AFTER_MS);
    // Part 1 is behind part 2 and comes by itself 12 ms after it.
    part_of_forty(&mut h, 100, 0);
    part_of_forty(&mut h, 100, 2);
    part_of_forty(&mut h, 112, 1);
    assert!(!h.any_missing());
    assert_eq!(h.ask_after(), 12 + ASK_AFTER_MS);
    // The next part behind is given that long, and then asked for.
    part_of_forty(&mut h, 200, 4);
    let at = 200 + 12 + ASK_AFTER_MS;
    assert_eq!(h.next_due(10), Some(at));
    assert!(
        h.due(at - 1, 10).is_empty(),
        "it may be as late as the last"
    );
    assert_eq!(h.due(at, 10).len(), 1, "now it is lost");
    assert_eq!(h.repair_ms(10), 12 + ASK_AFTER_MS + 7 * ASK_AGAIN_MIN_MS);
    // One that comes a tenth of a second late: never longer than a sound can wait.
    part_of_forty(&mut h, 300, 6);
    part_of_forty(&mut h, 390, 5);
    assert_eq!(h.ask_after(), ASK_AFTER_MOST_MS);
    // A less late one does not bring it down while the later one counts.
    part_of_forty(&mut h, 500, 8);
    part_of_forty(&mut h, 503, 7);
    assert_eq!(h.ask_after(), ASK_AFTER_MOST_MS);
    // The line has been in order for a while: as at the start.
    assert!(h.due(390 + LATE_KEEP_MS - 1, 10).is_empty());
    assert_eq!(h.ask_after(), ASK_AFTER_MOST_MS);
    assert!(h.due(390 + LATE_KEEP_MS, 10).is_empty());
    assert_eq!(h.ask_after(), ASK_AFTER_MS);
}

/// The longer wait is for what is surely no sound. Everything else may be
/// one, and a sound is played after 60 ms or not at all: it is asked for
/// after 5 ms on every line. Would catch: a lost sound asked for only when a
/// late picture part would be. Measured on Windows with that rule: the latest
/// sound of a run 63 ms where it was 49, and more of them missing.
#[test]
fn what_may_be_a_sound_is_asked_for_at_once_on_a_line_that_disorders() {
    // An end that has learned that this line is 12 ms late, and has heard the
    // link's numbers up to 19: parts 0 to 13 of whole 7, which has forty.
    let late = || {
        let mut h = heard_until(6);
        part_of_forty(&mut h, 100, 0);
        part_of_forty(&mut h, 100, 2);
        part_of_forty(&mut h, 112, 1);
        for i in 3..=13 {
            part_of_forty(&mut h, 150, i);
        }
        assert!(!h.any_missing());
        assert_eq!(h.ask_after(), 12 + ASK_AFTER_MS);
        h
    };
    // When each missing datagram is asked for, counted from 200.
    let asked = |h: &mut Heard| {
        let mut at = Vec::new();
        for now in 200..260 {
            for ask in h.due(now, 1_000) {
                let Some(Datagram::Ask(seqs)) = parse(&ask) else {
                    panic!("an ask");
                };
                at.extend(seqs.into_iter().map(|seq| (seq, now - 200)));
            }
        }
        at
    };
    let (soon, later) = (ASK_AFTER_MS, 12 + ASK_AFTER_MS);

    // Between two parts of one whole are its parts.
    let mut h = late();
    first(&mut h, 200, 21, 7, 15, 40);
    assert_eq!(asked(&mut h), [(20, later)]);
    // And what was sent again, an ask or a report, which no sound waits for.
    let mut h = late();
    first(&mut h, 200, 22, 7, 15, 40);
    assert_eq!(asked(&mut h), [(20, later), (21, later)]);
    // Whatever came in between and is no part does not hide it.
    let mut h = late();
    h.number(150, 20, 60);
    first(&mut h, 200, 22, 7, 15, 40);
    assert_eq!(asked(&mut h), [(21, later)]);
    // Nor that the later part came before the earlier ones were missed.
    let mut h = late();
    h.number(200, 24, 60);
    first(&mut h, 201, 23, 7, 17, 40);
    assert_eq!(asked(&mut h), [(20, later), (21, later), (22, later)]);

    // The end of a whole and the start of the next: nothing was sealed
    // between the two.
    let mut h = late();
    first(&mut h, 150, 20, 8, 38, 40);
    first(&mut h, 200, 23, 9, 1, 40);
    assert_eq!(asked(&mut h), [(21, later), (22, later)]);
    // A sound, and then the third part of a picture.
    let mut h = late();
    first(&mut h, 150, 20, 8, 0, 1);
    first(&mut h, 200, 23, 9, 2, 40);
    assert_eq!(asked(&mut h), [(21, later), (22, later)]);
    // A picture's last part but one, and then a sound.
    let mut h = late();
    first(&mut h, 150, 20, 8, 38, 40);
    first(&mut h, 200, 22, 9, 0, 1);
    assert_eq!(asked(&mut h), [(21, later)]);

    // Whole 7 was cut short: the line refused its parts after the
    // fourteenth. Then two sounds, wholes 8 and 9, and whole 10, of which
    // the third part comes. Its first two are known, the sounds are not.
    let mut h = late();
    first(&mut h, 200, 24, 10, 2, 40);
    assert_eq!(
        asked(&mut h),
        [(20, soon), (21, soon), (22, later), (23, later)]
    );
    // A whole of two datagrams may be a sound: its other half is asked for
    // at once, whichever half it is.
    let mut h = late();
    first(&mut h, 150, 20, 8, 0, 2);
    first(&mut h, 200, 22, 9, 0, 1);
    assert_eq!(asked(&mut h), [(21, soon)]);
    let mut h = late();
    first(&mut h, 150, 20, 8, 0, 1);
    first(&mut h, 200, 22, 9, 1, 2);
    assert_eq!(asked(&mut h), [(21, soon)]);
    // A part that is sent again says nothing of its place.
    let mut h = late();
    h.number(200, 21, 1_000);
    h.part(200, Some(3), 7, 14, 40, &[0; 8]);
    assert_eq!(asked(&mut h), [(20, soon)]);
    // Nor does a datagram that is no part.
    let mut h = late();
    h.number(200, 21, 60);
    assert_eq!(asked(&mut h), [(20, soon)]);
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
    s.note(0, 1, false, 400, d.clone());
    assert_eq!(s.again(400, &[1, 2]).0.len(), 0);
    // Asked for everything, over and over: a fifth of it at most, and the burst.
    let (mut again, mut over) = (0, 0);
    for seq in 2..4_000u32 {
        s.note(1, seq, false, 400, d.clone());
        let (a, o) = s.again(1, &[seq, seq]);
        again += a.len();
        over += o;
    }
    let most = 4_000 / AGAIN_SHARE + AGAIN_BURST / d.len() + 1;
    assert!(again <= most && again > 800, "{again} of at most {most}");
    assert!(over > 5_000);
    // And only the last second is kept, within its bytes.
    assert!(s.bytes <= KEEP_BYTES);
    s.note(1_001, 4_000, false, 9_000, d);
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

/// A line of 1 datagram a millisecond, `least` long, that is handed what `each` says
/// for that millisecond, and whose far end has a clock of its own. It loses one in
/// `lose`. What the sender reads off its reports each ms, and how long the queue is
/// in truth.
fn read_a_line(
    each: impl Fn(u64) -> u32,
    least: u64,
    ms: u64,
    lose: u32,
) -> Vec<(Option<LineReading>, u64)> {
    read_one_that_stands_still(each, least, ms, lose, 0..0)
}

/// [`read_a_line`], which does nothing in `still`, either way. What was held up goes on after
/// it one after the other, as over the air.
fn read_one_that_stands_still(
    each: impl Fn(u64) -> u32,
    least: u64,
    ms: u64,
    lose: u32,
    still: std::ops::Range<u64>,
) -> Vec<(Option<LineReading>, u64)> {
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let theirs = |now: u64| now + 4_294_967_000;
    let mut line: VecDeque<(u64, u32)> = VecDeque::new();
    let mut back: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let (mut free, mut seq) = (0, 0u32);
    let mut read = Vec::new();
    for now in 0..ms {
        for _ in 0..each(now) {
            s.note(now, seq, false, u64::MAX, d.clone());
            let from = now.max(free);
            free = if still.contains(&from) {
                still.end
            } else {
                from
            } + 1;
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
        while !still.contains(&now) && back.front().is_some_and(|(at, _)| *at <= now) {
            let Some(Datagram::Report(r)) = parse(&back.pop_front().unwrap().1) else {
                panic!("a report")
            };
            s.reported(now, &r);
        }
        read.push((s.line(now), free.saturating_sub(now)));
    }
    read
}

#[test]
fn the_sender_reads_the_queue_on_its_line_off_the_reports() {
    let last = |v: Vec<(Option<LineReading>, u64)>| {
        let (read, is) = v.last().copied().unwrap();
        (read.unwrap(), is)
    };
    // A line that has room, however long it is, has no queue.
    for least in [2, 150] {
        let (read, _) = last(read_a_line(|_| 1, least, 3_000, 0));
        assert_eq!((read.queue_ms, read.lost), (0, 0), "{least} ms long");
    }
    // One that is handed twice what it carries: the reading follows, as late as what
    // has come stood in the queue and half a second more, for it has to stay. What
    // gets through is what the line carries.
    let (read, is) = last(read_a_line(|_| 2, 5, 2_000, 0));
    assert!(is >= 1_900, "{is}");
    assert!((400..=is).contains(&read.queue_ms), "{read:?} of {is}");
    let through = read.through_bps.unwrap();
    assert!((through - 8_896_000.0).abs() < 400_000.0, "{through}");
    // Loss is told too, in a thousand.
    for (lose, about) in [(5, 200), (20, 50), (50, 20)] {
        let (read, _) = last(read_a_line(|_| 1, 5, 3_000, lose));
        assert!(read.lost.abs_diff(about) <= 6, "{read:?}, one in {lose}");
    }
}

/// Would catch: a measure of what a full line carries with the time before in it, when
/// it had room: a line that falls to a twentieth was taken for a wide one for seconds
/// (CIRISServer#1130).
#[test]
fn what_gets_through_is_measured_from_when_the_line_is_full() {
    // A third of what it carries for two seconds, and then three times of it.
    let each = |now: u64| match now {
        0..2_000 => u32::from(now.is_multiple_of(3)),
        _ => 3,
    };
    let read = read_a_line(each, 5, 2_300, 0);
    let through = read.last().unwrap().0.unwrap().through_bps.unwrap();
    assert!((through - 8_896_000.0).abs() < 900_000.0, "{through}");
}

/// Wi-Fi stands still for a moment, and what was held up comes one after the other then, as
/// fast as the air is. Would catch: the reports of those, each of them late, read as a queue
/// that stays; an app is held to what it sent then for half a minute (#1273).
#[test]
fn a_line_that_stands_still_for_a_moment_has_no_queue() {
    // Sound alone, a small picture beside it, and one that takes a third of the line.
    for every in [20, 10, 3] {
        for still in [230, 430] {
            let each = |now: u64| u32::from(now.is_multiple_of(every));
            let read = read_one_that_stands_still(each, 5, 6_000, 0, 3_000..3_000 + still);
            for (at, (read, _)) in read.iter().enumerate() {
                let Some(r) = read else { continue };
                assert!(
                    r.queue_ms <= LINE_ROOM_MS && !r.silent,
                    "one in {every} ms, still for {still}: {r:?} at {at}"
                );
            }
        }
    }
}

/// Would catch: a large picture every two seconds that is taken for a full line, on
/// one that is not half used (CIRISServer#1130).
#[test]
fn a_large_picture_fills_the_line_for_a_moment_and_that_is_no_queue() {
    let each = |now: u64| match now % 2_000 {
        0..15 => 16,
        _ => u32::from(now.is_multiple_of(3)),
    };
    let read = read_a_line(each, 5, 10_000, 0);
    let longest = read.iter().map(|(_, is)| *is).max().unwrap();
    assert!(longest >= 200, "{longest} ms at the worst");
    let read = read.iter().filter_map(|(r, _)| r.map(|r| r.queue_ms)).max();
    assert!(read <= Some(LINE_ROOM_MS), "{read:?}");
}

/// A report that told of a picture is said twice more, 10 and 40 ms later,
/// where nothing more comes; one that told of sound alone is not.
///
/// Would catch: a far end that says each report once. The sender of a large
/// picture has its whole window on the way and sends no more of it until it
/// hears the report of that; where that one report is lost, only its sound
/// comes from then on, and the next report is a quarter second away.
#[test]
fn a_report_of_a_picture_is_said_again_and_one_of_sound_is_not() {
    let piece = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let report = |h: &mut Heard, at: u64| match h.report(at).as_deref().and_then(parse) {
        Some(Datagram::Report(r)) => Some(r),
        _ => None,
    };
    let [once, twice] = REPORT_AGAIN_MS;
    // Twenty pieces of a picture at once, as a window of one comes.
    let mut h = Heard::default();
    for seq in 0..20 {
        hear(&mut h, 1_000, seq, &piece);
    }
    let first = report(&mut h, 1_000).expect("the picture is reported");
    assert_eq!(first.seq, 19);
    assert_eq!(h.next_due(10), Some(1_000 + once));
    assert_eq!(report(&mut h, 1_000 + once - 1), None);
    // Nothing came since: the same again, and once more.
    assert_eq!(report(&mut h, 1_000 + once), Some(first));
    assert_eq!(h.next_due(10), Some(1_000 + once + twice));
    assert_eq!(report(&mut h, 1_000 + once + twice - 1), None);
    assert_eq!(report(&mut h, 1_000 + once + twice), Some(first));
    // And then no more of it.
    assert_eq!(h.next_due(10), None);
    assert_eq!(report(&mut h, 2_000), None);

    // With the sender's sound coming meanwhile, the one after tells that too.
    let sound = divide(0, &whole(100), 1_297).unwrap().remove(0);
    for seq in 20..40 {
        hear(&mut h, 3_000, seq, &piece);
    }
    assert!(report(&mut h, 3_000).is_some());
    hear(&mut h, 3_005, 40, &sound);
    let again = report(&mut h, 3_000 + once).expect("said again");
    assert_eq!(again.seq, 40);
    hear(&mut h, 3_035, 41, &sound);
    let again = report(&mut h, 3_000 + once + twice).expect("and once more");
    assert_eq!(again.seq, 41);
    assert_eq!(h.next_due(10), None, "a sound is no picture");

    // More of the picture came since: no need, the usual step holds, and the
    // report of that is one of a picture again.
    for seq in 42..62 {
        hear(&mut h, 4_000, seq, &piece);
    }
    assert!(report(&mut h, 4_000).is_some());
    for seq in 62..71 {
        hear(&mut h, 4_002, seq, &piece);
    }
    assert_eq!(report(&mut h, 4_000 + once), None);
    assert_eq!(h.next_due(10), Some(4_000 + REPORT_SOME_MS));
    assert!(report(&mut h, 4_000 + REPORT_SOME_MS).is_some());
    assert_eq!(h.next_due(10), Some(4_000 + REPORT_SOME_MS + once));

    // Sound alone: eight of them are reported, once.
    let mut h = Heard::default();
    for seq in 0..8 {
        hear(&mut h, 1_000 + u64::from(seq) * 20, seq, &sound);
    }
    assert!(report(&mut h, 1_140).is_some());
    assert_eq!(h.next_due(10), None);
    assert_eq!(report(&mut h, 1_140 + once), None);
}

/// The sender of a large picture over a line that loses the report of its
/// first window, or that one and the next: it goes on when the far end says
/// it again, not a quarter second later. The sender's sound goes on all the
/// while, as in a call.
///
/// Would catch: the report said once (the first picture of a call came 0.3 to
/// 0.5 s late in one run of ten on a line losing one datagram in fifty), or
/// said again only once (still one run in ten where the line loses the
/// report's number and the one 58 after it).
#[test]
fn a_sender_whose_window_a_lost_report_covered_goes_on_at_once() {
    for (lost, within) in [(2..=2, 20), (2..=3, 50)] {
        let after = after_a_lost_report(lost.clone());
        assert!(
            after <= within,
            "reports {lost:?} lost: went on {after} ms after"
        );
    }
}

/// How long the sender of a large picture stands when these of the far end's
/// reports are lost, counted from the first of them. The second report is the
/// one that tells of all the rest of the first window: the first goes as the
/// first piece comes.
fn after_a_lost_report(lost: std::ops::RangeInclusive<u32>) -> u64 {
    let piece = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let sound = divide(0, &whole(100), 1_297).unwrap().remove(0);
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let theirs = |now: u64| now + 4_294_967_000;
    // The line takes 2 ms either way and ten datagrams a millisecond.
    let mut line: VecDeque<(u64, u32, bool)> = VecDeque::new();
    let mut back: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let (mut seq, mut free, mut reports) = (0u32, 0u64, 0);
    let (mut waited, mut went_on) = (None, None);
    for now in 0..400u64 {
        let mut send = |s: &mut Sent, is_sound: bool| {
            let d = if is_sound { &sound } else { &piece };
            s.note(now, seq, is_sound, u64::MAX, d.clone());
            free = free.max(now * 10) + 1;
            line.push_back((free / 10 + 2, seq, is_sound));
            seq += 1;
        };
        // The picture, as far as there is room; a sound every 20 ms.
        let mut pieces = 0;
        while s.room(now) && pieces < 200 {
            send(&mut s, false);
            pieces += 1;
        }
        if waited.is_some() && went_on.is_none() && pieces > 0 {
            went_on = Some(now);
        }
        if now % 20 == 0 {
            send(&mut s, true);
        }
        while line.front().is_some_and(|(at, ..)| *at <= now) {
            let (_, seq, is_sound) = line.pop_front().unwrap();
            hear(
                &mut h,
                theirs(now),
                seq,
                if is_sound { &sound } else { &piece },
            );
        }
        if let Some(r) = h.report(theirs(now)) {
            reports += 1;
            if !lost.contains(&reports) {
                back.push_back((now + 2, r));
            } else if waited.is_none() {
                assert!(line.is_empty() && !s.room(now), "all of it came, none goes");
                waited = Some(now);
            }
        }
        while back.front().is_some_and(|(at, _)| *at <= now) {
            let Some(Datagram::Report(r)) = parse(&back.pop_front().unwrap().1) else {
                panic!("a report")
            };
            s.reported(now, &r);
        }
    }
    went_on.expect("it went on") - waited.expect("a second report")
}

/// Would catch: a line on which nothing comes through any more, there or back, that is
/// taken for a free one: 30 s without a sound (CIRISServer#1130).
#[test]
fn a_line_that_falls_silent_is_a_full_one() {
    let (mut s, mut h) = (Sent::default(), Heard::default());
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    assert_eq!(s.line(0), None);
    for now in 0..1_000u32 {
        let at = u64::from(now);
        s.note(at, now, false, u64::MAX, d.clone());
        hear(&mut h, at, now, &d);
        if let Some(Datagram::Report(r)) = h.report(at).as_deref().and_then(parse) {
            s.reported(at, &r);
        }
    }
    assert_eq!(s.line(1_000).unwrap().queue_ms, 0);
    for now in 1_000..9_000u32 {
        s.note(u64::from(now), now, false, u64::MAX, d.clone());
        let read = s.line(u64::from(now)).unwrap().queue_ms;
        assert!(now < 1_700 || read > LINE_FULL_MS, "{read} at {now}");
    }
    // Nothing is sent on it any more: another took its place.
    assert_eq!(s.line(10_100), None);
    // What only a report came on says nothing back.
    let mut quiet = Heard::default();
    quiet.number(0, 0, 100);
    assert_eq!((quiet.report(9_000), quiet.next_due(10)), (None, None));
}

/// Would catch: a picture of which seconds are on the way before a word of it is heard,
/// with the sound behind it (CIRISServer#1130); and one that is held back on a free
/// line, or for ever.
#[test]
fn only_so_much_is_on_the_way_as_the_line_takes() {
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let cost = d.len() + WIRE_FIXED_OVERHEAD;
    // Sends all there is room for each ms, over a line of `per_ms` bytes a ms. The most
    // that stood on it, in ms, over each half second.
    let run = |per_ms: usize| -> Vec<usize> {
        let (mut s, mut h) = (Sent::default(), Heard::default());
        let mut line: VecDeque<u32> = VecDeque::new();
        let mut back: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let (mut seq, mut may) = (0u32, 0);
        let mut stood = vec![0; 8];
        for now in 0..4_000u64 {
            while s.room(now) && line.len() * cost < 32 << 20 {
                s.note(now, seq, false, u64::MAX, d.clone());
                line.push_back(seq);
                seq += 1;
            }
            let half = &mut stood[usize::try_from(now).unwrap() / 500];
            *half = (*half).max(line.len() * cost / per_ms);
            may += per_ms;
            while may >= cost && !line.is_empty() {
                hear(&mut h, now, line.pop_front().unwrap(), &d);
                may -= cost;
            }
            may = may.min(per_ms + cost);
            if let Some(r) = h.report(now) {
                back.push_back((now + 10, r));
            }
            while back.front().is_some_and(|(at, _)| *at <= now) {
                let Some(Datagram::Report(r)) = parse(&back.pop_front().unwrap().1) else {
                    panic!("a report")
                };
                s.reported(now, &r);
            }
        }
        stood
    };
    // 5 Mbit/s: 0.3 s at the start, and half of it from then on. Never empty.
    let stood = run(625);
    assert!(stood[0] <= 300, "{stood:?}");
    assert!(
        stood[1..].iter().all(|ms| (20..=160).contains(ms)),
        "{stood:?}"
    );
    // 1 Gbit/s: two million bytes are on the way within half a second.
    let stood = run(125_000);
    assert!(stood[1] * 125_000 >= 2_000_000, "{stood:?}");
    // Nobody answers any more: a piece now and then, to hear when it is better.
    let mut s = Sent::default();
    let mut went = 0;
    for now in 0..3_000 {
        while s.room(now) {
            s.note(now, went, false, u64::MAX, d.clone());
            went += 1;
        }
    }
    let first = u32::try_from(WAY_FIRST / cost + 1).unwrap();
    assert!((first + 10..=first + 16).contains(&went), "{went}");
}

/// Would catch: a copy for each time the far end asks, eight for every datagram that a
/// full line dropped, so that it stays full; a sound sent again that nobody waits for
/// any more (CIRISServer#1130); and an ask that gets no answer on a line that only loses.
#[test]
fn what_is_on_its_way_again_is_not_sent_once_more() {
    let d = divide(0, &whole(1_000), 1_297).unwrap().remove(0);
    let cost = u32::try_from(d.len() + WIRE_FIXED_OVERHEAD).unwrap();
    // The line takes 40 ms there and back, and `queue` more after a while. How many
    // copies ten asks for one datagram get, 20 ms apart.
    let run = |queue: u64, sound: bool| {
        let mut s = Sent::default();
        for now in 0..600u64 {
            let seq = u32::try_from(now).unwrap();
            s.note(now, seq, sound, u64::MAX, d.clone());
            let late = if now > 200 { queue } else { 0 };
            if let Some(came) = now.checked_sub(40 + late) {
                let came = u32::try_from(came).unwrap();
                let r = Report {
                    seq: came,
                    at_ms: came + 20 + u32::try_from(late).unwrap(),
                    got: came,
                    lost: 0,
                    bytes: came * cost,
                };
                s.reported(now, &r);
            }
        }
        let asks = (0..200).step_by(20);
        asks.map(|ms| s.again(600 + ms, &[590]).0.len())
            .sum::<usize>()
    };
    assert_eq!((run(0, false), run(0, true)), (10, 10), "each is answered");
    assert_eq!(run(100, false), 2, "one a round trip and what stands");
    assert_eq!(
        run(100, true),
        0,
        "the far end has given the sound up by then"
    );
}

/// A voice of which every third datagram is lost for good. Would catch: an ask for each
/// of them every few milliseconds, which together cost more than the voice
/// (CIRISServer#1130).
#[test]
fn a_voice_on_a_line_that_loses_asks_for_little() {
    let d = divide(0, &whole(250), 1_297).unwrap().remove(0);
    let mut h = Heard::default();
    let (mut came, mut asked) = (0, 0);
    for now in 0..10_000u64 {
        if now.is_multiple_of(20) && now / 20 % 3 != 0 {
            hear(&mut h, now, u32::try_from(now / 20).unwrap(), &d);
            came += 1;
        }
        asked += h.due(now, 40).len();
    }
    assert!(asked * 5 <= came + 5 * 16, "{asked} asks for {came}");
    // And a picture's loss in a row is asked for at once, in one of them.
    let mut h = Heard::default();
    for seq in (0..1_000).chain(1_300..1_310) {
        hear(&mut h, 0, seq, &d);
    }
    let asks = h.due(5, 10);
    assert_eq!(asks.len(), 1);
    assert_eq!(
        parse(&asks[0]),
        Some(Datagram::Ask((1_000..1_300).collect()))
    );
}
