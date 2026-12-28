//! Tests of the server core. Run with `-- blob::serve`.

use super::*;
use crate::blob::wire::BLOB_MISS_MAGIC;
use crate::store_port::{RefusalName, WaitKind};
use std::collections::HashMap;

fn peer(n: u8) -> PeerRef {
    PeerRef::new(&format!("urn:test:peer:{n}"))
}

fn row(n: u8) -> RowId {
    RowId([n; 32])
}

fn blob(n: u8) -> BlobId {
    BlobId([n; 32])
}

fn link(n: u64) -> LinkHandle {
    LinkHandle(n)
}

fn entry(tag: u32, id: u8, offset: u32) -> BlobWantEntry {
    BlobWantEntry {
        tag,
        blob_id: blob(id),
        offset,
    }
}

fn facts(piece_max: usize) -> LinkFacts {
    LinkFacts {
        path_rank: 0,
        piece_max,
        shaped: false,
    }
}

fn bytes_of(n: usize, seed: u8) -> Arc<[u8]> {
    Arc::from(
        (0..n)
            .map(|i| u8::try_from(i % 251).unwrap_or(0) ^ seed)
            .collect::<Vec<u8>>(),
    )
}

type Cause = Box<dyn Fn(&mut Rig) -> Vec<ServeOut>>;
type Pieces = Vec<(u32, Arc<[u8]>)>;

struct Rig {
    book: ServeBook,
    /// `(from, len)` of each read the book asked for and was not answered.
    asked: HashMap<u32, (u32, u32)>,
}

impl Rig {
    fn new(cfg: ServeConfig) -> Self {
        Self {
            book: ServeBook::new(cfg),
            asked: HashMap::new(),
        }
    }

    fn feed(&mut self, input: ServeIn<'_>) -> Vec<ServeOut> {
        let mut out = Vec::new();
        self.book.handle(input, &mut out);
        for o in &out {
            if let ServeOut::Read {
                read, from, len, ..
            } = o
            {
                self.asked.insert(*read, (*from, *len));
            }
        }
        out
    }

    fn up(&mut self, l: u64, piece_max: usize) {
        self.feed(ServeIn::Link {
            link: link(l),
            up: Some(facts(piece_max)),
        });
    }

    fn want(&mut self, l: u64, p: u8, r: u8, wants: &[BlobWantEntry]) -> Vec<ServeOut> {
        self.feed(ServeIn::Want {
            from: peer(p),
            link: link(l),
            row: row(r),
            wants,
        })
    }

    fn answer(&mut self, ask: u32, may: MayServe) -> Vec<ServeOut> {
        self.feed(ServeIn::Answer { ask, may })
    }

    /// Answer `read` from the whole blob `bytes` (`None`: not held): the
    /// part the book asked for, as a store gives it.
    fn read(&mut self, read: u32, bytes: Option<Arc<[u8]>>) -> Vec<ServeOut> {
        let (from, len) = self.asked.remove(&read).unwrap_or((0, u32::MAX));
        let part = bytes.map(|b| crate::store_port::part_of(&b, u64::from(from), len));
        self.feed(ServeIn::Read { read, part })
    }

    fn sent(&mut self, ticket: u64) -> Vec<ServeOut> {
        self.feed(ServeIn::Sent { ticket })
    }
}

fn asks(o: &[ServeOut]) -> Vec<(u32, PeerRef, RowId, BlobId)> {
    o.iter()
        .filter_map(|x| match x {
            ServeOut::AskMayServe { ask, peer, row, id } => Some((*ask, peer.clone(), *row, *id)),
            _ => None,
        })
        .collect()
}

fn reads(o: &[ServeOut]) -> Vec<(u32, BlobId)> {
    o.iter()
        .filter_map(|x| match x {
            ServeOut::Read { read, id, .. } => Some((*read, *id)),
            _ => None,
        })
        .collect()
}

/// `(link, ticket, tag, offset, total, bytes)` of each offered piece.
#[allow(clippy::type_complexity)]
fn offers(o: &[ServeOut]) -> Vec<(LinkHandle, u64, u32, u32, u32, Arc<[u8]>)> {
    o.iter()
        .filter_map(|x| match x {
            ServeOut::Offer {
                link,
                ticket,
                frame:
                    BlobFrame::Piece {
                        tag,
                        offset,
                        total,
                        bytes,
                    },
            } => Some((*link, *ticket, *tag, *offset, *total, Arc::clone(bytes))),
            _ => None,
        })
        .collect()
}

/// The encoded bytes of every miss sent.
fn misses(o: &[ServeOut]) -> Vec<Vec<u8>> {
    o.iter()
        .filter_map(|x| match x {
            ServeOut::Send { frame, .. } => frame.encode().ok(),
            _ => None,
        })
        .collect()
}

fn count(o: &[ServeOut], token: &str) -> usize {
    o.iter()
        .filter(|x| matches!(x, ServeOut::Count(t) if *t == token))
        .count()
}

/// Run one want to its first piece: ask, Yes, read, bytes. Returns the outputs
/// of the read.
fn serve_one(
    r: &mut Rig,
    l: u64,
    tag: u32,
    id: u8,
    offset: u32,
    data: &Arc<[u8]>,
) -> Vec<ServeOut> {
    let o = r.want(l, 1, 1, &[entry(tag, id, offset)]);
    let ask = asks(&o)[0].0;
    let stored = u32::try_from(data.len()).unwrap();
    let o = r.answer(ask, MayServe::Yes { stored_len: stored });
    let read = reads(&o)[0].0;
    r.read(read, Some(Arc::clone(data)))
}

/// S1. Catches a server that reads bytes before the store answered, and one
/// that asks once per blob and caches the answer (`NoChunkServedOutsideItsRowAudience`,
/// wrong variant `askonce`): a withdrawal between two wants of the same blob
/// must take effect at the second.
#[test]
fn a_want_is_asked_of_the_store_before_a_byte_is_read_and_again_for_the_next_want_of_the_same_blob()
{
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 256);
    let o = r.want(1, 7, 3, &[entry(10, 9, 0)]);
    let a = asks(&o);
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].1.clone(), a[0].2, a[0].3), (peer(7), row(3), blob(9)));
    assert!(
        reads(&o).is_empty() && offers(&o).is_empty(),
        "no byte before the answer"
    );
    let data = bytes_of(600, 1);
    let o = r.answer(a[0].0, MayServe::Yes { stored_len: 600 });
    assert!(
        offers(&o).is_empty(),
        "asked, but the bytes are not read yet"
    );
    let o = r.read(reads(&o)[0].0, Some(data));
    assert_eq!(offers(&o).len(), 3, "600 bytes at 256 a piece");
    for t in offers(&o).iter().map(|x| x.1) {
        r.sent(t);
    }
    assert_eq!(r.book.serving(link(1)), 0, "the transfer is done");
    // The next want of the same blob is asked again, and a No now is a miss.
    let o = r.want(1, 7, 3, &[entry(11, 9, 0)]);
    let a2 = asks(&o);
    assert_eq!(a2.len(), 1, "asked again, never cached");
    let o = r.answer(a2[0].0, MayServe::No(RefusalName::new("withdrawn")));
    assert!(reads(&o).is_empty() && offers(&o).is_empty());
    assert_eq!(misses(&o).len(), 1);
}

/// S2. Catches a miss whose bytes depend on why: the wire must not say whether
/// the node holds bytes the asker may not have.
#[test]
fn no_waiting_defer_absent_and_over_size_each_produce_the_same_miss_bytes() {
    let want = BlobFrame::Miss {
        tags: vec![5],
        retry_after_ms: 2_000,
    }
    .encode()
    .unwrap();
    assert_eq!(&want[..4], &BLOB_MISS_MAGIC);
    let causes: Vec<(&str, Cause)> = vec![
        (
            "no",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                r.answer(a, MayServe::No(RefusalName::new("not-in-audience")))
            }),
        ),
        (
            "waiting",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                r.answer(a, MayServe::Waiting(WaitKind::Other("g".into())))
            }),
        ),
        (
            "defer",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                r.answer(a, MayServe::Defer { retry_after_ms: 77 })
            }),
        ),
        (
            "absent",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                let o = r.answer(a, MayServe::Yes { stored_len: 100 });
                r.read(reads(&o)[0].0, None)
            }),
        ),
        (
            "over size",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                r.answer(
                    a,
                    MayServe::Yes {
                        stored_len: MAX_BLOB_LEN + 1,
                    },
                )
            }),
        ),
        (
            "offset past the end",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 500)]))[0].0;
                r.answer(a, MayServe::Yes { stored_len: 100 })
            }),
        ),
        (
            "length changed",
            Box::new(|r| {
                let a = asks(&r.want(1, 1, 1, &[entry(5, 1, 0)]))[0].0;
                let o = r.answer(a, MayServe::Yes { stored_len: 100 });
                r.read(reads(&o)[0].0, Some(bytes_of(99, 0)))
            }),
        ),
        (
            "no room to ask",
            Box::new(|r| {
                // The only ask slot and queue slot are taken.
                r.want(1, 1, 1, &[entry(1, 1, 0), entry(2, 1, 0)]);
                r.want(1, 1, 1, &[entry(5, 1, 0)])
            }),
        ),
    ];
    for (name, run) in causes {
        let mut r = Rig::new(ServeConfig {
            asks_in_flight: 1,
            queued_wants: 1,
            ..ServeConfig::default()
        });
        r.up(1, 256);
        let o = run(&mut r);
        let m = misses(&o);
        assert_eq!(m, vec![want.clone()], "cause {name}: the miss bytes differ");
    }
}

/// S4. Catches a repeat want that starts a second transfer, or one that sends
/// a piece twice: a live tag's repeat restarts at its offset, and is asked
/// afresh.
#[test]
fn a_repeat_want_of_a_live_tag_restarts_at_its_offset_and_never_sends_the_chunk_twice() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    let data = bytes_of(1000, 3);
    let o = serve_one(&mut r, 1, 4, 2, 0, &data);
    let first = offers(&o);
    assert_eq!(first.len(), 8, "the pacer holds 8 pieces per link");
    assert_eq!(first.last().map(|x| x.3), Some(700));
    // The asker saw a gap after 700 and wants again from 800: same tag.
    let o = r.want(1, 1, 1, &[entry(4, 2, 800)]);
    assert_eq!(count(&o, SERVE_REPLACED), 1);
    let a = asks(&o);
    assert_eq!(a.len(), 1, "a repeat is asked afresh");
    assert_eq!(r.book.serving(link(1)), 1, "one transfer per tag");
    let o = r.answer(a[0].0, MayServe::Yes { stored_len: 1000 });
    let o = r.read(reads(&o)[0].0, Some(Arc::clone(&data)));
    assert!(
        offers(&o).is_empty(),
        "the pacer is still full of the first pieces"
    );
    let mut later = Vec::new();
    for t in first.iter().map(|x| x.1) {
        later.extend(offers(&r.sent(t)));
    }
    assert_eq!(
        later.iter().map(|x| x.3).collect::<Vec<_>>(),
        vec![800, 900],
        "restarts at the offset"
    );
    let all: Vec<u32> = first.iter().chain(later.iter()).map(|x| x.3).collect();
    let mut sorted = all.clone();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "no piece twice");
}

/// S4 with S1 (CIRISEdge#1125). Catches a repeat that drops a tag's ask still
/// out: the asker's silence rule re-wants a tag whose store answer has not
/// come, and the repeat joins that ask at its new offset. One ask, its answer
/// taken after the repeat, and the pieces start at the repeat's offset.
/// Before: the ask was dropped and asked again, so its answer was stale, and a
/// store slower than the asker's silence rule never served.
#[test]
fn a_repeat_of_a_tag_whose_ask_is_still_out_joins_that_ask_at_its_offset() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    let o = r.want(1, 1, 1, &[entry(4, 2, 0)]);
    let a = asks(&o);
    assert_eq!(a.len(), 1);
    let o = r.want(1, 1, 1, &[entry(4, 2, 300)]);
    assert_eq!(count(&o, SERVE_REPEAT_JOINED), 1);
    assert_eq!(count(&o, SERVE_REPLACED), 0);
    assert!(asks(&o).is_empty(), "the ask still out covers the repeat");
    assert_eq!(r.book.serving(link(1)), 1, "one transfer per tag");
    let o = r.answer(a[0].0, MayServe::Yes { stored_len: 1000 });
    assert_eq!(count(&o, SERVE_STALE), 0, "the answer is the want's");
    let data = bytes_of(1000, 3);
    let o = r.read(reads(&o)[0].0, Some(Arc::clone(&data)));
    let sent = offers(&o);
    assert_eq!(
        sent.first().map(|x| x.3),
        Some(300),
        "the pieces start at the repeat's offset"
    );
    for (_, _, tag, offset, total, bytes) in &sent {
        let at = usize::try_from(*offset).unwrap();
        assert_eq!((*tag, *total), (4, 1000));
        assert_eq!(
            &bytes[..],
            &data[at..at + bytes.len()],
            "each piece is the blob's bytes at its own offset"
        );
    }
    // The same for a repeat that finds its want still queued for an ask slot:
    // the ask it is given later reads the repeat's offset.
    let mut r = Rig::new(ServeConfig {
        asks_in_flight: 1,
        ..ServeConfig::default()
    });
    r.up(1, 100);
    let first = asks(&r.want(1, 1, 1, &[entry(1, 1, 0)]))[0].0;
    assert!(
        asks(&r.want(1, 1, 1, &[entry(2, 2, 0)])).is_empty(),
        "queued"
    );
    let o = r.want(1, 1, 1, &[entry(2, 2, 500)]);
    assert_eq!(count(&o, SERVE_REPEAT_JOINED), 1);
    assert_eq!(r.book.queued(), 1, "still one queued want");
    let o = r.answer(first, MayServe::No(RefusalName::new("n")));
    let a = asks(&o);
    assert_eq!(a.len(), 1, "the freed slot asks the queued want");
    let o = r.answer(a[0].0, MayServe::Yes { stored_len: 1000 });
    let o = r.read(reads(&o)[0].0, Some(Arc::clone(&data)));
    let sent = offers(&o);
    assert_eq!(sent.first().map(|x| (x.2, x.3)), Some((2, 500)));
    for (_, _, _, offset, _, bytes) in &sent {
        let at = usize::try_from(*offset).unwrap();
        assert_eq!(&bytes[..], &data[at..at + bytes.len()]);
    }
}

/// S3. Catches a server that blocks or closes when its ask queue is full: it
/// misses at once, and the link keeps serving what it has.
#[test]
fn a_full_ask_queue_misses_at_once_and_the_link_stays_up() {
    let mut r = Rig::new(ServeConfig {
        asks_in_flight: 2,
        queued_wants: 1,
        per_link_serving: 10,
        ..ServeConfig::default()
    });
    r.up(1, 256);
    let o = r.want(
        1,
        1,
        1,
        &[
            entry(1, 1, 0),
            entry(2, 2, 0),
            entry(3, 3, 0),
            entry(4, 4, 0),
        ],
    );
    let a = asks(&o);
    assert_eq!(a.len(), 2, "two asks out");
    assert_eq!(r.book.queued(), 1, "one waiting");
    assert_eq!(
        misses(&o),
        vec![BlobFrame::Miss {
            tags: vec![4],
            retry_after_ms: 2_000
        }
        .encode()
        .unwrap()],
        "the fourth is missed at once"
    );
    assert_eq!(count(&o, SERVE_OVERFLOW), 1);
    assert_eq!(r.book.serving(link(1)), 3, "the link still holds its wants");
    // An answer frees a slot and the queued want is asked.
    let o = r.answer(a[0].0, MayServe::No(RefusalName::new("x")));
    assert_eq!(asks(&o).len(), 1);
    assert_eq!(r.book.queued(), 0);
}

/// S5. Catches a cancel or a link down that leaves bytes held, and an answer
/// for a cancelled want that is acted on.
#[test]
fn cancel_and_link_down_release_every_byte_held_for_that_link() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    r.up(2, 100);
    let data = bytes_of(1000, 5);
    serve_one(&mut r, 1, 1, 1, 0, &data);
    serve_one(&mut r, 1, 2, 2, 0, &data);
    serve_one(&mut r, 2, 1, 3, 0, &data);
    assert_eq!(r.book.held_bytes(), 3000);
    r.feed(ServeIn::Cancel {
        link: link(1),
        tags: &[1],
    });
    assert_eq!(r.book.held_bytes(), 2000);
    r.feed(ServeIn::Link {
        link: link(1),
        up: None,
    });
    assert_eq!(
        r.book.held_bytes(),
        1000,
        "link 1 held nothing after it went down"
    );
    assert_eq!(r.book.link_pieces_in_pacer(link(1)), 0);
    r.feed(ServeIn::Link {
        link: link(2),
        up: None,
    });
    assert_eq!(r.book.held_bytes(), 0);
    assert_eq!(r.book.pieces_in_pacer(), 0);
    // A want asked, then cancelled: its late answer is stale, reads nothing,
    // and frees its ask slot.
    let mut r = Rig::new(ServeConfig {
        asks_in_flight: 1,
        ..ServeConfig::default()
    });
    r.up(1, 100);
    let a = asks(&r.want(1, 1, 1, &[entry(1, 1, 0)]))[0].0;
    r.want(1, 1, 1, &[entry(2, 2, 0)]);
    assert_eq!(r.book.queued(), 1);
    r.feed(ServeIn::Cancel {
        link: link(1),
        tags: &[1],
    });
    let o = r.answer(a, MayServe::Yes { stored_len: 100 });
    assert_eq!(count(&o, SERVE_STALE), 1);
    assert!(reads(&o).is_empty(), "no read for a cancelled want");
    assert_eq!(asks(&o).len(), 1, "the freed slot asks the queued want");
    // A cancel while the bytes are being read: the read's result is stale.
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    let a = asks(&r.want(1, 1, 1, &[entry(1, 1, 0)]))[0].0;
    let rd = reads(&r.answer(a, MayServe::Yes { stored_len: 100 }))[0].0;
    r.feed(ServeIn::Cancel {
        link: link(1),
        tags: &[1],
    });
    assert_eq!(r.book.held_bytes(), 0);
    let o = r.read(rd, Some(bytes_of(100, 0)));
    assert_eq!(count(&o, SERVE_STALE), 1);
    assert!(offers(&o).is_empty());
}

/// B.3. Catches a server that floods the pacer: pieces in the pacer never
/// exceed 8 per link or 32 node-wide, and every blob still arrives whole.
#[test]
fn pieces_in_the_pacer_never_exceed_8_per_link_or_32_per_node_and_every_blob_arrives_whole() {
    let mut r = Rig::new(ServeConfig::default());
    let data: Vec<Arc<[u8]>> = (0..6)
        .map(|i| bytes_of(60_000 + i * 17, u8::try_from(i).unwrap()))
        .collect();
    for l in 1..=6u64 {
        r.up(l, 256);
    }
    let mut got: HashMap<(u64, u32), Pieces> = HashMap::new();
    let mut tickets: Vec<(u64, u64)> = Vec::new(); // (ticket, link)
    let mut note = |o: &[ServeOut], tickets: &mut Vec<(u64, u64)>| {
        for (l, t, tag, off, _tot, b) in offers(o) {
            tickets.push((t, l.0));
            got.entry((l.0, tag)).or_default().push((off, b));
        }
    };
    for l in 1..=6u64 {
        let i = usize::try_from(l).unwrap() - 1;
        let o = r.want(l, 1, 1, &[entry(1, u8::try_from(l).unwrap(), 0)]);
        let a = asks(&o)[0].0;
        let o = r.answer(
            a,
            MayServe::Yes {
                stored_len: u32::try_from(data[i].len()).unwrap(),
            },
        );
        let o = r.read(reads(&o)[0].0, Some(Arc::clone(&data[i])));
        note(&o, &mut tickets);
        assert!(r.book.pieces_in_pacer() <= 32);
        for k in 1..=6u64 {
            assert!(r.book.link_pieces_in_pacer(link(k)) <= 8);
        }
    }
    assert_eq!(
        r.book.pieces_in_pacer(),
        32,
        "the node cap binds with 6 busy links"
    );
    let mut guard = 0;
    while !tickets.is_empty() {
        guard += 1;
        assert!(guard < 100_000, "the pacer drain did not finish");
        let (t, _) = tickets.remove(0);
        let o = r.sent(t);
        note(&o, &mut tickets);
        assert!(r.book.pieces_in_pacer() <= 32);
        for k in 1..=6u64 {
            assert!(r.book.link_pieces_in_pacer(link(k)) <= 8);
        }
    }
    assert_eq!(r.book.held_bytes(), 0);
    for l in 1..=6u64 {
        let i = usize::try_from(l).unwrap() - 1;
        let mut pieces = got.remove(&(l, 1)).expect("pieces for every link");
        pieces.sort_by_key(|p| p.0);
        let mut whole = Vec::new();
        for (off, b) in pieces {
            assert_eq!(
                usize::try_from(off).unwrap(),
                whole.len(),
                "no gap, no repeat"
            );
            assert!(b.len() <= 256);
            whole.extend_from_slice(&b);
        }
        assert_eq!(whole.as_slice(), &*data[i], "bytes unchanged");
    }
}

/// A start offset in the middle: pieces begin there and carry the stored total.
#[test]
fn a_want_with_an_offset_sends_from_that_offset_with_the_whole_total() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 256);
    let data = bytes_of(1000, 9);
    let o = serve_one(&mut r, 1, 1, 1, 300, &data);
    let p = offers(&o);
    assert_eq!(
        p.iter().map(|x| x.3).collect::<Vec<_>>(),
        vec![300, 556, 812]
    );
    assert!(p.iter().all(|x| x.4 == 1000));
    let mut whole = Vec::new();
    for x in &p {
        whole.extend_from_slice(&x.5);
    }
    assert_eq!(whole.as_slice(), &data[300..]);
}

/// Fairness: two live wants on one link interleave their pieces.
#[test]
fn two_wants_on_one_link_take_turns_for_the_pacer() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    let data = bytes_of(1000, 2);
    let o = r.want(1, 1, 1, &[entry(1, 1, 0), entry(2, 2, 0)]);
    let a = asks(&o);
    let mut rd = Vec::new();
    for (ask, ..) in &a {
        rd.extend(reads(&r.answer(*ask, MayServe::Yes { stored_len: 1000 })));
    }
    let mut first = Vec::new();
    for (read, _) in rd {
        first.extend(offers(&r.read(read, Some(Arc::clone(&data)))));
    }
    assert_eq!(first.len(), 8, "the first transfer fills the pacer");
    // Both transfers are live now. Freed slots go to each tag in turn.
    let mut next = Vec::new();
    for t in first.iter().take(4).map(|x| x.1) {
        next.extend(offers(&r.sent(t)));
    }
    let tags: Vec<u32> = next.iter().map(|x| x.2).collect();
    assert_eq!(tags.len(), 4);
    assert!(
        tags.contains(&1) && tags.contains(&2),
        "both tags get pieces: {tags:?}"
    );
}

/// Bounds: the node's serving bytes, links, per-link wants.
#[test]
fn the_node_serving_bytes_and_the_per_link_wants_are_bounded_by_missing() {
    let mut r = Rig::new(ServeConfig {
        node_serving_bytes: 1_500,
        per_link_serving: 2,
        ..ServeConfig::default()
    });
    r.up(1, 100);
    let o = r.want(1, 1, 1, &[entry(1, 1, 0), entry(2, 2, 0), entry(3, 3, 0)]);
    assert_eq!(
        asks(&o).len(),
        2,
        "the third want is over the per-link bound"
    );
    assert_eq!(misses(&o).len(), 1);
    let a = asks(&o);
    assert_eq!(
        reads(&r.answer(a[0].0, MayServe::Yes { stored_len: 1000 })).len(),
        1
    );
    let o = r.answer(a[1].0, MayServe::Yes { stored_len: 1000 });
    assert!(
        reads(&o).is_empty(),
        "1,500 bytes cannot hold a second 1,000"
    );
    assert_eq!(misses(&o).len(), 1);
    assert_eq!(r.book.held_bytes(), 1000);
    // Links.
    let mut r = Rig::new(ServeConfig {
        max_links: 1,
        ..ServeConfig::default()
    });
    r.up(1, 100);
    let o = r.feed(ServeIn::Link {
        link: link(2),
        up: Some(facts(100)),
    });
    assert_eq!(count(&o, SERVE_LINKS_FULL), 1);
}

/// A want on a link the book was never told is up is missed and counted, never
/// served and never a panic.
#[test]
fn a_want_on_a_link_the_book_does_not_know_is_missed_and_counted() {
    let mut r = Rig::new(ServeConfig::default());
    let o = r.want(9, 1, 1, &[entry(1, 1, 0), entry(2, 2, 0)]);
    assert_eq!(count(&o, SERVE_LINK_UNKNOWN), 1);
    assert!(asks(&o).is_empty());
    assert_eq!(misses(&o).len(), 1);
    let o = r.sent(99);
    assert_eq!(count(&o, SERVE_SENT_UNKNOWN), 1);
    let o = r.answer(5, MayServe::Yes { stored_len: 1 });
    assert_eq!(count(&o, SERVE_STALE), 1);
}

/// A link that closes under a serve (the loser of a duplicate-link tie-break)
/// takes its serves with it; each is counted by name, none is silent.
#[test]
fn a_link_that_closes_under_a_serve_counts_each_serve_dropped() {
    let mut r = Rig::new(ServeConfig::default());
    r.up(1, 100);
    r.up(2, 100);
    let data = bytes_of(1000, 5);
    serve_one(&mut r, 1, 1, 1, 0, &data);
    serve_one(&mut r, 1, 2, 2, 0, &data);
    serve_one(&mut r, 2, 1, 3, 0, &data);
    let o = r.feed(ServeIn::Link {
        link: link(1),
        up: None,
    });
    assert_eq!(count(&o, SERVE_LINK_CLOSED), 2, "two serves were on link 1");
    assert_eq!(r.book.held_bytes(), 1000, "link 2's serve is untouched");
    let o = r.feed(ServeIn::Link {
        link: link(1),
        up: None,
    });
    assert_eq!(count(&o, SERVE_LINK_CLOSED), 0, "a second close drops none");
}

/// The reads of `o` as `(read, from, len)`.
fn parts(o: &[ServeOut]) -> Vec<(u32, u32, u32)> {
    o.iter()
        .filter_map(|x| match x {
            ServeOut::Read {
                read, from, len, ..
            } => Some((*read, *from, *len)),
            _ => None,
        })
        .collect()
}

/// A book that reads 1000 bytes of a blob at a time, with link 1 up at
/// 256-byte pieces.
fn by_parts() -> Rig {
    let mut r = Rig::new(ServeConfig {
        read_part: 1000,
        ..ServeConfig::default()
    });
    r.up(1, 256);
    r
}

/// Drive one serve of `data` to its end, answering each read from `data`.
/// Returns the reads asked as `(from, len)`, the pieces, and the most bytes
/// the book held.
fn drain(r: &mut Rig, first: Vec<ServeOut>, data: &Arc<[u8]>) -> (Vec<(u32, u32)>, Pieces, u64) {
    let mut asked = Vec::new();
    let mut pieces: Pieces = Vec::new();
    let mut most = r.book.held_bytes();
    let mut todo = vec![first];
    let mut guard = 0;
    while let Some(o) = todo.pop() {
        guard += 1;
        assert!(guard < 100_000, "the serve did not end");
        most = most.max(r.book.held_bytes());
        for (read, from, len) in parts(&o) {
            asked.push((from, len));
            todo.push(r.read(read, Some(Arc::clone(data))));
        }
        for (_, ticket, _, off, total, b) in offers(&o) {
            assert_eq!(usize::try_from(total).unwrap(), data.len());
            pieces.push((off, b));
            todo.push(r.sent(ticket));
        }
    }
    (asked, pieces, most)
}

/// S3. Catches a serve that holds a whole blob: a blob of several parts is
/// read one part at a time, the next when the last piece of the one held is
/// offered, and arrives whole with no gap and no repeat.
#[test]
fn a_blob_is_read_one_part_at_a_time_and_arrives_whole() {
    let mut r = by_parts();
    let data = bytes_of(3_300, 5);
    let o = r.want(1, 1, 1, &[entry(1, 1, 0)]);
    let o = r.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
    assert_eq!(parts(&o).len(), 1, "one read at a time");
    assert_eq!(
        r.book.held_bytes(),
        1_000,
        "the part asked for, not the blob"
    );
    let (asked, mut pieces, most) = drain(&mut r, o, &data);
    assert_eq!(
        asked,
        vec![(0, 1_000), (1_000, 1_000), (2_000, 1_000), (3_000, 300)]
    );
    assert_eq!(most, 1_000, "never more than one part held");
    assert_eq!(r.book.held_bytes(), 0);
    assert_eq!(r.book.serving(link(1)), 0);
    pieces.sort_by_key(|p| p.0);
    let mut whole = Vec::new();
    for (off, b) in pieces {
        assert_eq!(
            usize::try_from(off).unwrap(),
            whole.len(),
            "no gap, no repeat"
        );
        assert!(b.len() <= 256);
        whole.extend_from_slice(&b);
    }
    assert_eq!(whole.as_slice(), &*data);
}

/// A want that starts in the middle of a blob reads from there on, never the
/// bytes before it.
#[test]
fn a_want_with_an_offset_reads_no_part_before_it() {
    let mut r = by_parts();
    let data = bytes_of(3_300, 6);
    let o = r.want(1, 1, 1, &[entry(1, 1, 2_500)]);
    let o = r.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
    assert_eq!(r.book.held_bytes(), 800);
    let (asked, mut pieces, _) = drain(&mut r, o, &data);
    assert_eq!(asked, vec![(2_500, 800)]);
    pieces.sort_by_key(|p| p.0);
    assert_eq!(pieces[0].0, 2_500);
    let got: Vec<u8> = pieces.iter().flat_map(|p| p.1.to_vec()).collect();
    assert_eq!(got.as_slice(), &data[2_500..]);
}

/// S2, S3. Catches a serve that goes on after its blob was cut: a later part
/// the store no longer has ends the serve with the one miss, and nothing
/// stays held.
#[test]
fn a_blob_cut_between_two_parts_ends_the_serve_with_the_one_miss() {
    let mut r = by_parts();
    let data = bytes_of(3_300, 7);
    let plain = {
        // The miss of a blob that was never held, for comparison.
        let mut p = by_parts();
        let o = p.want(1, 1, 1, &[entry(1, 1, 0)]);
        let o = p.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
        misses(&p.read(parts(&o)[0].0, None))
    };
    let o = r.want(1, 1, 1, &[entry(1, 1, 0)]);
    let o = r.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
    let o = r.read(parts(&o)[0].0, Some(Arc::clone(&data)));
    let first = offers(&o);
    assert_eq!(first.len(), 4, "the first part's four pieces");
    assert_eq!(parts(&o), vec![(1, 1_000, 1_000)], "the next part is asked");
    let o = r.read(1, None);
    assert_eq!(count(&o, SERVE_ABSENT), 1);
    assert_eq!(misses(&o), plain, "the same miss as a blob never held");
    assert!(offers(&o).is_empty());
    assert_eq!(r.book.held_bytes(), 0);
    assert_eq!(r.book.serving(link(1)), 0);
    // The pieces already with the pacer go out and are accounted.
    for p in &first {
        assert!(offers(&r.sent(p.1)).is_empty());
    }
    assert_eq!(r.book.pieces_in_pacer(), 0);
}

/// Catches a serve that splices two blobs: a later part of a blob whose
/// length is no longer the one the store said, or a part of another length
/// than asked, ends the serve.
#[test]
fn a_part_of_another_length_than_the_store_said_ends_the_serve() {
    for wrong in ["blob", "part"] {
        let mut r = by_parts();
        let data = bytes_of(3_300, 8);
        let o = r.want(1, 1, 1, &[entry(1, 1, 0)]);
        let o = r.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
        let o = r.read(parts(&o)[0].0, Some(Arc::clone(&data)));
        let (read, from, len) = parts(&o)[0];
        let mut part = crate::store_port::part_of(&data, u64::from(from), len);
        if wrong == "blob" {
            part.blob_len = 3_301;
        } else {
            part.bytes = Arc::from(&part.bytes[..999]);
        }
        let o = r.feed(ServeIn::Read {
            read,
            part: Some(part),
        });
        assert_eq!(count(&o, SERVE_LENGTH_CHANGED), 1, "{wrong}");
        assert_eq!(misses(&o).len(), 1, "{wrong}");
        assert!(offers(&o).is_empty(), "{wrong}");
        assert_eq!(r.book.held_bytes(), 0, "{wrong}");
    }
}

/// S3. The node's limit counts what is held, a part for each serve: two blobs
/// that together are over the limit are both served, and a third serve whose
/// part does not fit is missed at once.
#[test]
fn the_node_serving_bytes_count_the_parts_held_not_the_blobs() {
    let mut r = Rig::new(ServeConfig {
        read_part: 1_000,
        node_serving_bytes: 2_000,
        ..ServeConfig::default()
    });
    r.up(1, 256);
    let data = bytes_of(3_300, 9);
    let o = r.want(1, 1, 1, &[entry(1, 1, 0), entry(2, 2, 0), entry(3, 3, 0)]);
    let a = asks(&o);
    let one = r.answer(a[0].0, MayServe::Yes { stored_len: 3_300 });
    let two = r.answer(a[1].0, MayServe::Yes { stored_len: 3_300 });
    assert_eq!(parts(&one).len() + parts(&two).len(), 2, "both are read");
    assert_eq!(r.book.held_bytes(), 2_000);
    let three = r.answer(a[2].0, MayServe::Yes { stored_len: 3_300 });
    assert_eq!(count(&three, SERVE_OVERFLOW), 1);
    assert_eq!(misses(&three).len(), 1);
    assert!(parts(&three).is_empty());
    // Both run to their ends inside the limit.
    let mut most = 0;
    let mut got: HashMap<u32, usize> = HashMap::new();
    let mut todo = vec![one, two];
    while let Some(o) = todo.pop() {
        most = most.max(r.book.held_bytes());
        for (read, ..) in parts(&o) {
            todo.push(r.read(read, Some(Arc::clone(&data))));
        }
        for (_, ticket, tag, _, _, b) in offers(&o) {
            *got.entry(tag).or_default() += b.len();
            todo.push(r.sent(ticket));
        }
    }
    assert_eq!(most, 2_000);
    assert_eq!(got, HashMap::from([(1, 3_300), (2, 3_300)]));
    assert_eq!(r.book.held_bytes(), 0);
}

/// S5. A cancel while a later part is being read releases the part's bytes,
/// and the read's answer is dropped when it comes.
#[test]
fn a_cancel_while_a_later_part_is_read_releases_it_and_drops_the_answer() {
    let mut r = by_parts();
    let data = bytes_of(3_300, 10);
    let o = r.want(1, 1, 1, &[entry(1, 1, 0)]);
    let o = r.answer(asks(&o)[0].0, MayServe::Yes { stored_len: 3_300 });
    let o = r.read(parts(&o)[0].0, Some(Arc::clone(&data)));
    let next = parts(&o)[0].0;
    assert_eq!(r.book.held_bytes(), 1_000);
    r.feed(ServeIn::Cancel {
        link: link(1),
        tags: &[1],
    });
    assert_eq!(r.book.held_bytes(), 0);
    let o = r.read(next, Some(Arc::clone(&data)));
    assert_eq!(count(&o, SERVE_STALE), 1);
    assert!(offers(&o).is_empty());
    assert_eq!(r.book.held_bytes(), 0);
}
