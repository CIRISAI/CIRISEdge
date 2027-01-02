//! Witnesses for the receive pipeline. Each names the model property it
//! witnesses where the design names one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]

use super::*;
use crate::call::auth::ChunkSigner;
use crate::call::keys::FixedKeys;
use crate::call::port::HopSent;
use crate::call::send::{MediaFrame, Sender};
use crate::call::testkit::{bind, keys_for, publisher, room, Path, Publisher};
use crate::call::types::Layer;

const ALICE: MemberIx = 0;
const RELAY: MemberIx = 1;

/// A receiving node: its stage, its bound keys and its room keys.
struct Node {
    stage: ReceiveStage,
    table: Bindings,
    keys: FixedKeys,
    out: Vec<RecvOut>,
}

impl Node {
    fn new(keys: FixedKeys) -> Self {
        let mut stage = ReceiveStage::new();
        stage.set_peer(ALICE, PeerRef::new("alice"));
        Self {
            stage,
            table: Bindings::new(room()),
            keys,
            out: Vec::new(),
        }
    }

    fn feed(&mut self, now: u64, link: LinkId, seq: u32, bytes: &[u8]) {
        let mut ctx = Ctx {
            bindings: &mut self.table,
            keys: &self.keys,
        };
        self.stage
            .on_datagram(now, link, seq, bytes, &mut ctx, &mut self.out);
    }

    fn feed_all(&mut self, now: u64, link: LinkId, datagrams: &[(u32, Vec<u8>)]) {
        for (seq, d) in datagrams {
            self.feed(now, link, *seq, d);
        }
    }

    fn frames(&self) -> Vec<&ReceivedFrame> {
        self.out
            .iter()
            .filter_map(|o| match o {
                RecvOut::Deliver(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    fn forwards(&self) -> Vec<&RecvOut> {
        self.out
            .iter()
            .filter(|o| matches!(o, RecvOut::Forward { .. }))
            .collect()
    }
}

fn audio(i: u64, at: u64) -> MediaFrame {
    MediaFrame {
        codec: CodecClass::Opaque,
        layer: Layer::BASE,
        bytes: format!("audio-{i}").into_bytes(),
        capture_ms: at,
    }
}

fn video(n: usize, at: u64) -> MediaFrame {
    MediaFrame {
        codec: CodecClass::TemporalLayered,
        layer: Layer::BASE,
        bytes: (0..n).map(|i| (i % 251) as u8).collect(),
        capture_ms: at,
    }
}

/// Alice, her sender and a subscriber that trusts her binding. The subscriber
/// receives on link 1 from a path keyed `k`.
fn call(framing: Framing) -> (Sender, Publisher, Node, Path) {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, framing, &keys);
    let mut sender = Sender::new();
    sender.add_stream(p.own.take().unwrap()).unwrap();
    let mut node = Node::new(keys);
    bind(&mut node.table, &p);
    assert!(node.stage.add_link(LinkId(1), Path::rx(1, ALICE)));
    assert!(node.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: true,
            children: vec![],
        }
    ));
    (sender, p, node, Path::new(1, 401))
}

fn ship(path: &mut Path, now: u64, units: &[crate::call::send::SealedUnit]) -> Vec<(u32, Vec<u8>)> {
    for u in units {
        assert_eq!(path.send(now, LinkId(1), u), HopSent::Sent);
    }
    path.take()
}

/// The whole way: sealed, hop-sealed, opened, verified, opened again, in order.
#[test]
fn a_subscriber_receives_the_publishers_audio_in_order() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    let units: Vec<_> = (0..10)
        .flat_map(|i| {
            s.push(1000 + i * 40, p.stream, &audio(i, 1000 + i * 40), false)
                .unwrap()
        })
        .collect();
    let wire = ship(&mut path, 1000, &units);
    n.feed_all(1000, LinkId(1), &wire);
    let got = n.frames();
    assert_eq!(got.len(), 10);
    for (i, f) in got.iter().enumerate() {
        assert_eq!(f.bytes, format!("audio-{i}").into_bytes());
        assert_eq!((f.chunk_seq, f.epoch), (i as u64, 3));
        assert_eq!(f.publisher, PeerRef::new("alice"));
        assert_eq!(f.source_ms, 1000 + i as u64 * 40);
    }
    assert_eq!(n.stage.count("call_frames_delivered"), 10);
}

/// A chunk from a peer that is neither the stream's publisher nor the parent
/// this node chose is dropped by name, however well it verifies.
#[test]
fn a_chunk_from_a_peer_that_is_neither_publisher_nor_chosen_parent_is_dropped_by_name() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    // The same chunks arrive on a link whose attributed peer is member 5.
    n.stage.add_link(LinkId(2), Path::rx(1, 5));
    let units = s.push(1000, p.stream, &audio(0, 1000), false).unwrap();
    let wire = ship(&mut path, 1000, &units);
    n.feed_all(1000, LinkId(2), &wire);
    assert_eq!(n.stage.count("call_chunk_unsolicited"), 1);
    assert!(n.out.is_empty());
    // Chosen as the parent, the same peer is heard.
    n.stage.set_route(
        p.stream,
        Route {
            parents: vec![5],
            deliver: true,
            children: vec![],
        },
    );
    let more = s.push(1040, p.stream, &audio(1, 1040), false).unwrap();
    let wire = ship(&mut path, 1040, &more);
    n.stage.add_link(LinkId(3), Path::rx(1, 5));
    // The path's counter is at 1 now; a fresh link expects 0 and takes the gap.
    n.feed_all(1040, LinkId(3), &wire);
    assert_eq!(
        n.frames().len(),
        0,
        "chunk 1 waits for chunk 0 in the window"
    );
    assert_eq!(n.stage.count("call_chunk_unsolicited"), 1);
    assert_eq!(n.stage.reorder_counts().released, 0);
}

/// A chunk under a key this node does not hold is a wait, not a refusal: it is
/// counted and dropped, never opened, and the call carries on.
#[test]
fn a_chunk_whose_key_is_not_held_is_counted_and_never_opened() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    n.keys = FixedKeys::new();
    let units: Vec<_> = (0..3)
        .flat_map(|i| s.push(1000, p.stream, &audio(i, 1000), false).unwrap())
        .collect();
    let wire = ship(&mut path, 1000, &units);
    n.feed_all(1000, LinkId(1), &wire);
    assert_eq!(n.stage.count("call_key_not_held"), 3);
    assert!(n.frames().is_empty());
    // The grant arrives: the next chunk opens (no refusal was recorded).
    n.keys = keys_for(&[3]);
    let more = s.push(1040, p.stream, &audio(3, 1040), false).unwrap();
    let wire = ship(&mut path, 1040, &more);
    n.feed_all(1040, LinkId(1), &wire);
    // Chunks 0..3 never came to the window: it waits for them, then skips.
    n.stage.tick(1040 + REORDER_WINDOW_MAX_MS, &mut n.out);
    assert_eq!(n.frames().len(), 1);
    assert_eq!(n.frames()[0].bytes, b"audio-3");
}

/// Framed video arrives whole, and a frame missing a fragment is dropped whole
/// once the window gives up on it. Audio on the same stream is never marked.
#[test]
fn framed_video_arrives_whole_or_is_dropped_whole() {
    let (mut s, p, mut n, mut path) = call(Framing::Fragments);
    let mut units = s.push(1000, p.stream, &video(700, 1000), false).unwrap();
    assert_eq!(units.len(), 3);
    units.extend(s.push(1010, p.stream, &audio(0, 1010), false).unwrap());
    units.extend(s.push(1020, p.stream, &video(700, 1020), false).unwrap());
    units.extend(s.push(1030, p.stream, &video(50, 1030), false).unwrap());
    let wire = ship(&mut path, 1000, &units);
    // Lose the second fragment of the second video frame (chunk 5).
    let kept: Vec<_> = wire.iter().filter(|(i, _)| *i != 5).cloned().collect();
    n.feed_all(1000, LinkId(1), &kept);
    n.stage.tick(1000 + REORDER_WINDOW_MAX_MS, &mut n.out);
    let got = n.frames();
    let sizes: Vec<usize> = got.iter().map(|f| f.bytes.len()).collect();
    assert_eq!(
        sizes,
        vec![700, 7, 50],
        "frame 2 is dropped whole, never partial"
    );
    assert_eq!(got[0].bytes, video(700, 0).bytes);
    assert_eq!(got[0].frame_seq, Some(0));
    assert_eq!(got[1].frame_seq, None, "audio is unmarked");
    assert_eq!(got[2].frame_seq, Some(2));
    assert_eq!(n.stage.count("av_frame_incomplete"), 1);
    assert_eq!(n.stage.open_frames(), 0);
    assert_eq!(n.stage.reorder_counts().skipped, 1);
}

/// A copy of each chunk also arrives from the standby parent: each frame is
/// delivered once, and the duplicates feed the window's gap measure.
#[test]
fn a_duplicate_from_the_standby_parent_is_delivered_once() {
    let (mut s, p, mut n, mut direct) = call(Framing::None);
    n.stage.add_link(LinkId(2), Path::rx(2, RELAY));
    n.stage.set_route(
        p.stream,
        Route {
            parents: vec![RELAY],
            deliver: true,
            children: vec![],
        },
    );
    let units: Vec<_> = (0..5)
        .flat_map(|i| s.push(1000, p.stream, &audio(i, 1000), false).unwrap())
        .collect();
    let mut via_parent = Path::new(2, 401);
    let a = ship(&mut direct, 1000, &units);
    for u in &units {
        via_parent.send(1000, LinkId(2), u);
    }
    let b = via_parent.take();
    n.feed_all(1000, LinkId(1), &a);
    n.feed_all(1060, LinkId(2), &b);
    let got: Vec<_> = n.frames().iter().map(|f| f.bytes.clone()).collect();
    assert_eq!(got.len(), 5);
    assert_eq!(n.stage.reorder_counts().duplicates, 5);
    assert!(n.stage.reorder_counts().duplicates > 0);
}

/// Stale media is dropped by age, the stream recovers, and a stale chunk is not
/// forwarded either (`AgeFloor.NeverForwardStale`).
#[test]
fn stale_media_is_dropped_by_age_and_the_stream_recovers() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    n.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: true,
            children: vec![Child {
                link: LinkId(9),
                policy: LayerPolicy::UNCAPPED,
            }],
        },
    );
    let mk = |s: &mut Sender, i: u64, at: u64| s.push(at, p.stream, &audio(i, at), false).unwrap();
    // The first chunk teaches the floor: it arrives 10 ms after its capture.
    let u0 = mk(&mut s, 0, 1000);
    let w = ship(&mut path, 1000, &u0);
    n.feed_all(1010, LinkId(1), &w);
    assert_eq!(n.frames().len(), 1);
    // The second was captured long ago and arrives now: 1 s over the floor.
    let u1 = mk(&mut s, 1, 1020);
    let w = ship(&mut path, 1020, &u1);
    n.feed_all(2030, LinkId(1), &w);
    assert_eq!(n.stage.count("call_chunk_stale"), 1);
    assert_eq!(n.frames().len(), 1, "not delivered");
    assert_eq!(
        n.forwards().len(),
        1,
        "and not forwarded: only the first was"
    );
    // The third is fresh: the stream recovers, skipping the stale one.
    let u2 = mk(&mut s, 2, 2040);
    let w = ship(&mut path, 2040, &u2);
    n.feed_all(2050, LinkId(1), &w);
    n.stage.tick(2050 + REORDER_WINDOW_MAX_MS, &mut n.out);
    let got = n.frames();
    assert_eq!(got.len(), 2);
    assert_eq!(got[1].bytes, b"audio-2");
}

/// Sound flows, and from one moment on the line is 500 ms slower, as when a
/// phone goes from Wi-Fi to a slow mobile line (CIRISEdge#1244). Catches a call
/// that stays silent then until it gets a new key: the two hear each other
/// again after little more than a second.
#[test]
fn a_line_that_becomes_slower_is_heard_again_after_a_second() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    let mut at_ear = |i: u64, delay: u64| {
        let at = 1_000 + i * 20;
        let u = s.push(at, p.stream, &audio(i, at), false).unwrap();
        let w = ship(&mut path, at, &u);
        n.feed_all(at + delay, LinkId(1), &w);
        n.stage.tick(at + delay, &mut n.out);
        (n.frames().len(), n.stage.count("call_chunk_stale"))
    };
    // Five seconds at 30 ms; five at 530 ms.
    let (before, stale) = (0..250).map(|i| at_ear(i, 30)).last().unwrap();
    assert_eq!((before, stale), (250, 0));
    let (after, stale) = (250..500).map(|i| at_ear(i, 530)).last().unwrap();
    assert!(stale <= 52, "{stale} chunks dropped: a second and a little");
    assert!(after >= 250 + 195, "{after} frames heard");
    assert_eq!(n.stage.count(TOKEN_FLOOR_RAISED), 1);
}

/// Catches a floor that follows anything: a chunk that is late among others in
/// time is dropped still, however long that goes on; and what has piled up
/// behind a break of the line and comes all at once is not played late.
#[test]
fn single_late_chunks_and_a_burst_after_a_break_do_not_move_the_floor() {
    let mut f = AgeFloor::new(30, 0);
    for i in 1..3_000u64 {
        let late = i % 7 == 0;
        let (age, raised) = f.note(if late { 900 } else { 30 }, i * 20, 400);
        assert_eq!((age > 400, raised), (late, false), "chunk {i}");
    }
    // Three seconds of sound arrive within 100 ms, the oldest first.
    let mut f = AgeFloor::new(30, 0);
    let played = (0..150i64)
        .filter(|i| f.note(3_030 - i * 20, 10_000 + i.unsigned_abs() / 2, 400).0 <= 400)
        .count();
    // Those that are 430, 410 … 50 ms late, against a floor of 30.
    assert_eq!(played, 20, "only what is within 400 ms");
}

/// Two full lines: most sounds come 600 ms after the quickest there were, and one in ten in
/// time. Catches a floor that stays where it is for the one, and a listener who hears only
/// that one for as long as it lasts (#1271); and one that falls back at each quick one.
#[test]
fn a_line_on_which_most_are_late_is_heard_though_some_are_not() {
    let mut f = AgeFloor::new(30, 0);
    let mut raised = 0;
    let dropped = (1..1_000u64)
        .filter(|i| {
            let raw = if i % 10 == 0 {
                300
            } else {
                600 + i64::try_from(i % 7).unwrap() * 10
            };
            let (age, up) = f.note(raw, i * 20, 400);
            raised += u32::from(up);
            age > 400
        })
        .count();
    assert!(dropped <= 52, "{dropped} dropped: a second and a little");
    assert_eq!(raised, 1);
    // The line is quick again: from then on what is late by that measure is dropped.
    for i in 1_000..1_100u64 {
        assert!(f.note(30, i * 20, 400).0 <= 400);
    }
    assert!(f.note(600, 22_000, 400).0 > 400, "the floor is down again");
}

/// Two ways to a listener, one much quicker than the other, and what comes over the slow one
/// is just past the bound: in every ten sounds four are late. Catches a floor that moves only
/// for more than half, and a listener who has a voice with holes for as long as that lasts.
#[test]
fn a_line_on_which_many_are_late_is_heard_whole() {
    let mut f = AgeFloor::new(125, 0);
    let dropped = (1..3_000u64)
        .filter(|i| {
            let raw = if i % 5 < 2 {
                530 + i64::try_from(i % 7).unwrap() * 5
            } else {
                130 + i64::try_from(i % 3).unwrap() * 100
            };
            f.note(raw, i * 20, 400).0 > 400
        })
        .count();
    // Of a minute; a second and a little is lost until it moves.
    assert!(dropped <= 60, "{dropped} dropped of 3,000");
}

/// Catches one chunk whose stamp is two seconds ahead, in the middle of a call
/// or as its first: every chunk in time after it read as two seconds late, and
/// the stream was silent until its key changed (R27 AGE of the call model).
#[test]
fn one_chunk_with_a_stamp_ahead_does_not_silence_the_stream() {
    let mut f = AgeFloor::new(30, 0);
    for i in 1..200u64 {
        let raw = if i == 50 { -1_970 } else { 30 };
        assert!(f.note(raw, i * 20, 400).0 <= 400, "chunk {i}");
    }
    let mut f = AgeFloor::new(-1_970, 0);
    let dropped = (1..200u64)
        .filter(|i| f.note(30, i * 20, 400).0 > 400)
        .count();
    assert!(dropped <= 52, "{dropped}: a second and a little");
}

/// Catches a line that is slower by just under the bound: the floor stayed
/// where it was, and every chunk with a little jitter on top was dropped for the
/// rest of the call.
#[test]
fn a_line_slower_by_less_than_the_bound_gets_its_room_back() {
    let mut f = AgeFloor::new(30, 0);
    let mut late = |from: u64, to: u64| {
        (from..to)
            .filter(|i| {
                let jitter = i64::try_from(i % 5).unwrap() * 30;
                f.note(380 + jitter, i * 20, 400).0 > 400
            })
            .count()
    };
    assert!(late(1, 1_000) > 0, "over the bound at first");
    assert_eq!(late(1_000, 5_000), 0, "twenty seconds on, it has room");
}

/// Catches a floor that a clock running off carries out of reach: 60 ms an
/// hour, over ten hours, is no lateness.
#[test]
fn a_clock_that_runs_off_never_makes_a_stream_late() {
    let mut f = AgeFloor::new(30, 0);
    for s in 1..36_000u64 {
        let raw = 30 + i64::try_from(s / 60).unwrap();
        let (age, raised) = f.note(raw, s * 1_000, 400);
        assert!(age <= 1 && !raised, "after {s} s: {age}");
    }
}

/// A host that reads nothing never stalls the call or its relaying
/// (`Receive.LoopNeverBlocks`): the queue drops its oldest and counts it, and
/// every chunk is still forwarded.
#[test]
fn a_host_that_reads_nothing_never_stalls_the_call_or_its_relaying() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    n.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: true,
            children: vec![Child {
                link: LinkId(9),
                policy: LayerPolicy::UNCAPPED,
            }],
        },
    );
    let mut queue = FrameQueue::new();
    let total = FRAMES_OUT as u64 + 300;
    for i in 0..total {
        let at = 1000 + i;
        let units = s.push(at, p.stream, &audio(i, at), false).unwrap();
        let w = ship(&mut path, at, &units);
        n.out.clear();
        n.feed_all(at, LinkId(1), &w);
        for o in n.out.drain(..) {
            if let RecvOut::Deliver(f) = o {
                queue.push(f);
            }
        }
    }
    assert_eq!(
        n.stage.count("call_chunk_forwarded"),
        total,
        "every chunk was forwarded"
    );
    assert_eq!(queue.len(), FRAMES_OUT);
    assert_eq!(queue.dropped(), 300);
    assert_eq!(queue.pop().unwrap().chunk_seq, 300, "the oldest went first");
}

/// A relay that has NO key for the stream forwards the chunks, and a subscriber
/// behind it opens them. The relay never looks a key up.
#[test]
fn a_relay_with_no_stream_key_forwards_chunks_a_subscriber_then_opens() {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::None, &keys);
    let mut sender = Sender::new();
    sender.add_stream(p.own.take().unwrap()).unwrap();
    // The relay: no room keys at all, a route that forwards and does not deliver.
    let mut relay = Node::new(FixedKeys::new());
    bind(&mut relay.table, &p);
    relay.stage.add_link(LinkId(1), Path::rx(1, ALICE));
    relay.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: false,
            children: vec![Child {
                link: LinkId(7),
                policy: LayerPolicy::UNCAPPED,
            }],
        },
    );
    // The subscriber, whose parent is the relay.
    let mut leaf = Node::new(keys);
    bind(&mut leaf.table, &p);
    leaf.stage.add_link(LinkId(1), Path::rx(2, RELAY));
    leaf.stage.set_route(
        p.stream,
        Route {
            parents: vec![RELAY],
            deliver: true,
            children: vec![],
        },
    );
    let mut up = Path::new(1, 401);
    let mut down = Path::new(2, 401);
    let units: Vec<_> = (0..20)
        .flat_map(|i| {
            sender
                .push(1000 + i, p.stream, &audio(i, 1000 + i), false)
                .unwrap()
        })
        .collect();
    let wire = ship(&mut up, 1000, &units);
    relay.feed_all(1000, LinkId(1), &wire);
    assert!(relay.frames().is_empty(), "a relay delivers nothing");
    assert_eq!(
        relay.stage.count("call_key_not_held"),
        0,
        "and never looks a key up"
    );
    assert_eq!(relay.forwards().len(), 20);
    // The relay's caller re-seals the hop layer only, per child link.
    for o in &relay.out {
        let RecvOut::Forward {
            to,
            bytes,
            class,
            deadline_ms,
        } = o
        else {
            continue;
        };
        assert_eq!(to, &vec![LinkId(7)]);
        assert_eq!(*class, Class::Audio);
        let pace = PaceUnit {
            class: *class,
            link: LinkId(7),
            wire_bytes: crate::call::port::wire_bytes(bytes.len()),
            bytes: Arc::clone(bytes),
            deadline_ms: Some(*deadline_ms),
            lane: crate::call::port::Lane::Datagram,
            picture: None,
        };
        assert_eq!(down.send_pace(1000, &pace), HopSent::Sent);
    }
    leaf.feed_all(1000, LinkId(1), &down.take());
    let got = leaf.frames();
    assert_eq!(
        got.len(),
        20,
        "genuine chunks are never dropped (GenuineNotDropped)"
    );
    assert_eq!(got[19].bytes, b"audio-19");
}

use crate::call::port::PaceUnit;

/// A member cannot forge another member's stream through a relay: a chunk signed
/// by the wrong chunk key is dropped at the relay and not forwarded
/// (`EnvelopeCost.NoUnverifiedForward`).
#[test]
fn a_member_cannot_forge_another_members_stream_through_a_relay() {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::None, &keys);
    let mut real = Sender::new();
    real.add_stream(p.own.take().unwrap()).unwrap();
    // Bob holds the room key and Alice's stream id, and signs with a key of his.
    let dek = keys.stream_dek(3, &p.stream).unwrap();
    let mut forger = Sender::new();
    forger
        .add_stream(crate::call::send::OwnStream::new(
            p.stream,
            3,
            ChunkSigner::from_seed(p.stream, 3, &[0x66; 32]).unwrap(),
            dek,
            Framing::None,
        ))
        .unwrap();
    let mut relay = Node::new(FixedKeys::new());
    bind(&mut relay.table, &p);
    relay.stage.add_link(LinkId(1), Path::rx(1, ALICE));
    relay.stage.add_link(LinkId(2), Path::rx(3, 2));
    relay.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: false,
            children: vec![Child {
                link: LinkId(7),
                policy: LayerPolicy::UNCAPPED,
            }],
        },
    );
    let (mut a_path, mut b_path) = (Path::new(1, 401), Path::new(3, 401));
    let fake = forger.push(1000, p.stream, &audio(0, 1000), false).unwrap();
    // Sent over Bob's own link: Alice's stream, but not Alice's link.
    for u in &fake {
        b_path.send(1000, LinkId(2), u);
    }
    relay.feed_all(1000, LinkId(2), &b_path.take());
    assert_eq!(relay.stage.count("call_chunk_unsolicited"), 1);
    // Sent over Alice's link (a relay forwarding a tampered chunk): signature.
    for u in &fake {
        a_path.send(1000, LinkId(1), u);
    }
    relay.feed_all(1000, LinkId(1), &a_path.take());
    assert_eq!(relay.stage.count("av_chunk_trailer_invalid"), 1);
    assert!(
        relay.forwards().is_empty(),
        "nothing unverified is forwarded"
    );
    // The genuine chunk is forwarded.
    let good = real.push(1001, p.stream, &audio(1, 1001), false).unwrap();
    relay.feed_all(1001, LinkId(1), &ship(&mut a_path, 1001, &good));
    assert_eq!(relay.forwards().len(), 1);
}

/// A lost datagram is never re-requested: the next one opens by the hop-counter
/// resync, and the lost chunk is skipped by the window, counted.
#[test]
fn a_lost_datagram_is_never_resent_and_the_hop_resyncs_past_it() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    let units: Vec<_> = (0..8)
        .flat_map(|i| s.push(1000, p.stream, &audio(i, 1000), false).unwrap())
        .collect();
    let wire = ship(&mut path, 1000, &units);
    // Datagrams 2 and 3 never arrive; the link numbers them all.
    let arrived: Vec<_> = wire
        .iter()
        .filter(|(i, _)| *i != 2 && *i != 3)
        .cloned()
        .collect();
    n.feed_all(1000, LinkId(1), &arrived);
    assert_eq!(n.stage.count("av_hop_open_failed"), 0);
    n.stage.tick(1000 + REORDER_WINDOW_MAX_MS, &mut n.out);
    let got: Vec<_> = n.frames().iter().map(|f| f.chunk_seq).collect();
    assert_eq!(got, vec![0, 1, 4, 5, 6, 7]);
    assert_eq!(n.stage.reorder_counts().skipped, 2);
    assert_eq!(n.stage.link(LinkId(1)).unwrap().next_seq(), 8);
}

/// The strict order filter: a datagram that arrives behind the newest has had its
/// hop counter spent, so it is dropped by name and costs no open.
#[test]
fn a_datagram_behind_the_newest_is_dropped_by_name() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    let units: Vec<_> = (0..4)
        .flat_map(|i| s.push(1000, p.stream, &audio(i, 1000), false).unwrap())
        .collect();
    let wire = ship(&mut path, 1000, &units);
    n.feed(1000, LinkId(1), wire[0].0, &wire[0].1);
    n.feed(1000, LinkId(1), wire[2].0, &wire[2].1);
    n.feed(1000, LinkId(1), wire[1].0, &wire[1].1);
    n.feed(1000, LinkId(1), wire[2].0, &wire[2].1);
    assert_eq!(n.stage.count("av_hop_behind"), 2);
    assert_eq!(n.stage.count("av_hop_open_failed"), 0);
}

/// A chunk whose binding has not arrived is dropped and counted: it is not held
/// and the stage never waits. The binding arrives; the chunks behind it flow.
#[test]
fn a_chunk_before_its_binding_is_counted_unbound_and_never_waits() {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::None, &keys);
    let mut sender = Sender::new();
    sender.add_stream(p.own.take().unwrap()).unwrap();
    let mut n = Node::new(keys);
    n.stage.add_link(LinkId(1), Path::rx(1, ALICE));
    n.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: true,
            children: vec![],
        },
    );
    let mut path = Path::new(1, 401);
    let first = sender.push(1000, p.stream, &audio(0, 1000), false).unwrap();
    n.feed_all(1000, LinkId(1), &ship(&mut path, 1000, &first));
    assert_eq!(n.stage.count("av_chunk_unbound"), 1);
    assert!(n.out.is_empty());
    bind(&mut n.table, &p);
    let second = sender.push(1040, p.stream, &audio(1, 1040), false).unwrap();
    n.feed_all(1040, LinkId(1), &ship(&mut path, 1040, &second));
    n.stage.tick(1040 + REORDER_WINDOW_MAX_MS, &mut n.out);
    assert_eq!(n.frames().len(), 1);
    assert_eq!(n.frames()[0].bytes, b"audio-1");
}

/// A member the roster drops is heard no more from the moment its bindings go
/// (`Receive.NoDeliveryPastRevocation`).
#[test]
fn a_dropped_member_is_never_delivered_after_revocation() {
    let (mut s, p, mut n, mut path) = call(Framing::None);
    let u = s.push(1000, p.stream, &audio(0, 1000), false).unwrap();
    n.feed_all(1000, LinkId(1), &ship(&mut path, 1000, &u));
    assert_eq!(n.frames().len(), 1);
    n.table.drop_member(ALICE);
    let u = s.push(1040, p.stream, &audio(1, 1040), false).unwrap();
    n.feed_all(1040, LinkId(1), &ship(&mut path, 1040, &u));
    n.stage.tick(5000, &mut n.out);
    assert_eq!(n.frames().len(), 1);
    assert_eq!(n.stage.count("av_chunk_unbound"), 1);
}

/// Junk never grows a table and never produces output
/// (`Receive.LoopNeverBlocks`): every stage is bounded and every drop is named.
#[test]
fn a_flood_of_junk_is_bounded_and_every_drop_is_named() {
    let (_s, _p, mut n, _path) = call(Framing::None);
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..20_000u32 {
        let len = (next() % 440) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| next().to_be_bytes()[0]).collect();
        let link = LinkId(if i % 7 == 0 { 99 } else { 1 });
        n.feed(1000, link, i, &bytes);
    }
    assert!(n.out.is_empty());
    let named: u64 = n.stage.counts().values().sum();
    assert_eq!(named, 20_000, "every datagram was counted under a name");
    assert!(n.stage.counts().len() <= 20, "{:?}", n.stage.counts());
    assert_eq!(n.stage.reorder_counts(), ReorderCounts::default());
}

#[test]
fn the_tables_are_bounded_and_refuse_by_returning_false() {
    let mut st = ReceiveStage::new();
    for i in 0..MAX_LINKS as u64 {
        assert!(st.add_link(LinkId(i), Path::rx(1, ALICE)));
    }
    assert!(!st.add_link(LinkId(1000), Path::rx(1, ALICE)));
    assert!(
        st.add_link(LinkId(0), Path::rx(1, ALICE)),
        "replacing is not growing"
    );
    for i in 0..MAX_ROUTES {
        assert!(st.set_route(sid_n(i), Route::default()));
    }
    assert!(!st.set_route(sid_n(MAX_ROUTES), Route::default()));
    let kids: Vec<Child> = (0..=MAX_CHILDREN as u64)
        .map(|i| Child {
            link: LinkId(i),
            policy: LayerPolicy::UNCAPPED,
        })
        .collect();
    assert!(!st.set_route(
        sid_n(0),
        Route {
            children: kids,
            ..Route::default()
        }
    ));
    for i in 0..MAX_PEERS as u32 {
        assert!(st.set_peer(i, PeerRef::new("p")));
    }
    assert!(!st.set_peer(9999, PeerRef::new("p")));
    st.remove_link(LinkId(0));
    assert!(st.link(LinkId(0)).is_none());
}

/// Stream `i` of more streams than one byte tells apart.
fn sid_n(i: usize) -> StreamId {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&(i as u64).to_be_bytes());
    StreamId(b)
}

fn rf(seq: u64, epoch: u64, stream: u8) -> ReceivedFrame {
    ReceivedFrame {
        publisher: PeerRef::new("p"),
        stream: StreamId([stream; 32]),
        epoch,
        chunk_seq: seq,
        codec: CodecClass::Opaque,
        layer: Layer::BASE,
        source_ms: 0,
        frame_seq: None,
        last: false,
        bytes: vec![],
    }
}

/// The reorder window: in order, a gap waits a window then skips and counts, a
/// copy of a released chunk is a duplicate, a straggler is late, and the window
/// follows the measured gap between copies.
#[test]
fn the_reorder_window_releases_in_order_skips_at_its_deadline_and_counts() {
    let mut w = ReorderWindow::new();
    let seqs = |v: Vec<Released>| v.into_iter().map(|(f, _)| f.chunk_seq).collect::<Vec<_>>();
    assert_eq!(
        seqs(w.push(rf(0, 1, 1), false, (LinkId(1), Due::Unsaid), 0).0),
        vec![0]
    );
    assert_eq!(
        seqs(w.push(rf(2, 1, 1), false, (LinkId(1), Due::Unsaid), 10).0),
        Vec::<u64>::new(),
        "1 is missing: wait"
    );
    assert_eq!(w.next_deadline(), Some(10 + 100), "twice the 50 ms prior");
    assert_eq!(
        seqs(w.push(rf(1, 1, 1), false, (LinkId(1), Due::Unsaid), 20).0),
        vec![1, 2],
        "it came inside the window"
    );
    // A gap that never fills is skipped at its deadline.
    assert!(w
        .push(rf(5, 1, 1), false, (LinkId(1), Due::Unsaid), 30)
        .0
        .is_empty());
    assert_eq!(seqs(w.tick(129)), Vec::<u64>::new());
    assert_eq!(seqs(w.tick(130)), vec![5]);
    assert_eq!(w.counts().skipped, 2, "3 and 4");
    // A duplicate and a straggler.
    assert!(w
        .push(rf(5, 1, 1), false, (LinkId(1), Due::Unsaid), 140)
        .0
        .is_empty());
    assert_eq!(w.counts().duplicates, 1);
    assert!(w
        .push(rf(3, 1, 1), false, (LinkId(1), Due::Unsaid), 150)
        .0
        .is_empty());
    assert_eq!(w.counts().late, 1);
    // The window follows the gap: copies 200 ms apart widen it, within bounds.
    let before = w.window_for(StreamId([1; 32]));
    w.push(rf(6, 1, 1), false, (LinkId(1), Due::Unsaid), 1000);
    w.push(rf(6, 1, 1), false, (LinkId(1), Due::Unsaid), 1200);
    assert!(w.window_for(StreamId([1; 32])) > before);
    assert!(w.window_for(StreamId([1; 32])) <= REORDER_WINDOW_MAX_MS);
    assert!(w.window_for(StreamId([77; 32])) >= REORDER_WINDOW_MIN_MS);
}

#[test]
fn the_reorder_window_is_bounded_and_names_its_drops() {
    let mut w = ReorderWindow::new();
    // Chunk 0 never comes; the rest pile up behind it until the buffer is full.
    let mut dropped = 0;
    for i in 1..=(MAX_BUFFER_PER_STREAM as u64 + 10) {
        if w.push(rf(i, 1, 1), false, (LinkId(1), Due::Unsaid), 0).1
            == Some("call_reorder_overflow")
        {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 10);
    // Streams are bounded too.
    let mut w = ReorderWindow::new();
    let of = |i: usize| ReceivedFrame {
        stream: sid_n(i),
        ..rf(0, 1, 0)
    };
    for s in 0..MAX_STREAM_WINDOWS {
        assert!(w
            .push(of(s), false, (LinkId(1), Due::Unsaid), 0)
            .1
            .is_none());
    }
    assert_eq!(
        w.push(of(MAX_STREAM_WINDOWS), false, (LinkId(1), Due::Unsaid), 0)
            .1,
        Some("call_reorder_streams_full")
    );
    assert_eq!(w.streams(), MAX_STREAM_WINDOWS);
    w.forget(sid_n(0));
    assert_eq!(w.streams(), MAX_STREAM_WINDOWS - 1);
}

/// A new epoch restarts at chunk 0: the window waits one window for the old
/// epoch's missing tail, then moves on to the new epoch.
#[test]
fn a_new_epoch_starts_at_chunk_zero() {
    let mut w = ReorderWindow::new();
    for i in 0..3 {
        assert_eq!(
            w.push(rf(i, 1, 1), false, (LinkId(1), Due::Unsaid), 0)
                .0
                .len(),
            1
        );
    }
    // Epoch 2's chunk 0 sorts after epoch 1's: the window moves on at once.
    let (out, _) = w.push(rf(0, 2, 1), false, (LinkId(1), Due::Unsaid), 5);
    assert!(
        out.is_empty(),
        "it waits one window for the old epoch's tail"
    );
    let mut all = out;
    all.extend(w.tick(5 + REORDER_WINDOW_MAX_MS));
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].0.epoch, all[0].0.chunk_seq), (2, 0));
}

/// A link a datagram arrives on that was never added, and the wrong hop key,
/// are named drops.
#[test]
fn an_unknown_link_and_a_wrong_hop_key_are_named_drops() {
    let (mut s, p, mut n, _) = call(Framing::None);
    let mut wrong = Path::new(9, 401);
    let u = s.push(1000, p.stream, &audio(0, 1000), false).unwrap();
    n.feed_all(1000, LinkId(1), &ship(&mut wrong, 1000, &u));
    assert_eq!(n.stage.count("av_hop_open_failed"), 1);
    n.feed(1000, LinkId(42), 0, &[0u8; 100]);
    assert_eq!(n.stage.count("call_link_unknown"), 1);
    n.feed(1000, LinkId(1), 1, &[0u8; 10]);
    assert_eq!(n.stage.count("call_chunk_too_short"), 1);
    n.feed(
        1000,
        LinkId(1),
        2,
        &vec![0u8; crate::call::wire::MAX_CHUNK_LEN + 1],
    );
    assert_eq!(n.stage.count("call_chunk_too_long"), 1);
    // A chunk with no route here.
    let mut m = Node::new(keys_for(&[3]));
    bind(&mut m.table, &p);
    m.stage.add_link(LinkId(1), Path::rx(1, ALICE));
    let mut good = Path::new(1, 401);
    let u = s.push(1001, p.stream, &audio(1, 1001), false).unwrap();
    m.feed_all(1001, LinkId(1), &ship(&mut good, 1001, &u));
    assert_eq!(m.stage.count("call_chunk_no_route"), 1);
}

/// The layer cap of a child is honoured when forwarding, and a chunk is never
/// forwarded back out the link it came in on.
#[test]
fn a_relay_forwards_by_each_childs_layer_cap_and_never_back_the_way_it_came() {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::None, &keys);
    let mut sender = Sender::new();
    sender.add_stream(p.own.take().unwrap()).unwrap();
    let mut relay = Node::new(FixedKeys::new());
    bind(&mut relay.table, &p);
    relay.stage.add_link(LinkId(1), Path::rx(1, ALICE));
    relay.stage.set_route(
        p.stream,
        Route {
            parents: vec![],
            deliver: false,
            children: vec![
                Child {
                    link: LinkId(1),
                    policy: LayerPolicy::UNCAPPED,
                },
                Child {
                    link: LinkId(7),
                    policy: LayerPolicy::UNCAPPED,
                },
                Child {
                    link: LinkId(8),
                    policy: LayerPolicy::BLINKING_DOT,
                },
            ],
        },
    );
    let mut path = Path::new(1, 401);
    let hi = Layer {
        spatial: 0,
        temporal: 2,
        quality: 0,
    };
    let base = sender
        .push(1000, p.stream, &video(10, 1000), false)
        .unwrap();
    let up = sender
        .push(
            1001,
            p.stream,
            &MediaFrame {
                codec: CodecClass::TemporalLayered,
                layer: hi,
                bytes: vec![1; 10],
                capture_ms: 1001,
            },
            false,
        )
        .unwrap();
    relay.feed_all(1000, LinkId(1), &ship(&mut path, 1000, &base));
    relay.feed_all(1001, LinkId(1), &ship(&mut path, 1001, &up));
    let tos: Vec<Vec<LinkId>> = relay
        .out
        .iter()
        .filter_map(|o| match o {
            RecvOut::Forward { to, .. } => Some(to.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(tos, vec![vec![LinkId(7), LinkId(8)], vec![LinkId(7)]]);
}

/// Sound and picture of one stream share its numbers; the sender lets the sound go
/// ahead, and throws away pictures that have grown too old after they were numbered.
/// Would catch: a sound that waits for either, 320 ms, on a line where nothing is
/// missing (CIRISServer#1130); a picture that is given up because a sound came first;
/// and a chunk that does not wait where something of it can still come.
#[test]
fn each_kind_is_put_in_order_by_itself_and_waits_only_for_what_can_come() {
    let on = |due| (LinkId(1), due);
    let picture = |seq| ReceivedFrame {
        codec: CodecClass::TemporalLayered,
        ..rf(seq, 1, 1)
    };
    let sound = |seq| ReceivedFrame {
        codec: CodecClass::Opaque,
        ..rf(seq, 1, 1)
    };
    let mut w = ReorderWindow::new();
    let seqs = |r: (Vec<Released>, Option<&'static str>)| -> Vec<u64> {
        r.0.iter().map(|(f, _)| f.chunk_seq).collect()
    };
    let nothing = on(Due::Nothing);
    // The sound 4 overtakes the picture 0 to 3; 1 and 2 are never sent.
    assert_eq!(seqs(w.push(sound(4), false, nothing, 0)), [4]);
    assert_eq!(seqs(w.push(picture(0), true, nothing, 5)), [0]);
    assert_eq!(seqs(w.push(picture(3), true, nothing, 5)), [3]);
    // 5 was lost and is on its way again.
    let within = on(Due::Within(120));
    assert!(seqs(w.push(picture(6), true, within, 40)).is_empty());
    assert_eq!(seqs(w.push(picture(5), true, nothing, 60)), [5, 6]);
    // 7 is given up at last: the link has nothing more to bring.
    assert!(seqs(w.push(picture(8), true, within, 80)).is_empty());
    assert!(w.tick(100).is_empty());
    w.ask_due(|_| Due::Nothing);
    assert_eq!(w.next_deadline(), Some(80));
    assert_eq!(w.tick(101).len(), 1);
    // A sound waits for a lost datagram, which may be one, and not for long.
    assert!(seqs(w.push(sound(10), false, within, 200)).is_empty());
    assert_eq!(w.next_deadline(), Some(200 + SOUND_WAITS_MS));
    assert_eq!(seqs(w.push(sound(9), false, nothing, 210)), [9, 10]);
    // Heard twice, on two legs: the slower one may bring it.
    w.push(picture(8), true, nothing, 230);
    assert!(seqs(w.push(picture(12), true, nothing, 240)).is_empty());
    // An older node's link says nothing of it: all in one order.
    let mut w = ReorderWindow::new();
    let unsaid = on(Due::Unsaid);
    assert!(seqs(w.push(sound(1), false, unsaid, 0)).is_empty());
    assert_eq!(seqs(w.push(picture(0), true, unsaid, 5)), [0, 1]);
}
