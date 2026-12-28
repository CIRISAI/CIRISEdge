//! Witnesses for the send pipeline.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]

use super::*;
use crate::call::auth::Bindings;
use crate::call::keys::CallKeys;
use crate::call::port::doubles::Intake;
use crate::call::port::HopSent;
use crate::call::testkit::{bind, keys_for, publisher, room, Path, Publisher};
use crate::call::wire::{parse_chunk, split_opened, BASE_CHUNK_PLAINTEXT};

fn setup(framing: Framing) -> (Sender, Publisher, crate::call::keys::FixedKeys) {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, framing, &keys);
    let mut s = Sender::new();
    s.add_stream(p.own.take().unwrap()).unwrap();
    (s, p, keys)
}

fn audio(n: usize, at: u64) -> MediaFrame {
    MediaFrame {
        codec: CodecClass::Opaque,
        layer: Layer::BASE,
        bytes: vec![0xA7; n],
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

/// An audio frame over the budget is refused before sealing and takes no number.
#[test]
fn an_audio_frame_over_the_budget_is_refused_before_sealing_and_consumes_no_sequence() {
    let (mut s, p, _) = setup(Framing::Fragments);
    assert_eq!(s.push(0, p.stream, &audio(245, 0), false).unwrap().len(), 1);
    let before = s.stream(p.stream).unwrap().next_seq();
    let e = s.push(0, p.stream, &audio(246, 0), false).unwrap_err();
    assert_eq!(e, SendError::FrameTooLarge { max: 245 });
    assert_eq!(e.token(), "call_frame_too_large");
    assert_eq!(s.stream(p.stream).unwrap().next_seq(), before);
    // Audio is never marked: its chunk carries exactly its bytes.
    let u = s.push(0, p.stream, &audio(40, 0), false).unwrap();
    assert_eq!(u[0].bytes.len(), 52 + 40 + 16 + 72);
}

/// A keyframe is cut into fragments that each fit the base budget. The largest
/// frame a stream takes is 4096 fragments of 237 media bytes, 970,752 bytes: a
/// full 1 MiB frame needs more fragments than that and is refused before
/// anything is sealed.
#[test]
fn a_large_keyframe_is_cut_into_fragments_that_each_fit_the_base_budget() {
    let (mut s, p, _) = setup(Framing::Fragments);
    let e = s.push(0, p.stream, &video(1 << 20, 0), false).unwrap_err();
    assert_eq!(e, SendError::FrameTooLarge { max: 970_752 });
    assert_eq!(s.stream(p.stream).unwrap().next_seq(), 0, "no number used");
    let units = s.push(0, p.stream, &video(970_752, 0), false).unwrap();
    assert_eq!(units.len(), MAX_FRAGMENTS);
    for (i, u) in units.iter().enumerate() {
        assert_eq!(u.seq, i as u64);
        // The datagram is the unit and the outer tag: never over the base.
        assert!(
            u.bytes.len() + 16 <= BASE_CHUNK_PLAINTEXT,
            "{}",
            u.bytes.len()
        );
    }
    assert_eq!(s.stream(p.stream).unwrap().next_seq(), 4096);
    // The next frame is the stream's second video frame.
    let next = s.push(0, p.stream, &video(10, 0), false).unwrap();
    assert_eq!(next[0].seq, 4096);
}

/// R4: every chunk is cut for the base, whatever the path. They fit a link whose
/// limit is the base (an MTU of 500) and are not made larger for a bigger one
/// (a direct path at 1232).
#[test]
fn every_chunk_fits_a_link_at_1232_and_at_500_and_is_not_grown_for_the_larger() {
    let (mut s, p, _) = setup(Framing::Fragments);
    let units = s.push(0, p.stream, &video(5000, 0), false).unwrap();
    assert!(units.len() > 20);
    let mut small = Path::new(1, BASE_CHUNK_PLAINTEXT);
    let mut large = Path::new(1, 1232 - 26);
    for u in &units {
        assert_eq!(small.send(0, LinkId(1), u), HopSent::Sent);
        assert_eq!(large.send(0, LinkId(1), u), HopSent::Sent);
    }
    let (a, b) = (small.take(), large.take());
    assert_eq!(a.len(), units.len());
    for ((_, x), (_, y)) in a.iter().zip(&b) {
        assert_eq!(x, y, "the same bytes on either link");
        assert!(x.len() <= BASE_CHUNK_PLAINTEXT);
    }
    // The largest chunk is exactly the base plaintext.
    assert_eq!(
        a.iter().map(|(_, d)| d.len()).max(),
        Some(BASE_CHUNK_PLAINTEXT)
    );
    // A link under the base cannot carry the call: refused by name.
    let tiny = Path::new(1, BASE_CHUNK_PLAINTEXT - 1);
    assert_eq!(
        crate::call::port::require_base_mtu(&tiny.wire)
            .unwrap_err()
            .token(),
        "call_link_too_small"
    );
}

/// A sealed unit verifies under the bound key and opens under the stream key:
/// the trailer is the publisher's, the inner is the room's.
#[test]
fn a_sealed_unit_verifies_under_the_binding_and_opens_under_the_stream_key() {
    let (mut s, p, keys) = setup(Framing::None);
    let mut table = Bindings::new(room());
    bind(&mut table, &p);
    let units = s.push(100, p.stream, &audio(60, 90), false).unwrap();
    // The unit is header || inner || trailer: split it as a receiver would.
    let c = parse_chunk(&units[0].bytes).unwrap();
    let (h, opened) = (c.header, c.sealed);
    let (ct, _) = split_opened(opened).unwrap();
    assert_eq!(h.stream, p.stream);
    assert_eq!(table.check(&h, opened).unwrap().source_ms, 90);
    let dek = keys.stream_dek(3, &p.stream).unwrap();
    let o = crate::call::inner::open_inner(&dek, p.stream, 3, 0, ct).unwrap();
    assert_eq!(o.plaintext, vec![0xA7; 60]);
    assert_eq!(table.check(&h, opened).unwrap().publisher, 0);
}

/// KeyframeWanted fires at most once a second per stream, and a request inside
/// the interval stays owed.
#[test]
fn keyframe_wanted_fires_at_most_once_a_second() {
    let (mut s, p, _) = setup(Framing::Fragments);
    let st = p.stream;
    assert!(!s.keyframe_wanted(st, true, true, 0), "nothing owed");
    assert!(!s.keyframe_wanted(st, true, false, 10), "held: owed");
    assert!(s.keyframe_wanted(st, true, true, 20), "resumes: fires");
    assert!(!s.keyframe_wanted(st, true, false, 30));
    assert!(
        !s.keyframe_wanted(st, true, true, 40),
        "inside the second: stays owed"
    );
    assert!(!s.keyframe_wanted(st, true, true, 1019));
    assert!(
        s.keyframe_wanted(st, true, true, 1020),
        "the first frame after it fires"
    );
    assert!(!s.keyframe_wanted(st, true, true, 5000), "nothing owed now");
    // They go on: the space between two doubles, up to four seconds.
    let mut fired = Vec::new();
    for now in (5_010..20_000).step_by(10) {
        s.keyframe_wanted(st, true, false, now);
        if s.keyframe_wanted(st, true, true, now) {
            fired.push(now);
        }
    }
    let gaps: Vec<u64> = fired.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, [4_000, 4_000, 4_000]);
    // After a quiet time it is a second again.
    assert!(!s.keyframe_wanted(st, true, false, 60_000));
    assert!(s.keyframe_wanted(st, true, true, 60_010));
    assert!(!s.keyframe_wanted(st, true, false, 60_020));
    assert!(!s.keyframe_wanted(st, true, true, 61_000));
    assert!(s.keyframe_wanted(st, true, true, 61_010));
    assert!(
        !s.keyframe_wanted(st, false, false, 6000),
        "audio never asks"
    );
    assert!(!s.keyframe_wanted(st, false, true, 7000));
}

/// A key seals at most 2^24 chunks. The next frame is refused with
/// `EpochExhausted`, nothing is sealed, no number is used, and the final chunk
/// carries the last flag.
#[test]
fn a_key_stops_at_two_to_the_24_chunks_and_reports_it() {
    let keys = keys_for(&[3]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::Fragments, &keys);
    let own = p.own.take().unwrap().starting_at(MAX_CHUNKS_PER_KEY - 2);
    let mut s = Sender::new();
    s.add_stream(own).unwrap();
    // A frame of three chunks does not fit in the two left: nothing moves.
    let e = s
        .push(0, p.stream, &video(237 * 2 + 1, 0), false)
        .unwrap_err();
    assert_eq!(e, SendError::EpochExhausted);
    assert_eq!(e.token(), "call_epoch_exhausted");
    assert_eq!(
        s.stream(p.stream).unwrap().next_seq(),
        MAX_CHUNKS_PER_KEY - 2
    );
    // Two fit, and the last of them is marked as the epoch's last.
    let units = s.push(0, p.stream, &video(237 * 2, 0), true).unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!(units[1].seq, MAX_CHUNKS_PER_KEY - 1);
    let dek = keys.stream_dek(3, &p.stream).unwrap();
    let ct = |u: &SealedUnit| u.bytes[52..u.bytes.len() - 72].to_vec();
    let first =
        crate::call::inner::open_inner(&dek, p.stream, 3, units[0].seq, &ct(&units[0])).unwrap();
    let last =
        crate::call::inner::open_inner(&dek, p.stream, 3, units[1].seq, &ct(&units[1])).unwrap();
    assert!(!first.last && last.last);
    // And no more under this key.
    assert_eq!(
        s.push(0, p.stream, &audio(1, 0), false).unwrap_err(),
        SendError::EpochExhausted
    );
}

/// A roll starts the new epoch at chunk 0 under the new keys, and the frame
/// numbers keep counting.
#[test]
fn a_roll_restarts_the_chunk_numbers_and_keeps_counting_frames() {
    let keys = keys_for(&[3, 4]);
    let mut p = publisher("alice", 0, 1, 1, 3, Framing::Fragments, &keys);
    let mut s = Sender::new();
    s.add_stream(p.own.take().unwrap()).unwrap();
    s.push(0, p.stream, &video(10, 0), false).unwrap();
    s.push(0, p.stream, &video(10, 0), false).unwrap();
    assert_eq!(s.stream(p.stream).unwrap().next_seq(), 2);
    let dek4 = keys.stream_dek(4, &p.stream).unwrap();
    let signer = ChunkSigner::from_seed(p.stream, 4, &[9; 32]).unwrap();
    s.roll(p.stream, 4, signer, dek4).unwrap();
    assert_eq!(s.stream(p.stream).unwrap().epoch(), 4);
    let u = s.push(0, p.stream, &video(10, 0), false).unwrap();
    assert_eq!(u[0].seq, 0);
    let (_, _, fs) = crate::call::fragment::parse(&{
        let dek = keys.stream_dek(4, &p.stream).unwrap();
        crate::call::inner::open_inner(&dek, p.stream, 4, 0, &u[0].bytes[52..u[0].bytes.len() - 72])
            .unwrap()
            .plaintext
    })
    .unwrap();
    assert_eq!(fs, 2, "the third frame of the stream, across the roll");
    assert_eq!(
        s.roll(
            StreamId([9; 32]),
            5,
            ChunkSigner::from_seed(p.stream, 5, &[1; 32]).unwrap(),
            crate::call::inner::StreamDek::new([0; 32])
        )
        .unwrap_err(),
        SendError::NoSuchStream
    );
}

/// A unit past its deadline is dropped and counted, never offered and never
/// sent late: not at the source, not at fan-out, not at the hop.
#[test]
fn a_late_unit_is_dropped_not_sent() {
    let (mut s, p, _) = setup(Framing::None);
    // Audio is good for 400 ms after capture; at 1000 a frame of 500 is late.
    assert!(s
        .push(1000, p.stream, &audio(10, 500), false)
        .unwrap()
        .is_empty());
    assert_eq!(s.count("call_unit_stale"), 1);
    assert_eq!(s.stream(p.stream).unwrap().next_seq(), 0, "no number used");
    // Fresh at the source, late by the time it is fanned out.
    let units = s.push(1000, p.stream, &audio(10, 900), false).unwrap();
    let intake = Intake::new();
    let kids = [
        (LinkId(1), LayerPolicy::UNCAPPED),
        (LinkId(2), LayerPolicy::UNCAPPED),
    ];
    let out = s.fan_out(1300, &units[0], &kids, &intake);
    assert_eq!(
        out,
        FanOut {
            queued: 0,
            stale: 2,
            dropped: 0,
            filtered: 0
        }
    );
    assert!(intake.offered.borrow().is_empty());
    assert_eq!(s.count("call_unit_stale"), 3);
    // Offered in time, stale by the time the pacer lets it go.
    let out = s.fan_out(1000, &units[0], &kids, &intake);
    assert_eq!(out.queued, 2);
    let queued = intake.offered.borrow()[0].1.clone();
    assert_eq!(queued.deadline_ms, Some(1300));
    let mut path = Path::new(7, 401);
    assert_eq!(path.send_pace(1300, &queued), HopSent::Stale);
    assert!(path.take().is_empty(), "never sent late");
    assert_eq!(path.hop.next_seq(), 0);
    assert_eq!(path.send_pace(1299, &queued), HopSent::Sent);
}

/// Every unit is charged once, at its wire size (`EnvelopeCost.ChargedIsWire`),
/// with its class and deadline; one unit per child link; a child's layer cap is
/// honoured; the pacer's drops are counted by name.
#[test]
fn fan_out_charges_each_unit_once_at_wire_size_with_class_and_deadline() {
    let (mut s, p, _) = setup(Framing::Fragments);
    let a = s.push(0, p.stream, &audio(50, 0), false).unwrap();
    let v = s.push(0, p.stream, &video(300, 0), false).unwrap();
    let hi = crate::call::types::Layer {
        spatial: 0,
        temporal: 2,
        quality: 0,
    };
    let layered = s
        .push(
            0,
            p.stream,
            &MediaFrame {
                codec: CodecClass::TemporalLayered,
                layer: hi,
                bytes: vec![1; 30],
                capture_ms: 0,
            },
            false,
        )
        .unwrap();
    let intake = Intake::new();
    let kids = [
        (LinkId(1), LayerPolicy::UNCAPPED),
        (LinkId(2), LayerPolicy::BLINKING_DOT),
    ];
    assert_eq!(
        s.fan_out(0, &a[0], &kids, &intake).queued,
        2,
        "audio passes every cap"
    );
    for u in &v {
        assert_eq!(s.fan_out(0, u, &kids, &intake).queued, 2);
    }
    let f = s.fan_out(0, &layered[0], &kids, &intake);
    assert_eq!(
        (f.queued, f.filtered),
        (1, 1),
        "the base-only child is not sent layer 2"
    );
    let offered = intake.offered.borrow();
    for (_, q) in offered.iter() {
        assert_eq!(
            q.wire_bytes,
            q.bytes.len() + 16 + 97,
            "charged once at the wire size"
        );
        assert_eq!(q.lane, Lane::Datagram);
    }
    assert_eq!(offered[0].1.class, Class::Audio);
    assert_eq!(offered[0].1.deadline_ms, Some(AUDIO_DEADLINE_MS));
    assert_eq!(offered[2].1.class, Class::Video);
    assert_eq!(offered[2].1.deadline_ms, Some(VIDEO_DEADLINE_MS));
    // One allocation shared across children.
    assert!(Arc::ptr_eq(&offered[0].1.bytes, &offered[1].1.bytes));
    drop(offered);
    *intake.refuse_with.borrow_mut() = Some("pace_overflow");
    let f = s.fan_out(0, &a[0], &kids, &intake);
    assert_eq!(f.dropped, 2);
    assert_eq!(s.count("pace_overflow"), 2);
}

#[test]
fn bad_input_is_refused_by_name() {
    let (mut s, p, keys) = setup(Framing::Fragments);
    let bad = MediaFrame {
        codec: CodecClass::Opaque,
        layer: Layer {
            spatial: 1,
            temporal: 0,
            quality: 0,
        },
        bytes: vec![],
        capture_ms: 0,
    };
    let e = s.push(0, p.stream, &bad, false).unwrap_err();
    assert_eq!(e, SendError::LayerInvalid);
    assert_eq!(
        s.push(0, StreamId([8; 32]), &audio(1, 0), false)
            .unwrap_err()
            .token(),
        "call_stream_unknown"
    );
    // The table of own streams is bounded.
    for n in 2..=MAX_OWN_STREAMS as u8 {
        let k = keys_for(&[3]);
        let mut q = publisher("alice", 0, 1, n, 3, Framing::None, &k);
        s.add_stream(q.own.take().unwrap()).unwrap();
    }
    let mut extra = publisher("alice", 0, 1, 99, 3, Framing::None, &keys);
    let e = s.add_stream(extra.own.take().unwrap()).unwrap_err();
    assert_eq!(e.token(), "call_streams_full");
    s.remove_stream(p.stream);
    assert!(s.stream(p.stream).is_none());
    for e in [
        SendError::FrameTooLarge { max: 1 },
        SendError::EpochExhausted,
        SendError::NoSuchStream,
        SendError::TooManyStreams,
        SendError::LayerInvalid,
    ] {
        assert!(e.token().starts_with("call_"));
    }
}
