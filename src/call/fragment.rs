//! Frame fragmentation: a media frame larger than one chunk is split before the
//! seal into fragments, each a whole chunk with its own number, seals and
//! signature, and put back together by the receiver after the reorder window.
//!
//! On a stream whose binding says `framing = fragments`, every chunk whose codec
//! class is not opaque starts its plaintext with the marker
//! `frag_index u16 || frag_count u16 || frame_seq u32`. A whole frame is
//! `0 || 1 || k`, so the layout never depends on size. `frame_seq` counts the
//! stream's frames per (codec class, layer) from 0 for the stream's life, across
//! epoch rolls. Audio (opaque) chunks never carry a marker.
//!
//! A frame's fragments take consecutive chunk numbers in one epoch. A missing
//! fragment is a missing chunk: the reorder window waits for it, and only once it
//! gave up is the frame dropped, counted, and never handed out partial.
//!
//! The refusals here are the receiver's alone: a relay never opens the inner
//! seal, so it never sees a marker.

use std::collections::HashMap;

use super::types::{Layer, ReceivedFrame, StreamId};

/// The marker's length.
pub const FRAGMENT_MARKER_LEN: usize = 8;
/// The most fragments one frame takes.
pub const MAX_FRAME_FRAGMENTS: usize = 4096;
/// The largest reassembled frame, in bytes: a keyframe of a 4K picture is 1 to
/// 3 MB. In chunks of the base size a frame ends at [`MAX_FRAME_FRAGMENTS`] of
/// them, under 1 MB.
pub const MAX_FRAME_BYTES: usize = 8 << 20;
/// What a call holds of frames that are not whole yet, over all its streams.
/// Past it the frame open longest is dropped.
pub const MAX_OPEN_BYTES: usize = 4 * MAX_FRAME_BYTES;
/// The most (stream, layer) slots one stream holds at once. Past it the slot
/// with the oldest open frame is closed and that frame dropped.
pub const MAX_LAYER_SLOTS_PER_STREAM: usize = 16;
/// The most slots a call holds in all.
pub const MAX_SLOTS: usize = 256;

/// The marker for fragment `index` of `count` of frame `frame_seq`.
pub fn marker(index: u16, count: u16, frame_seq: u32) -> [u8; FRAGMENT_MARKER_LEN] {
    let (i, c, f) = (
        index.to_be_bytes(),
        count.to_be_bytes(),
        frame_seq.to_be_bytes(),
    );
    [i[0], i[1], c[0], c[1], f[0], f[1], f[2], f[3]]
}

/// Split `frame` into marked fragment plaintexts of at most `budget` bytes each,
/// the marker included. `None` when `budget` leaves no room past the marker, the
/// frame is over [`MAX_FRAME_BYTES`], or it needs more than
/// [`MAX_FRAME_FRAGMENTS`]. An empty frame is one fragment.
pub fn split(frame: &[u8], budget: usize, frame_seq: u32) -> Option<Vec<Vec<u8>>> {
    if frame.len() > MAX_FRAME_BYTES {
        return None;
    }
    let per = budget.checked_sub(FRAGMENT_MARKER_LEN).filter(|p| *p > 0)?;
    let count = frame.len().div_ceil(per).max(1);
    if count > MAX_FRAME_FRAGMENTS {
        return None;
    }
    let count = u16::try_from(count).ok()?;
    (0..count)
        .map(|i| piece(frame, budget, frame_seq, i, count))
        .collect()
}

/// Fragment `index` of the `count` that [`split`] makes of `frame`.
pub fn piece(
    frame: &[u8],
    budget: usize,
    frame_seq: u32,
    index: u16,
    count: u16,
) -> Option<Vec<u8>> {
    let per = budget.checked_sub(FRAGMENT_MARKER_LEN).filter(|p| *p > 0)?;
    let lo = usize::from(index) * per;
    let hi = (lo + per).min(frame.len());
    let mut p = Vec::with_capacity(FRAGMENT_MARKER_LEN + hi.saturating_sub(lo));
    p.extend_from_slice(&marker(index, count, frame_seq));
    p.extend_from_slice(frame.get(lo..hi)?);
    Some(p)
}

/// The largest frame a framed stream takes at `budget`:
/// [`MAX_FRAME_FRAGMENTS`] times (`budget` less the marker), capped at
/// [`MAX_FRAME_BYTES`].
pub fn max_frame_len(budget: usize) -> usize {
    (budget.saturating_sub(FRAGMENT_MARKER_LEN) * MAX_FRAME_FRAGMENTS).min(MAX_FRAME_BYTES)
}

/// The marker of a framed chunk's plaintext: `(frag_index, frag_count,
/// frame_seq)`.
pub fn parse(plaintext: &[u8]) -> Option<(u16, u16, u32)> {
    let m = plaintext.get(..FRAGMENT_MARKER_LEN)?;
    let (a, b, c) = (m.get(..2)?, m.get(2..4)?, m.get(4..8)?);
    Some((
        u16::from_be_bytes(a.try_into().ok()?),
        u16::from_be_bytes(b.try_into().ok()?),
        u32::from_be_bytes(c.try_into().ok()?),
    ))
}

/// Why a released chunk of a framed stream did not become (part of) a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameRefusal {
    /// The plaintext is shorter than the marker.
    MarkerShort,
    /// `frag_count` is 0 or over the limit.
    CountInvalid,
    /// `frag_index` is not under `frag_count`.
    IndexInvalid,
    /// A fragment's `frag_count` differs from its frame's.
    CountMismatch,
    /// A fragment's codec class or layer differs from its frame's.
    LayerMismatch,
    /// A fragment's epoch differs from its frame's.
    CrossesEpoch,
    /// A fragment's `frame_seq` differs from its frame's.
    FrameSeqMismatch,
    /// A frame missing a fragment the reorder window gave up on: dropped whole.
    Incomplete,
    /// A frame whose fragments pass the size limit.
    TooLarge,
}

impl FrameRefusal {
    /// The stable lowercase token.
    pub const fn token(self) -> &'static str {
        match self {
            Self::MarkerShort => "av_frame_marker_short",
            Self::CountInvalid => "av_frame_count_invalid",
            Self::IndexInvalid => "av_frame_index_invalid",
            Self::CountMismatch => "av_frame_count_mismatch",
            Self::LayerMismatch => "av_frame_layer_mismatch",
            Self::CrossesEpoch => "av_frame_crosses_epoch",
            Self::FrameSeqMismatch => "av_frame_seq_mismatch",
            Self::Incomplete => "av_frame_incomplete",
            Self::TooLarge => "av_frame_too_large",
        }
    }

    /// Every refusal.
    pub const ALL: [Self; 9] = [
        Self::MarkerShort,
        Self::CountInvalid,
        Self::IndexInvalid,
        Self::CountMismatch,
        Self::LayerMismatch,
        Self::CrossesEpoch,
        Self::FrameSeqMismatch,
        Self::Incomplete,
        Self::TooLarge,
    ];
}

struct Partial {
    epoch: u64,
    first_seq: u64,
    frame_seq: u32,
    count: u16,
    next: u16,
    head: ReceivedFrame,
    bytes: Vec<u8>,
}

/// One (stream, layer)'s reassembly, fed that layer's framed chunks in the
/// reorder window's release order. One frame is open at most.
#[derive(Default)]
pub struct Reassembler {
    partial: Option<Partial>,
    /// The frame `(epoch, first seq)` whose start was lost: its later fragments
    /// are dropped without counting it again.
    orphan: Option<(u64, u64)>,
}

/// What one released chunk came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reassembled {
    /// A whole frame, when this chunk completed one.
    pub frame: Option<ReceivedFrame>,
    /// What was dropped on the way, each counted once.
    pub refused: Vec<FrameRefusal>,
}

impl Reassembler {
    /// Take one released chunk of a framed stream (a non-opaque one).
    #[allow(clippy::too_many_lines)] // the reassembly rules, in order, in one place
    pub fn push(&mut self, chunk: ReceivedFrame) -> Reassembled {
        let mut out = Reassembled::default();
        let Some((index, count, frame_seq)) = parse(&chunk.bytes) else {
            self.abandon(&mut out);
            out.refused.push(FrameRefusal::MarkerShort);
            return out;
        };
        if count == 0 || usize::from(count) > MAX_FRAME_FRAGMENTS {
            self.abandon(&mut out);
            out.refused.push(FrameRefusal::CountInvalid);
            return out;
        }
        if index >= count {
            self.abandon(&mut out);
            out.refused.push(FrameRefusal::IndexInvalid);
            return out;
        }
        let seq = chunk.chunk_seq;
        let frame_start = seq.checked_sub(u64::from(index));
        if let Some(p) = &self.partial {
            if index == 0 {
                // A new frame while one is open: the open one lost its tail.
                self.abandon(&mut out);
            } else if chunk.epoch != p.epoch {
                self.partial = None;
                out.refused.push(FrameRefusal::CrossesEpoch);
                self.orphan = frame_start.map(|f| (chunk.epoch, f));
                return out;
            } else if seq != p.first_seq + u64::from(index) || index != p.next {
                let same = frame_start == Some(p.first_seq);
                self.abandon(&mut out);
                if same {
                    self.orphan = frame_start.map(|f| (chunk.epoch, f));
                } else {
                    self.orphan_once(&mut out, chunk.epoch, frame_start);
                }
                return out;
            } else if count != p.count {
                self.partial = None;
                out.refused.push(FrameRefusal::CountMismatch);
                self.orphan = frame_start.map(|f| (chunk.epoch, f));
                return out;
            } else if frame_seq != p.frame_seq {
                self.partial = None;
                out.refused.push(FrameRefusal::FrameSeqMismatch);
                self.orphan = frame_start.map(|f| (chunk.epoch, f));
                return out;
            } else if chunk.codec != p.head.codec || chunk.layer != p.head.layer {
                self.partial = None;
                out.refused.push(FrameRefusal::LayerMismatch);
                self.orphan = frame_start.map(|f| (chunk.epoch, f));
                return out;
            }
        }
        let payload = chunk
            .bytes
            .get(FRAGMENT_MARKER_LEN..)
            .unwrap_or(&[])
            .to_vec();
        if index == 0 {
            self.orphan = None;
            if count == 1 {
                out.frame = Some(ReceivedFrame {
                    bytes: payload,
                    frame_seq: Some(frame_seq),
                    ..chunk
                });
                return out;
            }
            self.partial = Some(Partial {
                epoch: chunk.epoch,
                first_seq: seq,
                frame_seq,
                count,
                next: 1,
                bytes: payload,
                head: chunk,
            });
            return out;
        }
        let Some(p) = self.partial.as_mut() else {
            self.orphan_once(&mut out, chunk.epoch, frame_start);
            return out;
        };
        if p.bytes.len() + payload.len() > MAX_FRAME_BYTES {
            let start = p.first_seq;
            self.partial = None;
            self.orphan = Some((chunk.epoch, start));
            out.refused.push(FrameRefusal::TooLarge);
            return out;
        }
        p.bytes.extend_from_slice(&payload);
        p.next += 1;
        if p.next == p.count {
            if let Some(p) = self.partial.take() {
                // The frame is its first fragment's: its number, epoch, layer
                // and signed source time.
                out.frame = Some(ReceivedFrame {
                    bytes: p.bytes,
                    frame_seq: Some(p.frame_seq),
                    ..p.head
                });
            }
        }
        out
    }

    /// The open frame, if any, is dropped incomplete.
    fn abandon(&mut self, out: &mut Reassembled) {
        if self.partial.take().is_some() {
            out.refused.push(FrameRefusal::Incomplete);
        }
    }

    /// A fragment whose frame's start never arrived: that frame counts as
    /// incomplete once, its later fragments silently.
    fn orphan_once(&mut self, out: &mut Reassembled, epoch: u64, start: Option<u64>) {
        let key = start.map(|f| (epoch, f));
        if key.is_none() || self.orphan != key {
            out.refused.push(FrameRefusal::Incomplete);
        }
        self.orphan = key;
    }

    fn first_key(&self) -> (u64, u64) {
        self.partial
            .as_ref()
            .map_or((u64::MAX, u64::MAX), |p| (p.epoch, p.first_seq))
    }
}

/// The reassemblers of one call, one per (stream, layer).
#[derive(Default)]
pub struct Reassemblers {
    slots: HashMap<(StreamId, Layer), Reassembler>,
}

impl Reassemblers {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one released chunk. An unframed stream's chunk or an audio chunk
    /// (`framed` false) passes through as a frame; a framed stream's other
    /// chunks go through their (stream, layer) reassembler.
    pub fn push(&mut self, chunk: ReceivedFrame, framed: bool) -> Reassembled {
        if !framed {
            return Reassembled {
                frame: Some(chunk),
                refused: Vec::new(),
            };
        }
        let key = (chunk.stream, chunk.layer);
        let mut early = Vec::new();
        if !self.slots.contains_key(&key) {
            early.extend(self.make_room(chunk.stream));
        }
        let mut out = self.slots.entry(key).or_default().push(chunk);
        while self.open_bytes() > MAX_OPEN_BYTES {
            early.extend(self.drop_oldest());
        }
        early.append(&mut out.refused);
        out.refused = early;
        out
    }

    /// Keep a new slot within the per-stream and per-call bounds: drop an idle
    /// slot, else close the one with the oldest open frame.
    fn make_room(&mut self, stream: StreamId) -> Vec<FrameRefusal> {
        let keys: Vec<(StreamId, Layer)> = self
            .slots
            .keys()
            .filter(|k| k.0 == stream)
            .copied()
            .collect();
        let per_stream_full = keys.len() >= MAX_LAYER_SLOTS_PER_STREAM;
        let call_full = self.slots.len() >= MAX_SLOTS;
        if !per_stream_full && !call_full {
            return Vec::new();
        }
        let pool: Vec<(StreamId, Layer)> = if per_stream_full {
            keys
        } else {
            self.slots.keys().copied().collect()
        };
        if let Some(idle) = pool
            .iter()
            .find(|k| self.slots.get(k).is_some_and(|r| r.partial.is_none()))
        {
            self.slots.remove(idle);
            return Vec::new();
        }
        self.drop_oldest_of(pool)
    }

    /// The bytes of every open frame.
    fn open_bytes(&self) -> usize {
        self.slots
            .values()
            .filter_map(|r| r.partial.as_ref())
            .map(|p| p.bytes.len())
            .sum()
    }

    /// Close the slot with the oldest open frame.
    fn drop_oldest(&mut self) -> Vec<FrameRefusal> {
        let open = self.slots.iter().filter(|(_, r)| r.partial.is_some());
        let open = open.map(|(k, _)| *k).collect();
        self.drop_oldest_of(open)
    }

    fn drop_oldest_of(&mut self, pool: Vec<(StreamId, Layer)>) -> Vec<FrameRefusal> {
        let oldest = pool.into_iter().min_by_key(|k| {
            self.slots
                .get(k)
                .map_or((u64::MAX, u64::MAX), Reassembler::first_key)
        });
        let mut out = Reassembled::default();
        if let Some(k) = oldest {
            if let Some(mut r) = self.slots.remove(&k) {
                r.abandon(&mut out);
            }
        }
        out.refused
    }

    /// Forget `stream` (it ended or was replaced); its open frames are dropped
    /// incomplete.
    pub fn forget(&mut self, stream: StreamId) -> Vec<FrameRefusal> {
        let keys: Vec<(StreamId, Layer)> = self
            .slots
            .keys()
            .filter(|k| k.0 == stream)
            .copied()
            .collect();
        let mut out = Reassembled::default();
        for k in keys {
            if let Some(mut r) = self.slots.remove(&k) {
                r.abandon(&mut out);
            }
        }
        out.refused
    }

    /// How many frames are open across every stream.
    pub fn open(&self) -> usize {
        self.slots.values().filter(|r| r.partial.is_some()).count()
    }

    /// How many slots are held.
    pub fn slots(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::call::types::CodecClass;
    use crate::store_port::PeerRef;

    fn chunk(seq: u64, epoch: u64, bytes: Vec<u8>) -> ReceivedFrame {
        ReceivedFrame {
            publisher: PeerRef::new("p"),
            stream: StreamId([1; 32]),
            epoch,
            chunk_seq: seq,
            codec: CodecClass::TemporalLayered,
            layer: Layer::BASE,
            source_ms: 5,
            frame_seq: None,
            last: false,
            bytes,
        }
    }

    fn feed(
        r: &mut Reassembler,
        first_seq: u64,
        frame: &[u8],
        budget: usize,
        fs: u32,
    ) -> Vec<Reassembled> {
        split(frame, budget, fs)
            .unwrap()
            .into_iter()
            .enumerate()
            .map(|(i, p)| r.push(chunk(first_seq + i as u64, 1, p)))
            .collect()
    }

    #[test]
    fn the_marker_golden_bytes_are_exact() {
        assert_eq!(marker(1, 3, 0x0102_0304), [0, 1, 0, 3, 1, 2, 3, 4]);
        assert_eq!(parse(&marker(1, 3, 9)), Some((1, 3, 9)));
        assert_eq!(parse(&[0u8; 7]), None);
    }

    #[test]
    fn a_frame_splits_into_marked_pieces_that_each_fit_the_budget_and_join_back() {
        let frame: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let pieces = split(&frame, 245, 7).unwrap();
        assert_eq!(pieces.len(), frame.len().div_ceil(237));
        assert!(pieces.iter().all(|p| p.len() <= 245));
        let mut r = Reassembler::default();
        let outs = feed(&mut r, 10, &frame, 245, 7);
        let done: Vec<_> = outs.iter().filter_map(|o| o.frame.as_ref()).collect();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].bytes, frame);
        assert_eq!(done[0].chunk_seq, 10, "the frame is its first fragment's");
        assert_eq!(done[0].frame_seq, Some(7));
    }

    #[test]
    fn the_size_limits_refuse_before_anything_is_cut() {
        assert!(split(&vec![0u8; MAX_FRAME_BYTES + 1], 245, 0).is_none());
        // 4096 fragments of 237 bytes is 970,752 bytes: a 1 MiB frame needs more
        // fragments than the limit, so it is refused at the base budget.
        assert_eq!(max_frame_len(245), 970_752);
        assert!(split(&vec![0u8; 970_752], 245, 0).is_some());
        assert!(split(&vec![0u8; 970_753], 245, 0).is_none());
        assert!(split(b"x", 8, 0).is_none(), "no room past the marker");
        assert_eq!(split(&[], 245, 0).unwrap().len(), 1);
    }

    /// A frame missing a fragment is dropped whole, counted once, and its later
    /// fragments are dropped without counting it again.
    #[test]
    fn a_frame_missing_a_fragment_is_dropped_whole_and_counted_once() {
        let frame = vec![9u8; 600];
        let pieces = split(&frame, 245, 3).unwrap();
        assert_eq!(pieces.len(), 3);
        let mut r = Reassembler::default();
        assert!(r.push(chunk(0, 1, pieces[0].clone())).frame.is_none());
        // Fragment 1 never comes; 2 does.
        let o = r.push(chunk(2, 1, pieces[2].clone()));
        assert!(o.frame.is_none());
        assert_eq!(o.refused, vec![FrameRefusal::Incomplete]);
        // The next whole frame is unharmed.
        let next = split(b"next", 245, 4).unwrap();
        let o = r.push(chunk(3, 1, next[0].clone()));
        assert_eq!(o.frame.unwrap().bytes, b"next");
        // A frame whose start was lost counts once for its tail fragments.
        let o1 = r.push(chunk(11, 1, pieces[1].clone()));
        let o2 = r.push(chunk(12, 1, pieces[2].clone()));
        assert_eq!(o1.refused, vec![FrameRefusal::Incomplete]);
        assert!(o2.refused.is_empty() && o2.frame.is_none());
    }

    #[test]
    fn a_malformed_marker_is_refused_by_name() {
        let mut r = Reassembler::default();
        assert_eq!(
            r.push(chunk(0, 1, vec![1, 2])).refused,
            vec![FrameRefusal::MarkerShort]
        );
        let bad_count = [marker(0, 0, 0).to_vec(), vec![1]].concat();
        assert_eq!(
            r.push(chunk(1, 1, bad_count)).refused,
            vec![FrameRefusal::CountInvalid]
        );
        let bad_index = [marker(3, 3, 0).to_vec(), vec![1]].concat();
        assert_eq!(
            r.push(chunk(2, 1, bad_index)).refused,
            vec![FrameRefusal::IndexInvalid]
        );
        let mismatch = |idx, cnt, fs| [marker(idx, cnt, fs).to_vec(), vec![1]].concat();
        r.push(chunk(10, 1, mismatch(0, 3, 1)));
        assert_eq!(
            r.push(chunk(11, 1, mismatch(1, 4, 1))).refused,
            vec![FrameRefusal::CountMismatch]
        );
        r.push(chunk(20, 1, mismatch(0, 3, 1)));
        assert_eq!(
            r.push(chunk(21, 1, mismatch(1, 3, 2))).refused,
            vec![FrameRefusal::FrameSeqMismatch]
        );
        r.push(chunk(30, 1, mismatch(0, 3, 1)));
        assert_eq!(
            r.push(chunk(31, 2, mismatch(1, 3, 1))).refused,
            vec![FrameRefusal::CrossesEpoch]
        );
        r.push(chunk(40, 1, mismatch(0, 3, 1)));
        let mut other = chunk(41, 1, mismatch(1, 3, 1));
        other.layer = Layer {
            spatial: 0,
            temporal: 1,
            quality: 0,
        };
        assert_eq!(r.push(other).refused, vec![FrameRefusal::LayerMismatch]);
        for t in FrameRefusal::ALL {
            assert!(t.token().starts_with("av_frame_"));
        }
    }

    #[test]
    fn an_unframed_stream_and_audio_pass_through_untouched() {
        let mut rs = Reassemblers::new();
        let c = chunk(0, 1, b"whole".to_vec());
        let o = rs.push(c.clone(), false);
        assert_eq!(o.frame, Some(c));
        assert_eq!(rs.slots(), 0);
    }

    #[test]
    fn layers_reassemble_independently_and_the_slots_are_bounded() {
        let mut rs = Reassemblers::new();
        let l = |t| Layer {
            spatial: 0,
            temporal: t,
            quality: 0,
        };
        let mut c0 = chunk(0, 1, [marker(0, 2, 0).to_vec(), vec![1]].concat());
        c0.layer = l(0);
        let mut c1 = chunk(1, 1, [marker(0, 2, 0).to_vec(), vec![2]].concat());
        c1.layer = l(1);
        rs.push(c0, true);
        rs.push(c1, true);
        assert_eq!(rs.open(), 2);
        // More layers than the per-stream bound: the oldest open is closed.
        let mut refused = 0;
        for t in 2..(MAX_LAYER_SLOTS_PER_STREAM as u8 + 4) {
            let mut c = chunk(
                u64::from(t),
                1,
                [marker(0, 2, 0).to_vec(), vec![3]].concat(),
            );
            c.layer = l(t);
            refused += rs.push(c, true).refused.len();
        }
        assert!(rs.slots() <= MAX_LAYER_SLOTS_PER_STREAM);
        assert!(refused >= 1);
        assert!(!rs.forget(StreamId([1; 32])).is_empty());
        assert_eq!(rs.slots(), 0);
    }
}
