//! v45.1 — the keyframe request's limits (`docs/design/45.1-call-recovery.md`
//! §b): the per-key coalescer every hop runs (receiver, relay, publisher) and
//! the per-peer budget a hop holds each child to. Pure and clocked by the
//! caller (call ms), so the bounds are unit-testable to the millisecond.
//!
//! **Levers must not surge.** Whatever arrives, one hop puts out at most one
//! request (an event at the publisher, a forward at a relay, a send at a
//! receiver) per key per [`KEYFRAME_REQUEST_MIN_INTERVAL_MS`]; asks inside
//! the interval are folded into one pending trail, put out once the interval
//! ran, unless the publisher has since published a switch point that repairs
//! them. A child past its budget ([`KEYFRAME_PEER_BURST`],
//! [`KEYFRAME_PEER_PER_SEC`]) is dropped before it reaches the coalescer, so
//! it cannot even hold a key pending.

use std::collections::BTreeMap;

use crate::transport::realtime_av::{ChunkLayer, StreamId};

/// The least time between two outputs for one key at one hop (ms).
pub const KEYFRAME_REQUEST_MIN_INTERVAL_MS: u64 = 1_000;
/// A child's request budget at one hop: this many at once …
pub const KEYFRAME_PEER_BURST: u64 = 4;
/// … refilled at this many per second.
pub const KEYFRAME_PEER_PER_SEC: u64 = 2;
/// The most keys one hop's coalescer holds (the oldest settled one goes).
pub const MAX_KEYFRAME_KEYS: usize = 64;

/// One request namespace: a framed stream's `frame_seq` counts per
/// (stream, codec class, layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KfKey {
    /// The stream.
    pub stream: StreamId,
    /// The codec class.
    pub codec_id: u8,
    /// The layer `(spatial, temporal, quality)`.
    pub layer: (u8, u8, u8),
}

impl KfKey {
    /// The key of `(stream, codec_id, layer)`.
    #[must_use]
    pub const fn new(stream: StreamId, codec_id: u8, layer: ChunkLayer) -> Self {
        Self {
            stream,
            codec_id,
            layer: (layer.spatial, layer.temporal, layer.quality),
        }
    }

    /// The layer as a [`ChunkLayer`].
    #[must_use]
    pub const fn chunk_layer(&self) -> ChunkLayer {
        ChunkLayer {
            spatial: self.layer.0,
            temporal: self.layer.1,
            quality: self.layer.2,
        }
    }
}

/// `a` is after `b` in a `frame_seq` that wraps (`u32`, half the circle).
#[must_use]
pub const fn seq_after(a: u32, b: u32) -> bool {
    let d = a.wrapping_sub(b);
    d != 0 && d < 0x8000_0000
}

/// Fold two `since`s into what repairs both: the later one (`None`, "saw
/// nothing", is repaired by any switch point the other's is).
#[must_use]
pub const fn merge_since(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if seq_after(y, x) { y } else { x }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// What one ask came to at one hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Put out now, carrying this `since`, and cold (W28) when every ask it
    /// carries was cold.
    Emit(Option<u32>, bool),
    /// Folded into the key's pending trail.
    Coalesced,
    /// A switch point already published repairs it: dropped.
    Satisfied,
}

/// What a pending trail needs: a switch point past this `since` (`None`:
/// any switch point after now), and whether every ask folded in was cold
/// (W28: a joiner's first switch point, not loss).
#[derive(Debug, Clone, Copy)]
struct Need(Option<u32>, bool);

/// Fold one more ask into a pending need: the later `since`, cold only while
/// every ask is.
const fn fold(prev: Option<Need>, since: Option<u32>, cold: bool) -> Need {
    match prev {
        Some(Need(s, c)) => Need(merge_since(s, since), c && cold),
        None => Need(since, cold),
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    /// When this key last put something out (call ms), if ever.
    last_out_ms: Option<u64>,
    /// Asks folded since the last output: what they need, merged.
    pending: Option<Need>,
    /// The publisher's newest switch point on this key (publisher only).
    switch_point: Option<u32>,
}

/// One hop's per-key coalescer (module docs).
#[derive(Debug, Default)]
pub struct Coalescer {
    slots: BTreeMap<KfKey, Slot>,
}

impl Coalescer {
    /// One ask for `key` at `now` needing a switch point past `since`, from
    /// a child (folded into the key's trail when the interval is closed).
    pub fn offer(&mut self, now_ms: u64, key: KfKey, since: Option<u32>) -> Verdict {
        self.offer_kept(now_ms, key, since, false, true)
    }

    /// [`Self::offer`] with the ask's cause: `cold` (W28) when the asker
    /// never had a switch point on `key`.
    pub fn offer_as(&mut self, now_ms: u64, key: KfKey, since: Option<u32>, cold: bool) -> Verdict {
        self.offer_kept(now_ms, key, since, cold, true)
    }

    /// This node's own application's ask: inside a closed interval it is
    /// dropped (`Coalesced`), never kept for the trail, so a receiver that
    /// asks twice sends once and its app asks again if still broken.
    pub fn offer_local(
        &mut self,
        now_ms: u64,
        key: KfKey,
        since: Option<u32>,
        cold: bool,
    ) -> Verdict {
        self.offer_kept(now_ms, key, since, cold, false)
    }

    fn offer_kept(
        &mut self,
        now_ms: u64,
        key: KfKey,
        since: Option<u32>,
        cold: bool,
        keep: bool,
    ) -> Verdict {
        self.make_room(key);
        let slot = self.slots.entry(key).or_default();
        if repairs(slot.switch_point, since) {
            return Verdict::Satisfied;
        }
        let open = slot
            .last_out_ms
            .is_none_or(|t| now_ms.saturating_sub(t) >= KEYFRAME_REQUEST_MIN_INTERVAL_MS);
        if open {
            // Anything still pending rides this output.
            let Need(since, cold) = fold(slot.pending.take(), since, cold);
            slot.last_out_ms = Some(now_ms);
            Verdict::Emit(since, cold)
        } else {
            if keep {
                slot.pending = Some(fold(slot.pending, since, cold));
            }
            Verdict::Coalesced
        }
    }

    /// The publisher published a switch point on `key` with `frame_seq`:
    /// pending asks it repairs are dropped.
    pub fn on_switch_point(&mut self, key: KfKey, frame_seq: u32) {
        self.make_room(key);
        let slot = self.slots.entry(key).or_default();
        if slot
            .switch_point
            .is_none_or(|s| seq_after(frame_seq, s) || s == frame_seq)
        {
            slot.switch_point = Some(frame_seq);
        }
        if slot
            .pending
            .is_some_and(|n| repairs(slot.switch_point, n.0))
        {
            slot.pending = None;
        }
    }

    /// The pending trails whose interval ran by `now`: each put out once,
    /// with its merged `since` and whether every ask in it was cold (asks a
    /// switch point repaired meanwhile were already dropped by
    /// [`Self::on_switch_point`]).
    pub fn due(&mut self, now_ms: u64) -> Vec<(KfKey, Option<u32>, bool)> {
        let mut out = Vec::new();
        for (key, slot) in &mut self.slots {
            let ran = slot
                .last_out_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= KEYFRAME_REQUEST_MIN_INTERVAL_MS);
            if !ran {
                continue;
            }
            if let Some(Need(since, cold)) = slot.pending.take() {
                slot.last_out_ms = Some(now_ms);
                out.push((*key, since, cold));
            }
        }
        out
    }

    /// Forget every key of `stream` (it ended or was replaced).
    pub fn forget(&mut self, stream: StreamId) {
        self.slots.retain(|k, _| k.stream != stream);
    }

    /// How many keys are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether no key is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Keep within [`MAX_KEYFRAME_KEYS`] before `key` is added: the settled
    /// key that put out longest ago goes (a pending one only when every key
    /// is pending).
    fn make_room(&mut self, key: KfKey) {
        if self.slots.contains_key(&key) || self.slots.len() < MAX_KEYFRAME_KEYS {
            return;
        }
        let victim = self
            .slots
            .iter()
            .min_by_key(|(_, s)| (s.pending.is_some(), s.last_out_ms))
            .map(|(k, _)| *k);
        if let Some(k) = victim {
            self.slots.remove(&k);
        }
    }
}

/// Whether switch point `sp` repairs an asker that needs one past `since`.
/// An asker that saw nothing (`None`) is repaired by no switch point it may
/// have missed: only a later output answers it.
const fn repairs(sp: Option<u32>, since: Option<u32>) -> bool {
    match (sp, since) {
        (Some(s), Some(k)) => seq_after(s, k),
        _ => false,
    }
}

/// One child's request budget at one hop: a token bucket, in milli-tokens.
#[derive(Debug, Clone, Copy)]
pub struct PeerBudget {
    milli: u64,
    at_ms: u64,
}

impl PeerBudget {
    /// A full budget at `now`.
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self {
            milli: KEYFRAME_PEER_BURST * 1_000,
            at_ms: now_ms,
        }
    }

    /// Spend one request at `now`; false when the budget is empty.
    pub fn take(&mut self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.at_ms);
        self.at_ms = self.at_ms.max(now_ms);
        self.milli = (self.milli + dt * KEYFRAME_PEER_PER_SEC).min(KEYFRAME_PEER_BURST * 1_000);
        if self.milli >= 1_000 {
            self.milli -= 1_000;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: StreamId = StreamId([0x5a; 32]);

    fn key(t: u8) -> KfKey {
        KfKey::new(
            S,
            0x04,
            ChunkLayer {
                spatial: 0,
                temporal: t,
                quality: 0,
            },
        )
    }

    #[test]
    fn frame_seq_order_wraps() {
        assert!(seq_after(5, 4));
        assert!(!seq_after(4, 5));
        assert!(!seq_after(7, 7));
        assert!(seq_after(2, u32::MAX - 1), "past the wrap");
        assert_eq!(merge_since(Some(3), Some(9)), Some(9));
        assert_eq!(merge_since(Some(1), Some(u32::MAX)), Some(1), "wrapped");
        assert_eq!(merge_since(None, Some(9)), Some(9));
        assert_eq!(merge_since(None, None), None);
    }

    /// **The surge bound.** 1 000 receivers losing the same frame within one
    /// interval (since = 41): one output at once, the rest folded; the
    /// publisher's keyframe (frame_seq 45) repairs every folded ask, so no
    /// trail goes out: one event, not 1 000.
    #[test]
    fn a_thousand_asks_for_one_lost_frame_are_one_output_when_the_switch_point_is_marked() {
        let mut c = Coalescer::default();
        let mut outputs = 0;
        for i in 0..1_000u64 {
            match c.offer(i % 300, key(0), Some(41)) {
                Verdict::Emit(..) => outputs += 1,
                Verdict::Coalesced => {}
                Verdict::Satisfied => panic!("nothing published yet"),
            }
        }
        assert_eq!(outputs, 1);
        c.on_switch_point(key(0), 45);
        assert!(c.due(5_000).is_empty(), "the keyframe answered every ask");
        // A straggler that saw up to 43 is repaired by 45 as well.
        assert_eq!(c.offer(5_100, key(0), Some(43)), Verdict::Satisfied);
        // One that saw 45 (lost the keyframe itself) is a new output.
        assert_eq!(
            c.offer(5_100, key(0), Some(45)),
            Verdict::Emit(Some(45), false)
        );
    }

    /// Unmarked keyframes: one output at once, one trail at the interval,
    /// then nothing: at most two per lost frame, and never more than one per
    /// interval whatever arrives.
    #[test]
    fn unmarked_keyframes_cost_at_most_one_trail() {
        let mut c = Coalescer::default();
        assert_eq!(c.offer(0, key(0), Some(41)), Verdict::Emit(Some(41), false));
        for t in 1..999u32 {
            assert_eq!(
                c.offer(u64::from(t), key(0), Some(41 + t % 3)),
                Verdict::Coalesced
            );
        }
        assert!(c.due(999).is_empty(), "the interval has not run");
        assert_eq!(
            c.due(1_000),
            vec![(key(0), Some(43), false)],
            "the merged trail"
        );
        assert!(c.due(5_000).is_empty(), "one trail, then nothing");
        // Hammering for ten seconds puts out at most one per interval.
        let mut out = 0;
        for t in 1_000..11_000u64 {
            if matches!(c.offer(t, key(0), Some(50)), Verdict::Emit(..)) {
                out += 1;
            }
            out += c.due(t).len();
        }
        assert!(out <= 10, "{out} outputs in 10 s");
    }

    /// A local ask inside a closed interval is dropped, not trailed.
    #[test]
    fn a_local_ask_inside_the_interval_leaves_no_trail() {
        let mut c = Coalescer::default();
        assert_eq!(
            c.offer_local(0, key(0), Some(1), false),
            Verdict::Emit(Some(1), false)
        );
        assert_eq!(
            c.offer_local(10, key(0), Some(2), false),
            Verdict::Coalesced
        );
        assert!(c.due(2_000).is_empty());
        assert_eq!(
            c.offer_local(2_000, key(0), Some(2), false),
            Verdict::Emit(Some(2), false)
        );
    }

    /// Keys are independent; an ask that saw nothing (`None`) is never
    /// taken as repaired by a switch point published before it.
    #[test]
    fn keys_are_independent_and_an_empty_since_needs_a_fresh_output() {
        let mut c = Coalescer::default();
        c.on_switch_point(key(0), 10);
        assert_eq!(c.offer(0, key(0), None), Verdict::Emit(None, false));
        assert_eq!(c.offer(0, key(1), Some(3)), Verdict::Emit(Some(3), false));
        assert_eq!(c.offer(10, key(0), Some(9)), Verdict::Satisfied);
    }

    /// W28 — an output is cold only when every ask it carries was: one
    /// joiner and one loss in a trail make a loss repair.
    #[test]
    fn a_trail_is_cold_only_when_every_ask_in_it_is() {
        let mut c = Coalescer::default();
        assert_eq!(c.offer_as(0, key(0), None, true), Verdict::Emit(None, true));
        assert_eq!(c.offer_as(10, key(0), None, true), Verdict::Coalesced);
        assert_eq!(c.due(1_000), vec![(key(0), None, true)], "all cold");
        assert_eq!(c.offer_as(1_010, key(0), None, true), Verdict::Coalesced);
        assert_eq!(
            c.offer_as(1_020, key(0), Some(3), false),
            Verdict::Coalesced
        );
        assert_eq!(c.due(2_000), vec![(key(0), Some(3), false)], "one loss");
        assert_eq!(
            c.offer_as(3_000, key(0), Some(4), false),
            Verdict::Emit(Some(4), false)
        );
    }

    #[test]
    fn the_coalescer_holds_at_most_its_keys() {
        let mut c = Coalescer::default();
        for i in 0..200u8 {
            let k = KfKey {
                stream: S,
                codec_id: 0x04,
                layer: (i, 0, 0),
            };
            let _ = c.offer(u64::from(i), k, Some(u32::from(i)));
        }
        assert_eq!(c.len(), MAX_KEYFRAME_KEYS);
        c.forget(S);
        assert!(c.is_empty());
    }

    /// A child gets 4 at once and 2 per second after.
    #[test]
    fn a_peer_budget_is_four_then_two_per_second() {
        let mut b = PeerBudget::new(0);
        let at_once = (0..100).filter(|_| b.take(0)).count();
        assert_eq!(at_once, 4);
        let mut later = 0;
        for t in (1..=10_001u64).step_by(10) {
            if b.take(t) {
                later += 1;
            }
        }
        assert_eq!(later, 20, "2/s over 10 s");
        // A clock that steps back refills nothing.
        let mut b = PeerBudget::new(1_000);
        for _ in 0..4 {
            assert!(b.take(1_000));
        }
        assert!(!b.take(500));
    }
}
