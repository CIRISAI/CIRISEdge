//! v45.1 — fragment recovery by hop-counter NACK
//! (`docs/design/45.1-call-recovery.md` §e.1). The pure parts: what a
//! receiver asks for, what a sender keeps to answer it, and the bounds on
//! both. Clocked by the caller (call ms), so every bound is unit-testable to
//! the millisecond; the wiring is in `av_call.rs`.
//!
//! **What is named.** Every media chunk on a call leg is outer-sealed under
//! that link's key at a dense per-link counter. A NACK names counters on one
//! link, so only the link's sender can answer it, and it can answer only
//! with what it sent there: a relay is never asked for something it did not
//! send, and a counter it never used names nothing.
//!
//! **Hop-local.** Each sender answers its own children from what it sent
//! them. The publisher's uplink never carries a resend for a loss further
//! down.
//!
//! **What is kept.** Base-layer video only (`codec_id ≠ 0xFF`, layer
//! `BASE`), the sealed inner unit exactly as produced or received, for
//! [`RESEND_KEEP_MS`]: audio is past its play-out by the time a resend
//! lands, and an enhancement layer costs quality, not a freeze.

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::transport::realtime_av::StreamId;

/// How long a sender keeps a chunk it may be asked for, from first send (ms).
pub const RESEND_KEEP_MS: u64 = 300;
/// The most a sender keeps for one stream (bytes of inner unit).
pub const RESEND_STORE_MAX: usize = 256 * 1024;
/// The most a sender keeps across every stream (bytes of inner unit).
pub const RESEND_NODE_MAX: usize = 1024 * 1024;
/// The most counters one NACK frame names.
pub const NACK_SPAN: u64 = 32;
/// A receiver's NACK frames per link: this many at once …
pub const NACK_BURST: u64 = 4;
/// … refilled at this many per second.
pub const NACK_PER_SEC: u64 = 10;
/// A child's resend bytes at its parent: this much at once …
pub const RESEND_BURST_BYTES: u64 = 16 * 1024;
/// … earning one byte per this many base-video bytes sent to it (¼).
pub const RESEND_EARN_DIVISOR: u64 = 4;
/// The longest a recovering gap is held (the reorder window's own maximum).
pub const RECOVER_HOLD_MAX_MS: u64 = 400;
/// What a recovering hold adds to twice the leg's round trip (ms).
pub const RECOVER_HOLD_SLACK_MS: u64 = 40;

/// One link's counters, named for a NACK: `base` and a mask whose bit `i`
/// set means counter `base + i` was not received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackSpan {
    /// The first counter the mask names.
    pub base: u64,
    /// Bit `i`: counter `base + i` is missing.
    pub mask: u32,
}

impl NackSpan {
    /// The counters this span names, lowest first.
    pub fn counters(self) -> impl Iterator<Item = u64> {
        (0..32u32)
            .filter(move |i| self.mask & (1 << i) != 0)
            .filter_map(move |i| self.base.checked_add(u64::from(i)))
    }
}

/// The NACK spans for counters `next..opened_at` (a hop-counter gap the
/// receive pump just saw), each at most [`NACK_SPAN`] wide, at most `frames`
/// of them, lowest first. Empty when there is no gap.
#[must_use]
pub fn spans_for_gap(next: u64, opened_at: u64, frames: u64) -> Vec<NackSpan> {
    let mut out = Vec::new();
    let mut base = next;
    let mut left = frames;
    while base < opened_at && left > 0 {
        left -= 1;
        let n = (opened_at - base).min(NACK_SPAN);
        let mask = u32::MAX >> (NACK_SPAN - n);
        out.push(NackSpan { base, mask });
        base += n;
    }
    out
}

/// How long a receiver holds a gap it asked to be repaired:
/// `min(RECOVER_HOLD_MAX_MS, max(window, 2·rtt + RECOVER_HOLD_SLACK_MS))`.
/// A leg whose round trip is over ~180 ms cannot be repaired inside the cap
/// and is better served by a keyframe request.
#[must_use]
pub fn recover_hold_ms(window_ms: u64, rtt_ms: u64) -> u64 {
    window_ms
        .max(
            rtt_ms
                .saturating_mul(2)
                .saturating_add(RECOVER_HOLD_SLACK_MS),
        )
        .min(RECOVER_HOLD_MAX_MS)
}

/// A token bucket in milli-units: `burst` at once, `per_sec` after. A clock
/// that steps back refills nothing.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    milli: u64,
    at_ms: u64,
    burst: u64,
    per_sec: u64,
}

impl Bucket {
    /// A full bucket at `now`.
    #[must_use]
    pub const fn new(now_ms: u64, burst: u64, per_sec: u64) -> Self {
        Self {
            milli: burst * 1_000,
            at_ms: now_ms,
            burst,
            per_sec,
        }
    }

    /// A receiver's NACK budget on one link.
    #[must_use]
    pub const fn nack(now_ms: u64) -> Self {
        Self::new(now_ms, NACK_BURST, NACK_PER_SEC)
    }

    /// Spend one at `now`; false when empty.
    pub fn take(&mut self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.at_ms);
        self.at_ms = self.at_ms.max(now_ms);
        self.milli = self
            .milli
            .saturating_add(dt.saturating_mul(self.per_sec))
            .min(self.burst * 1_000);
        if self.milli >= 1_000 {
            self.milli -= 1_000;
            true
        } else {
            false
        }
    }

    /// Whole units left at `now`, without spending.
    #[must_use]
    pub fn available(&self, now_ms: u64) -> u64 {
        let dt = now_ms.saturating_sub(self.at_ms);
        self.milli
            .saturating_add(dt.saturating_mul(self.per_sec))
            .min(self.burst * 1_000)
            / 1_000
    }
}

/// One child's resend allowance at its parent: [`RESEND_BURST_BYTES`] at
/// once, then ¼ of the base-video bytes sent to it. A hostile child can make
/// its parent resend at most 0.25 × its own base rate, plus the burst once.
#[derive(Debug, Clone, Copy)]
pub struct ResendBudget {
    bytes: u64,
}

impl Default for ResendBudget {
    fn default() -> Self {
        Self {
            bytes: RESEND_BURST_BYTES,
        }
    }
}

impl ResendBudget {
    /// `sent` base-video bytes went to the child.
    pub fn earn(&mut self, sent: u64) {
        self.bytes = self
            .bytes
            .saturating_add(sent / RESEND_EARN_DIVISOR)
            .min(RESEND_BURST_BYTES);
    }

    /// Spend `n` bytes on a resend; false (nothing spent) when short.
    pub fn spend(&mut self, n: u64) -> bool {
        if self.bytes >= n {
            self.bytes -= n;
            true
        } else {
            false
        }
    }

    /// Bytes left.
    #[must_use]
    pub const fn left(&self) -> u64 {
        self.bytes
    }
}

/// A chunk's place in its stream.
pub type ChunkKey = (StreamId, u64, u64);

/// What a sender keeps of one stream.
#[derive(Debug)]
struct StreamStore<T> {
    /// `(epoch, chunk_seq)` → (first send ms, bytes, unit), oldest first by
    /// insertion.
    order: VecDeque<(u64, u64)>,
    units: HashMap<(u64, u64), (u64, usize, T)>,
    bytes: usize,
}

impl<T> Default for StreamStore<T> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            units: HashMap::new(),
            bytes: 0,
        }
    }
}

impl<T> StreamStore<T> {
    fn pop_oldest(&mut self) -> Option<usize> {
        let k = self.order.pop_front()?;
        let (_, len, _) = self.units.remove(&k)?;
        self.bytes -= len;
        Some(len)
    }

    fn oldest_ms(&self) -> Option<u64> {
        self.order
            .front()
            .and_then(|k| self.units.get(k))
            .map(|(at, _, _)| *at)
    }
}

/// The sender's resend store: one copy per chunk, shared by every child,
/// kept [`RESEND_KEEP_MS`] from first send, bounded per stream and per node
/// (oldest first). `T` is the sealed inner unit.
#[derive(Debug)]
pub struct ResendStore<T> {
    streams: HashMap<StreamId, StreamStore<T>>,
    bytes: usize,
    /// Chunks evicted by a cap before their time ran.
    pub evicted: u64,
}

impl<T> Default for ResendStore<T> {
    fn default() -> Self {
        Self {
            streams: HashMap::new(),
            bytes: 0,
            evicted: 0,
        }
    }
}

impl<T: Clone> ResendStore<T> {
    /// Keep `unit` (`len` bytes) as `(stream, epoch, chunk_seq)`, first sent
    /// at `now`. A second keep of the same chunk is ignored (one copy).
    pub fn keep(&mut self, now_ms: u64, key: ChunkKey, len: usize, unit: T) {
        self.expire(now_ms);
        let (stream, epoch, seq) = key;
        if len > RESEND_STORE_MAX {
            return;
        }
        let s = self.streams.entry(stream).or_default();
        if s.units.contains_key(&(epoch, seq)) {
            return;
        }
        while s.bytes + len > RESEND_STORE_MAX {
            match s.pop_oldest() {
                Some(n) => {
                    self.bytes -= n;
                    self.evicted += 1;
                }
                None => break,
            }
        }
        s.order.push_back((epoch, seq));
        s.units.insert((epoch, seq), (now_ms, len, unit));
        s.bytes += len;
        self.bytes += len;
        while self.bytes > RESEND_NODE_MAX {
            // The node cap: the oldest chunk of any stream goes.
            let Some(victim) = self
                .streams
                .iter()
                .filter_map(|(id, s)| s.oldest_ms().map(|t| (t, *id)))
                .min()
                .map(|(_, id)| id)
            else {
                break;
            };
            if let Some(n) = self
                .streams
                .get_mut(&victim)
                .and_then(StreamStore::pop_oldest)
            {
                self.bytes -= n;
                self.evicted += 1;
            }
        }
    }

    /// The kept unit for `key` and its length, if it is still inside
    /// [`RESEND_KEEP_MS`] at `now`.
    #[must_use]
    pub fn get(&self, now_ms: u64, key: ChunkKey) -> Option<(T, usize)> {
        let (stream, epoch, seq) = key;
        let (at, len, unit) = self.streams.get(&stream)?.units.get(&(epoch, seq))?;
        (now_ms.saturating_sub(*at) <= RESEND_KEEP_MS).then(|| (unit.clone(), *len))
    }

    /// Drop everything older than [`RESEND_KEEP_MS`] at `now`.
    pub fn expire(&mut self, now_ms: u64) {
        let mut freed = 0;
        for s in self.streams.values_mut() {
            while s
                .oldest_ms()
                .is_some_and(|t| now_ms.saturating_sub(t) > RESEND_KEEP_MS)
            {
                freed += s.pop_oldest().unwrap_or(0);
            }
        }
        self.bytes -= freed;
        self.streams.retain(|_, s| !s.order.is_empty());
    }

    /// Forget `stream` (it ended).
    pub fn forget(&mut self, stream: StreamId) {
        if let Some(s) = self.streams.remove(&stream) {
            self.bytes -= s.bytes;
        }
    }

    /// Bytes held.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// What one sent counter on a link carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// A resendable chunk (base-layer video).
    Chunk(ChunkKey),
    /// A counter burned for a chunk this node is itself recovering
    /// upstream: answered with nothing.
    Placeholder,
}

/// One link's index: counter → what it carried, kept [`RESEND_KEEP_MS`].
/// Each entry answers at most once (a NACK consumes it).
#[derive(Debug, Default)]
pub struct LinkIndex {
    sent: BTreeMap<u64, (u64, Sent)>,
}

/// Most entries one link's index holds (a 300 ms window at a few thousand
/// chunks per second; past it the oldest go).
pub const LINK_INDEX_MAX: usize = 4_096;

/// What a NACKed counter came to at its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Resend this chunk.
    Resend(ChunkKey),
    /// A burned counter: nothing to send.
    Placeholder,
    /// Sent longer ago than [`RESEND_KEEP_MS`].
    Expired,
    /// Not a resendable chunk, already answered, or never sent.
    Unavailable,
}

impl LinkIndex {
    /// Counter `counter` went out at `now` carrying `what`.
    pub fn record(&mut self, now_ms: u64, counter: u64, what: Sent) {
        self.prune(now_ms);
        if self.sent.len() >= LINK_INDEX_MAX {
            self.sent.pop_first();
        }
        self.sent.insert(counter, (now_ms, what));
    }

    /// A NACK named `counter` at `now`: what to do, consuming the entry.
    pub fn take(&mut self, now_ms: u64, counter: u64) -> Answer {
        match self.sent.remove(&counter) {
            None => Answer::Unavailable,
            Some((at, _)) if now_ms.saturating_sub(at) > RESEND_KEEP_MS => Answer::Expired,
            Some((_, Sent::Placeholder)) => Answer::Placeholder,
            Some((_, Sent::Chunk(k))) => Answer::Resend(k),
        }
    }

    fn prune(&mut self, now_ms: u64) {
        // Kept a little past the keep time so a late NACK reads Expired,
        // not Unavailable.
        while self
            .sent
            .first_key_value()
            .is_some_and(|(_, (at, _))| now_ms.saturating_sub(*at) > 2 * RESEND_KEEP_MS)
        {
            self.sent.pop_first();
        }
    }

    /// Entries held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sent.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sent.is_empty()
    }
}

/// Most inbound links a receiver keeps a NACK budget for, and most outbound
/// links a sender keeps an index for (a call has a handful of legs).
pub const MAX_NACK_LINKS: usize = 64;

/// One node's NACK state for a call: what it keeps to answer its children
/// (the store, each child link's index and each child's resend budget) and
/// what it may ask on each link it receives on.
#[derive(Debug)]
pub struct NackBook<T> {
    /// The resend store, one copy per chunk.
    pub store: ResendStore<T>,
    /// Per outbound link (its id): counter → what it carried.
    index: HashMap<[u8; 16], LinkIndex>,
    /// Per child: its resend allowance.
    budgets: HashMap<String, ResendBudget>,
    /// Per inbound link (its id): its NACK budget.
    asks: HashMap<[u8; 16], Bucket>,
}

impl<T> Default for NackBook<T> {
    fn default() -> Self {
        Self {
            store: ResendStore::default(),
            index: HashMap::new(),
            budgets: HashMap::new(),
            asks: HashMap::new(),
        }
    }
}

impl<T: Clone> NackBook<T> {
    /// A chunk went out at `now` on `sent`: each `(child, its link, the
    /// counter)`. `resendable` (base-layer video) chunks are kept once and
    /// indexed per link; each child earns its share of `wire_len`.
    pub fn on_sent(
        &mut self,
        now_ms: u64,
        key: ChunkKey,
        unit: Option<(usize, T)>,
        wire_len: u64,
        sent: &[(String, [u8; 16], u64)],
    ) {
        let Some((len, unit)) = unit else {
            return;
        };
        if sent.is_empty() {
            return;
        }
        self.store.keep(now_ms, key, len, unit);
        for (child, link, counter) in sent {
            self.link_index(*link)
                .record(now_ms, *counter, Sent::Chunk(key));
            self.budgets
                .entry(child.clone())
                .or_default()
                .earn(wire_len);
        }
    }

    /// A NACKed chunk went out again on `link` at `counter`: indexed, so a
    /// resend lost in turn may be asked for once more (the store still ages
    /// it from its first send).
    pub fn on_resent(&mut self, now_ms: u64, link: [u8; 16], counter: u64, key: ChunkKey) {
        self.link_index(link)
            .record(now_ms, counter, Sent::Chunk(key));
    }

    /// A counter was burned on `link` at `now` (a relay recovering upstream).
    pub fn on_burned(&mut self, now_ms: u64, link: [u8; 16], counter: u64) {
        self.link_index(link)
            .record(now_ms, counter, Sent::Placeholder);
    }

    fn link_index(&mut self, link: [u8; 16]) -> &mut LinkIndex {
        if !self.index.contains_key(&link) && self.index.len() >= MAX_NACK_LINKS {
            self.index.clear();
        }
        self.index.entry(link).or_default()
    }

    /// A NACK named `counter` on `link` at `now`: what it comes to. A
    /// resend comes with the unit and its length; the caller spends
    /// [`Self::spend`] before sending.
    pub fn answer(
        &mut self,
        now_ms: u64,
        link: [u8; 16],
        counter: u64,
    ) -> (Answer, Option<(T, usize)>) {
        let a = self
            .index
            .get_mut(&link)
            .map_or(Answer::Unavailable, |ix| ix.take(now_ms, counter));
        match a {
            Answer::Resend(key) => match self.store.get(now_ms, key) {
                Some(u) => (a, Some(u)),
                None => (Answer::Unavailable, None),
            },
            other => (other, None),
        }
    }

    /// Spend `len` of `child`'s resend allowance; false when short.
    pub fn spend(&mut self, child: &str, len: u64) -> bool {
        self.budgets.entry(child.to_owned()).or_default().spend(len)
    }

    /// How many NACK frames this node may send on inbound `link` at `now`.
    pub fn ask_room(&mut self, now_ms: u64, link: [u8; 16]) -> u64 {
        if !self.asks.contains_key(&link) && self.asks.len() >= MAX_NACK_LINKS {
            self.asks.clear();
        }
        self.asks
            .entry(link)
            .or_insert_with(|| Bucket::nack(now_ms))
            .available(now_ms)
    }

    /// Spend one NACK frame on inbound `link` at `now`.
    pub fn take_ask(&mut self, now_ms: u64, link: [u8; 16]) -> bool {
        self.asks
            .entry(link)
            .or_insert_with(|| Bucket::nack(now_ms))
            .take(now_ms)
    }

    /// Keep only the outbound links in `live` (a leg closed or replaced).
    pub fn retain_links(&mut self, live: &[[u8; 16]]) {
        self.index.retain(|l, _| live.contains(l));
    }

    /// Forget `child` (it left).
    pub fn forget_child(&mut self, child: &str) {
        self.budgets.remove(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: StreamId = StreamId([0x3c; 32]);

    /// The book: a resendable chunk sent on two child links is kept once,
    /// each link answers its own counter once, a burned counter answers with
    /// nothing, a non-resendable chunk is never kept, and a child's resends
    /// are held to its allowance.
    #[test]
    fn the_book_answers_each_link_from_what_it_sent_there() {
        let mut b: NackBook<u8> = NackBook::default();
        let (l1, l2) = ([1u8; 16], [2u8; 16]);
        b.on_sent(
            0,
            (S, 1, 10),
            Some((300, 7)),
            400,
            &[("c1".into(), l1, 5), ("c2".into(), l2, 9)],
        );
        assert_eq!(b.store.bytes(), 300, "one copy for both children");
        b.on_sent(0, (S, 1, 11), None, 100, &[("c1".into(), l1, 6)]);
        b.on_burned(0, l1, 7);
        assert_eq!(
            b.answer(10, l1, 5),
            (Answer::Resend((S, 1, 10)), Some((7, 300)))
        );
        assert_eq!(b.answer(10, l1, 5).0, Answer::Unavailable, "once");
        assert_eq!(
            b.answer(10, l2, 5).0,
            Answer::Unavailable,
            "not l2's counter"
        );
        assert_eq!(b.answer(10, l2, 9).0, Answer::Resend((S, 1, 10)));
        assert_eq!(
            b.answer(10, l1, 6).0,
            Answer::Unavailable,
            "audio is never kept"
        );
        assert_eq!(b.answer(10, l1, 7).0, Answer::Placeholder);
        assert!(b.spend("c1", RESEND_BURST_BYTES));
        assert!(!b.spend("c1", 1));
        assert!(b.spend("c2", 1), "allowances are per child");
        assert_eq!(b.ask_room(0, l1), NACK_BURST);
        assert!(b.take_ask(0, l1));
        assert_eq!(b.ask_room(0, l1), NACK_BURST - 1);
        b.retain_links(&[l2]);
        b.on_sent(0, (S, 1, 12), Some((300, 8)), 400, &[("c2".into(), l2, 10)]);
        assert_eq!(b.answer(10, l1, 7).0, Answer::Unavailable, "l1 forgotten");
    }

    #[test]
    fn a_gap_is_named_in_spans_of_at_most_32() {
        assert!(spans_for_gap(10, 10, 4).is_empty(), "no gap");
        assert_eq!(
            spans_for_gap(10, 11, 4),
            vec![NackSpan { base: 10, mask: 1 }]
        );
        assert_eq!(
            spans_for_gap(10, 13, 4),
            vec![NackSpan {
                base: 10,
                mask: 0b111
            }]
        );
        let long = spans_for_gap(0, 70, 4);
        assert_eq!(
            long,
            vec![
                NackSpan {
                    base: 0,
                    mask: u32::MAX
                },
                NackSpan {
                    base: 32,
                    mask: u32::MAX
                },
                NackSpan {
                    base: 64,
                    mask: 0b11_1111
                },
            ]
        );
        assert_eq!(
            long.iter().flat_map(|s| s.counters()).collect::<Vec<_>>(),
            (0..70).collect::<Vec<_>>()
        );
        assert_eq!(spans_for_gap(0, 1_000, 2).len(), 2, "held to the budget");
    }

    #[test]
    fn the_hold_is_the_window_or_two_round_trips_never_past_400_ms() {
        assert_eq!(recover_hold_ms(100, 10), 100, "the window covers it");
        assert_eq!(recover_hold_ms(100, 50), 140, "2·50 + 40");
        assert_eq!(recover_hold_ms(100, 180), 400, "2·180 + 40 = 400");
        assert_eq!(recover_hold_ms(100, 500), 400, "capped");
        assert_eq!(recover_hold_ms(400, 0), 400);
    }

    /// A receiver sends 4 NACK frames at once, then 10 per second.
    #[test]
    fn a_receiver_nacks_four_at_once_then_ten_per_second() {
        let mut b = Bucket::nack(0);
        assert_eq!((0..100).filter(|_| b.take(0)).count(), 4);
        let later = (1..=10_000u64).filter(|t| b.take(*t)).count();
        assert_eq!(later, 100, "10/s over 10 s");
        let mut b = Bucket::nack(1_000);
        for _ in 0..4 {
            assert!(b.take(1_000));
        }
        assert!(!b.take(10), "a clock that steps back refills nothing");
    }

    /// A child earns ¼ of the base bytes it was sent, capped at 16 KiB.
    #[test]
    fn a_child_resends_at_most_a_quarter_of_its_base_plus_the_burst() {
        let mut r = ResendBudget::default();
        assert!(r.spend(RESEND_BURST_BYTES));
        assert!(!r.spend(1), "the burst is spent");
        r.earn(4_000);
        assert_eq!(r.left(), 1_000);
        assert!(!r.spend(1_001));
        assert!(r.spend(1_000));
        r.earn(10_000_000);
        assert_eq!(r.left(), RESEND_BURST_BYTES, "never past the burst");
        // Over a long run: what can be resent is the burst plus a quarter.
        let mut r = ResendBudget::default();
        let mut resent = 0u64;
        for _ in 0..1_000 {
            r.earn(1_000);
            while r.spend(400) {
                resent += 400;
            }
        }
        assert!(resent <= RESEND_BURST_BYTES + 250_000, "{resent}");
        assert!(resent >= 250_000 - 400, "{resent}");
    }

    #[test]
    fn the_store_keeps_one_copy_for_300_ms() {
        let mut s: ResendStore<u32> = ResendStore::default();
        s.keep(0, (S, 1, 7), 100, 70);
        s.keep(10, (S, 1, 7), 100, 71);
        assert_eq!(s.bytes(), 100, "one copy");
        assert_eq!(s.get(300, (S, 1, 7)), Some((70, 100)));
        assert_eq!(s.get(301, (S, 1, 7)), None, "past the keep time");
        assert_eq!(s.get(0, (S, 1, 8)), None);
        s.expire(301);
        assert_eq!(s.bytes(), 0);
    }

    #[test]
    fn the_store_is_capped_per_stream_and_per_node_oldest_first() {
        let mut s: ResendStore<u64> = ResendStore::default();
        let chunk = 1_000;
        for i in 0..300u64 {
            s.keep(0, (S, 0, i), chunk, i);
        }
        assert!(s.bytes() <= RESEND_STORE_MAX);
        assert_eq!(s.get(0, (S, 0, 0)), None, "the oldest went");
        assert!(s.get(0, (S, 0, 299)).is_some());
        let per_stream = s.bytes();
        assert_eq!(s.evicted, 300 - u64::try_from(per_stream / chunk).unwrap());
        for k in 1..=8u8 {
            for i in 0..300u64 {
                s.keep(u64::from(k), (StreamId([k; 32]), 0, i), chunk, i);
            }
        }
        assert!(s.bytes() <= RESEND_NODE_MAX, "{}", s.bytes());
        assert_eq!(s.get(8, (S, 0, 299)), None, "the oldest stream went first");
        s.forget(StreamId([8; 32]));
        assert!(s.bytes() < RESEND_NODE_MAX);
    }

    /// Each sent counter answers once; a burned one answers with nothing; an
    /// old one is expired; one never sent names nothing.
    #[test]
    fn each_counter_answers_at_most_once() {
        let mut ix = LinkIndex::default();
        ix.record(0, 5, Sent::Chunk((S, 1, 50)));
        ix.record(0, 6, Sent::Placeholder);
        ix.record(0, 7, Sent::Chunk((S, 1, 51)));
        assert_eq!(ix.take(100, 5), Answer::Resend((S, 1, 50)));
        assert_eq!(ix.take(100, 5), Answer::Unavailable, "answered once");
        assert_eq!(ix.take(100, 6), Answer::Placeholder);
        assert_eq!(ix.take(301, 7), Answer::Expired);
        assert_eq!(ix.take(0, 99), Answer::Unavailable, "never sent");
        for c in 0..(u64::try_from(LINK_INDEX_MAX).unwrap() + 10) {
            ix.record(1_000, c, Sent::Placeholder);
        }
        assert_eq!(ix.len(), LINK_INDEX_MAX);
        ix.record(2_000, 1, Sent::Placeholder);
        assert_eq!(ix.len(), 1, "old entries pruned");
    }
}
