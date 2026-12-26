//! The node's pacer: class queues in front of the egress budget.
//!
//! Every unit the node sends (call media, call control, bulk replication)
//! passes here once and is charged once, at its wire size
//! ([`wire_cost`]), against the one rate `R` of [`super::budget`].
//!
//! [`Pacer`] is a pure core: units in, decisions out, the clock passed in,
//! every queue bounded. [`PacerTask`] is the thin async driver.
//!
//! # The shape that passes `PacerBucket.tla`
//!
//! The model has four variants. Only `spec` passes every property
//! (`AudioNotStarvedByLower`, `VideoNotStarvedByBulk`, `FreshBudgetClean`,
//! `WithinRate`, `BulkWaitBound`), and it differs from the shipped shape in
//! three ways, each built here:
//!
//! 1. **Strict class order at the take.** Callers never take from the
//!    budget. They [`Pacer::offer`] a unit, and [`Pacer::poll`] draws on the
//!    budget for the classes in order: control, audio, video, bulk. The
//!    shipped `take()` was called by each sender in arrival order, which is
//!    the `specarrival` shape the model fails.
//! 2. **The floor resets on a lift** (in [`super::budget`]).
//! 3. **Bulk in units of at most 4 kbit** ([`super::budget::BULK_UNIT_BITS`]):
//!    a bulk item is charged a unit at a time and handed over once its last
//!    unit is paid.
//!
//! # Classes
//!
//! | class | held? | bound | deadline |
//! |---|---|---|---|
//! | `Control` | never: charged, sent at once | none | ignored |
//! | `Audio` | waits on the bucket | 64 units | source + 400 ms ([`AUDIO_STALE_MS`]) |
//! | `Video` | waits on the bucket | 8192 units | source + 800 ms ([`VIDEO_STALE_MS`]) |
//! | `Bulk` | waits, in order, within the floor | 64 units | optional |
//!
//! A unit past its deadline is dropped at the dequeue and never sent
//! (`pace_stale`). A full queue drops its oldest unit (`pace_overflow`).
//! Control has no queue at all: it is never held, so there is nothing to
//! bound (the design's "Control 256" bound has no use).
//!
//! # Video with no budget in force
//!
//! A large keyframe is a thousand datagrams and more, for each link it goes out
//! on. With no budget they left in one burst and overran queues of 256 on the
//! way, at this end and at the other: of keyframes of 200 KB one in fifteen
//! arrived, between two people on an idle machine (CIRISServer#1123). Video is
//! spread instead: at most [`VIDEO_BURST_BYTES`] at once, then
//! [`VIDEO_SPREAD_BYTES`] a millisecond. A unit counts for at least an eighth of
//! that, for each is a signature to check at the other end. Audio goes first as
//! ever, and no longer waits in the link layer behind a frame.
//!
//! # The reading
//!
//! [`Pacer::observe`] takes [`EgressPort::egress_age_ms`]: the age of the
//! oldest unit the link layer holds, aged from the hand-off to the layer. A
//! unit that waited in this pacer's queue is not yet in the layer, so a
//! scheduler pause here reads as no backlog (`Estimate.tla`,
//! `NoFalseBacklog`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

pub use super::budget::Class;
use super::budget::{BudgetCore, LineReading, BULK_UNIT_BITS, FLOOR_MIN_BPS};
use super::driver::Clock;
use super::link::LinkHandle;
use super::path_events::PathEventKind;

/// Audio queue bound, in units.
pub const AUDIO_QUEUE: usize = 64;
/// Video queue bound, in units: a frame of 500 KB to three others. What is late
/// goes by its deadline long before a slow rate fills it.
pub const VIDEO_QUEUE: usize = 8_192;
/// How many bytes of video go at once with no budget in force: half of what a
/// socket holds for a reader that is not there at the moment.
pub const VIDEO_BURST_BYTES: i64 = 64 << 10;
/// How many go in each millisecond after that, 130 Mbit/s: a keyframe of 1 MB in
/// 60 ms.
pub const VIDEO_SPREAD_BYTES: i64 = 16 << 10;
/// What a unit of video counts for at least. In chunks of the base size a
/// keyframe of 200 KB takes 0.1 s to one other and 0.3 s to three, both inside a
/// unit's deadline.
const VIDEO_UNIT_LEAST: i64 = VIDEO_SPREAD_BYTES / 8;
/// Bulk queue bound, in units (whole items, not their 4 kbit charges).
pub const BULK_QUEUE: usize = 64;
/// Blob (file piece) queue bound, in units. A serve core keeps at most
/// [`PIECES_PER_NODE`] pieces here, so this bound is never reached in steady
/// state; at the bound a new piece is REFUSED by name ([`PACE_BLOB_FULL`]),
/// never dropped silently and never the oldest evicted.
pub const BLOB_QUEUE: usize = 64;
/// While a blob piece waits, at most this many bulk units go in a row before
/// one blob unit does (the 3:1 run bound, `EDGE_47_FILES_DESIGN.md` B.3).
pub const BULK_RUN_MAX: u32 = 3;
/// Pieces offered and not yet sent, per link.
pub const PIECES_PER_LINK: usize = 8;
/// Pieces offered and not yet sent, per node (half of [`BULK_QUEUE`]).
pub const PIECES_PER_NODE: usize = 32;
/// An audio unit's deadline past its source time (ms). The ruling is owed
/// (design F.5); 400 is the day-one recommendation. This is the only
/// constant that changes with it.
pub const AUDIO_STALE_MS: u64 = 400;
/// A video unit's deadline past its source time, and the bound the link
/// layer's own scheduler is told (ms).
pub const VIDEO_STALE_MS: u64 = 800;
/// The link layer's scheduler is paced this far above `R`: its byte count
/// runs a little under what it frames, and it must not be the bottleneck
/// the budget is sized for (old `EGRESS_PACE_OVER_BUDGET`).
pub const EGRESS_PACE_OVER_BUDGET: f64 = 2.0;
/// The link layer's lowest pacing rate (bits/s), as its scheduler enforces.
pub const EGRESS_MIN_RATE_BPS: u64 = 1_000;
/// How often [`PacerTask`] feeds the reading and pushes the levers (ms).
pub const OBSERVE_EVERY_MS: u64 = 100;
/// The wake when no head has a finite time at the rate in force (ms).
const REPOLL_MS: u64 = 20;

/// The link seal's per-frame overhead (bytes).
pub const SEAL_OVERHEAD: usize = 26;
/// The link datagram's sequence prefix (bytes).
pub const DATAGRAM_SEQ: usize = 4;
/// The RNS link token's overhead (bytes).
pub const LINK_TOKEN: usize = 48;
/// The RNS packet header (bytes).
pub const PACKET_HEADER: usize = 19;

/// `EnvelopeCost.tla`'s ONE wire-cost function: what a unit of `plaintext`
/// bytes costs on the wire, with `pad` bytes of padding. Every unit's
/// [`Queued::wire_bytes`] comes from it, so the pacer's charge and the
/// reading's hand-off count the same bytes (`ChargedIsWire`).
#[must_use]
pub const fn wire_cost(plaintext: usize, pad: usize) -> usize {
    plaintext + SEAL_OVERHEAD + DATAGRAM_SEQ + pad + LINK_TOKEN + PACKET_HEADER
}

/// Which lane of the link seal a unit rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The unordered, unreliable datagram lane.
    Datagram,
    /// The reliable, ordered channel.
    Channel,
}

/// One unit waiting for the budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
    /// Its class.
    pub class: Class,
    /// The link it goes out on.
    pub link: LinkHandle,
    /// Its bytes, shared across a fan-out and never copied here.
    pub bytes: Arc<[u8]>,
    /// What it costs on the wire, computed once ([`wire_cost`]).
    pub wire_bytes: usize,
    /// Absolute time (ms, the pacer's clock) past which it is not sent.
    pub deadline_ms: Option<u64>,
    /// The same where the offerer has another clock than the pacer's: how long it is
    /// good for from now on (ms). The pacer turns it into a deadline as it takes the
    /// unit in, and back into what is left as it gives it out.
    pub good_for_ms: Option<u64>,
    /// The lane it rides.
    pub lane: Lane,
    /// A completion ticket ([`PieceGate`]): released when the unit is sent or
    /// dropped, whichever comes first, exactly once.
    pub ticket: Option<u64>,
}

impl Queued {
    /// A unit whose cost is [`wire_cost`] of its bytes.
    #[must_use]
    pub fn new(
        class: Class,
        link: LinkHandle,
        bytes: Arc<[u8]>,
        lane: Lane,
        deadline_ms: Option<u64>,
    ) -> Self {
        let wire_bytes = wire_cost(bytes.len(), 0);
        Self {
            class,
            link,
            bytes,
            wire_bytes,
            deadline_ms,
            good_for_ms: None,
            lane,
            ticket: None,
        }
    }

    /// The same unit, taken in at `now_ms` on the pacer's clock.
    fn taken_in(mut self, now_ms: u64) -> Self {
        if let Some(ms) = self.good_for_ms.take() {
            self.deadline_ms = Some(now_ms.saturating_add(ms));
        }
        self
    }

    /// The same unit, given out at `now_ms` on the pacer's clock.
    fn given_out(mut self, now_ms: u64) -> Self {
        self.good_for_ms = self.deadline_ms.map(|d| d.saturating_sub(now_ms));
        self
    }

    /// The same unit carrying a completion ticket.
    #[must_use]
    pub fn with_ticket(mut self, ticket: u64) -> Self {
        self.ticket = Some(ticket);
        self
    }

    #[allow(clippy::cast_precision_loss)] // bits of a frame, far under 2^52
    fn bits(&self) -> f64 {
        self.wire_bytes as f64 * 8.0
    }
}

/// What the pacer decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaceOut {
    /// Hand this unit to the link now; it is charged.
    Send(Queued),
    /// This unit is not sent: `pace_stale` (past its deadline) or
    /// `pace_overflow` (its queue was full and it was the oldest).
    Drop {
        /// The unit.
        item: Queued,
        /// The telemetry name.
        why: &'static str,
    },
    /// Nothing more can go before this time (ms); poll again then, or when a
    /// unit is offered.
    Wake(u64),
}

/// The telemetry name of a deadline drop.
pub const PACE_STALE: &str = "pace_stale";
/// The telemetry name of an overflow drop.
pub const PACE_OVERFLOW: &str = "pace_overflow";
/// The telemetry name of a refused blob offer (the queue is at its bound).
pub const PACE_BLOB_FULL: &str = "pace_blob_full";

/// Once a piece of a picture has grown too old, all that have less than this left go
/// with it (ms): half of what a picture is good for. A queue that is as long as they are
/// good for sends of each picture what still goes in time, and none is ever whole.
pub const VIDEO_FRESH_MS: u64 = 400;

/// What the pacer has done, per class (`[control, audio, video, bulk, blob]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaceStats {
    /// Units sent.
    pub sent: [u64; 5],
    /// Units dropped past their deadline.
    pub stale: [u64; 5],
    /// Units dropped by a full queue.
    pub overflow: [u64; 5],
}

const fn idx(c: Class) -> usize {
    match c {
        Class::Control => 0,
        Class::Audio => 1,
        Class::Video => 2,
        Class::Bulk => 3,
        Class::Blob => 4,
    }
}

/// How many bytes of video may go now where no budget says so. The unit that uses
/// up what is left goes, and is paid for after.
#[derive(Debug, Clone, Copy)]
pub struct Spread {
    left: i64,
    /// Refilled up to here (ms).
    at: u64,
}

impl Default for Spread {
    fn default() -> Self {
        Self {
            left: VIDEO_BURST_BYTES,
            at: 0,
        }
    }
}

impl Spread {
    fn refill(&mut self, now_ms: u64) {
        let ms = i64::try_from(now_ms.saturating_sub(self.at)).unwrap_or(i64::MAX);
        self.left = ms
            .saturating_mul(VIDEO_SPREAD_BYTES)
            .saturating_add(self.left)
            .min(VIDEO_BURST_BYTES);
        self.at = self.at.max(now_ms);
    }

    /// Whether a unit of `bytes` may go now; if so it is counted.
    pub fn take(&mut self, now_ms: u64, bytes: usize) -> bool {
        self.refill(now_ms);
        let ok = self.left > 0;
        if ok {
            let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
            self.left = self.left.saturating_sub(bytes.max(VIDEO_UNIT_LEAST));
        }
        ok
    }

    /// How long until one may (ms).
    pub fn wait_ms(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        let owed = u64::try_from(-self.left).map_or(0, |o| o + 1);
        owed.div_ceil(VIDEO_SPREAD_BYTES.unsigned_abs())
    }
}

/// The pacer's pure core.
#[derive(Debug, Default)]
pub struct Pacer {
    budget: BudgetCore,
    spread: Spread,
    audio: VecDeque<Queued>,
    video: VecDeque<Queued>,
    /// Pieces of pictures that are good until then or less are dropped
    /// ([`VIDEO_FRESH_MS`]).
    video_from_ms: u64,
    bulk: VecDeque<Queued>,
    blob: VecDeque<Queued>,
    /// Bits of the bulk head / blob head already charged (units paid so far).
    bulk_paid: f64,
    blob_paid: f64,
    /// Bulk units sent in a row while a blob piece waited.
    bulk_run: u32,
    stats: PaceStats,
}

impl Pacer {
    /// An empty pacer with no budget in force.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn queue(&mut self, c: Class) -> Option<&mut VecDeque<Queued>> {
        match c {
            Class::Control => None,
            Class::Audio => Some(&mut self.audio),
            Class::Video => Some(&mut self.video),
            Class::Bulk => Some(&mut self.bulk),
            Class::Blob => Some(&mut self.blob),
        }
    }

    const fn bound(c: Class) -> usize {
        match c {
            Class::Control => 0,
            Class::Audio => AUDIO_QUEUE,
            Class::Video => VIDEO_QUEUE,
            Class::Bulk => BULK_QUEUE,
            Class::Blob => BLOB_QUEUE,
        }
    }

    /// Offer a unit. Control is charged and returned at once ([`PaceOut::Send`]);
    /// a unit already past its deadline is dropped; anything else is queued,
    /// and if its queue was full the oldest unit of the class is returned as
    /// an overflow drop. `None`: queued, nothing to report.
    pub fn offer(&mut self, now_ms: u64, item: Queued) -> Option<PaceOut> {
        let c = item.class;
        if c == Class::Control {
            let _ = self.budget.take(now_ms, Class::Control, item.bits());
            self.stats.sent[idx(c)] += 1;
            return Some(PaceOut::Send(item));
        }
        if item.deadline_ms.is_some_and(|d| d <= now_ms) {
            self.stats.stale[idx(c)] += 1;
            return Some(PaceOut::Drop {
                item,
                why: PACE_STALE,
            });
        }
        if c == Class::Blob && self.blob.len() >= BLOB_QUEUE {
            // A piece is never dropped silently and never evicts an older
            // one: the offer is refused by name and handed back.
            self.stats.overflow[idx(c)] += 1;
            return Some(PaceOut::Drop {
                item,
                why: PACE_BLOB_FULL,
            });
        }
        let cap = Self::bound(c);
        let mut dropped = None;
        let was_bulk = c == Class::Bulk;
        let q = self.queue(c)?;
        if q.len() >= cap {
            dropped = q.pop_front();
        }
        q.push_back(item);
        if let Some(old) = dropped {
            if was_bulk {
                // The head's paid units go with it.
                self.bulk_paid = 0.0;
            }
            self.stats.overflow[idx(c)] += 1;
            return Some(PaceOut::Drop {
                item: old,
                why: PACE_OVERFLOW,
            });
        }
        None
    }

    /// The next decision. Call until it returns [`PaceOut::Wake`] or `None`
    /// (nothing queued). Strict class order: audio, then video, then bulk; a
    /// class whose head the bucket refuses does not hold up the next (the
    /// reserves already keep the lower classes out of the higher's room).
    pub fn poll(&mut self, now_ms: u64) -> Option<PaceOut> {
        if let Some(out) = self.poll_media(now_ms, Class::Audio) {
            return Some(out);
        }
        if let Some(out) = self.poll_media(now_ms, Class::Video) {
            return Some(out);
        }
        // Bulk rows, then blob pieces; but once BULK_RUN_MAX bulk units have
        // gone in a row while a piece waits, the piece goes first, so rows
        // cannot starve pieces (BlobNotStarvedByRows). Work-conserving: a
        // refused first choice does not hold up the other.
        let piece_due = !self.blob.is_empty() && self.bulk_run >= BULK_RUN_MAX;
        let order = if piece_due {
            [Class::Blob, Class::Bulk]
        } else {
            [Class::Bulk, Class::Blob]
        };
        for c in order {
            if let Some(out) = self.poll_chunked(now_ms, c) {
                if let PaceOut::Send(_) = out {
                    match c {
                        Class::Blob => self.bulk_run = 0,
                        _ if !self.blob.is_empty() => self.bulk_run += 1,
                        _ => self.bulk_run = 0,
                    }
                }
                return Some(out);
            }
        }
        if self.blob.is_empty() {
            self.bulk_run = 0;
        }
        self.wake(now_ms)
    }

    fn pop_stale(&mut self, now_ms: u64, c: Class) -> Option<PaceOut> {
        let from = if c == Class::Video {
            self.video_from_ms.max(now_ms)
        } else {
            now_ms
        };
        let q = self.queue(c)?;
        if let Some(d) = q.front().and_then(|h| h.deadline_ms).filter(|d| *d <= from) {
            let item = q.pop_front()?;
            if c == Class::Video && d <= now_ms {
                self.video_from_ms = now_ms + VIDEO_FRESH_MS;
            }
            match c {
                Class::Bulk => self.bulk_paid = 0.0,
                Class::Blob => self.blob_paid = 0.0,
                _ => {}
            }
            self.stats.stale[idx(c)] += 1;
            return Some(PaceOut::Drop {
                item,
                why: PACE_STALE,
            });
        }
        None
    }

    fn poll_media(&mut self, now_ms: u64, c: Class) -> Option<PaceOut> {
        if let Some(out) = self.pop_stale(now_ms, c) {
            return Some(out);
        }
        let head = self.queue(c)?.front()?;
        let (bits, bytes) = (head.bits(), head.wire_bytes);
        let spread = c == Class::Video && self.budget.rate_bps().is_none();
        if spread && !self.spread.take(now_ms, bytes) {
            return None;
        }
        if self.budget.take(now_ms, c, bits) {
            let item = self.queue(c)?.pop_front()?;
            self.stats.sent[idx(c)] += 1;
            return Some(PaceOut::Send(item));
        }
        None
    }

    /// Bulk and blob: charged in units of at most `BULK_UNIT_BITS`, sent
    /// when the last is paid. A paid unit stays paid across polls.
    fn poll_chunked(&mut self, now_ms: u64, c: Class) -> Option<PaceOut> {
        if let Some(out) = self.pop_stale(now_ms, c) {
            return Some(out);
        }
        let total = self.queue(c)?.front()?.bits();
        let mut paid = if c == Class::Blob {
            self.blob_paid
        } else {
            self.bulk_paid
        };
        let mut ok = true;
        while paid < total {
            let step = (total - paid).min(BULK_UNIT_BITS);
            if !self.budget.take(now_ms, c, step) {
                ok = false;
                break;
            }
            paid += step;
        }
        if !ok {
            if c == Class::Blob {
                self.blob_paid = paid;
            } else {
                self.bulk_paid = paid;
            }
            return None;
        }
        if c == Class::Blob {
            self.blob_paid = 0.0;
        } else {
            self.bulk_paid = 0.0;
        }
        let item = self.queue(c)?.pop_front()?;
        self.stats.sent[idx(c)] += 1;
        Some(PaceOut::Send(item))
    }

    /// The soonest anything could change: the earliest of each head's time to
    /// afford its charge (ceiling, so strictly after `now`; never, when the
    /// bucket's depth cannot hold it; for bulk also the floor's time) and each
    /// head's deadline drop (`PacerWake.tla`, `spec`). `None` when nothing is
    /// queued. Only when no head has a finite time (an undeadlined unit the
    /// bucket can never hold at this rate) does it fall back to
    /// [`REPOLL_MS`], since a new rate can change that.
    fn wake(&mut self, now_ms: u64) -> Option<PaceOut> {
        if self.audio.is_empty()
            && self.video.is_empty()
            && self.bulk.is_empty()
            && self.blob.is_empty()
        {
            return None;
        }
        let mut soonest: Option<u64> = None;
        let mut consider = |wait: Option<u64>| {
            if let Some(w) = wait {
                let w = w.max(1);
                soonest = Some(soonest.map_or(w, |s| s.min(w)));
            }
        };
        let heads = [
            (Class::Audio, self.audio.front()),
            (Class::Video, self.video.front()),
        ];
        for (c, h) in heads {
            if let Some(h) = h {
                let bits = h.bits();
                consider(if c == Class::Video && self.budget.rate_bps().is_none() {
                    Some(self.spread.wait_ms(now_ms))
                } else {
                    self.budget.wait_ms(now_ms, c, bits)
                });
                consider(h.deadline_ms.map(|d| d.saturating_sub(now_ms)));
            }
        }
        if let Some(h) = self.bulk.front() {
            let step = (h.bits() - self.bulk_paid).min(BULK_UNIT_BITS);
            consider(self.budget.wait_ms(now_ms, Class::Bulk, step));
            consider(h.deadline_ms.map(|d| d.saturating_sub(now_ms)));
        }
        if let Some(h) = self.blob.front() {
            let step = (h.bits() - self.blob_paid).min(BULK_UNIT_BITS);
            consider(self.budget.wait_ms(now_ms, Class::Blob, step));
            consider(h.deadline_ms.map(|d| d.saturating_sub(now_ms)));
        }
        Some(PaceOut::Wake(now_ms + soonest.unwrap_or(REPOLL_MS)))
    }

    /// Fold the link layer's reading ([`EgressPort::egress_age_ms`]).
    pub fn observe(&mut self, now_ms: u64, egress_age_ms: Option<u64>) {
        self.budget.observe(now_ms, egress_age_ms);
    }

    /// Fold what the far ends say of the line ([`BudgetCore::observe_line`]).
    pub fn observe_line(&mut self, now_ms: u64, line: &LineReading) {
        self.budget.observe_line(now_ms, line);
    }

    /// The rate in force (bits/s), `None` when no budget is.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.budget.rate_bps()
    }

    /// Set or clear the carrier's claimed rate: `R` stays under it and a
    /// budget is in force whenever one is claimed ([`BudgetCore::set_ceiling`]).
    pub fn set_ceiling(&mut self, now_ms: u64, ceiling: Option<f64>) {
        self.budget.set_ceiling(now_ms, ceiling);
    }

    /// Take every queued unit out (the link closed): audio, video, bulk, then
    /// blob, each in its queue order. Nothing is sent or counted; the caller
    /// releases the tickets of what it gets back.
    pub fn drain_all(&mut self) -> Vec<Queued> {
        self.bulk_paid = 0.0;
        self.blob_paid = 0.0;
        self.bulk_run = 0;
        let mut out: Vec<Queued> = Vec::new();
        out.extend(self.audio.drain(..));
        out.extend(self.video.drain(..));
        out.extend(self.bulk.drain(..));
        out.extend(self.blob.drain(..));
        out
    }

    /// The path changed: forget the old path's estimate (a fresh budget, the
    /// paid-so-far of the heads cleared), keep the queues, and take the new
    /// path's claim (`None` for no claim).
    pub fn reset_budget(&mut self, now_ms: u64, ceiling: Option<f64>) {
        self.budget = BudgetCore::default();
        self.bulk_paid = 0.0;
        self.blob_paid = 0.0;
        self.budget.set_ceiling(now_ms, ceiling);
    }

    /// What the rate leaves media after control (bits/s).
    #[must_use]
    pub fn media_bps(&self) -> Option<f64> {
        self.budget.media_bps()
    }

    /// The budget, read-only.
    #[must_use]
    pub fn budget(&self) -> &BudgetCore {
        &self.budget
    }

    /// Units waiting in a class's queue (control has none).
    #[must_use]
    pub fn queued(&self, c: Class) -> usize {
        match c {
            Class::Control => 0,
            Class::Audio => self.audio.len(),
            Class::Video => self.video.len(),
            Class::Bulk => self.bulk.len(),
            Class::Blob => self.blob.len(),
        }
    }

    /// What the pacer has done.
    #[must_use]
    pub fn stats(&self) -> PaceStats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn budget_mut(&mut self) -> &mut BudgetCore {
        &mut self.budget
    }
}

// ---------------------------------------------------------------------------
// The two hooks the pacer needs from the link layer.
// ---------------------------------------------------------------------------

/// The two hooks the pacer needs from the link layer. They are to be added to
/// `LinkLayer` as defaulted methods with these exact signatures; until then
/// this trait is the seam, and [`MemEgress`] is its in-memory form.
pub trait EgressPort: Send + Sync + 'static {
    /// The age (ms) of the oldest own unit queued at the layer, node-wide,
    /// **aged from its hand-off to the layer** and counting all traffic.
    /// `None`: nothing queued, or no rate set (unpaced, the layer queues
    /// nothing and the queue is the kernel's).
    fn egress_age_ms(&self) -> Option<u64> {
        None
    }

    /// What the far ends say of the line, where they do.
    fn line(&self) -> Option<LineReading> {
        None
    }

    /// Push the budget's levers into the layer's scheduler: its pacing rate
    /// (`None`: unpaced), the bulk floor (bits/s) and the media age bound
    /// (ms).
    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        let _ = (rate_bps, floor_bps, media_age_bound_ms);
    }
}

/// Where [`PacerTask`] hands a unit it has decided to send.
#[async_trait::async_trait]
pub trait PaceSink: Send + Sync + 'static {
    /// Send the unit. It is charged. This must hand the unit to the link
    /// layer's queue and return; it must not wait on the network.
    async fn send(&self, item: Queued);
    /// The unit was not sent; `why` is [`PACE_STALE`] or [`PACE_OVERFLOW`].
    fn dropped(&self, item: Queued, why: &'static str);
}

/// One call of [`EgressPort::set_egress`], as [`MemEgress`] records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressSetting {
    /// The pacing rate.
    pub rate_bps: Option<u64>,
    /// The bulk floor.
    pub floor_bps: u64,
    /// The media age bound.
    pub media_age_bound_ms: u64,
}

/// An in-memory [`EgressPort`] and [`PaceSink`]: it holds each unit it is
/// handed until the test releases it, and reports the age of the oldest from
/// its hand-off. Its clock is tokio's, so it follows a paused runtime.
#[derive(Debug)]
pub struct MemEgress {
    t0: Instant,
    held: Mutex<VecDeque<u64>>,
    sent: Mutex<Vec<(u64, Queued)>>,
    dropped: Mutex<Vec<(Queued, &'static str)>>,
    settings: Mutex<Vec<EgressSetting>>,
    /// When set, the reading is this (ms), not the held queue's.
    forced_age: AtomicU64,
}

const NO_FORCE: u64 = u64::MAX;

impl Default for MemEgress {
    fn default() -> Self {
        Self {
            t0: Instant::now(),
            held: Mutex::default(),
            sent: Mutex::default(),
            dropped: Mutex::default(),
            settings: Mutex::default(),
            forced_age: AtomicU64::new(NO_FORCE),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl MemEgress {
    /// A fresh port; its clock starts now.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Release every held unit: the layer put them on the wire.
    pub fn release_all(&self) {
        lock(&self.held).clear();
    }

    /// Make the reading this age (ms) whatever is held; `None` un-forces.
    pub fn force_age(&self, age_ms: Option<u64>) {
        self.forced_age
            .store(age_ms.unwrap_or(NO_FORCE), Ordering::Relaxed);
    }

    /// Units handed over, with the hand-off time (ms on this port's clock).
    #[must_use]
    pub fn sent(&self) -> Vec<(u64, Queued)> {
        lock(&self.sent).clone()
    }

    /// The units handed over from the `from`-th on (a pump that reads only
    /// what is new, without copying the whole history each time).
    #[must_use]
    pub fn sent_since(&self, from: usize) -> Vec<(u64, Queued)> {
        lock(&self.sent)
            .get(from..)
            .map_or_else(Vec::new, <[_]>::to_vec)
    }

    /// Units dropped, with the reason.
    #[must_use]
    pub fn dropped_units(&self) -> Vec<(Queued, &'static str)> {
        lock(&self.dropped).clone()
    }

    /// Every [`EgressPort::set_egress`] call, in order.
    #[must_use]
    pub fn settings(&self) -> Vec<EgressSetting> {
        lock(&self.settings).clone()
    }
}

impl EgressPort for MemEgress {
    fn egress_age_ms(&self) -> Option<u64> {
        let forced = self.forced_age.load(Ordering::Relaxed);
        if forced != NO_FORCE {
            return Some(forced);
        }
        let oldest = *lock(&self.held).front()?;
        Some(self.now_ms().saturating_sub(oldest))
    }

    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        lock(&self.settings).push(EgressSetting {
            rate_bps,
            floor_bps,
            media_age_bound_ms,
        });
    }
}

#[async_trait::async_trait]
impl PaceSink for MemEgress {
    async fn send(&self, item: Queued) {
        let now = self.now_ms();
        lock(&self.held).push_back(now);
        lock(&self.sent).push((now, item));
    }

    fn dropped(&self, item: Queued, why: &'static str) {
        lock(&self.dropped).push((item, why));
    }
}

// ---------------------------------------------------------------------------
// The sent ticket: how a piece source keeps from overflowing the pacer.
// ---------------------------------------------------------------------------

/// A bounded count of file pieces offered and not yet sent, per link and per
/// node, with a completion signal to wait on. A source takes a ticket before
/// it offers a piece ([`Self::try_acquire`], or [`Self::acquire`] to wait),
/// and puts it on the unit ([`Queued::with_ticket`]). [`PacerTask`] releases
/// it when the unit is sent or dropped, whichever comes first, exactly once
/// (a released ticket is forgotten, so a second release is a no-op). The
/// pacer's own blob queue ([`BLOB_QUEUE`]) is therefore never reached by a
/// source that keeps to its tickets.
#[derive(Debug)]
pub struct PieceGate {
    per_link: usize,
    node: usize,
    state: Mutex<GateState>,
    freed: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct GateState {
    next: u64,
    out: std::collections::HashMap<u64, LinkHandle>,
}

impl PieceGate {
    /// A gate with the design's bounds ([`PIECES_PER_LINK`], [`PIECES_PER_NODE`]).
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_bounds(PIECES_PER_LINK, PIECES_PER_NODE)
    }

    /// A gate with explicit bounds.
    #[must_use]
    pub fn with_bounds(per_link: usize, node: usize) -> Arc<Self> {
        Arc::new(Self {
            per_link,
            node,
            state: Mutex::default(),
            freed: tokio::sync::Notify::new(),
        })
    }

    /// Take a ticket for a piece on `link`, or `None` when the link or the
    /// node is at its bound. Never waits.
    pub fn try_acquire(&self, link: LinkHandle) -> Option<u64> {
        let mut st = lock(&self.state);
        if st.out.len() >= self.node
            || st.out.values().filter(|l| **l == link).count() >= self.per_link
        {
            return None;
        }
        st.next += 1;
        let t = st.next;
        st.out.insert(t, link);
        Some(t)
    }

    /// Take a ticket, waiting for room.
    pub async fn acquire(&self, link: LinkHandle) -> u64 {
        loop {
            let waiter = self.freed.notified();
            tokio::pin!(waiter);
            waiter.as_mut().enable();
            if let Some(t) = self.try_acquire(link) {
                return t;
            }
            waiter.await;
        }
    }

    /// Release a ticket: its unit was sent or dropped. Idempotent.
    pub fn release(&self, ticket: u64) {
        if lock(&self.state).out.remove(&ticket).is_some() {
            self.freed.notify_waiters();
        }
    }

    /// Tickets out now, node-wide.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        lock(&self.state).out.len()
    }

    /// Tickets out now on `link`.
    #[must_use]
    pub fn outstanding_on(&self, link: LinkHandle) -> usize {
        lock(&self.state)
            .out
            .values()
            .filter(|l| **l == link)
            .count()
    }
}

/// What became of a ticketed unit, as [`PacerTask`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceDone {
    /// Handed to the link layer.
    Sent {
        /// The unit's ticket.
        ticket: u64,
    },
    /// Not sent: `why` is [`PACE_STALE`], [`PACE_OVERFLOW`] or [`PACE_BLOB_FULL`].
    Dropped {
        /// The unit's ticket.
        ticket: u64,
        /// The telemetry name.
        why: &'static str,
    },
}

// ---------------------------------------------------------------------------
// The driver.
// ---------------------------------------------------------------------------

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s, non-negative
fn round_bps(r: f64) -> u64 {
    r.max(0.0).round() as u64
}

/// The intake of a [`PacerTask`]: cloneable, never waits.
#[derive(Debug, Clone)]
pub struct PacerHandle {
    tx: mpsc::Sender<Queued>,
    gate: Option<Arc<PieceGate>>,
}

/// The pacer's intake was full or its task has ended; the unit is returned.
#[derive(Debug)]
pub struct PaceIntakeFull(pub Queued);

/// The intake channel's depth.
pub const INTAKE: usize = 4_096;

impl PacerHandle {
    /// Hand a unit to the pacer without waiting.
    ///
    /// # Errors
    /// [`PaceIntakeFull`] when the intake is full or the task has ended.
    pub fn offer(&self, item: Queued) -> Result<(), PaceIntakeFull> {
        self.tx.try_send(item).map_err(|e| match e {
            mpsc::error::TrySendError::Full(q) | mpsc::error::TrySendError::Closed(q) => {
                // Refused at the door: the ticket goes back with the unit.
                if let (Some(g), Some(t)) = (&self.gate, q.ticket) {
                    g.release(t);
                }
                PaceIntakeFull(q)
            }
        })
    }
}

/// The age (ms) of the oldest queued unit at which the egress reads as
/// stalled (the call tree's uplink-stall bound).
pub const BUDGET_STALL_MS: u64 = 400;

/// What the pacer's budget reads now, published every observe tick
/// ([`OBSERVE_EVERY_MS`]). Per-class arrays are
/// `[control, audio, video, bulk, blob]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetReading {
    /// When it was read, on the clock given to [`PacerTask::with_clock`]
    /// (the task's own clock, from its start, without one).
    pub at_ms: u64,
    /// The rate in force (bits/s); `None` when no budget is.
    pub rate_bps: Option<u64>,
    /// The bulk floor under that rate (bits/s).
    pub floor_bps: u64,
    /// What the rate leaves media after control (bits/s).
    pub media_bps: Option<u64>,
    /// The age (ms) of the oldest unit queued at the link layer's egress;
    /// `None` when nothing is queued or no rate paces the layer.
    pub backlog_ms: Option<u64>,
    /// What the uplink carried over the last interval (bits/s).
    pub delivered_bps: Option<u64>,
    /// The backlog is past [`BUDGET_STALL_MS`].
    pub stall: bool,
    /// Units waiting in each class's queue.
    pub queued: [u32; 5],
    /// Units sent, per class, since the task began.
    pub sent: [u64; 5],
    /// Units dropped past their deadline, per class.
    pub stale: [u64; 5],
    /// Units dropped by a full queue, per class.
    pub overflow: [u64; 5],
}

/// Where the pacer reports a budget transition (engaged, cut, lifted).
pub type BudgetSink = Arc<dyn Fn(PathEventKind) + Send + Sync>;

/// The node's pacer task: wakes on [`PaceOut::Wake`], feeds
/// [`Pacer::observe`] from [`EgressPort::egress_age_ms`] every
/// [`OBSERVE_EVERY_MS`], and pushes `set_egress(R x over, floor, 800)` into
/// the link layer whenever it changes (old `follow_egress_budget`).
pub struct PacerTask {
    pacer: Pacer,
    port: Arc<dyn EgressPort>,
    sink: Arc<dyn PaceSink>,
    rx: mpsc::Receiver<Queued>,
    gate: Option<Arc<PieceGate>>,
    done: Option<mpsc::Sender<PaceDone>>,
    done_lost: u64,
    /// True while the node is suspended: no timer runs.
    quiet: tokio::sync::watch::Receiver<bool>,
    reading: watch::Sender<BudgetReading>,
    clock: Option<Arc<dyn Clock>>,
    on_budget: Option<BudgetSink>,
}

impl PacerTask {
    /// Park the task's timers while `quiet` is true (the node is suspended).
    pub fn set_quiet(&mut self, quiet: tokio::sync::watch::Receiver<bool>) {
        self.quiet = quiet;
    }

    /// A task and the handle that feeds it.
    #[must_use]
    pub fn new(port: Arc<dyn EgressPort>, sink: Arc<dyn PaceSink>) -> (Self, PacerHandle) {
        Self::with_gate(port, sink, None, None)
    }

    /// A task whose ticketed units release `gate` when sent or dropped, and
    /// report [`PaceDone`] on `done` (a full `done` channel counts the loss
    /// in [`Self::done_lost`] rather than waiting: the gate is the bound).
    #[must_use]
    pub fn with_gate(
        port: Arc<dyn EgressPort>,
        sink: Arc<dyn PaceSink>,
        gate: Option<Arc<PieceGate>>,
        done: Option<mpsc::Sender<PaceDone>>,
    ) -> (Self, PacerHandle) {
        let (tx, rx) = mpsc::channel(INTAKE);
        (
            Self {
                pacer: Pacer::new(),
                port,
                sink,
                rx,
                gate: gate.clone(),
                done,
                done_lost: 0,
                quiet: crate::mesh::pressure::never_quiet(),
                reading: watch::channel(BudgetReading::default()).0,
                clock: None,
                on_budget: None,
            },
            PacerHandle { tx, gate },
        )
    }

    /// Stamp each [`BudgetReading`] with `clock` (the node's), so a reader on
    /// the same clock can tell how old it is.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Report each budget transition to `sink`.
    #[must_use]
    pub fn with_budget_events(mut self, sink: BudgetSink) -> Self {
        self.on_budget = Some(sink);
        self
    }

    /// The budget reading, republished each observe tick. Take it before
    /// [`Self::run`].
    #[must_use]
    pub fn budget_watch(&self) -> watch::Receiver<BudgetReading> {
        self.reading.subscribe()
    }

    /// Completions that could not be reported because `done` was full.
    #[must_use]
    pub fn done_lost(&self) -> u64 {
        self.done_lost
    }

    fn finish(&mut self, ticket: Option<u64>, why: Option<&'static str>) {
        let Some(ticket) = ticket else { return };
        if let Some(g) = &self.gate {
            g.release(ticket);
        }
        if let Some(d) = &self.done {
            let ev = why.map_or(PaceDone::Sent { ticket }, |why| PaceDone::Dropped {
                ticket,
                why,
            });
            if d.try_send(ev).is_err() {
                self.done_lost += 1;
            }
        }
    }

    /// The levers for the rate now in force.
    fn levers(&self) -> (Option<u64>, u64) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s
        match self.pacer.rate_bps() {
            Some(r) => (
                Some(((r * EGRESS_PACE_OVER_BUDGET).round() as u64).max(EGRESS_MIN_RATE_BPS)),
                BudgetCore::floor_of(r).round() as u64,
            ),
            None => (None, FLOOR_MIN_BPS as u64),
        }
    }

    /// One observe tick: fold the layer's reading into the budget, publish
    /// what it reads, and report a transition of the rate in force.
    fn observe_tick(&mut self, now: u64, engaged_at: &mut Option<u64>) {
        let before = self.pacer.rate_bps().map(round_bps);
        let backlog_ms = self.port.egress_age_ms();
        let line = self.port.line();
        match &line {
            Some(line) => self.pacer.observe_line(now, line),
            None => self.pacer.observe(now, backlog_ms),
        }
        let rate = self.pacer.rate_bps().map(round_bps);
        let (_, floor) = self.levers();
        let stats = self.pacer.stats();
        let q = |c: Class| u32::try_from(self.pacer.queued(c)).unwrap_or(u32::MAX);
        let at_ms = self.clock.as_ref().map_or(now, |c| c.now_ms());
        let delivered_bps = rate.and(self.pacer.budget().delivered_bps().map(round_bps));
        self.reading.send_replace(BudgetReading {
            at_ms,
            rate_bps: rate,
            floor_bps: floor,
            media_bps: self.pacer.media_bps().map(round_bps),
            backlog_ms,
            delivered_bps,
            stall: backlog_ms.is_some_and(|b| b >= BUDGET_STALL_MS),
            queued: [
                q(Class::Control),
                q(Class::Audio),
                q(Class::Video),
                q(Class::Bulk),
                q(Class::Blob),
            ],
            sent: stats.sent,
            stale: stats.stale,
            overflow: stats.overflow,
        });
        // Whichever of the two ruled is told with the change.
        let backlog_ms = line.map_or(backlog_ms, |l| Some(l.queue_ms));
        let Some(sink) = &self.on_budget else { return };
        match (before, rate) {
            (None, Some(r)) => {
                *engaged_at = Some(now);
                sink(PathEventKind::BudgetEngaged {
                    rate_bps: r,
                    backlog_ms,
                });
            }
            (Some(a), Some(b)) if b < a => sink(PathEventKind::BudgetCut {
                from_bps: a,
                to_bps: b,
                backlog_ms,
                delivered_bps,
            }),
            (Some(_), None) => {
                let since = engaged_at.take().unwrap_or(now);
                sink(PathEventKind::BudgetLifted {
                    after_ms: now.saturating_sub(since),
                });
            }
            _ => {}
        }
    }

    async fn deliver(&mut self, now: u64, out: PaceOut) -> Option<u64> {
        match out {
            PaceOut::Send(q) => {
                let t = q.ticket;
                self.sink.send(q.given_out(now)).await;
                self.finish(t, None);
            }
            PaceOut::Drop { item, why } => {
                let t = item.ticket;
                self.sink.dropped(item, why);
                self.finish(t, Some(why));
            }
            PaceOut::Wake(at) => return Some(at),
        }
        None
    }

    /// Poll until the pacer has nothing more to send now; the time it asked
    /// to be woken at, if units remain.
    async fn drain(&mut self, now: u64) -> Option<u64> {
        while let Some(out) = self.pacer.poll(now) {
            if let Some(at) = self.deliver(now, out).await {
                return Some(at);
            }
        }
        None
    }

    /// Run until every [`PacerHandle`] is dropped; returns the pacer.
    pub async fn run(mut self) -> Pacer {
        let t0 = Instant::now();
        let ms = |t0: Instant| u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut observe = tokio::time::interval(Duration::from_millis(OBSERVE_EVERY_MS));
        observe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pushed: Option<(Option<u64>, u64)> = None;
        let mut engaged_at: Option<u64> = None;
        loop {
            let now = ms(t0);
            let wake = self.drain(now).await;
            let sleep_for = wake.map_or(Duration::from_hours(1), |at| {
                Duration::from_millis(at.saturating_sub(now))
            });
            tokio::select! {
                biased;
                got = self.rx.recv() => {
                    let Some(item) = got else { break };
                    let mut now = ms(t0);
                    let mut next = Some(item);
                    // Take what is already waiting, so a burst is one pass.
                    while let Some(item) = next.take() {
                        if let Some(out) = self.pacer.offer(now, item.taken_in(now)) {
                            let _ = self.deliver(now, out).await;
                        }
                        now = ms(t0);
                        next = self.rx.try_recv().ok();
                    }
                }
                () = crate::mesh::pressure::tick_unless_quiet(&mut observe, &self.quiet) => {
                    let now = ms(t0);
                    self.observe_tick(now, &mut engaged_at);
                    let (rate, floor) = self.levers();
                    if pushed != Some((rate, floor)) {
                        self.port.set_egress(rate, floor, VIDEO_STALE_MS);
                        pushed = Some((rate, floor));
                    }
                }
                () = crate::mesh::pressure::sleep_unless_quiet(sleep_for, &self.quiet), if wake.is_some() => {}
            }
        }
        self.pacer
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // test arithmetic on small steps and bit counts
mod tests {
    use super::*;
    use crate::mesh::budget::{BudgetCore, DEPTH_MS};

    fn unit(class: Class, bytes: usize, deadline: Option<u64>) -> Queued {
        Queued::new(
            class,
            LinkHandle(1),
            vec![0u8; bytes].into(),
            if class == Class::Bulk {
                Lane::Channel
            } else {
                Lane::Datagram
            },
            deadline,
        )
    }

    /// A pacer with a budget in force at `r` bits/s from `now`, as the model's
    /// `RateAt` engages it.
    fn engaged(now: u64, r: f64) -> Pacer {
        let mut p = Pacer::new();
        p.budget_mut().engage(now, r);
        p
    }

    fn drain_all(p: &mut Pacer, now: u64) -> (Vec<Queued>, Vec<(Queued, &'static str)>) {
        let (mut sent, mut dropped) = (Vec::new(), Vec::new());
        while let Some(out) = p.poll(now) {
            match out {
                PaceOut::Send(q) => sent.push(q),
                PaceOut::Drop { item, why } => dropped.push((item, why)),
                PaceOut::Wake(_) => break,
            }
        }
        (sent, dropped)
    }

    /// Control is never held: even with the bucket deep in debt it is sent
    /// at once, and its bits count.
    #[test]
    fn control_is_never_held_and_is_charged() {
        let mut p = engaged(0, 64_000.0);
        let before = p.budget().taken_bits();
        for _ in 0..50 {
            let out = p.offer(0, unit(Class::Control, 1_000, None));
            assert!(matches!(out, Some(PaceOut::Send(_))), "{out:?}");
        }
        let one = wire_cost(1_000, 0) as f64 * 8.0;
        assert!((p.budget().taken_bits() - before - 50.0 * one).abs() < 1e-6);
        assert_eq!(p.queued(Class::Audio) + p.queued(Class::Video), 0);
    }

    /// Strict class order at the take: with everything queued and room for
    /// all, audio leaves before video before bulk.
    #[test]
    fn strict_class_order_audio_then_video_then_bulk() {
        let mut p = Pacer::new(); // no budget: room for everything
        p.offer(0, unit(Class::Bulk, 100, None));
        p.offer(0, unit(Class::Video, 100, None));
        p.offer(0, unit(Class::Audio, 100, None));
        let (sent, _) = drain_all(&mut p, 0);
        let order: Vec<Class> = sent.iter().map(|q| q.class).collect();
        assert_eq!(order, [Class::Audio, Class::Video, Class::Bulk]);
    }

    /// No budget in force: nothing is held.
    #[test]
    fn nothing_is_held_without_a_budget() {
        let mut p = Pacer::new();
        for _ in 0..30 {
            p.offer(0, unit(Class::Video, 1_200, None));
        }
        let (sent, dropped) = drain_all(&mut p, 0);
        assert_eq!((sent.len(), dropped.len()), (30, 0));
        assert_eq!(p.poll(0), None, "empty: no wake");
    }

    /// A unit past its deadline is dropped at the dequeue and never sent,
    /// and it is not charged.
    /// Pictures of ten pieces, a quarter more of them than the budget pays for. Would
    /// catch: a queue as long as a picture is good for, out of which a part of each one
    /// is sent and none is whole.
    #[test]
    fn of_too_many_pictures_most_are_whole_and_not_each_a_part() {
        let mut p = engaged(0, 1_000_000.0);
        let mut sent = vec![0; 600];
        for t in 0..20_000u64 {
            if t.is_multiple_of(33) && t / 33 < 600 {
                for _ in 0..10 {
                    let mut u = unit(Class::Video, 450, Some(t + 800));
                    u.ticket = Some(t / 33);
                    let _ = p.offer(t, u);
                }
            }
            for u in drain_all(&mut p, t).0 {
                sent[usize::try_from(u.ticket.unwrap()).unwrap()] += 1;
            }
        }
        let whole = sent.iter().filter(|n| **n == 10).count();
        let part = sent.iter().filter(|n| (1..10).contains(*n)).count();
        assert!(whole >= 400 && part <= 60, "{whole} whole, {part} in part");
    }

    #[test]
    fn a_unit_past_its_deadline_is_dropped_at_dequeue_and_never_sent() {
        let mut p = engaged(0, 64_000.0);
        // Take the bucket down so the audio unit must wait.
        let _ = p.offer(0, unit(Class::Control, 3_000, None));
        assert_eq!(p.offer(0, unit(Class::Audio, 250, Some(400))), None);
        let (sent, _) = drain_all(&mut p, 10);
        assert!(sent.is_empty(), "the bucket is in debt: held");
        let charged = p.budget().taken_bits();
        let (sent, dropped) = drain_all(&mut p, 400);
        assert!(sent.is_empty(), "never sent");
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].1, PACE_STALE);
        assert!(
            (p.budget().taken_bits() - charged).abs() < 1e-9,
            "not charged"
        );
        // And a unit offered already stale never queues.
        let out = p.offer(500, unit(Class::Video, 500, Some(500)));
        assert!(matches!(
            out,
            Some(PaceOut::Drop {
                why: PACE_STALE,
                ..
            })
        ));
        assert_eq!(p.queued(Class::Video), 0);
    }

    /// A full queue drops its oldest unit by name, and keeps the new one.
    #[test]
    fn a_full_queue_drops_its_oldest() {
        let mut p = engaged(0, 64_000.0);
        let _ = p.offer(0, unit(Class::Control, 4_000, None));
        for i in 0..AUDIO_QUEUE {
            let mut u = unit(Class::Audio, 100, None);
            u.link = LinkHandle(i as u64);
            assert_eq!(p.offer(0, u), None);
        }
        let mut newest = unit(Class::Audio, 100, None);
        newest.link = LinkHandle(999);
        let out = p.offer(0, newest);
        let Some(PaceOut::Drop { item, why }) = out else {
            panic!("{out:?}")
        };
        assert_eq!((item.link, why), (LinkHandle(0), PACE_OVERFLOW));
        assert_eq!(p.queued(Class::Audio), AUDIO_QUEUE);
        assert_eq!(p.stats().overflow[1], 1);
    }

    /// Every unit is charged once, at its wire size: through the queue, and
    /// through bulk's units of at most 4 kbit.
    #[test]
    fn every_unit_is_charged_once_at_its_wire_size() {
        let mut p = engaged(0, 1_000_000.0);
        let mut want = 0.0;
        for (c, n) in [
            (Class::Audio, 250),
            (Class::Video, 1_200),
            (Class::Bulk, 3_000),
            (Class::Control, 80),
            (Class::Bulk, 130),
        ] {
            let u = unit(c, n, None);
            want += u.bits();
            let _ = p.offer(0, u);
        }
        let mut t = 0;
        let mut sent = 0;
        while t < 5_000 {
            let (s, _) = drain_all(&mut p, t);
            sent += s.len();
            if p.queued(Class::Audio) + p.queued(Class::Video) + p.queued(Class::Bulk) == 0 {
                break;
            }
            t += 5;
        }
        // The control unit left at the offer.
        assert_eq!(sent, 4);
        assert!(
            (p.budget().taken_bits() - want).abs() < 1e-6,
            "{} vs {want}",
            p.budget().taken_bits()
        );
        assert_eq!(wire_cost(250, 0), 250 + 26 + 4 + 48 + 19);
    }

    /// `PacerBucket.tla` `spec`, `FragMax`: a bulk transfer far over the
    /// bucket's room is still served, in units of at most 4 kbit, and the
    /// floor's debt never exceeds one unit.
    /// Keyframes of 100 to 300 KB, to one other and to three, with no budget in
    /// force (CIRISServer#1123). Would catch: a frame that leaves in one burst and
    /// overruns the queues of 256 on its way; one that is spread so thin that its
    /// end is late; audio that waits for it.
    #[test]
    fn a_large_keyframe_is_spread_and_audio_goes_before_it() {
        for (kb, others) in [(100, 1), (200, 1), (300, 1), (200, 3), (300, 3)] {
            let mut p = Pacer::new();
            let units = kb * 1_000 / 245 * others;
            for _ in 0..units {
                let out = p.offer(1_000, unit(Class::Video, 245, Some(1_000 + VIDEO_STALE_MS)));
                assert!(out.is_none(), "{kb} KB to {others}: none is dropped");
            }
            let (mut sent, mut last) = (0, 0);
            let mut in_16_ms = VecDeque::new();
            for now in 1_000..1_000 + VIDEO_STALE_MS {
                if now % 20 == 0 {
                    let _ = p.offer(now, unit(Class::Audio, 100, Some(now + AUDIO_STALE_MS)));
                }
                let (s, dropped) = drain_all(&mut p, now);
                assert!(dropped.is_empty(), "{kb} KB to {others} at {now}");
                if now % 20 == 0 {
                    assert_eq!(s[0].class, Class::Audio, "at once, and first");
                }
                let video = s.iter().filter(|q| q.class == Class::Video).count();
                if video > 0 {
                    last = now;
                }
                sent += video;
                in_16_ms.push_back(video);
                if in_16_ms.len() > 16 {
                    in_16_ms.pop_front();
                }
                let near: usize = in_16_ms.iter().sum();
                assert!(near < 256, "{near} units within 16 ms");
            }
            assert_eq!(sent, units, "{kb} KB to {others}: all of it went");
            assert!(last <= 1_000 + 480, "{kb} KB to {others}: {last}");
        }
    }

    /// Would catch: video held back where a budget is in force, twice; or a
    /// spread that never fills again.
    #[test]
    fn the_spread_is_for_video_without_a_budget_only() {
        let mut p = Pacer::new();
        // Small units go by their number, large ones by their bytes.
        for (now, bytes, at_once, each_ms) in
            [(0, 245, 32, 8), (5_000, 245, 32, 8), (9_000, 8_348, 8, 2)]
        {
            for _ in 0..at_once + 2 * each_ms {
                let _ = p.offer(now, unit(Class::Video, bytes, None));
            }
            assert_eq!(drain_all(&mut p, now).0.len(), at_once);
            assert_eq!(p.poll(now), Some(PaceOut::Wake(now + 1)));
            for ms in 1..=2 {
                assert_eq!(drain_all(&mut p, now + ms).0.len(), each_ms);
            }
        }
        let mut p = engaged(0, 50_000_000.0);
        for _ in 0..200 {
            let _ = p.offer(0, unit(Class::Video, 245, None));
        }
        assert!(drain_all(&mut p, 0).0.len() > 32);
    }

    #[test]
    fn bulk_goes_in_units_of_at_most_four_kbit() {
        let mut p = engaged(0, 64_000.0);
        // 4,000 B = 32 kbit: more than the bucket's depth (16 kbit).
        let _ = p.offer(0, unit(Class::Bulk, 4_000 - 97, None));
        let mut served = None;
        for t in (0..4_000).step_by(5) {
            let (s, _) = drain_all(&mut p, t);
            assert!(
                p.budget().floor_bits() >= -BULK_UNIT_BITS,
                "floor debt {} at {t}",
                p.budget().floor_bits()
            );
            if !s.is_empty() {
                served = Some(t);
                break;
            }
        }
        assert!(served.is_some_and(|t| t <= 3_000), "served at {served:?}");
    }

    /// The model's world, one step at a time: `PacerBucket.tla` with R = 64
    /// kbit/s, 250 ms a step, the class sizes of its scale (audio 2 kbit,
    /// video 9.6 kbit, control 8 kbit, bulk 4 or 32 kbit), the budget
    /// engaged at step 1, lifted at 6 and engaged again at 8, 11 steps.
    /// Offers are random; unserved audio and video are dropped at the step's
    /// end (a refused unit is not retried in the model). Shadow buckets see
    /// the same refills, control and audio (and video) and none of the
    /// lower classes' takes.
    struct World {
        p: Pacer,
        shadow_a: BudgetCore,
        shadow_v: BudgetCore,
        aud_starved: bool,
        vid_starved: bool,
        fresh_dirty: bool,
        sent_debt: f64,
        bulk_age: u64,
        max_bulk_age: u64,
        max_debt: f64,
    }

    const R: f64 = 64_000.0;

    fn rate_at(t: u64) -> Option<f64> {
        if t >= 8 {
            Some(R)
        } else if t >= 6 {
            None
        } else if t >= 1 {
            Some(R)
        } else {
            None
        }
    }

    impl World {
        fn new() -> Self {
            Self {
                p: Pacer::new(),
                shadow_a: BudgetCore::default(),
                shadow_v: BudgetCore::default(),
                aud_starved: false,
                vid_starved: false,
                fresh_dirty: false,
                sent_debt: 0.0,
                bulk_age: 0,
                max_bulk_age: 0,
                max_debt: 0.0,
            }
        }

        /// One step. `c`, `a`, `v`: control, audio, video offered; `nb`: a
        /// bulk transfer in bits, arriving only when none waits.
        #[allow(clippy::many_single_char_names)]
        fn step(&mut self, t: u64, c: bool, a: bool, v: bool, nb: f64, blob: f64) {
            let now = t * 250;
            let r = rate_at(t);
            let was = self.p.rate_bps();
            match (was, r) {
                (None, Some(r)) => {
                    self.p.budget_mut().engage(now, r);
                    self.shadow_a.engage(now, r);
                    self.shadow_v.engage(now, r);
                    self.fresh_dirty |= self.p.budget().floor_bits() < 0.0;
                }
                (Some(_), None) => {
                    self.p.budget_mut().disengage(now);
                    self.shadow_a.disengage(now);
                    self.shadow_v.disengage(now);
                }
                _ => {}
            }
            let before = self.p.budget().taken_bits();
            let ctl_bits = if c { 8_000.0 } else { 0.0 };
            if c {
                let _ = self.p.offer(now, unit_bits(Class::Control, ctl_bits));
                let _ = self.shadow_a.take(now, Class::Control, ctl_bits);
                let _ = self.shadow_v.take(now, Class::Control, ctl_bits);
            }
            let mut aud_real = false;
            let mut vid_real = false;
            if a {
                let _ = self.p.offer(now, unit_bits(Class::Audio, 2_000.0));
            }
            if v {
                let _ = self.p.offer(now, unit_bits(Class::Video, 9_600.0));
            }
            if nb > 0.0 && self.p.queued(Class::Bulk) == 0 {
                let _ = self.p.offer(now, unit_bits(Class::Bulk, nb));
            }
            // A piece source with a deep backlog: one piece whenever none waits.
            if blob > 0.0 && self.p.queued(Class::Blob) == 0 {
                let _ = self.p.offer(now, unit_bits(Class::Blob, blob));
            }
            let bulk_waiting = self.p.queued(Class::Bulk) > 0;
            let mut bulk_gone = false;
            while let Some(out) = self.p.poll(now) {
                match out {
                    PaceOut::Send(q) => match q.class {
                        Class::Audio => aud_real = true,
                        Class::Video => vid_real = true,
                        Class::Bulk => bulk_gone = true,
                        Class::Blob | Class::Control => {}
                    },
                    PaceOut::Drop { .. } => {}
                    PaceOut::Wake(_) => break,
                }
            }
            // The shadows: same takes, none of the lower classes.
            let aud_a = a && self.shadow_a.take(now, Class::Audio, 2_000.0);
            let aud_v = a && self.shadow_v.take(now, Class::Audio, 2_000.0);
            let vid_v = v && self.shadow_v.take(now, Class::Video, 9_600.0);
            if r.is_some() {
                self.aud_starved |= a && !aud_real && aud_a;
                self.vid_starved |= v && !vid_real && vid_v;
            }
            let _ = aud_v;
            // A refused media unit is dropped, as the model has it.
            self.p.audio.clear();
            self.p.video.clear();
            let sent = self.p.budget().taken_bits() - before - ctl_bits;
            self.sent_debt = if r.is_some() {
                (self.sent_debt + sent - R * 0.25).max(0.0)
            } else {
                0.0
            };
            self.max_debt = self.max_debt.max(self.sent_debt);
            self.bulk_age = if bulk_waiting && !bulk_gone {
                self.bulk_age + 1
            } else {
                0
            };
            self.max_bulk_age = self.max_bulk_age.max(self.bulk_age);
        }
    }

    fn unit_bits(class: Class, bits: f64) -> Queued {
        let mut u = unit(class, 1, None);
        u.wire_bytes = (bits / 8.0) as usize;
        u
    }

    fn splitmix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn worlds() -> Vec<World> {
        worlds_with(0.0)
    }

    /// The same worlds with a piece source offering `blob` bits whenever no
    /// piece waits.
    fn worlds_with(blob: f64) -> Vec<World> {
        let mut out = Vec::new();
        for seed in 0..3_000u64 {
            let mut s = seed;
            let mut w = World::new();
            for t in 0..11 {
                let x = splitmix(&mut s);
                let nb = match (x >> 8) % 3 {
                    0 => 0.0,
                    1 => 4_000.0,
                    _ => 32_000.0,
                };
                w.step(t, x & 1 == 1, x & 2 == 2, x & 4 == 4, nb, blob);
            }
            out.push(w);
        }
        // And everything on every step.
        let mut w = World::new();
        for t in 0..11 {
            w.step(t, true, true, true, 32_000.0, blob);
        }
        out.push(w);
        out
    }

    /// `AudioNotStarvedByLower` (`PacerBucket.tla`): audio is never refused
    /// because a lower class took the room.
    #[test]
    fn audio_is_never_starved_by_video_or_bulk() {
        assert!(worlds().iter().all(|w| !w.aud_starved));
    }

    /// `VideoNotStarvedByBulk` (`PacerBucket.tla`): video is never refused
    /// because bulk took the room.
    #[test]
    fn video_is_never_starved_by_bulk() {
        assert!(worlds().iter().all(|w| !w.vid_starved));
    }

    /// `FreshBudgetClean` (`PacerBucket.tla`): a budget that comes into force
    /// starts with no floor debt.
    #[test]
    fn a_fresh_budget_starts_with_no_floor_debt() {
        assert!(worlds().iter().all(|w| !w.fresh_dirty));
    }

    /// `WithinRate` (`PacerBucket.tla`): beyond control, what leaves stays
    /// within R plus the bucket and one bulk unit.
    #[test]
    fn what_leaves_stays_within_the_rate() {
        let bound = R * DEPTH_MS / 1_000.0 + 32_000.0;
        for w in worlds() {
            assert!(w.max_debt <= bound, "{} over {bound}", w.max_debt);
        }
    }

    /// `BulkWaitBound` (`PacerBucket.tla`): a bulk waiter at the head goes
    /// within `WMax` = 8 steps.
    #[test]
    fn a_bulk_waiter_goes_within_the_bound() {
        for w in worlds() {
            assert!(w.max_bulk_age <= 8, "waited {} steps", w.max_bulk_age);
        }
    }

    /// `Estimate.tla` `NoFalseBacklog`: the reading ages from hand-off, so
    /// a unit that waited in this pacer's queue (a scheduler pause) is not a
    /// backlog. Observing "nothing at the layer" while units wait in the
    /// queue never cuts the rate.
    #[test]
    fn queue_wait_is_not_a_reading() {
        let mut p = engaged(0, 64_000.0);
        let _ = p.offer(0, unit(Class::Control, 3_000, None));
        let _ = p.offer(0, unit(Class::Audio, 250, None));
        assert_eq!(p.queued(Class::Audio), 1);
        for t in (100..=2_000).step_by(100) {
            let _ = p.poll(t);
            p.observe(t, None);
            assert!(
                p.rate_bps().is_some_and(|r| r >= 64_000.0),
                "cut at {t} for a unit that only waited here"
            );
        }
    }

    /// The in-memory port ages from hand-off: a unit handed over 600 ms
    /// after it was made reads 0, then its age from there.
    #[tokio::test(start_paused = true)]
    async fn mem_egress_ages_from_hand_off() {
        let port = MemEgress::new();
        tokio::time::sleep(Duration::from_millis(600)).await;
        port.send(unit(Class::Video, 100, None)).await;
        assert_eq!(port.egress_age_ms(), Some(0));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(port.egress_age_ms(), Some(300));
        port.release_all();
        assert_eq!(port.egress_age_ms(), None);
    }

    /// The task feeds the reading and pushes the levers: a reading over the
    /// bound brings a rate in force and `set_egress(R x 2, floor, 800)`;
    /// clear and unused, the budget lifts and the levers go back to `None`.
    #[tokio::test(start_paused = true)]
    async fn the_task_follows_the_budget_into_the_link_layer() {
        let port = MemEgress::new();
        let (task, handle) = PacerTask::new(port.clone(), port.clone());
        let jh = tokio::spawn(task.run());
        port.force_age(Some(1_000));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let first = port.settings()[0];
        assert_eq!(
            first,
            EgressSetting {
                rate_bps: Some(128_000),
                floor_bps: 8_000,
                media_age_bound_ms: VIDEO_STALE_MS
            },
            "R = 64 kbit/s, paced at twice that"
        );
        port.force_age(None);
        tokio::time::sleep(Duration::from_secs(8)).await;
        let last = *port.settings().last().expect("pushed");
        assert_eq!(last.rate_bps, None, "lifted: unpaced");
        assert_eq!(last.media_age_bound_ms, 800);
        drop(handle);
        let pacer = jh.await.expect("task");
        assert_eq!(pacer.rate_bps(), None);
    }

    /// The task serves strict class order and reports drops by name.
    #[tokio::test(start_paused = true)]
    async fn the_task_sends_in_class_order_and_reports_drops() {
        let port = MemEgress::new();
        let (task, handle) = PacerTask::new(port.clone(), port.clone());
        let jh = tokio::spawn(task.run());
        for c in [Class::Bulk, Class::Video, Class::Audio] {
            assert!(handle.offer(unit(c, 100, None)).is_ok());
        }
        assert!(handle.offer(unit(Class::Audio, 100, Some(0))).is_ok());
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(handle);
        let pacer = jh.await.expect("task");
        let order: Vec<Class> = port.sent().iter().map(|(_, q)| q.class).collect();
        assert_eq!(order, [Class::Audio, Class::Video, Class::Bulk]);
        let dropped = port.dropped_units();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].1, PACE_STALE);
        assert_eq!(pacer.stats().sent, [0, 1, 1, 1, 0]);
    }

    /// The model's `floordiv` trace (`PacerWake.tla`): a video unit of 9,600
    /// bits queued; the budget at 64 bits per ms; the head needs 12,160
    /// tokens and has 800. FLOOR division names 177 ms and at 177 the bucket
    /// is still 32 short (then `Wake(now)` again, forever). CEILING names 178:
    /// strictly after `now`, and polling there sends.
    #[test]
    fn floordiv_trace_wakes_at_the_ceiling_and_then_sends() {
        let mut p = engaged(0, 64_000.0);
        let _ = p.offer(0, unit_bits(Class::Control, 15_200.0));
        assert!((p.budget().tokens_bits() - 800.0).abs() < 1e-9);
        assert_eq!(p.offer(0, unit_bits(Class::Video, 9_600.0)), None);
        let Some(PaceOut::Wake(at)) = p.poll(0) else {
            panic!("a refused video head must name a wake")
        };
        assert!(at > 0, "never Wake(now)");
        assert_eq!(at, 178, "ceil((12160 - 800) / 64), not the floor's 177");
        assert!(
            matches!(p.poll(at), Some(PaceOut::Send(_))),
            "the named wake is productive"
        );
    }

    /// Drive a pacer the way `PacerTask` does, with no new events between a
    /// wake and its poll, over random offers and rates. Every poll on a
    /// non-empty pacer must send, drop or wake strictly later, and a poll at
    /// the wake it named must send or drop.
    fn sweep(check: impl Fn(&mut Pacer, u64, Option<PaceOut>, bool)) {
        for seed in 0..400u64 {
            let mut s = seed;
            let mut p = Pacer::new();
            let rate = [16_000.0, 64_000.0][(splitmix(&mut s) & 1) as usize];
            p.budget_mut().engage(0, rate);
            let mut now = 0u64;
            let mut woken_at: Option<u64> = None;
            for _ in 0..300 {
                if splitmix(&mut s).is_multiple_of(3) {
                    let (class, bits, dl) = match splitmix(&mut s) % 5 {
                        0 => (Class::Audio, 2_000.0, Some(now + 400)),
                        1 => (Class::Video, 9_600.0, Some(now + 800)),
                        2 => (Class::Bulk, 4_000.0, None),
                        3 => (Class::Blob, 4_000.0, None),
                        _ => (Class::Control, 8_000.0, None),
                    };
                    let mut u = unit_bits(class, bits);
                    u.deadline_ms = dl;
                    let _ = p.offer(now, u);
                    woken_at = None;
                }
                let nonempty = p.queued(Class::Audio)
                    + p.queued(Class::Video)
                    + p.queued(Class::Bulk)
                    + p.queued(Class::Blob)
                    > 0;
                let mut guard = 0;
                loop {
                    guard += 1;
                    assert!(guard < 1_000, "seed {seed}: a poll loop spun at {now}");
                    let was_wake = woken_at == Some(now);
                    let out = p.poll(now);
                    check(&mut p, now, out.clone(), nonempty && was_wake);
                    match out {
                        Some(PaceOut::Wake(at)) => {
                            woken_at = Some(at);
                            now = at.min(now + 1 + splitmix(&mut s) % 500);
                            if now == at {
                                continue;
                            }
                            break;
                        }
                        Some(_) => woken_at = None,
                        None => break,
                    }
                }
            }
        }
    }

    /// `PacerAlwaysProgressesOrSleeps` (`PacerWake.tla`): a poll on a
    /// non-empty pacer sends, drops, or names `Wake(at)` with `at > now`;
    /// never idle while a unit waits, never `Wake(now)`.
    #[test]
    fn pacer_always_progresses_or_sleeps() {
        sweep(|p, now, out, _| {
            let waiting = p.queued(Class::Audio)
                + p.queued(Class::Video)
                + p.queued(Class::Bulk)
                + p.queued(Class::Blob);
            match out {
                Some(PaceOut::Wake(at)) => assert!(at > now, "Wake({at}) at {now}"),
                None => assert_eq!(waiting, 0, "idle with {waiting} waiting at {now}"),
                _ => {}
            }
        });
    }

    /// `WakeIsProductive` (`PacerWake.tla`): when the named wake fires and
    /// nothing new has happened, that poll sends or drops. The one exception
    /// is the fallback for an undeadlined head the bucket can never hold,
    /// which the sweep does not generate (its video and audio have deadlines).
    #[test]
    fn wake_is_productive() {
        sweep(|_, now, out, woken| {
            if woken {
                assert!(
                    matches!(out, Some(PaceOut::Send(_) | PaceOut::Drop { .. })),
                    "the wake at {now} was not productive: {out:?}"
                );
            }
        });
    }

    /// `NoEndlessSleep` (`PacerWake.tla`): never an infinite wake on a
    /// waiting unit. A video unit above the bucket's depth at a low rate can
    /// never be afforded: its wake is its deadline drop, which then drops it.
    /// With no deadline the wake is still finite (the fallback).
    #[test]
    fn no_endless_sleep() {
        let mut p = engaged(0, 16_000.0); // depth 4,000 bits
        let mut v = unit_bits(Class::Video, 9_600.0);
        v.deadline_ms = Some(800);
        assert_eq!(p.offer(0, v), None);
        assert_eq!(p.poll(0), Some(PaceOut::Wake(800)), "the deadline drop");
        let Some(PaceOut::Drop { why, .. }) = p.poll(800) else {
            panic!("the wake must drop it")
        };
        assert_eq!(why, PACE_STALE);
        // No deadline: a finite wake, not never.
        assert_eq!(p.offer(900, unit_bits(Class::Video, 9_600.0)), None);
        let Some(PaceOut::Wake(at)) = p.poll(900) else {
            panic!("must name a wake")
        };
        assert!(at > 900 && at < 900 + 10_000, "finite: {at}");
    }

    /// `WakeIsProductive`, bulk (`PacerWake.tla`): the wake for a bulk head
    /// considers the floor bucket, not the main bucket alone. Here the main
    /// bucket is ~960 ms away and the floor 400 ms.
    #[test]
    fn bulk_wake_considers_the_floor() {
        let mut p = engaged(0, 64_000.0);
        let _ = p.offer(0, unit_bits(Class::Control, 66_000.0)); // main deep in debt
        assert_eq!(p.offer(0, unit_bits(Class::Bulk, 4_000.0)), None);
        assert!(
            matches!(p.poll(0), Some(PaceOut::Send(_))),
            "the floor serves one"
        );
        assert_eq!(p.offer(0, unit_bits(Class::Bulk, 4_000.0)), None);
        // Floor: 800 - 4000 = -3,200 at 8 bit/ms is 400 ms.
        assert_eq!(p.poll(0), Some(PaceOut::Wake(400)));
        assert!(matches!(p.poll(400), Some(PaceOut::Send(_))), "productive");
    }

    // ---- the Blob class (EDGE_47_FILES_DESIGN.md B.3) ----------------------

    /// A chat row offered behind 64 queued pieces leaves before any of them.
    #[test]
    fn a_row_behind_64_pieces_leaves_first() {
        let mut p = Pacer::new();
        for i in 0..BLOB_QUEUE {
            let mut u = unit(Class::Blob, 100, None);
            u.link = LinkHandle(i as u64);
            assert_eq!(p.offer(0, u), None);
        }
        assert_eq!(p.offer(0, unit(Class::Bulk, 100, None)), None);
        let Some(PaceOut::Send(first)) = p.poll(0) else {
            panic!("a send")
        };
        assert_eq!(first.class, Class::Bulk);
    }

    /// At the blob queue's bound a new piece is refused by name and handed
    /// back; nothing older is evicted and nothing is lost silently.
    #[test]
    fn a_full_blob_queue_refuses_the_new_piece_by_name() {
        let mut p = engaged(0, 64_000.0);
        let _ = p.offer(0, unit(Class::Control, 4_000, None));
        for i in 0..BLOB_QUEUE {
            let mut u = unit(Class::Blob, 100, None);
            u.link = LinkHandle(i as u64);
            assert_eq!(p.offer(0, u), None);
        }
        let mut extra = unit(Class::Blob, 100, None);
        extra.link = LinkHandle(999);
        let out = p.offer(0, extra.clone());
        assert_eq!(
            out,
            Some(PaceOut::Drop {
                item: extra,
                why: PACE_BLOB_FULL
            })
        );
        assert_eq!(p.queued(Class::Blob), BLOB_QUEUE);
        // The oldest is still the head.
        assert_eq!(p.blob.front().map(|u| u.link), Some(LinkHandle(0)));
    }

    /// `BlobNotStarvedByRows` (no formal model checks it yet): under a
    /// constant row load, with room for everything, pieces leave at one in
    /// four units; rows get the other three.
    #[test]
    fn blob_not_starved_by_rows_three_to_one() {
        let mut p = Pacer::new();
        for _ in 0..8 {
            let _ = p.offer(0, unit(Class::Blob, 100, None));
        }
        let mut order = Vec::new();
        for _ in 0..32 {
            // A constant row load: a row is always waiting.
            if p.queued(Class::Bulk) == 0 {
                let _ = p.offer(0, unit(Class::Bulk, 100, None));
            }
            if p.queued(Class::Blob) < 8 {
                let _ = p.offer(0, unit(Class::Blob, 100, None));
            }
            if let Some(PaceOut::Send(q)) = p.poll(0) {
                order.push(q.class);
            }
        }
        assert_eq!(order.len(), 32);
        let blobs = order.iter().filter(|c| **c == Class::Blob).count();
        assert_eq!(blobs, 8, "one in four: {order:?}");
        assert_eq!(
            &order[..4],
            [Class::Bulk, Class::Bulk, Class::Bulk, Class::Blob]
        );
    }

    /// `BlobNotStarvedByRows`, under a tight budget: both classes share the
    /// floor and each gets its part; neither starves the other.
    #[test]
    fn rows_and_pieces_both_move_under_a_tight_budget() {
        let mut p = engaged(0, 64_000.0);
        // Media fills the bucket so only the floor serves bulk and blob.
        let (mut rows, mut pieces) = (0u32, 0u32);
        for t in (0..20_000u64).step_by(5) {
            while p.budget_mut().take(t, Class::Video, 4_000.0) {}
            if p.queued(Class::Bulk) < 4 {
                let _ = p.offer(t, unit_bits(Class::Bulk, 4_000.0));
            }
            if p.queued(Class::Blob) < 4 {
                let _ = p.offer(t, unit_bits(Class::Blob, 4_000.0));
            }
            while let Some(out) = p.poll(t) {
                match out {
                    PaceOut::Send(q) if q.class == Class::Bulk => rows += 1,
                    PaceOut::Send(q) if q.class == Class::Blob => pieces += 1,
                    PaceOut::Wake(_) => break,
                    _ => {}
                }
            }
        }
        assert!(rows > 0 && pieces > 0, "rows {rows}, pieces {pieces}");
        assert!(
            pieces * 5 >= rows + pieces - 5,
            "pieces get about a quarter: rows {rows}, pieces {pieces}"
        );
        assert!(
            rows >= pieces,
            "rows get the larger share: rows {rows}, pieces {pieces}"
        );
    }

    /// Audio and video are never refused because blob traffic took the room
    /// (`AudioNotStarvedByLower`, `VideoNotStarvedByBulk` with pieces
    /// queued), and a fresh budget still starts with no floor debt.
    #[test]
    fn blob_traffic_never_delays_audio_video_or_control() {
        for blob in [4_000.0, 32_000.0] {
            let ws = worlds_with(blob);
            assert!(ws.iter().all(|w| !w.aud_starved), "audio, blob {blob}");
            assert!(ws.iter().all(|w| !w.vid_starved), "video, blob {blob}");
            assert!(ws.iter().all(|w| !w.fresh_dirty), "floor, blob {blob}");
        }
        // Control is never held, with any number of pieces waiting.
        let mut p = engaged(0, 64_000.0);
        for _ in 0..BLOB_QUEUE {
            let _ = p.offer(0, unit(Class::Blob, 100, None));
        }
        let out = p.offer(0, unit(Class::Control, 1_000, None));
        assert!(matches!(out, Some(PaceOut::Send(_))));
    }

    /// The sent ticket never exceeds its bound under a flood of offers, per
    /// link or per node, and a release makes room.
    #[test]
    fn the_ticket_gate_never_exceeds_its_bounds() {
        let gate = PieceGate::new();
        let mut held = Vec::new();
        for i in 0..1_000u64 {
            if let Some(t) = gate.try_acquire(LinkHandle(i % 6)) {
                held.push((t, i % 6));
            }
            assert!(gate.outstanding() <= PIECES_PER_NODE);
            for l in 0..6 {
                assert!(gate.outstanding_on(LinkHandle(l)) <= PIECES_PER_LINK);
            }
        }
        assert_eq!(held.len(), PIECES_PER_NODE, "the node bound binds");
        let (t, l) = held.remove(0);
        gate.release(t);
        gate.release(t); // idempotent
        assert_eq!(gate.outstanding(), PIECES_PER_NODE - 1);
        assert!(gate.try_acquire(LinkHandle(l)).is_some());
        assert!(gate.try_acquire(LinkHandle(l)).is_none());
    }

    /// Every ticketed unit reports exactly once, `Sent` or `Dropped`, and the
    /// gate never holds more than its bound while a source floods offers.
    #[tokio::test(start_paused = true)]
    async fn every_ticketed_unit_reports_once_and_the_flood_is_bounded() {
        let port = MemEgress::new();
        let gate = PieceGate::new();
        let (done_tx, mut done_rx) = mpsc::channel(512);
        let (task, handle) = PacerTask::with_gate(
            port.clone(),
            port.clone(),
            Some(gate.clone()),
            Some(done_tx),
        );
        let jh = tokio::spawn(task.run());
        let mut stale = 0u32;
        for i in 0..200u64 {
            let t = gate.acquire(LinkHandle(i % 3)).await;
            assert!(gate.outstanding() <= PIECES_PER_NODE);
            let mut u = unit(Class::Blob, 100, None).with_ticket(t);
            u.link = LinkHandle(i % 3);
            if i % 10 == 0 {
                u.deadline_ms = Some(0); // already stale: dropped, reported
                stale += 1;
            }
            assert!(handle.offer(u).is_ok());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(handle);
        let pacer = jh.await.expect("task");
        let mut seen = std::collections::HashSet::new();
        let (mut sent, mut dropped) = (0u32, 0u32);
        while let Ok(ev) = done_rx.try_recv() {
            let t = match ev {
                PaceDone::Sent { ticket } => {
                    sent += 1;
                    ticket
                }
                PaceDone::Dropped { ticket, why } => {
                    assert_eq!(why, PACE_STALE);
                    dropped += 1;
                    ticket
                }
            };
            assert!(seen.insert(t), "ticket {t} reported twice");
        }
        assert_eq!((sent + dropped, dropped), (200, stale));
        assert_eq!(gate.outstanding(), 0, "every ticket released");
        assert_eq!(pacer.stats().sent[4], u64::from(sent));
    }

    /// A path change takes the new claim and forgets the old estimate but
    /// keeps the queues, and draining on a link's close hands back every
    /// queued unit, class by class.
    #[test]
    fn a_path_change_keeps_the_queues_and_a_drain_returns_every_unit() {
        let mut p = Pacer::new();
        p.set_ceiling(0, Some(64_000.0));
        assert_eq!(p.rate_bps(), Some(64_000.0));
        let _ = p.offer(0, unit(Class::Control, 3_000, None));
        for c in [Class::Audio, Class::Video, Class::Bulk, Class::Blob] {
            assert_eq!(p.offer(0, unit(c, 100, None)), None);
        }
        p.reset_budget(5, Some(1_000_000.0));
        assert_eq!(p.rate_bps(), Some(1_000_000.0));
        for c in [Class::Audio, Class::Video, Class::Bulk, Class::Blob] {
            assert_eq!(p.queued(c), 1, "{c:?}");
        }
        p.reset_budget(6, None);
        assert_eq!(p.rate_bps(), None);
        let d = p.drain_all();
        let classes: Vec<Class> = d.iter().map(|q| q.class).collect();
        assert_eq!(
            classes,
            [Class::Audio, Class::Video, Class::Bulk, Class::Blob]
        );
        for c in [Class::Audio, Class::Video, Class::Bulk, Class::Blob] {
            assert_eq!(p.queued(c), 0);
        }
        assert!(p.drain_all().is_empty());
    }

    fn collector() -> (BudgetSink, Arc<Mutex<Vec<PathEventKind>>>) {
        let got: Arc<Mutex<Vec<PathEventKind>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        (Arc::new(move |k| lock(&sink).push(k)), got)
    }

    /// Each observe tick (100 ms) republishes the budget: the first one
    /// engages a budget from a 500 ms backlog, and the reading carries the
    /// rate, the media share, the backlog, the stall verdict and the clock it
    /// was stamped on; when the backlog clears the backlog and the stall go.
    #[tokio::test(start_paused = true)]
    async fn pacer_publishes_a_budget_reading_each_observe_tick() {
        use crate::mesh::driver::ManualClock;
        let port = MemEgress::new();
        let (task, handle) = PacerTask::new(port.clone(), port.clone());
        let clock = Arc::new(ManualClock::new(0));
        let task = task.with_clock(clock.clone());
        let mut rx = task.budget_watch();
        assert_eq!(*rx.borrow(), BudgetReading::default(), "nothing yet");
        let run = tokio::spawn(task.run());
        port.force_age(Some(500));
        let mut stamps = Vec::new();
        for _ in 0..5 {
            clock.advance(OBSERVE_EVERY_MS);
            tokio::time::sleep(Duration::from_millis(OBSERVE_EVERY_MS)).await;
            assert!(rx.has_changed().unwrap(), "a reading each tick");
            stamps.push(rx.borrow_and_update().at_ms);
        }
        assert!(
            stamps.windows(2).all(|w| w[1] - w[0] == OBSERVE_EVERY_MS),
            "one reading per tick, on the node's clock: {stamps:?}"
        );
        let r = *rx.borrow();
        assert_eq!(r.backlog_ms, Some(500));
        assert!(r.stall, "500 ms is past the stall bound");
        let rate = r.rate_bps.expect("a budget is in force");
        assert!(rate >= crate::mesh::budget::MIN_BPS as u64);
        assert!(r.media_bps.is_some_and(|m| m <= rate));
        assert!(r.floor_bps >= FLOOR_MIN_BPS as u64);
        assert_eq!(r.queued, [0; 5]);
        port.force_age(None);
        clock.advance(OBSERVE_EVERY_MS);
        tokio::time::sleep(Duration::from_millis(OBSERVE_EVERY_MS)).await;
        let r = *rx.borrow_and_update();
        assert_eq!((r.backlog_ms, r.stall), (None, false));
        drop(handle);
        run.await.unwrap();
    }

    /// A budget that engages and then is cut reports both, with the backlog
    /// that drove the cut, the rates either side and what the uplink carried.
    #[test]
    fn budget_cut_event_carries_backlog_and_rate() {
        let port = MemEgress::new();
        let (task, _h) = PacerTask::new(port.clone(), port.clone());
        let (sink, got) = collector();
        let mut task = task.with_budget_events(sink);
        let mut engaged_at = None;
        // None before: a deep backlog engages.
        port.force_age(Some(500));
        task.observe_tick(100, &mut engaged_at);
        let ev = lock(&got).clone();
        assert!(
            matches!(
                ev.as_slice(),
                [PathEventKind::BudgetEngaged {
                    rate_bps: 64_000..,
                    backlog_ms: Some(500)
                }]
            ),
            "{ev:?}"
        );
        assert_eq!(engaged_at, Some(100));
        // A budget at 1 Mbit/s that a 600 ms backlog cuts.
        let (task, _h) = PacerTask::new(port.clone(), port.clone());
        let (sink, got) = collector();
        let mut task = task.with_budget_events(sink);
        task.pacer.budget_mut().engage(0, 1_000_000.0);
        port.force_age(Some(600));
        let mut engaged_at = Some(0);
        task.observe_tick(1_000, &mut engaged_at);
        let ev = lock(&got).clone();
        let [PathEventKind::BudgetCut {
            from_bps,
            to_bps,
            backlog_ms,
            delivered_bps,
        }] = ev.as_slice()
        else {
            panic!("one cut: {ev:?}");
        };
        assert_eq!(*from_bps, 1_000_000);
        assert!(*to_bps < 1_000_000 && *to_bps >= 64_000, "cut to {to_bps}");
        assert_eq!(*backlog_ms, Some(600));
        assert!(
            delivered_bps.is_some(),
            "the uplink's use over the interval"
        );
        // A tick that changes nothing reports nothing.
        task.observe_tick(1_100, &mut engaged_at);
        assert_eq!(lock(&got).len(), 1);
    }
}
