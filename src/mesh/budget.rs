//! The node's egress budget: one sending rate `R` for everything the node
//! hands its uplink, set from the uplink's own delay. A pure core: events in,
//! decisions out, the clock passed in. No task-locals, no wall clock, no lock.
//!
//! This is the rate controller of `EstimateRate.tla` (the `pick` rule, model
//! file `rules_453/EstimateRate.tla`), lifted from `bc1aaefa` and made to
//! compile. The pacer ([`super::pace`]) sits in front of [`BudgetCore::take`]
//! and serves the classes in strict order (`PacerBucket.tla`, the `spec`
//! variant); nothing else calls `take`.
//!
//! The signal is the **reading**: the age of the oldest unit the node's own
//! link layer holds, aged from its hand-off to the socket, over ALL traffic
//! (`Estimate.tla`, `NoFalseBacklog`). It is not a call's backlog, and a
//! scheduler pause reads as no backlog. [`BudgetCore::observe`] takes it as
//! `Option<u64>` milliseconds; `None` is nothing queued, which reads as clear.
//!
//! Rate control is delay-based:
//! - over [`MD_ABOVE_MS`]: `R <- CUT_TO_DELIVERED x the uplink's delivery
//!   rate` (estimated from the reading's slope over the last second), less
//!   the standing queue spread over [`DRAIN_MS`]; `R x MD_FACTOR` with no
//!   history yet; at most once per the reading's depth, clamped to
//!   `[MD_EVERY_MS, MD_SPACING_MAX_MS]`;
//! - under [`AI_BELOW_MS`]: `R` only rises: `R + max(AI_FLOOR_BPS, R /
//!   AI_DIVISOR)` for the first [`PROBE_AFTER_MS`] clear, then `R x
//!   PROBE_FACTOR` once per [`PROBE_AFTER_MS`] of time;
//! - between: hold.
//!
//! No budget is in force until the first reading over [`MD_ABOVE_MS`]
//! (`rate_bps` is `None`: nothing is held). It is lifted once the reading has
//! been clear for [`LIFT_AFTER_MS`] while the node used less than
//! [`LIFT_USE_RATIO`] of it, and the source has not come back.
//!
//! Serving (the buckets the pacer draws on): a token bucket at `R`,
//! [`DEPTH_MS`] deep. Control is always taken (it may drive the bucket
//! negative: never held, but its bits count). Audio needs the bucket at or
//! above 0 (or 20 ms of `R` of borrow), video above [`VIDEO_RESERVE_MS`] of
//! `R`, bulk above [`BULK_RESERVE_MS`]. **The floor:** bulk also has a share of
//! `R` ([`FLOOR_SHARE`], at least [`FLOOR_MIN_BPS`]), paced by a second
//! bucket ([`FLOOR_DEPTH_MS`] deep); a bulk take goes when the main bucket has
//! room above the bulk reserve OR the floor is not in debt, and either way
//! its bits come out of the main bucket too.
//!
//! Whole-unit calls to [`BudgetCore::take`] in arrival order are the
//! `specarrival` shape that `PacerBucket.tla` FAILS; the pacer calls it in
//! strict class order, bulk in units of at most [`BULK_UNIT_BITS`].

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::watch;

use super::driver::Clock;
use super::link::{LinkHandle, LinkLayer};
use super::pace::BudgetReading;
use super::wire::call::{CallBudget, CallGauges};

/// Decrease while the backlog reads over this (ms). 45.3.1 (model R35,
/// `budget_sim.py`): 200, not the 400 stall bound: cutting at 400 let the
/// queue reach the stale budget before the cut bit.
pub const MD_ABOVE_MS: u64 = 200;
/// Increase while the backlog reads under this (ms).
pub const AI_BELOW_MS: u64 = 100;
/// The multiplicative decrease.
pub const MD_FACTOR: f64 = 0.7;
/// At most one decrease this often (ms).
pub const MD_EVERY_MS: u64 = 500;
/// The longest wait between two cuts, however deep the reading: a deep
/// first burst (12 s on the bench) must still be cut down in seconds.
pub const MD_SPACING_MAX_MS: u64 = 1_000;
/// The additive increase per reading: the larger of this...
pub const AI_FLOOR_BPS: f64 = 8_000.0;
/// ...and `R` over this.
pub const AI_DIVISOR: f64 = 32.0;
/// `R` never goes under this: control and one 60 ms audio copy.
pub const MIN_BPS: f64 = 64_000.0;
/// The bucket's depth, as time at `R`.
pub const DEPTH_MS: f64 = 250.0;
/// Video needs this much of `R` (ms) left in the bucket: audio's room.
pub const VIDEO_RESERVE_MS: f64 = 40.0;
/// Bulk needs this much: audio's and video's room.
pub const BULK_RESERVE_MS: f64 = 120.0;
/// The bulk floor: this share of `R`...
pub const FLOOR_SHARE: f64 = 0.10;
/// ...and never under this (bits/s).
pub const FLOOR_MIN_BPS: f64 = 8_000.0;
/// The floor bucket's depth, as time at the floor's rate.
pub const FLOOR_DEPTH_MS: f64 = 100.0;
/// The budget is lifted after the backlog reads clear this long...
pub const LIFT_AFTER_MS: u64 = 3_000;
/// ...while edge used less than this share of it.
pub const LIFT_USE_RATIO: f64 = 0.6;
/// 45.3.1 (R35) — a cut sets `R` to this share of the uplink's estimated
/// delivery rate, not a fixed fraction of `R`: the cut lands just under the
/// cap instead of sawtoothing far below it (×0.7 of `R`, plus a forced lift
/// that fired inside a held cap, sat at 187 ± 47 kbit/s under 300).
pub const CUT_TO_DELIVERED: f64 = 0.95;
/// 45.3.1 (R35) — clear this long (ms), the rate probes upward...
pub const PROBE_AFTER_MS: u64 = 250;
/// ...by this factor, at most once per [`PROBE_AFTER_MS`] of time: under a
/// held cap the probe stays near what gets through; after a lift it reaches
/// demand within about 1.5 s. 46.0: spaced in time, not per reading, so the
/// climb does not depend on how often a caller reads the backlog.
pub const PROBE_FACTOR: f64 = 1.1;
/// Model `EstimateRate.tla`, `AgeBound`: a cut also drains the queue
/// already standing: the backlog, at the estimated delivery rate, is spread
/// over this long (ms) and taken off the rate. Cutting to the delivery rate
/// alone parked the rate at the cap and left the queue where it was (640 ms
/// draining at 5 % a second in the model, about 13 s).
pub const DRAIN_MS: f64 = 1_000.0;
/// A line whose queue stands longer than this (ms) is full: the sound stands in it.
pub const LINE_FULL_MS: u64 = 100;
/// Under this (ms) it has room for more.
pub const LINE_ROOM_MS: u64 = 40;
/// Under this (ms) nothing stands on it.
pub const LINE_EMPTY_MS: u64 = 15;
/// A line that loses more than this many of a thousand is full, however short its
/// queue is,
pub const LINE_LOSES_FULL: u32 = 100;
/// and one that loses more than this many has no room.
pub const LINE_LOSES_ROOM: u32 = 40;
/// The longest that a cut waits for the queue to be gone (ms).
pub const LINE_DRAIN_MS: u64 = 1_500;
/// A line that was silent and stood still is empty this soon after something is heard again
/// (ms): sound alone is reported on every 150 or so. A queue that came of a silence of 600
/// takes longer to go, however little is sent.
const STILL_ENDS_MS: u64 = 500;
/// So often at least (ms) a line under a budget is emptied: else what always stands
/// on it would pass for its own length, and the queue would grow by that much each
/// time.
pub const LINE_EMPTY_EVERY_MS: u64 = 8_000;
/// With the queue gone the rate goes back to this share of what got through while it
/// stood, and probes from there.
pub const BACK_TO_CAPACITY: f64 = 0.85;
/// To find out whether a line has room the rate is raised by this, again and again,
/// for [`LINE_PROBE_MS`] each: on a full line that makes a queue of some 40 ms, on one
/// that has become better none.
pub const LINE_PROBE: f64 = 1.1;
/// After three in a row that left nothing standing, by this.
pub const LINE_PROBE_ON: f64 = 1.5;
/// Of the rate this much is told to the encoder: what a probe was too high by has to
/// go out, too.
pub const LINE_TOLD: f64 = 0.92;
/// How long one lasts (ms).
pub const LINE_PROBE_MS: u64 = 300;
/// One that found a queue is followed by none for this long (ms).
pub const LINE_PROBE_EVERY_MS: u64 = 2_500;
/// The rate climbs to so many times what is sent, or what the line was seen to carry,
/// and no further.
pub const LINE_ABOVE_USE: f64 = 2.0;
/// Sound and control keep what they took over the last second, times this.
pub const TALK_ROOM: f64 = 1.25;
/// `PacerBucket.tla` (`spec`, `FragMax`): bulk is charged in units of at most
/// this many bits (4 kbit, 500 B), so one transfer never needs more of the
/// bucket than a unit, and the floor's debt is at most one unit.
pub const BULK_UNIT_BITS: f64 = 4_000.0;

/// What a send is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Call control (C3), never held.
    Control,
    /// Codec-opaque media.
    Audio,
    /// Every other media chunk.
    Video,
    /// Identity-plane envelopes positively known to be bulk (replication
    /// rows outside the FIRST families, chat, file transfer).
    Bulk,
    /// File pieces: below [`Class::Bulk`], and charged exactly like it (the
    /// same buckets and the same floor); the pacer's run rule, not the
    /// budget, decides which of the two goes first.
    Blob,
}

/// What the far ends of this node's links say of the line.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LineReading {
    /// How long the queue on the way has been at least, of late (ms): what stays, not
    /// what a picture makes for a moment.
    pub queue_ms: u64,
    /// How long it is now (ms).
    pub now_ms: u64,
    /// How many of a thousand packets are lost.
    pub lost: u32,
    /// What gets through (bits/s).
    pub through_bps: Option<f64>,
    /// Nothing is heard of what went out a while ago: `queue_ms` is for how long.
    pub silent: bool,
    /// The camera is as small as it is because it was told to be.
    pub limited: bool,
}

impl LineReading {
    /// Nothing stands on it and hardly anything is lost: it may bear more.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.queue_ms < LINE_ROOM_MS && self.lost < LINE_LOSES_ROOM && !self.silent
    }

    /// It has room, and no queue is on it now either: more may be tried on
    /// it. A queue that goes on is one before it stands, and `queue_ms` knows
    /// it only once it has stood.
    #[must_use]
    pub fn is_clear(&self) -> bool {
        self.has_room() && self.now_ms <= LINE_ROOM_MS
    }
}

/// What the budget was before the line fell silent.
#[derive(Debug, Clone, Copy)]
struct Before {
    rate: Option<f64>,
    capacity: Option<(u64, f64)>,
}

/// The budget's pure state.
#[derive(Debug, Clone, Default)]
pub struct BudgetCore {
    rate: Option<f64>,
    tokens: f64,
    at_ms: u64,
    last_md_ms: Option<u64>,
    clear_since: Option<u64>,
    /// Bits taken (all classes) and control bits taken, over the current
    /// one-second window, and the last window's rates.
    win_start_ms: u64,
    win_bits: f64,
    win_control: f64,
    used_bps: f64,
    control_bps: f64,
    /// The rate when the current window opened, and when the last closed
    /// window opened (what its use is compared against: `R` climbs within a
    /// window, and the window's use lags it).
    win_rate: Option<f64>,
    used_against: Option<f64>,
    /// The floor bucket (bits); refilled at the floor's rate.
    floor_tokens: f64,
    /// R35 — the last second's backlog readings `(ms, backlog ms)`.
    readings: VecDeque<(u64, u64)>,
    /// 46.0 — when the rate last probed upward ([`PROBE_FACTOR`]).
    last_probe_ms: Option<u64>,
    /// 46.0 — bits taken since the last reading, when that reading was, and
    /// the rate they came to: the most recent use, which the closed
    /// one-second window lags by up to two seconds.
    tick_bits: f64,
    last_observe_ms: Option<u64>,
    last_sent_bps: f64,
    /// Every bit ever taken (all classes): what the pacer's charge-once
    /// witness reads.
    total_bits: f64,
    /// The carrier's claimed rate, when the link layer was told one (a radio,
    /// a serial line): `R` never rises above it, and a budget is always in
    /// force under it (never unlimited). `None` is no claim.
    ceiling: Option<f64>,
    /// What the far ends say of the line rules the budget ([`Self::observe_line`]).
    by_line: bool,
    /// What got through while a queue stood, and when: the line's capacity.
    capacity: Option<(u64, f64)>,
    /// The most that got through of late while none stood, and when: the line carries
    /// at least that. Gone once it is measured with a queue.
    carried: Option<(u64, f64)>,
    /// Nothing is heard of the line ([`LineReading::silent`]).
    silent: bool,
    /// The rate and the capacity before that, until it is clear what it was.
    stood_still: Option<Before>,
    /// When something was heard again.
    again_ms: Option<u64>,
    /// Since when the rate is down to empty the line.
    draining: Option<u64>,
    /// The rate before a line was emptied that was not full.
    before: Option<f64>,
    /// The probe under way: since when, and the rate before it.
    probe: Option<(u64, f64)>,
    /// How many in a row found room, and when the next may be.
    found: u32,
    next_probe_ms: u64,
    /// When nothing last stood on it.
    empty_ms: u64,
    /// Bits of sound and control in the open window, and in the closed one a second.
    win_talk: f64,
    talk_bps: f64,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // ms spans and bits, far under 2^52
impl BudgetCore {
    fn refill(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.win_start_ms) >= 1_000 {
            let span = now_ms.saturating_sub(self.win_start_ms) as f64 / 1_000.0;
            self.used_bps = self.win_bits / span;
            self.control_bps = self.win_control / span;
            self.talk_bps = self.win_talk / span;
            self.win_talk = 0.0;
            self.used_against = self.win_rate;
            self.win_rate = self.rate;
            self.win_start_ms = now_ms;
            self.win_bits = 0.0;
            self.win_control = 0.0;
        }
        if let Some(r) = self.rate {
            let dt = now_ms.saturating_sub(self.at_ms) as f64 / 1_000.0;
            self.tokens = (self.tokens + r * dt).min(r * DEPTH_MS / 1_000.0);
            let f = Self::floor_of(r);
            self.floor_tokens = (self.floor_tokens + f * dt).min(f * FLOOR_DEPTH_MS / 1_000.0);
        }
        self.at_ms = now_ms;
    }

    /// Fold one backlog reading (ms past the RTT floor; `None`: nothing
    /// outstanding, which reads as clear).
    ///
    /// 46.0 — to the model `EstimateRate.tla` (branch `model/45.3-rules`,
    /// the `pick` variant), which holds `FirstCutFromUse`, `NoOpCutNoStamp`,
    /// `NoFallWhileClear`, `NotPinned`, `NoLiftWhileBinding`, `LiftsAfterCap`
    /// and `AgeBound`; v45.3.1's rule fails the first, the second and the
    /// last. Five changes from it:
    /// 1. use is the most recent figure (the last reading interval, the open
    ///    window or the closed one), so a first cut inside the first second
    ///    does not start from the floor for want of a closed window;
    /// 2. a cut that would not lower the rate changes nothing and does not
    ///    stamp its time, so it does not put off the next real cut;
    /// 3. a cut also drains the standing queue ([`DRAIN_MS`]);
    /// 4. the rate never falls while the backlog reads clear, and probes at
    ///    most once per [`PROBE_AFTER_MS`] of time;
    /// 5. no lift while the last interval's use is back at
    ///    [`LIFT_USE_RATIO`] of the rate (the closed window lags the source).
    ///
    /// A lift also clears the bulk floor's debt (`PacerBucket.tla`,
    /// `FreshBudgetClean`): the debt was frozen across the lift and stalled
    /// bulk when a budget next came into force.
    pub fn observe(&mut self, now_ms: u64, backlog_ms: Option<u64>) {
        self.by_line = false;
        let b = backlog_ms.unwrap_or(0);
        let use_now = self.use_now(now_ms);
        // R35 — the queue delay's growth over the last second: the uplink's
        // delivery rate is what was used over (1 + that growth), the backlog
        // reading's own slope standing in for a delivery signal media lacks.
        self.readings.push_back((now_ms, b));
        while self
            .readings
            .front()
            .is_some_and(|(t, _)| now_ms.saturating_sub(*t) > 1_000)
        {
            self.readings.pop_front();
        }
        if b > MD_ABOVE_MS {
            self.clear_since = None;
            let due = self.last_md_ms.is_none_or(|t| {
                now_ms.saturating_sub(t) >= b.clamp(MD_EVERY_MS, MD_SPACING_MAX_MS)
            });
            if due {
                let from = self.rate.unwrap_or_else(|| use_now.max(MIN_BPS));
                let cut = self
                    .delivered_estimate(use_now)
                    .map_or(from * MD_FACTOR, |d| {
                        d * CUT_TO_DELIVERED - b as f64 * d / DRAIN_MS
                    })
                    .min(from)
                    .max(MIN_BPS);
                // A cut that would not lower the rate is no cut: nothing
                // changes and its time is not stamped.
                if self.rate.is_none_or(|r| cut < r) {
                    if self.rate.is_none() {
                        // `PacerBucket.tla` (`Lift = reset`): a budget that
                        // comes into force starts with a full, clean floor.
                        self.floor_tokens = Self::floor_of(cut) * FLOOR_DEPTH_MS / 1_000.0;
                    }
                    self.rate = Some(cut);
                    self.last_md_ms = Some(now_ms);
                    self.tokens = self.tokens.min(0.0);
                }
            }
        } else if b < AI_BELOW_MS {
            let since = *self.clear_since.get_or_insert(now_ms);
            if let Some(r) = self.rate {
                let clear_for = now_ms.saturating_sub(since);
                let unused = self
                    .used_against
                    .is_some_and(|was| self.used_bps < was * LIFT_USE_RATIO);
                let refilled = self.last_sent_bps >= r * LIFT_USE_RATIO;
                if clear_for >= LIFT_AFTER_MS && unused && !refilled {
                    self.rate = None;
                    self.tokens = 0.0;
                    self.floor_tokens = 0.0;
                    self.last_probe_ms = None;
                } else if clear_for >= PROBE_AFTER_MS {
                    // R35 — no forced lift (it fired inside a held cap and
                    // made the sawtooth): a probe, quick enough to find the
                    // stream again after a lift; one per `PROBE_AFTER_MS`.
                    if self
                        .last_probe_ms
                        .is_none_or(|t| now_ms.saturating_sub(t) >= PROBE_AFTER_MS)
                    {
                        self.rate = Some(r * PROBE_FACTOR);
                        self.last_probe_ms = Some(now_ms);
                    }
                } else {
                    self.rate = Some(r + (r / AI_DIVISOR).max(AI_FLOOR_BPS));
                }
            }
        } else {
            self.clear_since = None;
        }
        self.apply_ceiling();
    }

    /// Hold `R` at or under the carrier's claimed rate, and in force whenever
    /// one is claimed. Does nothing with no claim.
    fn apply_ceiling(&mut self) {
        let Some(c) = self.ceiling else { return };
        match self.rate {
            Some(r) if r <= c => {}
            Some(_) => {
                self.rate = Some(c);
                self.tokens = self.tokens.min(c * DEPTH_MS / 1_000.0);
            }
            None => {
                self.rate = Some(c);
                self.tokens = c * DEPTH_MS / 1_000.0;
                self.floor_tokens = Self::floor_of(c) * FLOOR_DEPTH_MS / 1_000.0;
                self.last_probe_ms = None;
            }
        }
    }

    /// Set or clear the carrier's claimed rate (bits/s). A claim puts a
    /// budget in force at that rate at once (so a claimed carrier is never
    /// unlimited and never zero) and bounds every later `R` by it. A claim
    /// that is not a positive finite number is no claim. Clearing it leaves
    /// the rate where it is; the next readings move it.
    pub fn set_ceiling(&mut self, now_ms: u64, ceiling: Option<f64>) {
        self.refill(now_ms);
        self.ceiling = ceiling.filter(|c| c.is_finite() && *c > 0.0);
        self.apply_ceiling();
    }

    /// The carrier's claimed rate, if any.
    #[must_use]
    pub fn ceiling(&self) -> Option<f64> {
        self.ceiling
    }

    /// The most recent use, as a rate; it closes the reading's interval.
    fn use_now(&mut self, now_ms: u64) -> f64 {
        self.refill(now_ms);
        // The last reading interval's use, as a rate.
        if let Some(prev) = self.last_observe_ms {
            let dt = now_ms.saturating_sub(prev);
            if dt > 0 {
                self.last_sent_bps = self.tick_bits * 1_000.0 / dt as f64;
                self.tick_bits = 0.0;
                self.last_observe_ms = Some(now_ms);
            }
        } else {
            self.tick_bits = 0.0;
            self.last_observe_ms = Some(now_ms);
        }
        let open = now_ms.saturating_sub(self.win_start_ms);
        let partial = if open > 0 {
            self.win_bits * 1_000.0 / open as f64
        } else {
            0.0
        };
        self.used_bps.max(partial).max(self.last_sent_bps)
    }

    /// Fold what the far ends of the links say of the line. Where they do, this rules
    /// and [`Self::observe`] does not: that one reads this node's own queue, and on a
    /// real line the queue is in the kernel or in a router (CIRISServer#1130).
    ///
    /// A queue that stays is a full line; a picture fills one for a moment, and that
    /// is none ([`LineReading::queue_ms`]). A cut goes under what gets through, the
    /// deeper the longer the queue, until nothing stands on the line, and then back
    /// to near what got through. From there the rate feels its way.
    pub fn observe_line(&mut self, now_ms: u64, line: &LineReading) {
        let use_now = self.use_now(now_ms);
        self.by_line = true;
        let queue = line.queue_ms;
        if line.silent {
            // One cut, and no more until something is heard: hardly anything of the
            // picture goes out as it is, and with less still nobody would find out
            // when the line is back. No climb either.
            if !std::mem::replace(&mut self.silent, true) {
                // It falls silent again before it was clear what the last one was.
                let (rate, capacity) = (self.rate, self.capacity);
                self.stood_still = self.stood_still.or(Some(Before { rate, capacity }));
                self.cut_for(now_ms, queue, use_now);
            }
            self.again_ms = None;
            self.draining = Some(now_ms);
            self.apply_ceiling();
            return;
        }
        self.silent = false;
        if line.now_ms <= LINE_EMPTY_MS {
            self.empty_ms = now_ms;
        }
        if self.back_from_still(now_ms, line) {
            self.apply_ceiling();
            return;
        }
        let stands = queue >= LINE_ROOM_MS || line.lost >= LINE_LOSES_ROOM;
        if let (true, Some(d)) = (stands, line.through_bps.filter(|d| *d > 0.0)) {
            // Half a second is a short time to count over: of a second the most. Where
            // only loss speaks, at most a third less than it was: a rate that is down
            // lets less through on a line without a queue, and would pull its own
            // measure after it.
            let was = |ms: u64| {
                let c = self
                    .capacity
                    .filter(|(at, _)| now_ms.saturating_sub(*at) < ms);
                c.map_or(0.0, |(_, c)| c)
            };
            if d >= was(1_000) {
                let least = if queue >= LINE_ROOM_MS {
                    0.0
                } else {
                    was(LINE_EMPTY_EVERY_MS) * 2.0 / 3.0
                };
                self.capacity = Some((now_ms, d.max(least)));
            }
            self.carried = None;
        } else if let Some(d) = line.through_bps {
            let known = self
                .carried
                .filter(|(at, _)| now_ms.saturating_sub(*at) < LINE_EMPTY_EVERY_MS);
            if known.is_none_or(|(_, c)| d >= c) {
                self.carried = Some((now_ms, d));
            }
        }
        let full = queue > LINE_FULL_MS || line.lost > LINE_LOSES_FULL;
        let due = self.last_md_ms.is_none_or(|t| {
            now_ms.saturating_sub(t) >= queue.clamp(MD_EVERY_MS, MD_SPACING_MAX_MS)
        });
        // One that goes on is a queue before it stands.
        if self.probe.is_some() && (line.now_ms > LINE_ROOM_MS || full) {
            self.step_back(now_ms);
        }
        if full && due {
            self.cut_for(now_ms, queue.max(line.now_ms), use_now);
        } else if let Some(since) = self.draining {
            // Not while it is full, or nothing comes through at all.
            let long = !full && now_ms.saturating_sub(since) >= LINE_DRAIN_MS;
            if line.now_ms <= LINE_EMPTY_MS || long {
                self.draining = None;
                self.next_probe_ms = now_ms + LINE_PROBE_MS;
                // After a time in which nothing came at all: what it carried before.
                let known = |c: Option<(u64, f64)>| c.map_or(0.0, |(_, c)| c);
                let c = known(self.capacity).max(known(self.carried));
                let least = self.before.take().unwrap_or(c * BACK_TO_CAPACITY);
                self.rate = self.rate.map(|r| r.max(least));
            }
        } else if self.rate.is_some() && now_ms.saturating_sub(self.empty_ms) >= LINE_EMPTY_EVERY_MS
        {
            self.empty_ms = now_ms;
            let before = self.rate;
            self.cut_for(now_ms, queue, use_now);
            self.before = before;
        } else if line.has_room() {
            self.climb(now_ms, line.now_ms, line.limited);
        } else {
            self.clear_since = None;
        }
        self.apply_ceiling();
    }

    /// The line was silent, and all that was sent meanwhile is there at once: it stood
    /// still, and was not full. Of a full one the queue goes no faster than time does. So
    /// the rate is what it was, and nothing is learned of what the line carries. An app that
    /// sent little was held to that little for half a minute (#1273).
    fn back_from_still(&mut self, now_ms: u64, line: &LineReading) -> bool {
        let Some(Before { rate, capacity }) = self.stood_still else {
            return false;
        };
        let since = *self.again_ms.get_or_insert(now_ms);
        let empty = line.now_ms <= LINE_EMPTY_MS && line.queue_ms < LINE_ROOM_MS;
        let over = now_ms.saturating_sub(since) > STILL_ENDS_MS;
        if !empty && !over {
            return false;
        }
        (self.stood_still, self.again_ms) = (None, None);
        if !empty {
            return false;
        }
        (self.draining, self.before, self.capacity) = (None, None, capacity);
        self.next_probe_ms = now_ms + LINE_PROBE_MS;
        if let (Some(r), Some(was)) = (self.rate, rate) {
            self.rate = Some(r.max(was));
        } else {
            (self.rate, self.tokens, self.floor_tokens) = (None, 0.0, 0.0);
        }
        true
    }

    /// Cut to empty a line on which the queue is `queue` ms long.
    fn cut_for(&mut self, now_ms: u64, queue: u64, use_now: f64) {
        // What goes out when a line falls silent is next to nothing, and no measure.
        let known = self.capacity.or(self.carried).map(|(_, c)| c);
        let from = self
            .rate
            .unwrap_or_else(|| use_now.max(known.unwrap_or(0.0)).max(MIN_BPS));
        let through = known.unwrap_or(from * MD_FACTOR);
        let share = (0.9 - queue as f64 / DRAIN_MS).max(0.3);
        let least = MIN_BPS.max(self.talk_bps * TALK_ROOM);
        let to = (through * share).min(from).max(least);
        self.clear_since = None;
        self.probe = None;
        self.found = 0;
        self.before = None;
        self.draining = Some(now_ms);
        self.last_md_ms = Some(now_ms);
        if self.rate.is_none() {
            self.floor_tokens = Self::floor_of(to) * FLOOR_DEPTH_MS / 1_000.0;
        }
        if self.rate.is_none_or(|r| to < r) {
            self.rate = Some(to);
            self.tokens = self.tokens.min(0.0);
        }
    }

    /// The line has room: probe, or lift a budget nobody needs. One that a camera is held
    /// to (`limited`) is needed: it is not used because of that. Lifted, the camera jumps
    /// back to its size and fills the line, and this node takes what others leave on it
    /// for the line's own length.
    fn climb(&mut self, now_ms: u64, stands_ms: u64, limited: bool) {
        let since = *self.clear_since.get_or_insert(now_ms);
        let Some(r) = self.rate else { return };
        let unused = self
            .used_against
            .is_some_and(|was| self.used_bps < was * LIFT_USE_RATIO);
        let clear_for = now_ms.saturating_sub(since);
        let unused = unused && self.last_sent_bps < r * LIFT_USE_RATIO;
        if clear_for >= LIFT_AFTER_MS && unused && !limited {
            self.rate = None;
            self.probe = None;
            self.tokens = 0.0;
            self.floor_tokens = 0.0;
            return;
        }
        if let Some((from, _)) = self.probe {
            if now_ms.saturating_sub(from) < LINE_PROBE_MS {
                return;
            }
            // One that leaves a little standing found the end of the line, or a line
            // that is never quite still: on, but not at a run.
            self.found = if stands_ms <= LINE_EMPTY_MS {
                self.found + 1
            } else {
                0
            };
            self.probe = None;
        } else if now_ms < self.next_probe_ms {
            return;
        }
        // What is not used says nothing of the line, and a target that runs away from
        // it would have the encoder jump there.
        let used = self.used_bps.max(self.last_sent_bps);
        let most = LINE_ABOVE_USE * used.max(self.capacity.map_or(0.0, |(_, c)| c));
        if r >= most {
            return;
        }
        let by = if self.found >= 3 {
            LINE_PROBE_ON
        } else {
            LINE_PROBE
        };
        self.probe = Some((now_ms, r));
        self.rate = Some((r * by).min(most));
    }

    /// The probe under way made a queue: the line carries no more than before it. What got
    /// through while a queue stood is a measure where that is now, and no other time: one
    /// from the first second of a call, when hardly anything was sent, held the rate under
    /// what the voices alone take, on a line that was free.
    fn step_back(&mut self, now_ms: u64) {
        let Some((_, before)) = self.probe.take() else {
            return;
        };
        let now = self
            .capacity
            .filter(|(at, _)| now_ms.saturating_sub(*at) < MD_SPACING_MAX_MS);
        let through = now.map_or(before, |(_, c)| c);
        self.rate = self.rate.map(|r| r.min(before.min(through) * 0.95));
        self.found = 0;
        self.next_probe_ms = now_ms + LINE_PROBE_EVERY_MS;
    }

    /// R35 — the uplink's delivery rate estimated from the backlog's slope:
    /// queued delay growing by `g` seconds a second means it delivers
    /// `used / (1 + g)`, `used` the most recent use. `None` with too short a
    /// history or no use measured.
    #[allow(clippy::cast_precision_loss)]
    fn delivered_estimate(&self, use_now: f64) -> Option<f64> {
        let (t0, b0) = *self.readings.front()?;
        let (t1, b1) = *self.readings.back()?;
        let span = t1.saturating_sub(t0);
        if span < 500 || use_now <= 0.0 {
            return None;
        }
        let growth = (b1 as f64 - b0 as f64) / span as f64;
        Some(use_now / (1.0 + growth.max(-0.5)))
    }

    /// Take `bits` for a send of `class` now, if the budget serves it.
    /// Control is always taken.
    pub fn take(&mut self, now_ms: u64, class: Class, bits: f64) -> bool {
        self.refill(now_ms);
        // Whether a bulk send goes through the floor (the main bucket has no
        // room past audio's and video's reserve). Only those debit the
        // floor: a bulk send the main bucket serves owes the floor nothing,
        // so the floor's debt is bounded by one send (45.3 model R28).
        let mut via_floor = false;
        let ok = match (self.rate, class) {
            (None, _) | (_, Class::Control) => true,
            // The line rules: a picture gives way to the sound, and that is all it
            // needs. Held here it was late by itself, 320 ms on every line.
            (Some(_), Class::Audio) if self.by_line => true,
            (Some(r), Class::Audio) => self.tokens >= 0.0 || self.tokens + r * 0.02 >= bits,
            (Some(r), Class::Video) => self.tokens >= self.picture_needs(r, bits),
            (Some(r), Class::Bulk | Class::Blob) => {
                if self.tokens - bits >= r * BULK_RESERVE_MS / 1_000.0 {
                    true
                } else {
                    via_floor = self.floor_tokens >= 0.0;
                    via_floor
                }
            }
        };
        if ok {
            if let Some(r) = self.rate {
                // The sound owes a bucket at most, or it would hold up the picture for
                // as long as it has gone over the rate. What a picture owes, it owes.
                let least = if self.by_line && class == Class::Audio {
                    self.tokens.min(-r * DEPTH_MS / 1_000.0)
                } else {
                    f64::MIN
                };
                self.tokens = (self.tokens - bits).max(least);
                if via_floor {
                    self.floor_tokens -= bits;
                }
            }
            self.win_bits += bits;
            self.tick_bits += bits;
            self.total_bits += bits;
            if class == Class::Control {
                self.win_control += bits;
            }
            if matches!(class, Class::Control | Class::Audio) {
                self.win_talk += bits;
            }
        }
        ok
    }

    /// What there has to be in the bucket for a piece of a picture of `bits`, at the
    /// rate `r`. Where the line rules, a full bucket will do for one that is larger
    /// than that, and the next one waits until it is paid for: a piece of 8 KB was
    /// larger than what 0.3 Mbit/s holds, and no picture went out any more.
    fn picture_needs(&self, r: f64, bits: f64) -> f64 {
        let need = bits + r * VIDEO_RESERVE_MS / 1_000.0;
        if self.by_line {
            need.min(r * DEPTH_MS / 1_000.0)
        } else {
            need
        }
    }

    /// The main bucket's level (bits), after the last refill.
    #[must_use]
    pub fn tokens_bits(&self) -> f64 {
        self.tokens
    }

    /// The bulk floor bucket's level (bits); negative is debt.
    #[must_use]
    pub fn floor_bits(&self) -> f64 {
        self.floor_tokens
    }

    /// Test seam: a budget in force at `r` from `now_ms`, as `PacerBucket.tla`
    /// engages one (a full bucket, a full and clean floor).
    #[cfg(test)]
    pub(crate) fn engage(&mut self, now_ms: u64, r: f64) {
        self.refill(now_ms);
        self.rate = Some(r);
        self.tokens = r * DEPTH_MS / 1_000.0;
        self.floor_tokens = Self::floor_of(r) * FLOOR_DEPTH_MS / 1_000.0;
    }

    /// Test seam: the lift, as `observe` does it.
    #[cfg(test)]
    pub(crate) fn disengage(&mut self, now_ms: u64) {
        self.refill(now_ms);
        self.rate = None;
        self.tokens = 0.0;
        self.floor_tokens = 0.0;
        self.last_probe_ms = None;
    }

    /// Every bit [`Self::take`] has served, all classes.
    #[must_use]
    pub fn taken_bits(&self) -> f64 {
        self.total_bits
    }

    /// The whole ms after which `rate` bits/s has refilled `deficit` bits:
    /// rounded UP (`PacerWake.tla`: CEILING, never FLOOR), at least 1, and
    /// checked against the refill's own arithmetic so float error never
    /// leaves the head a hair short at the named time.
    fn ceil_ms(deficit: f64, rate: f64) -> u64 {
        let mut w = (deficit / rate * 1_000.0).ceil().max(1.0) as u64;
        while rate * (w as f64 / 1_000.0) < deficit {
            w += 1;
        }
        w
    }

    /// How long from `now_ms`, in whole ms, until a [`Self::take`] of `bits`
    /// for `class` would be served if nothing else drew on the buckets.
    /// `Some(0)` when it would be served now (or no budget is in force);
    /// `None` when no refill alone ever serves it (a unit too big for the
    /// bucket past its reserve). The pacer uses it for its wake time.
    pub fn wait_ms(&mut self, now_ms: u64, class: Class, bits: f64) -> Option<u64> {
        self.refill(now_ms);
        let Some(r) = self.rate else { return Some(0) };
        let depth = r * DEPTH_MS / 1_000.0;
        let main = |need: f64| -> Option<u64> {
            if need > depth {
                None
            } else if self.tokens >= need {
                Some(0)
            } else {
                Some(Self::ceil_ms(need - self.tokens, r))
            }
        };
        match class {
            Class::Control => Some(0),
            Class::Audio => main((bits - r * 0.02).min(0.0)),
            Class::Video => main(self.picture_needs(r, bits)),
            Class::Bulk | Class::Blob => {
                let via_main = main(bits + r * BULK_RESERVE_MS / 1_000.0);
                let f = Self::floor_of(r);
                let via_floor = if self.floor_tokens >= 0.0 {
                    0
                } else {
                    Self::ceil_ms(-self.floor_tokens, f)
                };
                Some(via_main.map_or(via_floor, |m| m.min(via_floor)))
            }
        }
    }

    /// The rate in force, `None` when no budget is.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.rate
    }

    /// The bulk floor under a rate `r` (bits/s).
    #[must_use]
    pub fn floor_of(r: f64) -> f64 {
        (r * FLOOR_SHARE).max(FLOOR_MIN_BPS)
    }

    /// What the uplink carried over the last reading interval (bits/s):
    /// `None` before a first interval has closed.
    #[must_use]
    pub fn delivered_bps(&self) -> Option<f64> {
        self.last_observe_ms.map(|_| self.last_sent_bps)
    }

    /// What the rate leaves media after control (bits/s), `None` when no
    /// budget is in force. That a line is emptied for a moment that was not full is not
    /// told: no camera is that quick, and it would stay small for seconds.
    #[must_use]
    pub fn media_bps(&self) -> Option<f64> {
        let told = if self.by_line { LINE_TOLD } else { 1.0 };
        let rate = self.rate.map(|r| r.max(self.before.unwrap_or(0.0)));
        rate.map(|r| (r - self.control_bps).max(0.0) * told)
    }
}

/// What a running call reads of the node: the pacer's budget (its watch) and
/// each link's round trip and queue delay (the link layer's). The call polls
/// it; nothing here blocks.
pub struct MeshCallGauges {
    budget: watch::Receiver<BudgetReading>,
    layer: Arc<dyn LinkLayer>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for MeshCallGauges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshCallGauges").finish_non_exhaustive()
    }
}

impl MeshCallGauges {
    /// Gauges over the pacer's `budget` watch and `layer`, ageing readings on
    /// `clock` (the clock the pacer stamps them with).
    #[must_use]
    pub fn new(
        budget: watch::Receiver<BudgetReading>,
        layer: Arc<dyn LinkLayer>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            budget,
            layer,
            clock,
        }
    }
}

impl CallGauges for MeshCallGauges {
    #[allow(clippy::cast_precision_loss)] // bits/s well under 2^53
    fn budget(&self) -> Option<CallBudget> {
        let r = *self.budget.borrow();
        // Nothing published yet: no reading to give.
        if r == BudgetReading::default() {
            return None;
        }
        let age = self.clock.now_ms().saturating_sub(r.at_ms);
        Some(CallBudget {
            rate_bps: r.rate_bps.map(|v| v as f64),
            media_bps: r.media_bps.map(|v| v as f64),
            stall: r.stall,
            backlog_ms: r.backlog_ms,
            age_ms: u32::try_from(age).unwrap_or(u32::MAX),
        })
    }

    fn rtt_ms(&self, link: LinkHandle) -> Option<f64> {
        self.layer.rtt_ms(link).map(f64::from)
    }

    fn queue_age_ms(&self, link: LinkHandle) -> Option<f64> {
        self.layer.queue_age_ms(link).map(f64::from)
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

    /// 45.3 model R28 — the floor's debt is bounded: a long bulk burst the
    /// main bucket serves (no media) owes the floor nothing, so when media
    /// then takes the main bucket bulk still goes within one floor refill of
    /// a send, not after repaying the burst at the floor's rate. Before the
    /// fix every bulk take debited the floor, and bulk waited seconds.
    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // a ms bound
    fn bulk_waits_one_floor_refill_after_a_long_burst_not_its_debt() {
        let mut b = BudgetCore::default();
        // A budget in force at 1 Mbit/s.
        for t in (0..1_100).step_by(10) {
            assert!(b.take(t, Class::Video, 10_000.0));
        }
        b.observe(1_100, Some(1_000));
        let r = b.rate_bps().expect("a budget");
        // A long bulk burst with no media: ten seconds of 1.2 kB sends, as
        // fast as the main bucket serves them.
        let send = 9_600.0;
        let mut t = 1_100;
        while t < 11_100 {
            let _ = b.take(t, Class::Bulk, send);
            t += 5;
        }
        assert!(
            b.floor_tokens >= -send,
            "the floor owes at most one send: {} under rate {r}",
            b.floor_tokens
        );
        // Full media from now: video takes all the main bucket allows every
        // 5 ms. Bulk asks every 5 ms; how long until it goes?
        let started = t;
        let mut served_at = None;
        while t < started + 10_000 {
            while b.take(t, Class::Video, 4_000.0) {}
            if b.take(t, Class::Bulk, send) {
                served_at = Some(t);
                break;
            }
            t += 5;
        }
        let waited = served_at.map(|s| s - started);
        // One send at the floor's rate, and a refill tick.
        let bound = (send / BudgetCore::floor_of(r) * 1_000.0) as u64 + 10;
        assert!(
            waited.is_some_and(|w| w <= bound),
            "bulk waited {waited:?} ms behind full media (bound {bound} ms)"
        );
    }

    /// Uncapped there is no budget and nothing is held; the first reading
    /// over the bound starts one from what edge was sending, decreased (with
    /// no slope history yet, by MD_FACTOR).
    #[test]
    fn no_budget_until_the_backlog_reads_over_the_bound() {
        let mut b = BudgetCore::default();
        for t in (0..2_000).step_by(10) {
            assert!(b.take(t, Class::Bulk, 8_000.0));
        }
        b.observe(2_000, Some(50));
        assert_eq!(b.rate_bps(), None);
        b.observe(2_250, Some(MD_ABOVE_MS + 1));
        let r = b.rate_bps().expect("a budget");
        assert!((r - 800_000.0 * MD_FACTOR).abs() < 1.0, "{r}");
    }

    /// While the backlog reads high the rate falls, once per MD_EVERY_MS,
    /// never under the floor; clear, it climbs; lifted once clear and unused.
    #[test]
    fn the_rate_falls_while_backlogged_climbs_when_clear_and_lifts_when_unused() {
        let mut b = BudgetCore::default();
        // A second of 1 Mbit/s handed to the uplink, then the backlog.
        for t in (0..1_100).step_by(10) {
            assert!(b.take(t, Class::Video, 10_000.0));
        }
        b.observe(1_100, Some(1_000));
        let r0 = b.rate_bps().unwrap();
        assert!(r0 > 500_000.0, "{r0}");
        b.observe(1_600, Some(1_000));
        assert_eq!(
            b.rate_bps(),
            Some(r0),
            "one decrease per queue's depth (1 s)"
        );
        b.observe(2_100, Some(1_000));
        assert!(b.rate_bps().unwrap() < r0);
        for t in (2_350..20_000).step_by(250) {
            b.observe(t, Some(1_000));
        }
        assert_eq!(b.rate_bps(), Some(MIN_BPS));
        b.observe(20_000, Some(200));
        assert_eq!(b.rate_bps(), Some(MIN_BPS), "between the bounds: hold");
        let mut t = 20_250;
        while let Some(r) = b.rate_bps().filter(|r| *r < 600_000.0) {
            // In use (control at the full rate), so it is not lifted early.
            assert!(b.take(t, Class::Control, r * 0.25));
            b.observe(t, Some(10));
            t += 250;
            assert!(t < 40_000);
        }
        // 45.3.1 (R35) — clear and in use, it probes up ×PROBE_FACTOR a
        // reading: from the floor to 600 kbit/s in about six seconds (after a
        // real lift it starts near demand, and is back within ~1.5 s).
        assert!(b.rate_bps().is_some(), "climbed, not lifted");
        assert!(
            t - 20_250 <= 7_000,
            "found 600 kbit/s again in {} ms",
            t - 20_250
        );
        // Clear and unused for LIFT_AFTER_MS: lifted.
        for t in (t..t + LIFT_AFTER_MS + 2_000).step_by(250) {
            b.observe(t, None);
        }
        assert_eq!(b.rate_bps(), None);
    }

    /// R35 (`budget_sim.py`) and 46.0 (`EstimateRate.tla`, `AgeBound`) — a
    /// cut lands under what the uplink delivers, read from the backlog's
    /// slope, less what drains the queue already standing: the queue delay
    /// growing 0.5 s a second under 900 kbit/s of use means the uplink
    /// delivers ~600 kbit/s; the cut sets R to 0.95 of that less the 500 ms
    /// of queue spread over `DRAIN_MS`. Mutations: cutting by MD_FACTOR alone
    /// lands at 630 kbit/s and sawtooths under the cap; without the drain
    /// term R sits at the cap and the queue stays.
    #[test]
    fn a_cut_lands_just_under_what_the_uplink_delivers() {
        let mut b = BudgetCore::default();
        for t in (0..2_000).step_by(10) {
            assert!(b.take(t, Class::Video, 9_000.0));
            match t {
                1_000 => b.observe(t, Some(50)),
                1_500 => b.observe(t, Some(150)),
                _ => {}
            }
        }
        b.observe(2_000, Some(MD_ABOVE_MS + 300));
        let r = b.rate_bps().expect("a budget");
        let growth = (f64::from(u32::try_from(MD_ABOVE_MS).unwrap()) + 300.0 - 50.0) / 1_000.0;
        let delivered = b.used_bps / (1.0 + growth);
        let backlog = f64::from(u32::try_from(MD_ABOVE_MS).unwrap()) + 300.0;
        let want = delivered * (CUT_TO_DELIVERED - backlog / DRAIN_MS);
        assert!((r - want).abs() < 1.0, "{r} vs {want}");
        assert!(r < delivered * CUT_TO_DELIVERED, "the cut drains the queue");
    }

    /// `FirstCutFromUse` (`EstimateRate.tla`): an onset inside the first
    /// second, before any one-second window has closed, cuts from what is
    /// being used now. On v45.3.1 the closed window read zero, so the budget
    /// came into force at the floor (the field: 64 kbit/s, 3.5 s into a call,
    /// and a video stream starved for the rest of it).
    #[test]
    fn a_first_cut_inside_the_first_second_starts_from_use_not_the_floor() {
        let mut b = BudgetCore::default();
        // 800 kbit/s handed to the uplink for 600 ms.
        for t in (0..600).step_by(10) {
            assert!(b.take(t, Class::Video, 8_000.0));
            if t == 250 || t == 500 {
                b.observe(t, Some(50));
            }
        }
        b.observe(600, Some(MD_ABOVE_MS + 200));
        let r = b.rate_bps().expect("a budget");
        assert!(r > 400_000.0, "cut from use, not from the floor: {r}");
        assert!(r < 800_000.0, "and it is a cut: {r}");
    }

    /// `NoOpCutNoStamp` (`EstimateRate.tla`): with the backlog over the bound
    /// but falling, the slope estimate reads up to twice the use and the cut
    /// would not lower the rate. It changes nothing and does not stamp its
    /// time, so the next reading, rising again, cuts at once. On v45.3.1 the
    /// no-op stamped, and the real cut waited out the spacing.
    #[test]
    fn a_cut_that_would_not_lower_the_rate_does_not_put_off_the_next() {
        let mut b = BudgetCore::default();
        let mut t = 0;
        // 400 kbit/s of use throughout (control: always taken).
        let run = |b: &mut BudgetCore, until: u64, t: &mut u64| {
            while *t < until {
                assert!(b.take(*t, Class::Control, 4_000.0));
                *t += 10;
            }
        };
        run(&mut b, 1_500, &mut t);
        b.observe(1_500, Some(900));
        let r0 = b.rate_bps().expect("a first cut");
        // A second on: the backlog is still over the bound, and falling.
        run(&mut b, 2_000, &mut t);
        b.observe(2_000, Some(700));
        run(&mut b, 2_500, &mut t);
        b.observe(2_500, Some(400));
        assert_eq!(b.rate_bps(), Some(r0), "a no-op cut changes nothing");
        // 250 ms later it rises again: cut now, not a spacing later.
        run(&mut b, 2_750, &mut t);
        b.observe(2_750, Some(700));
        assert!(
            b.rate_bps().unwrap() < r0,
            "the no-op did not stamp: {:?} vs {r0}",
            b.rate_bps()
        );
    }

    /// `NoFallWhileClear` and the probe's spacing (`EstimateRate.tla`): clear
    /// and in use, the rate climbs by one probe per `PROBE_AFTER_MS` of time
    /// however often the backlog is read, and never falls.
    #[test]
    fn the_probe_is_spaced_in_time_not_per_reading() {
        let mut b = BudgetCore::default();
        for t in (0..1_100).step_by(10) {
            assert!(b.take(t, Class::Control, 5_000.0));
        }
        b.observe(1_100, Some(1_000));
        let r0 = b.rate_bps().expect("a budget");
        // Clear from 1,200: the first clear reading adds the small step.
        b.observe(1_200, Some(10));
        let r1 = b.rate_bps().unwrap();
        assert!(r1 > r0);
        // Past PROBE_AFTER_MS clear, five readings 50 ms apart: one probe.
        let mut last = r1;
        let mut probes = 0;
        for t in (1_450..1_700).step_by(50) {
            assert!(b.take(t, Class::Control, last * 0.05));
            b.observe(t, Some(10));
            let r = b.rate_bps().unwrap();
            assert!(r >= last, "never falls while clear");
            if r > last {
                probes += 1;
            }
            last = r;
        }
        assert_eq!(probes, 1, "one probe in 250 ms of five readings");
        assert!((last - r1 * PROBE_FACTOR).abs() < 1.0, "{last} vs {r1}");
    }

    /// `NoLiftWhileBinding` and `FreshBudgetClean`: clear for `LIFT_AFTER_MS`
    /// with the closed window reading unused, the budget still does not lift
    /// while the last interval's use is back near the rate (the source came
    /// back; the window lags it). When it does lift, the bulk floor's debt
    /// goes with it.
    #[test]
    fn no_lift_while_the_source_is_back_and_a_lift_clears_the_floor_debt() {
        let mut b = BudgetCore::default();
        for t in (0..1_100).step_by(10) {
            assert!(b.take(t, Class::Control, 5_000.0));
        }
        b.observe(1_100, Some(1_000));
        assert!(b.rate_bps().is_some());
        // Bulk through the floor leaves it in debt.
        let _ = b.take(1_110, Class::Bulk, 20_000.0);
        // Quiet and clear for well past LIFT_AFTER_MS, read every 250 ms,
        // but the source returns in the interval before each of the last
        // readings.
        let mut t = 1_350;
        while t < 1_350 + LIFT_AFTER_MS + 1_000 {
            if t >= 1_350 + LIFT_AFTER_MS {
                let r = b.rate_bps().expect("in force");
                assert!(b.take(t - 10, Class::Control, r * 0.25));
            }
            b.observe(t, Some(10));
            t += 250;
        }
        assert!(b.rate_bps().is_some(), "no lift while the source is back");
        // Quiet again: it lifts, and the floor's debt is gone.
        for t in (t..t + LIFT_AFTER_MS + 2_000).step_by(250) {
            b.observe(t, None);
        }
        assert_eq!(b.rate_bps(), None);
        assert!(b.floor_tokens >= 0.0, "the lift cleared the floor's debt");
    }

    /// Under a short budget control is always taken, audio before video,
    /// video before bulk.
    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn control_always_then_audio_then_video_then_bulk() {
        let mut b = BudgetCore::default();
        b.observe(0, Some(1_000));
        // Force the floor and an empty bucket.
        for t in (500..10_000).step_by(500) {
            b.observe(t, Some(1_000));
        }
        let r = b.rate_bps().unwrap();
        assert!(
            b.take(10_000, Class::Control, 100_000.0),
            "control is never held"
        );
        assert!(!b.take(10_000, Class::Audio, 2_000.0));
        assert!(!b.take(10_000, Class::Video, 4_000.0));
        // Bulk's floor serves one send (it is not in debt), then holds it.
        assert!(b.take(10_000, Class::Bulk, 4_000.0), "the floor");
        assert!(!b.take(10_000, Class::Bulk, 4_000.0), "the floor in debt");
        // Refill to a full bucket: audio and video fit, bulk past both is
        // held while the floor is still repaying (one more floor send first).
        let full_after = 10_000 + 2_000 + (104_000.0 / r * 1_000.0) as u64;
        assert!(b.take(full_after, Class::Audio, 2_000.0));
        assert!(b.take(full_after, Class::Video, 4_000.0));
        let _ = b.take(full_after, Class::Bulk, 40_000.0);
        let left = r * DEPTH_MS / 1_000.0 - 6_000.0 - 40_000.0;
        assert!(!b.take(
            full_after,
            Class::Bulk,
            left - r * BULK_RESERVE_MS / 1_000.0 + 1.0
        ));
    }

    /// CC review — the floor: under a budget media fills, bulk still gets
    /// its share (FLOOR_SHARE of R, at least FLOOR_MIN_BPS), paced, never
    /// more than the floor's depth at once, and media yields that share.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn bulk_gets_its_floor_under_full_media_and_never_bursts() {
        let mut b = BudgetCore::default();
        b.observe(0, Some(1_000));
        for t in (500..10_000).step_by(500) {
            b.observe(t, Some(1_000));
        }
        let r = b.rate_bps().unwrap();
        let floor = BudgetCore::floor_of(r);
        // 20 s: video offered at twice R, bulk offered 1 kB every 5 ms.
        let (mut bulk_bits, mut video_bits) = (0.0, 0.0);
        let mut most_in_100ms: f64 = 0.0;
        let mut window: VecDeque<(u64, f64)> = VecDeque::new();
        for t in (10_000..30_000u64).step_by(5) {
            if t % 10 == 0 && b.take(t, Class::Video, r * 2.0 / 100.0) {
                video_bits += r * 2.0 / 100.0;
            }
            if b.take(t, Class::Bulk, 8_000.0) {
                bulk_bits += 8_000.0;
                window.push_back((t, 8_000.0));
            }
            while window.front().is_some_and(|(w, _)| t - w >= 100) {
                window.pop_front();
            }
            most_in_100ms = most_in_100ms.max(window.iter().map(|(_, x)| x).sum());
        }
        let bulk_bps = bulk_bits / 20.0;
        let video_bps = video_bits / 20.0;
        assert!(
            bulk_bps >= floor * 0.9,
            "bulk {bulk_bps} under its floor {floor}"
        );
        assert!(
            bulk_bps + video_bps <= r * 1.05,
            "together within R: {bulk_bps} + {video_bps} vs {r}"
        );
        // Never a burst: at most the floor's depth plus one send in any
        // 100 ms beyond its pace.
        assert!(
            most_in_100ms <= floor * 0.1 + floor * FLOOR_DEPTH_MS / 1_000.0 + 8_000.0,
            "{most_in_100ms} in 100 ms at a floor of {floor}"
        );
    }

    // ---- EstimateRate.tla, the `pick` rule, one test per property ----------
    //
    // The plant is the model's: one step is 250 ms; one unit is 4 kbit, so a
    // unit a step is 16 kbit/s. The uplink serves `cap` units a step; the
    // reading is the wait of the unit sent one step ago; each step the node
    // sends one control unit (or 0..3 under jitter) and the source fills
    // what `R` leaves, up to what it wants. Constants are the model's
    // (`rows_453.py` E1): MinR 4, CapU 16, Big 64, WantHi 30, WantLo 4,
    // CapTo 64, PauseLen 16, LiftBy 40, SettleT 16, PinT 12, H 106.
    const UNIT_BITS: f64 = 4_000.0;
    const UNIT_BPS: f64 = 16_000.0;
    const CAP_U: u64 = 16;
    const BIG: u64 = 64;
    const WANT_HI: u64 = 30;
    const WANT_LO: u64 = 4;
    const CAP_TO: u64 = 64;
    const PAUSE_LEN: u64 = 16;
    const LIFT_BY: u64 = 40;
    const SETTLE_T: u64 = 16;
    const PIN_T: u32 = 12;
    const HORIZON: u64 = 106;

    /// What one run of the plant saw: the model's auxiliary variables.
    #[derive(Default)]
    struct Run {
        first_cut: Option<f64>,
        noop_stamped: bool,
        fell_clear: bool,
        lift_binding: bool,
        max_pinned: u32,
        max_wait: u64,
        rate_at: Vec<Option<f64>>,
    }

    #[allow(
        clippy::too_many_lines,
        clippy::many_single_char_names,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    fn plant(cap_from: u64, pause_at: u64, jitter: Option<u64>) -> Run {
        let mut b = BudgetCore::default();
        let mut run = Run::default();
        let (mut q, mut b_prev, mut prev_want) = (0u64, 0u64, WANT_HI);
        let mut rng = jitter.unwrap_or(1);
        let mut pinned = 0u32;
        for t in 0..HORIZON {
            let now = t * 250;
            let capped = cap_from <= t && t < CAP_TO;
            let c = if capped { CAP_U } else { BIG };
            let paused = pause_at > 0 && pause_at <= t && t < pause_at + PAUSE_LEN;
            let w = if paused { WANT_LO } else { WANT_HI };
            let k = if jitter.is_some() {
                rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (rng >> 33) % 4
            } else {
                1
            };
            // What the next observe would see, for the property witnesses.
            let before = b.rate_bps();
            let md_before = b.last_md_ms;
            let over = b_prev > MD_ABOVE_MS;
            let clr = b_prev < AI_BELOW_MS;
            let due = md_before.is_none_or(|m| {
                now.saturating_sub(m) >= b_prev.clamp(MD_EVERY_MS, MD_SPACING_MAX_MS)
            });
            b.observe(now, Some(b_prev));
            let after = b.rate_bps();
            // NoOpCutNoStamp: an over-bound reading that is due and leaves
            // the rate where it was is a no-op cut; it must not stamp.
            if over && due && before.is_some() && after == before && b.last_md_ms != md_before {
                run.noop_stamped = true;
            }
            // FirstCutFromUse.
            if run.first_cut.is_none() && over && due && before.is_none() {
                run.first_cut = after;
            }
            // NoFallWhileClear.
            if let (true, Some(x), Some(y)) = (clr, before, after) {
                if y < x {
                    run.fell_clear = true;
                }
            }
            // NoLiftWhileBinding: a lift while the source wanted more than
            // the cap at the previous step.
            if before.is_some() && after.is_none() && clr && prev_want + 1 > c {
                run.lift_binding = true;
            }
            // The sends: control first, then the source fills what R leaves.
            let r_units = after.map(|r| (r / UNIT_BPS).floor() as u64);
            let media = r_units.map_or(w, |r| w.min(r.saturating_sub(k)));
            let sent = k + media;
            assert!(b.take(now, Class::Control, sent as f64 * UNIT_BITS));
            let q2 = (q + sent).saturating_sub(c);
            let wait = q2 * 250 / c;
            // NotPinned: under the cap, clear, the source wanting more, R
            // under half the cap: for too many steps in a row is a pin.
            let pin = capped
                && clr
                && after.is_some_and(|r| {
                    r / UNIT_BPS + 1.0 < w as f64 && r / UNIT_BPS * 2.0 < c as f64
                });
            pinned = if pin { pinned + 1 } else { 0 };
            run.max_pinned = run.max_pinned.max(pinned);
            // AgeBound: settled under the cap, outside a pause and its
            // settling.
            let settling =
                pause_at > 0 && t >= pause_at + PAUSE_LEN && t < pause_at + PAUSE_LEN + SETTLE_T;
            if capped && t >= cap_from + SETTLE_T && !paused && !settling {
                run.max_wait = run.max_wait.max(wait);
            }
            run.rate_at.push(after);
            q = q2;
            b_prev = wait;
            prev_want = w;
        }
        run
    }

    /// Every onset (inside and after the first second) with and without a
    /// pause, and some jittered control: the model's whole scenario space.
    fn scenarios() -> Vec<Run> {
        let mut v = Vec::new();
        for cap_from in [2, 6] {
            for pause_at in [0, 24, 40] {
                v.push(plant(cap_from, pause_at, None));
                for seed in 1..=6 {
                    v.push(plant(cap_from, pause_at, Some(seed)));
                }
            }
        }
        v
    }

    /// `TypeOK` (`EstimateRate.tla`): the rate is `None` or between `MIN_BPS`
    /// and four times the largest the plant offers.
    #[test]
    fn type_ok_the_rate_stays_in_range() {
        for run in scenarios() {
            for r in run.rate_at.iter().flatten() {
                assert!(*r >= MIN_BPS && *r <= 4.0 * BIG as f64 * UNIT_BPS, "{r}");
            }
        }
    }

    /// `FirstCutFromUse` (`EstimateRate.tla`): the first cut is not to the
    /// floor for want of a closed window: at least half the cap, in every
    /// scenario.
    #[test]
    fn first_cut_from_use_in_every_scenario() {
        let mut cut_any = false;
        for run in scenarios() {
            if let Some(c) = run.first_cut {
                cut_any = true;
                assert!(c / UNIT_BPS * 2.0 >= CAP_U as f64, "first cut {c}");
            }
        }
        assert!(cut_any, "the scenarios must reach a first cut");
    }

    /// `NoOpCutNoStamp` (`EstimateRate.tla`): in no scenario does a cut that
    /// leaves the rate where it was stamp its time.
    #[test]
    fn no_op_cut_no_stamp_in_every_scenario() {
        assert!(scenarios().iter().all(|r| !r.noop_stamped));
    }

    /// `NoFallWhileClear` (`EstimateRate.tla`): a reading under the clear
    /// bound never lowers a rate in force (a lift is not a fall).
    #[test]
    fn no_fall_while_clear_in_every_scenario() {
        assert!(scenarios().iter().all(|r| !r.fell_clear));
    }

    /// `NotPinned` (`EstimateRate.tla`): under a cap the source exceeds,
    /// clear, a rate under half the cap does not stay there for `PinT` steps.
    #[test]
    fn not_pinned_under_a_cap_in_every_scenario() {
        for run in scenarios() {
            assert!(
                run.max_pinned < PIN_T,
                "pinned for {} steps",
                run.max_pinned
            );
        }
    }

    /// `NoLiftWhileBinding` (`EstimateRate.tla`): the budget never lifts at a
    /// reading where the source wanted more than the cap.
    #[test]
    fn no_lift_while_binding_in_every_scenario() {
        assert!(scenarios().iter().all(|r| !r.lift_binding));
    }

    /// `LiftsAfterCap` (`EstimateRate.tla`): `LiftBy` steps after the cap
    /// ends the budget is lifted.
    #[test]
    fn lifts_after_cap_in_every_scenario() {
        for run in scenarios() {
            for t in (CAP_TO + LIFT_BY)..HORIZON {
                assert_eq!(run.rate_at[t as usize], None, "still in force at step {t}");
            }
        }
    }

    /// `AgeBound` (`EstimateRate.tla`): settled under the cap (16 steps after
    /// an onset or a pause's end) the reading stays under 400 ms.
    #[test]
    fn age_bound_settled_under_the_cap_in_every_scenario() {
        for run in scenarios() {
            assert!(run.max_wait < 400, "settled wait {} ms", run.max_wait);
        }
    }

    /// A carrier's claimed rate (`set_ceiling`) keeps a budget in force at
    /// once and holds `R` at or under it however the readings fall, a lift
    /// never leaves it unlimited, and a claim that is not a positive finite
    /// number is no claim.
    #[test]
    fn a_ceiling_bounds_the_rate_and_keeps_a_budget_in_force() {
        let mut b = BudgetCore::default();
        b.set_ceiling(0, Some(100_000.0));
        assert_eq!(b.rate_bps(), Some(100_000.0));
        for i in 0..400u64 {
            let age = [Some(0), Some(1_000), None, Some(50)][(i % 4) as usize];
            b.observe(250 * (i + 1), age);
            let r = b.rate_bps().expect("a budget is always in force");
            assert!(r <= 100_000.0 + 1e-6, "never above the claim: {r}");
            assert!(r > 0.0);
        }
        // A lower claim pulls the rate down at once.
        b.set_ceiling(200_000, Some(40_000.0));
        assert!(b.rate_bps().unwrap() <= 40_000.0 + 1e-6);
        assert_eq!(b.ceiling(), Some(40_000.0));
        // No claim: the ceiling is gone (the rate stays where it is).
        for bad in [
            Some(0.0),
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
            None,
        ] {
            b.set_ceiling(200_001, bad);
            assert_eq!(b.ceiling(), None, "{bad:?}");
        }
    }

    /// The adapter hands the call the pacer's reading as the call's budget,
    /// with its age on the node's clock, and nothing before the pacer has
    /// published.
    #[tokio::test]
    async fn the_call_gauges_adapter_maps_the_pacer_reading_and_its_age() {
        use crate::mesh::driver::ManualClock;
        use crate::mesh::link::mem::MemNet;
        let clock = Arc::new(ManualClock::new(0));
        let (tx, rx) = watch::channel(BudgetReading::default());
        let layer: Arc<dyn LinkLayer> = MemNet::new(1).node([1; 16]);
        let g = MeshCallGauges::new(rx, layer, clock.clone());
        assert_eq!(g.budget(), None, "nothing published yet");
        tx.send_replace(BudgetReading {
            at_ms: 1_000,
            rate_bps: Some(500_000),
            floor_bps: 64_000,
            media_bps: Some(450_000),
            backlog_ms: Some(300),
            ..BudgetReading::default()
        });
        clock.advance(1_250);
        assert_eq!(
            g.budget(),
            Some(CallBudget {
                rate_bps: Some(500_000.0),
                media_bps: Some(450_000.0),
                stall: false,
                backlog_ms: Some(300),
                age_ms: 250,
            })
        );
        clock.advance(3_750);
        assert_eq!(g.budget().unwrap().age_ms, 4_000, "the reading ages");
        tx.send_replace(BudgetReading {
            at_ms: 5_000,
            floor_bps: 64_000,
            backlog_ms: Some(900),
            stall: true,
            ..BudgetReading::default()
        });
        let b = g.budget().unwrap();
        assert_eq!((b.rate_bps, b.media_bps, b.stall), (None, None, true));
        assert_eq!(b.age_ms, 0);
    }

    /// The adapter reads each link's round trip and queue delay from the link
    /// layer, per link; a link the layer does not hold reads `None`.
    #[tokio::test]
    async fn the_call_gauges_adapter_reads_rtt_and_queue_age_per_link() {
        use crate::mesh::driver::ManualClock;
        use crate::mesh::link::mem::MemNet;
        let net = MemNet::new(2);
        let node = net.node([1; 16]);
        node.set_link_gauges(LinkHandle(1), Some(40), Some(120));
        node.set_link_gauges(LinkHandle(2), Some(80), None);
        let (_tx, rx) = watch::channel(BudgetReading::default());
        let g = MeshCallGauges::new(rx, node, Arc::new(ManualClock::new(0)));
        assert_eq!(g.rtt_ms(LinkHandle(1)), Some(40.0));
        assert_eq!(g.queue_age_ms(LinkHandle(1)), Some(120.0));
        assert_eq!(g.rtt_ms(LinkHandle(2)), Some(80.0));
        assert_eq!(g.queue_age_ms(LinkHandle(2)), None);
        assert_eq!(g.rtt_ms(LinkHandle(3)), None);
        assert_eq!(g.queue_age_ms(LinkHandle(3)), None);
    }

    /// Would catch: a budget that goes back to what got through in a queue long ago when a
    /// single picture makes one for a moment, and a camera that is told there is no room
    /// for it on a free line.
    #[test]
    fn a_moments_queue_does_not_bring_back_an_old_measure() {
        let mut b = BudgetCore::default();
        for t in (0..30_000u64).step_by(100) {
            // Hardly anything gets through at first; then a megabit is sent and comes.
            let start = t < 1_000;
            let (bits, through) = if start { (3e4, 3e5) } else { (1e5, 1e6) };
            // Every two seconds a large picture, for less than a tenth of one.
            let now_ms = match t {
                0..1_000 => 200,
                _ if t % 2_000 == 0 => 60,
                _ => 5,
            };
            let line = LineReading {
                queue_ms: if start { 200 } else { 0 },
                now_ms,
                through_bps: Some(through),
                limited: true,
                ..LineReading::default()
            };
            assert!(b.take(t, Class::Audio, bits));
            b.observe_line(t, &line);
            if t > 8_000 {
                let r = b.rate.unwrap().max(b.before.unwrap_or(0.0));
                assert!(r > 1e6, "at {t}: {r}");
            }
        }
    }

    /// An app that sends 200 kbit/s, on a line that is silent for a second. Where all is
    /// there at once then, the line stood still, and there is no limit as before; where a
    /// queue is behind the silence, it is full. Would catch: a budget made of what little
    /// the app sent (#1273); and one that is lifted on a line that has become narrow.
    #[test]
    fn after_a_silence_the_rate_is_what_it_was_unless_a_queue_is_behind_it() {
        for narrow in [false, true] {
            let mut b = BudgetCore::default();
            for t in (0..9_000u64).step_by(100) {
                assert!(b.take(t, Class::Audio, 20_000.0));
                let silent = (5_600..6_000).contains(&t);
                let queue_ms = match t {
                    5_600..6_000 => t - 5_000,
                    6_000.. if narrow => 700,
                    _ => 0,
                };
                let line = LineReading {
                    queue_ms,
                    now_ms: queue_ms,
                    through_bps: Some(2.0e5),
                    silent,
                    ..LineReading::default()
                };
                b.observe_line(t, &line);
                match t {
                    0..5_600 => assert_eq!(b.rate_bps(), None, "at {t}"),
                    5_600..6_000 => assert!(b.rate_bps().is_some(), "at {t}"),
                    _ => assert_eq!(b.rate_bps().is_some(), narrow, "at {t}"),
                }
            }
        }
    }

    /// Would catch: a budget that is lifted because a camera makes little, which does so
    /// because it is held to it (#1259, the four calls on 5 Mbit/s).
    #[test]
    fn a_budget_a_camera_is_held_to_is_not_lifted() {
        let mut b = BudgetCore::default();
        let mut lifted = None;
        for t in (0..40_000u64).step_by(100) {
            let full = t < 1_000;
            let line = LineReading {
                queue_ms: if full { 200 } else { 0 },
                now_ms: if full { 200 } else { 0 },
                through_bps: Some(if full { 1.0e6 } else { 1.0e5 }),
                limited: t < 20_000,
                ..LineReading::default()
            };
            assert!(b.take(t, Class::Audio, 10_000.0));
            b.observe_line(t, &line);
            if t > 1_000 && b.rate_bps().is_none() {
                lifted = lifted.or(Some(t));
            }
        }
        assert_eq!(lifted, Some(20_000));
    }

    /// A line of `carries` bits/s whose queue holds seconds, fed by an encoder that
    /// wants `wants` and does as it is told, or doesn't. Its far end reports every
    /// 50 ms while anything comes through. The rate at each tenth of a second, and how
    /// long the queue was then.
    fn on_a_line(
        carries: f64,
        wants: impl Fn(u64) -> f64,
        obeys: bool,
        ms: u64,
        dead: std::ops::Range<u64>,
    ) -> Vec<(Option<f64>, u64)> {
        let mut b = BudgetCore::default();
        let (mut queue, mut waiting) = (0.0f64, 0.0f64);
        let mut stood: VecDeque<u64> = VecDeque::new();
        let mut out = Vec::new();
        for t in 0..ms {
            let told = b.rate_bps().unwrap_or(f64::MAX);
            let rate = if obeys {
                wants(t).min(told * 0.9)
            } else {
                wants(t)
            };
            waiting = (waiting + rate / 1_000.0).min(carries);
            // Sound: 100 bytes and what carries them, fifty times a second.
            if t.is_multiple_of(20) {
                assert!(b.take(t, Class::Audio, 2_600.0), "the sound never waits");
                queue += 2_600.0;
            }
            while waiting >= 10_000.0 && b.take(t, Class::Video, 10_000.0) {
                waiting -= 10_000.0;
                queue += 10_000.0;
            }
            let through = if dead.contains(&t) {
                0.0
            } else {
                carries / 1_000.0
            };
            queue = (queue - through).max(0.0);
            let is = (queue / carries * 1_000.0) as u64;
            if t.is_multiple_of(50) {
                stood.push_back(is);
                if stood.len() > 7 {
                    stood.pop_front();
                }
            }
            if t.is_multiple_of(100) && t > 0 {
                let line = if dead.contains(&t) && t > dead.start + 600 {
                    let silent = t - dead.start;
                    LineReading {
                        queue_ms: silent,
                        now_ms: silent,
                        silent: true,
                        ..LineReading::default()
                    }
                } else {
                    LineReading {
                        queue_ms: stood.iter().copied().min().unwrap(),
                        now_ms: is,
                        lost: 0,
                        through_bps: Some(if is > 0 { carries } else { rate.min(carries) }),
                        silent: false,
                        limited: false,
                    }
                };
                b.observe_line(t, &line);
                out.push((b.rate_bps(), is));
            }
        }
        out
    }

    /// CIRISServer#1130, with an encoder that obeys and with one that doesn't. Would
    /// catch: a queue that stands for good, for what always stands passes for the
    /// line's own length; and a line whose rate is lost after a cut.
    #[test]
    fn a_full_line_is_emptied_and_used_whoever_feeds_it() {
        for obeys in [true, false] {
            for carries in [5e6, 1e7, 2.5e7] {
                let run = on_a_line(
                    carries,
                    |_| 2.1e7f64.max(1.5 * carries),
                    obeys,
                    60_000,
                    0..0,
                );
                let later = &run[30..];
                let mut stood: Vec<u64> = later.iter().map(|(_, q)| *q).collect();
                stood.sort_unstable();
                let (mid, most) = (stood[stood.len() / 2], stood[stood.len() * 95 / 100]);
                assert!(
                    mid <= 60 && most <= 200,
                    "{carries} {obeys}: {mid}, {most} ms"
                );
                // And empty at least once in ten seconds.
                for w in later.chunks(100) {
                    assert!(
                        w.iter().any(|(_, q)| *q <= LINE_EMPTY_MS),
                        "{carries} {obeys}"
                    );
                }
                let mean = later.iter().map(|(r, _)| r.unwrap()).sum::<f64>() / later.len() as f64;
                assert!(
                    mean >= 0.8 * carries && mean <= 1.1 * carries,
                    "{carries}: {mean}"
                );
            }
        }
    }

    /// Would catch: a limit that is lifted while nothing comes through at all.
    #[test]
    fn a_line_on_which_nothing_comes_through_is_not_free() {
        let run = on_a_line(5e6, |_| 2.1e7, false, 45_000, 5_000..20_000);
        for (i, (rate, _)) in run.iter().enumerate().skip(20).take(170) {
            // A probe is a quarter over it for a moment.
            assert!(rate.is_some_and(|r| r <= 7.0e6), "{rate:?} at {i}");
        }
        // And back near what it carried, once what stood on it is gone.
        for (i, (rate, _)) in run.iter().enumerate().skip(300) {
            assert!(rate.is_some_and(|r| r >= 1.4e6), "{rate:?} at {i}");
        }
        let later = run[300..].iter().map(|(r, _)| r.unwrap()).sum::<f64>();
        assert!(later / (run.len() - 300) as f64 >= 3.8e6);
    }

    /// A quarter of a Mbit/s, sound beside it. Would catch: a piece that costs more than
    /// the bucket holds, so that no picture goes out on a slow line for good; and pieces
    /// that are not paid for.
    #[test]
    fn a_piece_larger_than_the_bucket_goes_and_is_paid_for() {
        let mut b = BudgetCore::default();
        let line = |queue_ms| LineReading {
            queue_ms,
            now_ms: queue_ms,
            lost: 0,
            through_bps: Some(3.0e5),
            silent: false,
            limited: false,
        };
        b.observe_line(0, &line(500));
        let (mut pieces, mut spent, mut had) = (0, 0.0, 0.0);
        for t in 1..20_000u64 {
            if t.is_multiple_of(100) {
                b.observe_line(t, &line(50));
            }
            if t.is_multiple_of(20) {
                assert!(b.take(t, Class::Audio, 1_300.0), "the sound never waits");
                spent += 1_300.0;
            }
            if b.wait_ms(t, Class::Video, 66_000.0) == Some(0) {
                assert!(b.take(t, Class::Video, 66_000.0));
                pieces += 1;
                spent += 66_000.0;
            }
            had += b.rate_bps().unwrap() / 1_000.0;
        }
        assert!(pieces >= 20, "{pieces} pieces");
        assert!(spent <= had * 1.05 + 66_000.0, "{spent} of {had}");
    }

    /// Would catch: a target that runs away from what is sent: 15,000,000 Mbit/s for a
    /// picture of 7.5.
    #[test]
    fn the_rate_does_not_run_away_from_what_is_sent() {
        // More than the line carries at first, so that a budget is in force; then
        // three quarters of it, with a queue now and then so that none is lifted.
        let wants = |t: u64| match t {
            0..3_000 => 1.5e7,
            t if t % 2_500 < 150 => 2.0e7,
            _ => 6.5e6,
        };
        let run = on_a_line(1e7, wants, false, 60_000, 0..0);
        let most = run.iter().filter_map(|(r, _)| *r).fold(0.0, f64::max);
        assert!(most <= 4.4e7, "{most}");
    }
}
