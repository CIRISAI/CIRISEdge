//! 45.3 — **the node's egress budget**: one sending rate `R` for everything
//! edge itself hands the uplink, set from the uplink's own delay, and served
//! in priority order (control > audio > video > bulk).
//!
//! Why one budget: under a whole-uplink cap every class edge holds back and
//! later releases comes back as a burst when its gate opens (video after a
//! drain, bulk after a yield), refilling the kernel's FIFO within seconds. A
//! single rate that every send draws from, with the lower classes yielding
//! first, keeps the queue short without gates.
//!
//! The signal is the call's uplink backlog (`av_call::uplink_backlog`: the
//! oldest unproved Channel message's age from its send, past the RTT floor,
//! least over every leg). Rate control is delay-based (45.3.1, model R35):
//! - over [`MD_ABOVE_MS`]: `R ← CUT_TO_DELIVERED × the uplink's delivery
//!   rate`, estimated from the backlog's slope over the last second (used /
//!   (1 + queue-delay growth)), `R × MD_FACTOR` with no history yet; at most once per
//!   the backlog's depth, clamped to `[MD_EVERY_MS, MD_SPACING_MAX_MS]`: a cut shows in the reading only once the
//!   queue ahead of it has drained, so a second cut sooner than that cuts
//!   for the same queue twice (the bench: cutting every 500 ms swung the
//!   FIFO 0 → 3.4 s → 0 every ~12 s);
//! - under [`AI_BELOW_MS`]: `R ← R + max(AI_FLOOR_BPS, R / AI_DIVISOR)` for
//!   the first [`PROBE_AFTER_MS`], then `R × PROBE_FACTOR` a reading, so a
//!   lifted cap is found within about 1.5 s and a held one is probed near
//!   what gets through (no forced lift: it fired inside a held cap);
//! - between: hold.
//!
//! No budget is in force until the first reading over [`MD_ABOVE_MS`]
//! (`rate_bps` is `None`: nothing is held); it starts at what edge was
//! handing the uplink then, decreased once. It is lifted again once the
//! backlog has read under [`AI_BELOW_MS`] for [`LIFT_AFTER_MS`] while edge
//! used less than [`LIFT_USE_RATIO`] of it.
//!
//! Serving: a token bucket at `R`, [`DEPTH_MS`] deep. Control is always taken
//! (it may drive the bucket negative: it is never held, but its bytes
//! count). Audio needs the bucket at or above 0, video above
//! [`VIDEO_RESERVE_MS`] of `R` (room kept for audio), bulk above
//! [`BULK_RESERVE_MS`] (room kept for both): so under a short budget bulk
//! waits first, then video, and audio last.
//!
//! **The floor** (CC review): strict priority starved bulk (it waited up to
//! a minute, then went as a burst). Bulk now has its own share of `R`:
//! [`FLOOR_SHARE`] of it, at least [`FLOOR_MIN_BPS`], paced by a second
//! bucket ([`FLOOR_DEPTH_MS`] deep). A bulk send goes when the main bucket
//! has room above the bulk reserve OR the floor bucket is not in debt; either
//! way its bits come out of the main bucket too, so the media classes yield
//! that share. Bulk waiters are served in order, and a bulk send never
//! waits past the floor's pace, so nothing is held to be released at once.
//!
//! **The send class** (CC review): an identity-plane send is FIRST class
//! (charged like control, never held) unless the code that built it knows
//! it is bulk and says so ([`sending_as`]); a send with no class is FIRST.
//!
//! Pure state with the clock passed in ([`BudgetCore`]); [`EgressBudget`] is
//! its shared, wall-clocked wrapper.

use std::sync::Mutex;
use std::time::{Duration, Instant};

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
/// 45.4 (item 3, the child report; model R35b's pick) — a cut lands at
/// most this share of the reported delivered rate (the best direct child's
/// delivered fraction times what the wire carried)...
pub const REPORT_CUT_TO_DELIVERED: f64 = 0.95;
/// ...a clear budget with a fresh report probes by this factor a reading...
pub const REPORT_PROBE_FACTOR: f64 = 1.5;
/// ...up to this multiple of the reported delivered rate...
pub const REPORT_PROBE_CAP: f64 = 2.0;
/// ...and a report this old (ms) is no report: the delay rule alone.
pub const REPORT_FRESH_MS: u64 = 1_000;
/// 45.3.1 (R35) — clear this long (ms), the rate probes upward...
pub const PROBE_AFTER_MS: u64 = 250;
/// ...by this factor a reading: under a held cap the probe stays near what
/// gets through; after a lift it reaches demand within about 1.5 s.
pub const PROBE_FACTOR: f64 = 1.1;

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
}

/// 45.3 (CC review) — an identity-plane send's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendClass {
    /// Never held: charged and counted like call control. The default.
    First,
    /// Waits on the budget, within the floor.
    Bulk,
}

tokio::task_local! {
    static SEND_CLASS: SendClass;
    static SEND_FAMILY: &'static str;
}

/// Run `send` as a `class` send: the transport reads it at the send.
pub async fn sending_as<F: std::future::Future>(class: SendClass, send: F) -> F::Output {
    SEND_CLASS.scope(class, send).await
}

/// [`sending_as`], naming the send's family: the `av_plane` label its bytes
/// are counted under when it rides FIRST (a family prefix, never content).
pub async fn sending_as_family<F: std::future::Future>(
    class: SendClass,
    family: &'static str,
    send: F,
) -> F::Output {
    SEND_CLASS
        .scope(class, SEND_FAMILY.scope(family, send))
        .await
}

/// The family of the send in progress, as [`sending_as_family`] named it.
#[must_use]
pub fn current_send_family() -> Option<&'static str> {
    SEND_FAMILY.try_with(|f| *f).ok()
}

/// The class of the send in progress: what [`sending_as`] said, else FIRST
/// (a send nobody classed is never filed as bulk).
#[must_use]
pub fn current_send_class() -> SendClass {
    SEND_CLASS.try_with(|c| *c).unwrap_or(SendClass::First)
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
    readings: std::collections::VecDeque<(u64, u64)>,
    /// 45.4 — the children's reported delivered rate (bits/s) and when it
    /// was set.
    reported: Option<(u64, f64)>,
}

#[allow(clippy::cast_precision_loss)] // ms spans and bits, far under 2^52
impl BudgetCore {
    fn refill(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.win_start_ms) >= 1_000 {
            let span = now_ms.saturating_sub(self.win_start_ms) as f64 / 1_000.0;
            self.used_bps = self.win_bits / span;
            self.control_bps = self.win_control / span;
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
    pub fn observe(&mut self, now_ms: u64, backlog_ms: Option<u64>) {
        self.refill(now_ms);
        let b = backlog_ms.unwrap_or(0);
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
                let from = self.rate.unwrap_or_else(|| self.used_bps.max(MIN_BPS));
                let mut cut = self
                    .delivered_estimate()
                    .map_or(from * MD_FACTOR, |d| d * CUT_TO_DELIVERED);
                // 45.4 — LOWER-ONLY: the report can only bring a cut lower,
                // and only of a budget already in force (it never makes one).
                if self.rate.is_some() {
                    if let Some(d) = self.fresh_reported(now_ms) {
                        cut = cut.min(d * REPORT_CUT_TO_DELIVERED);
                    }
                }
                self.rate = Some(cut.min(from).max(MIN_BPS));
                self.last_md_ms = Some(now_ms);
                self.tokens = self.tokens.min(0.0);
            }
        } else if b < AI_BELOW_MS {
            let since = *self.clear_since.get_or_insert(now_ms);
            if let Some(r) = self.rate {
                let clear_for = now_ms.saturating_sub(since);
                let unused = self
                    .used_against
                    .is_some_and(|was| self.used_bps < was * LIFT_USE_RATIO);
                if clear_for >= LIFT_AFTER_MS && unused {
                    self.rate = None;
                    self.tokens = 0.0;
                } else if clear_for >= PROBE_AFTER_MS {
                    // R35 — no forced lift (it fired inside a held cap and
                    // made the sawtooth): a probe, quick enough to find the
                    // stream again after a lift. 45.4: with a fresh report,
                    // ×1.5 a reading up to twice what the children say gets
                    // through (never below today's step's start, R); with
                    // none, today's ×1.1.
                    self.rate = Some(match self.fresh_reported(now_ms) {
                        Some(d) => (r * REPORT_PROBE_FACTOR).min(d * REPORT_PROBE_CAP).max(r),
                        None => r * PROBE_FACTOR,
                    });
                } else {
                    self.rate = Some(r + (r / AI_DIVISOR).max(AI_FLOOR_BPS));
                }
            }
        } else {
            self.clear_since = None;
        }
    }

    /// 45.4 — set the children's reported delivered rate (bits/s) now, or
    /// none (no fresh report).
    pub fn set_reported_delivered(&mut self, now_ms: u64, bps: Option<f64>) {
        self.reported = bps
            .filter(|b| b.is_finite() && *b >= 0.0)
            .map(|b| (now_ms, b));
    }

    /// 45.4 — the reported delivered rate, if set within
    /// [`REPORT_FRESH_MS`].
    fn fresh_reported(&self, now_ms: u64) -> Option<f64> {
        self.reported
            .filter(|(at, _)| now_ms.saturating_sub(*at) <= REPORT_FRESH_MS)
            .map(|(_, b)| b)
    }

    /// R35 — the uplink's delivery rate estimated from the backlog's slope:
    /// queued delay growing by `g` seconds a second means it delivers
    /// `used / (1 + g)`. `None` with too short a history or no use measured.
    #[allow(clippy::cast_precision_loss)]
    fn delivered_estimate(&self) -> Option<f64> {
        let (t0, b0) = *self.readings.front()?;
        let (t1, b1) = *self.readings.back()?;
        let span = t1.saturating_sub(t0);
        if span < 500 || self.used_bps <= 0.0 {
            return None;
        }
        let growth = (b1 as f64 - b0 as f64) / span as f64;
        Some(self.used_bps / (1.0 + growth.max(-0.5)))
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
            (Some(r), Class::Audio) => self.tokens >= 0.0 || self.tokens + r * 0.02 >= bits,
            (Some(r), Class::Video) => self.tokens - bits >= r * VIDEO_RESERVE_MS / 1_000.0,
            (Some(r), Class::Bulk) => {
                if self.tokens - bits >= r * BULK_RESERVE_MS / 1_000.0 {
                    true
                } else {
                    via_floor = self.floor_tokens >= 0.0;
                    via_floor
                }
            }
        };
        if ok {
            if self.rate.is_some() {
                self.tokens -= bits;
                if via_floor {
                    self.floor_tokens -= bits;
                }
            }
            self.win_bits += bits;
            if class == Class::Control {
                self.win_control += bits;
            }
        }
        ok
    }

    /// The rate in force, `None` when no budget is.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.rate
    }

    /// 45.4 — whether the last backlog reading was clear (under
    /// [`AI_BELOW_MS`]): the budget probes, and nothing needs pacing.
    #[must_use]
    pub fn reads_clear(&self) -> bool {
        self.readings.back().is_none_or(|(_, b)| *b < AI_BELOW_MS)
    }

    /// The bulk floor under a rate `r` (bits/s).
    #[must_use]
    pub fn floor_of(r: f64) -> f64 {
        (r * FLOOR_SHARE).max(FLOOR_MIN_BPS)
    }

    /// What the rate leaves media after control (bits/s), `None` when no
    /// budget is in force.
    #[must_use]
    pub fn media_bps(&self) -> Option<f64> {
        self.rate.map(|r| (r - self.control_bps).max(0.0))
    }
}

/// The node's egress budget, shared by its calls and its transport.
#[derive(Debug)]
pub struct EgressBudget {
    t0: Instant,
    core: Mutex<BudgetCore>,
    /// Bulk waiters, served in arrival order (tokio's mutex is FIFO).
    bulk_queue: tokio::sync::Mutex<()>,
}

impl Default for EgressBudget {
    fn default() -> Self {
        Self {
            t0: Instant::now(),
            core: Mutex::new(BudgetCore::default()),
            bulk_queue: tokio::sync::Mutex::new(()),
        }
    }
}

impl EgressBudget {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn core(&self) -> std::sync::MutexGuard<'_, BudgetCore> {
        self.core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Fold a backlog reading (a call's watch tick).
    pub fn observe(&self, backlog_ms: Option<u64>) {
        let now = self.now_ms();
        self.core().observe(now, backlog_ms);
    }

    /// Take `bytes` on the wire for `class` now (see [`BudgetCore::take`]).
    pub fn take(&self, class: Class, bytes: usize) -> bool {
        let now = self.now_ms();
        #[allow(clippy::cast_precision_loss)]
        let bits = bytes as f64 * 8.0;
        self.core().take(now, class, bits)
    }

    /// A bulk send of `bytes`: waits, in arrival order, until the budget
    /// serves it. The floor always serves it within its pace, so there is no
    /// give-up and nothing goes as a burst. Returns whether it waited.
    pub async fn wait_bulk(&self, bytes: usize) -> bool {
        let _turn = self.bulk_queue.lock().await;
        let mut waited = false;
        while !self.take(Class::Bulk, bytes) {
            waited = true;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        waited
    }

    /// The rate in force (bits/s), `None` when no budget is.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.core().rate_bps()
    }

    /// What the rate leaves media after control (bits/s), `None` when no
    /// budget is in force.
    #[must_use]
    pub fn media_bps(&self) -> Option<f64> {
        self.core().media_bps()
    }

    /// 45.4 — [`BudgetCore::set_reported_delivered`], now.
    pub fn set_reported_delivered(&self, bps: Option<f64>) {
        let now = self.now_ms();
        self.core().set_reported_delivered(now, bps);
    }

    /// 45.4 — [`BudgetCore::reads_clear`].
    #[must_use]
    pub fn reads_clear(&self) -> bool {
        self.core().reads_clear()
    }
}

#[cfg(test)]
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

    /// R35 (`budget_sim.py`) — a cut lands near what the uplink delivers,
    /// read from the backlog's slope: the queue delay growing 0.5 s a second
    /// under 900 kbit/s of use means the uplink delivers ~600 kbit/s, and the
    /// cut sets R to 0.95 of that, not 0.7 of R. Mutation: cutting by
    /// MD_FACTOR alone lands at 630 kbit/s and sawtooths under the cap.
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
        assert!(
            (r - delivered * CUT_TO_DELIVERED).abs() < 1.0,
            "{r} vs {}",
            delivered * CUT_TO_DELIVERED
        );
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
        let mut window: std::collections::VecDeque<(u64, f64)> = std::collections::VecDeque::new();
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

    /// A budget in force, 1 Mbit/s used, the backlog read clear for the
    /// last second, then over the cut bound: the delay rule's cut.
    fn engaged(reported: Option<f64>) -> BudgetCore {
        let mut b = BudgetCore::default();
        // Use over a second, so `used_bps` is measured.
        for t in (0..=1_000u64).step_by(10) {
            let _ = b.take(t, Class::Control, 10_000.0);
        }
        b.observe(1_000, Some(0));
        b.observe(1_250, Some(900));
        assert!(b.rate_bps().is_some(), "in force");
        for t in (1_250..=2_250u64).step_by(10) {
            let _ = b.take(t, Class::Control, 10_000.0);
        }
        b.set_reported_delivered(2_250, reported);
        b.observe(2_250, Some(900));
        b
    }

    /// **45.4 (item 3) — the report is LOWER-ONLY.** A liar's report (far
    /// above what was sent) leaves the cut exactly the delay rule's; an
    /// under-reporter (nothing received) lowers it only to the floor; a
    /// stale report (over 1 s) is no report; and a report never creates a
    /// budget (with none in force the first cut is the delay rule's, report
    /// or not). Mutation: `max` for `min` lets the liar raise the cut.
    #[test]
    fn a_report_only_lowers_the_budget_and_never_makes_one() {
        let delay = engaged(None).rate_bps().expect("cut");
        let liar = engaged(Some(1e9)).rate_bps().expect("cut");
        assert!(
            (liar - delay).abs() < 1.0,
            "liar {liar} vs the delay rule {delay}"
        );
        let under = engaged(Some(0.0)).rate_bps().expect("cut");
        assert!((under - MIN_BPS).abs() < 1.0, "to the floor: {under}");
        let lower = engaged(Some(delay / 2.0)).rate_bps().expect("cut");
        assert!(
            (lower - (delay / 2.0 * REPORT_CUT_TO_DELIVERED).max(MIN_BPS)).abs() < 1.0,
            "{lower}"
        );
        // Stale: set 1.5 s before the cut.
        let mut b = BudgetCore::default();
        for t in (0..=1_000u64).step_by(10) {
            let _ = b.take(t, Class::Control, 10_000.0);
        }
        b.observe(1_000, Some(0));
        b.observe(1_250, Some(900));
        for t in (1_250..=2_250u64).step_by(10) {
            let _ = b.take(t, Class::Control, 10_000.0);
        }
        b.set_reported_delivered(750, Some(0.0));
        b.observe(2_250, Some(900));
        assert!((b.rate_bps().unwrap() - delay).abs() < 1.0, "stale ignored");
        // Never creates: the first cut, a report of nothing beside it.
        let first = |r: Option<f64>| {
            let mut b = BudgetCore::default();
            for t in (0..=1_000u64).step_by(10) {
                let _ = b.take(t, Class::Control, 10_000.0);
            }
            b.observe(1_000, Some(0));
            b.set_reported_delivered(1_250, r);
            b.observe(1_250, Some(900));
            b.rate_bps()
        };
        assert_eq!(first(Some(0.0)), first(None));
        let mut none = BudgetCore::default();
        none.set_reported_delivered(0, Some(0.0));
        none.observe(0, Some(0));
        none.observe(250, Some(50));
        assert_eq!(none.rate_bps(), None, "no budget from a report");
    }

    /// 45.4 (model R35b's pick) — clear, with a fresh report, the probe is
    /// ×1.5 a reading up to twice the reported delivered rate (never down);
    /// with none, today's ×1.1. An over-reporter gets no more than a child
    /// that received everything sent it (the fraction is capped at 1
    /// upstream, so `d` is at most what the wire carried).
    #[test]
    fn a_clear_budget_with_a_report_probes_by_half_up_to_twice_delivered() {
        let probe = |reported: Option<f64>| {
            let mut b = engaged(None);
            let r0 = b.rate_bps().unwrap();
            b.set_reported_delivered(2_300, reported);
            b.observe(2_300, Some(0));
            b.observe(2_600, Some(0));
            (r0, b.rate_bps().unwrap())
        };
        let (r0, plain) = probe(None);
        let after_ai = |r: f64| r + (r / AI_DIVISOR).max(AI_FLOOR_BPS);
        assert!((plain - after_ai(r0) * PROBE_FACTOR).abs() < 1.0, "{plain}");
        let (_, wide) = probe(Some(10.0 * r0));
        assert!(
            (wide - after_ai(r0) * REPORT_PROBE_FACTOR).abs() < 1.0,
            "{wide}"
        );
        let (_, capped) = probe(Some(0.6 * r0));
        assert!(
            (capped - (0.6 * r0 * REPORT_PROBE_CAP).max(after_ai(r0))).abs() < 1.0,
            "{capped}"
        );
    }
}
