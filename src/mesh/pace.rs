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
//! | `Video` | waits on the bucket | 1024 units | source + 800 ms ([`VIDEO_STALE_MS`]) |
//! | `Bulk` | waits, in order, within the floor | 64 units | optional |
//!
//! A unit past its deadline is dropped at the dequeue and never sent
//! (`pace_stale`). A full queue drops its oldest unit (`pace_overflow`).
//! Control has no queue at all: it is never held, so there is nothing to
//! bound (the design's "Control 256" bound has no use).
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

use tokio::sync::mpsc;
use tokio::time::Instant;

pub use super::budget::Class;
use super::budget::{BudgetCore, BULK_UNIT_BITS, FLOOR_MIN_BPS};
use super::link::LinkHandle;

/// Audio queue bound, in units.
pub const AUDIO_QUEUE: usize = 64;
/// Video queue bound, in units.
pub const VIDEO_QUEUE: usize = 1_024;
/// Bulk queue bound, in units (whole items, not their 4 kbit charges).
pub const BULK_QUEUE: usize = 64;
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
    /// The lane it rides.
    pub lane: Lane,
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
            lane,
        }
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

/// What the pacer has done, per class (`[control, audio, video, bulk]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaceStats {
    /// Units sent.
    pub sent: [u64; 4],
    /// Units dropped past their deadline.
    pub stale: [u64; 4],
    /// Units dropped by a full queue.
    pub overflow: [u64; 4],
}

const fn idx(c: Class) -> usize {
    match c {
        Class::Control => 0,
        Class::Audio => 1,
        Class::Video => 2,
        Class::Bulk => 3,
    }
}

/// The pacer's pure core.
#[derive(Debug, Default)]
pub struct Pacer {
    budget: BudgetCore,
    audio: VecDeque<Queued>,
    video: VecDeque<Queued>,
    bulk: VecDeque<Queued>,
    /// Bits of the bulk head already charged (its units paid so far).
    bulk_paid: f64,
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
        }
    }

    const fn bound(c: Class) -> usize {
        match c {
            Class::Control => 0,
            Class::Audio => AUDIO_QUEUE,
            Class::Video => VIDEO_QUEUE,
            Class::Bulk => BULK_QUEUE,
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
        if let Some(out) = self.poll_bulk(now_ms) {
            return Some(out);
        }
        self.wake(now_ms)
    }

    fn pop_stale(&mut self, now_ms: u64, c: Class) -> Option<PaceOut> {
        let q = self.queue(c)?;
        if q.front()
            .is_some_and(|h| h.deadline_ms.is_some_and(|d| d <= now_ms))
        {
            let item = q.pop_front()?;
            if c == Class::Bulk {
                self.bulk_paid = 0.0;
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
        let bits = self.queue(c)?.front()?.bits();
        if self.budget.take(now_ms, c, bits) {
            let item = self.queue(c)?.pop_front()?;
            self.stats.sent[idx(c)] += 1;
            return Some(PaceOut::Send(item));
        }
        None
    }

    fn poll_bulk(&mut self, now_ms: u64) -> Option<PaceOut> {
        if let Some(out) = self.pop_stale(now_ms, Class::Bulk) {
            return Some(out);
        }
        let total = self.bulk.front()?.bits();
        // Charged in units of at most BULK_UNIT_BITS; sent when the last is
        // paid. A paid unit stays paid across polls.
        while self.bulk_paid < total {
            let step = (total - self.bulk_paid).min(BULK_UNIT_BITS);
            if !self.budget.take(now_ms, Class::Bulk, step) {
                return None;
            }
            self.bulk_paid += step;
        }
        self.bulk_paid = 0.0;
        let item = self.bulk.pop_front()?;
        self.stats.sent[idx(Class::Bulk)] += 1;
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
        if self.audio.is_empty() && self.video.is_empty() && self.bulk.is_empty() {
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
                consider(self.budget.wait_ms(now_ms, c, bits));
                consider(h.deadline_ms.map(|d| d.saturating_sub(now_ms)));
            }
        }
        if let Some(h) = self.bulk.front() {
            let step = (h.bits() - self.bulk_paid).min(BULK_UNIT_BITS);
            consider(self.budget.wait_ms(now_ms, Class::Bulk, step));
            consider(h.deadline_ms.map(|d| d.saturating_sub(now_ms)));
        }
        Some(PaceOut::Wake(now_ms + soonest.unwrap_or(REPOLL_MS)))
    }

    /// Fold the link layer's reading ([`EgressPort::egress_age_ms`]).
    pub fn observe(&mut self, now_ms: u64, egress_age_ms: Option<u64>) {
        self.budget.observe(now_ms, egress_age_ms);
    }

    /// The rate in force (bits/s), `None` when no budget is.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.budget.rate_bps()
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
// The driver.
// ---------------------------------------------------------------------------

/// The intake of a [`PacerTask`]: cloneable, never waits.
#[derive(Debug, Clone)]
pub struct PacerHandle {
    tx: mpsc::Sender<Queued>,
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
                PaceIntakeFull(q)
            }
        })
    }
}

/// The node's pacer task: wakes on [`PaceOut::Wake`], feeds
/// [`Pacer::observe`] from [`EgressPort::egress_age_ms`] every
/// [`OBSERVE_EVERY_MS`], and pushes `set_egress(R x over, floor, 800)` into
/// the link layer whenever it changes (old `follow_egress_budget`).
pub struct PacerTask {
    pacer: Pacer,
    port: Arc<dyn EgressPort>,
    sink: Arc<dyn PaceSink>,
    rx: mpsc::Receiver<Queued>,
}

impl PacerTask {
    /// A task and the handle that feeds it.
    #[must_use]
    pub fn new(port: Arc<dyn EgressPort>, sink: Arc<dyn PaceSink>) -> (Self, PacerHandle) {
        let (tx, rx) = mpsc::channel(INTAKE);
        (
            Self {
                pacer: Pacer::new(),
                port,
                sink,
                rx,
            },
            PacerHandle { tx },
        )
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

    async fn deliver(&self, out: PaceOut) -> Option<u64> {
        match out {
            PaceOut::Send(q) => self.sink.send(q).await,
            PaceOut::Drop { item, why } => self.sink.dropped(item, why),
            PaceOut::Wake(at) => return Some(at),
        }
        None
    }

    /// Poll until the pacer has nothing more to send now; the time it asked
    /// to be woken at, if units remain.
    async fn drain(&mut self, now: u64) -> Option<u64> {
        while let Some(out) = self.pacer.poll(now) {
            if let Some(at) = self.deliver(out).await {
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
                        if let Some(out) = self.pacer.offer(now, item) {
                            let _ = self.deliver(out).await;
                        }
                        now = ms(t0);
                        next = self.rx.try_recv().ok();
                    }
                }
                _ = observe.tick() => {
                    let now = ms(t0);
                    self.pacer.observe(now, self.port.egress_age_ms());
                    let (rate, floor) = self.levers();
                    if pushed != Some((rate, floor)) {
                        self.port.set_egress(rate, floor, VIDEO_STALE_MS);
                        pushed = Some((rate, floor));
                    }
                }
                () = tokio::time::sleep(sleep_for), if wake.is_some() => {}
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
        fn step(&mut self, t: u64, c: bool, a: bool, v: bool, nb: f64) {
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
            let bulk_waiting = self.p.queued(Class::Bulk) > 0;
            let mut bulk_gone = false;
            while let Some(out) = self.p.poll(now) {
                match out {
                    PaceOut::Send(q) => match q.class {
                        Class::Audio => aud_real = true,
                        Class::Video => vid_real = true,
                        Class::Bulk => bulk_gone = true,
                        Class::Control => {}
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
                w.step(t, x & 1 == 1, x & 2 == 2, x & 4 == 4, nb);
            }
            out.push(w);
        }
        // And everything on every step.
        let mut w = World::new();
        for t in 0..11 {
            w.step(t, true, true, true, 32_000.0);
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
        assert_eq!(pacer.stats().sent, [0, 1, 1, 1]);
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
                    let (class, bits, dl) = match splitmix(&mut s) % 4 {
                        0 => (Class::Audio, 2_000.0, Some(now + 400)),
                        1 => (Class::Video, 9_600.0, Some(now + 800)),
                        2 => (Class::Bulk, 4_000.0, None),
                        _ => (Class::Control, 8_000.0, None),
                    };
                    let mut u = unit_bits(class, bits);
                    u.deadline_ms = dl;
                    let _ = p.offer(now, u);
                    woken_at = None;
                }
                let nonempty =
                    p.queued(Class::Audio) + p.queued(Class::Video) + p.queued(Class::Bulk) > 0;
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
            let waiting = p.queued(Class::Audio) + p.queued(Class::Video) + p.queued(Class::Bulk);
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
}
