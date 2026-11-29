//! v44 — the operator's telemetry: what a loaded node can say about itself
//! without off-node export (`docs/TELEMETRY_CATALOGUE.md`).
//!
//! # The bundle's rules
//!
//! [`TELEMETRY_CATALOGUE`] holds one row for every
//! [`EdgeMetricsBundle`](crate::observability::EdgeMetricsBundle) field: its
//! `ciris.edge.*` name, kind, unit, bounded labels and exposure. A host renders
//! these names however it likes; edge has no `metrics` facade, no recorder and
//! no exporter, and the catalogue is what a recorder would `describe`.
//!
//! - **A hot path gets an atomic.** [`AtomicHistogram`] and the gauges here are
//!   lock-free and allocate nothing, so the event path can afford them.
//! - **A missing series is not 0.** Every closed label is present at zero from
//!   the first snapshot, so a series that is absent is a build that does not
//!   have it, and 0 is a thing that did not happen.
//! - **A liveness signal shares no lock with I/O.** [`LoopName`] stamps are one
//!   atomic store, on the loop's own cadence and never per event, so an age
//!   says the loop turned and says nothing of the traffic through it.
//! - **Shaping's secret stays secret.** Real frames and row wait are not a live
//!   counter here: they go through [`ShapingWindows`], flushed once per window
//!   W, per class, rounded, and only for a class holding at least
//!   [`SHAPING_CLASS_FLOOR`] links. With fewer an aggregate is a per-peer
//!   series, so the window is dropped and counted as withheld.
//! - **No peer in a label.** No field names a peer, a link or a room, with the
//!   two old exceptions the catalogue marks [`LabelValues::PeerKeyed`], and both
//!   are operator-only. v45.1.7 made one more, by decision: `call_legs`
//!   ([`LabelValues::CallLeg`], [`call_legs`]), live calls only and capped.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::observability::{self as obs, HistogramSnapshot};
use crate::replication::EnvelopeKind;

#[path = "telemetry/call_legs.rs"]
pub mod call_legs;

/// A closed label set: an enum whose tokens are the only values a label takes.
macro_rules! closed_set {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $variant:ident = $token:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$vm])* $variant),+ }

        impl $name {
            /// Every value, in order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            /// Every token, in order.
            pub const TOKENS: &'static [&'static str] = &[$($token),+];
            /// How many values.
            pub const COUNT: usize = Self::TOKENS.len();

            /// The stable label token.
            #[must_use]
            pub const fn token(self) -> &'static str {
                Self::TOKENS[self as usize]
            }
        }
    };
}

closed_set!(
    /// What the Reticulum event loop was doing. Timer arms are here because
    /// they run on the same task: a slow announce tick holds every frame
    /// behind it, the same as a slow frame.
    EventLabel {
        /// An announce received.
        Announce = "announce",
        /// A link came up.
        LinkEstablished = "link_established",
        /// A link proved its identity.
        LinkIdentified = "link_identified",
        /// A message or link data frame.
        Frame = "frame",
        /// A request frame.
        Request = "request",
        /// An inbound or outbound Resource finished.
        ResourceCompleted = "resource_completed",
        /// A Resource's progress or start.
        ResourceProgress = "resource_progress",
        /// A Resource advertised.
        ResourceAdvertised = "resource_advertised",
        /// A Resource failed.
        ResourceFailed = "resource_failed",
        /// A link closed.
        LinkClosed = "link_closed",
        /// A link went stale.
        LinkStale = "link_stale",
        /// A direct-link event.
        DirectLink = "direct_link",
        /// A peer's congestion report.
        PeerCongested = "peer_congested",
        /// Any other node event.
        Other = "other",
        /// A keying outcome applied, with the frames that waited on it.
        KeyingApplied = "keying_applied",
        /// An A/V attribution check landing from off the loop, with the
        /// frames that waited on it.
        AvVerdict = "av_verdict",
        /// The attribution and deferred-handshake tick.
        AttributionTick = "attribution_tick",
        /// The link-pool and inbound reapers.
        PoolTick = "pool_tick",
        /// The periodic announce and the self-route re-arm.
        AnnounceTick = "announce_tick",
        /// The announce a new link triggers.
        LinkUpAnnounce = "link_up_announce",
    }
);

closed_set!(
    /// Whether a handshake's sender has standing here
    /// ([`crate::transport::link_keying`]).
    StandingLabel {
        /// A sender bound to a key this node answers for.
        Standing = "standing",
        /// Anyone else.
        Stranger = "stranger",
    }
);

closed_set!(
    /// One of leviculum's two node-event planes.
    PlaneLabel {
        /// The control plane.
        Control = "control",
        /// The data plane.
        Data = "data",
    }
);

closed_set!(
    /// Why a primary parent failed over.
    FailoverCause {
        /// Its link went down, or it went silent.
        LinkDown = "link_down",
        /// It was degraded, or left the members or eligibility.
        Health = "health",
        /// Its offered depth passed the bound.
        Depth = "depth",
    }
);

closed_set!(
    /// How a call's setup ended.
    CallSetupOutcome {
        /// A first frame arrived.
        FirstFrame = "first_frame",
        /// The call ended before one did.
        Ended = "ended",
    }
);

closed_set!(
    /// How a first-contact request ended.
    FirstContactOutcome {
        /// The peer answered.
        Answered = "answered",
        /// The wait ran out.
        Timeout = "timeout",
        /// It could not be sent, or the answer was refused.
        Failed = "failed",
    }
);

closed_set!(
    /// A refused row's retry disposition when it finally landed.
    DispositionLabel {
        /// It was on the transient schedule.
        Transient = "transient",
        /// It was on the terminal schedule.
        Terminal = "terminal",
    }
);

closed_set!(
    /// The loops `loop.last_progress_age` watches. Each stamps on its own
    /// cadence, never per event, so the age carries no traffic.
    LoopName {
        /// The Reticulum event loop's heartbeat.
        Event = "event",
        /// The outbound queue's sweeps.
        Sweep = "sweep",
        /// The seat-roster tick.
        Seat = "seat",
        /// The load-ladder tick.
        Ladder = "ladder",
        /// The outbound dispatcher.
        Dispatcher = "dispatcher",
    }
);

closed_set!(
    /// The shaping classes a link can run at.
    ShapingClass {
        /// Both ends hold a serve seat.
        Seat = "seat",
        /// A server.
        Server = "server",
        /// A home uplink.
        Home = "home",
        /// A phone on Wi-Fi.
        PhoneWifi = "phone-wifi",
        /// A phone on cellular.
        PhoneCellular = "phone-cellular",
    }
);

type DecisionRowSender = tokio::sync::broadcast::Sender<crate::decision_rows::DecisionRowRef>;

/// `ciris.edge.shaping.links` — whether a shaped link counts toward the bound.
pub const SHAPING_LINK_KINDS: &[&str] = &["counted", "seat"];
/// `ciris.edge.seal.keyer.workers` — the pool's size and how many run now.
pub const KEYER_WORKER_STATES: &[&str] = &["configured", "busy"];
/// `ciris.edge.replication.reply.queued` — the node's sum, and the fullest lane.
pub const REPLY_QUEUED_STATS: &[&str] = &["sum", "max"];

/// `ciris.edge.event.handler.duration` buckets, seconds. The 100 µs bound is
/// what tells the model's handler time from "under a millisecond"
/// (`FSD/EVENT_PATH_MODEL.md` §2.5).
pub const EVENT_HANDLER_BUCKETS: &[f64] = &[0.0001, 0.001, 0.01, 0.05, 0.25, 1.0, 5.0, 30.0];
/// `ciris.edge.seal.keying.duration` buckets, seconds.
pub const SEAL_KEYING_BUCKETS: &[f64] = &[0.005, 0.02, 0.05, 0.2, 1.0, 5.0, 10.0];
/// `ciris.edge.replication.{inbound,reply}.wait` buckets, seconds.
pub const REPLICATION_WAIT_BUCKETS: &[f64] = &[0.01, 0.1, 1.0, 5.0, 15.0, 60.0, 300.0];
/// `ciris.edge.shaping.row.wait` buckets, seconds: coarse on purpose.
pub const SHAPING_ROW_WAIT_BUCKETS: &[f64] = &[1.0, 5.0, 15.0, 30.0, 60.0, 120.0, 300.0];
/// `ciris.edge.alm.failover.gap` buckets, seconds.
pub const ALM_FAILOVER_GAP_BUCKETS: &[f64] = &[0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 15.0];
/// `ciris.edge.call.setup.duration` buckets, seconds.
pub const CALL_SETUP_BUCKETS: &[f64] = &[0.25, 0.5, 1.0, 2.0, 5.0, 15.0, 60.0];
/// `ciris.edge.first_contact.duration` buckets, seconds.
pub const FIRST_CONTACT_BUCKETS: &[f64] = &[0.1, 1.0, 5.0, 30.0, 120.0, 600.0];
/// `ciris.edge.refusal.attempts` buckets: refusals, not seconds.
pub const REFUSAL_ATTEMPT_BUCKETS: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0];
/// `ciris.edge.wake.first_round.duration` buckets, seconds.
pub const WAKE_FIRST_ROUND_BUCKETS: &[f64] = &[1.0, 5.0, 15.0, 60.0, 300.0, 1800.0];

/// A handler past this is logged as `edge.event_loop.slow`.
pub const EVENT_LOOP_SLOW: Duration = Duration::from_millis(250);

/// `ciris.edge.node.alive` — the event loop and the ladder turned this
/// recently. Well past a slow handler, so traffic cannot move it.
pub const NODE_ALIVE_BOUND: Duration = Duration::from_mins(1);

/// Fewest links a shaping class holds before its window is published.
pub const SHAPING_CLASS_FLOOR: usize = 3;
/// Published real frames are rounded down to a multiple of this.
pub const SHAPING_REAL_ROUNDING: u64 = 16;

const HIST_SLOTS: usize = 9;

/// A fixed-bucket histogram a hot path can record into: one relaxed add per
/// bucket and per sum, no lock and no allocation. The bounds stay with the
/// caller, as for [`FixedHistogram`](crate::observability::FixedHistogram);
/// at most eight of them, the last slot being `+Inf`.
#[derive(Debug, Default)]
pub struct AtomicHistogram {
    counts: [AtomicU64; HIST_SLOTS],
    sum: AtomicU64,
}

impl AtomicHistogram {
    fn slot(bounds: &[f64], v: f64) -> usize {
        bounds
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(bounds.len())
            .min(HIST_SLOTS - 1)
    }

    /// Record one duration against `bounds`.
    pub fn observe(&self, bounds: &[f64], d: Duration) {
        self.counts[Self::slot(bounds, d.as_secs_f64())].fetch_add(1, Ordering::Relaxed);
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.sum.fetch_add(ns, Ordering::Relaxed);
    }

    /// Record one count against `bounds`. The snapshot's `sum_seconds` is then
    /// the sum of the counts.
    pub fn observe_count(&self, bounds: &[f64], n: u64) {
        #[allow(clippy::cast_precision_loss)]
        self.counts[Self::slot(bounds, n as f64)].fetch_add(1, Ordering::Relaxed);
        self.sum
            .fetch_add(n.saturating_mul(1_000_000_000), Ordering::Relaxed);
    }

    /// The point-in-time projection, cumulative, as
    /// [`FixedHistogram::snapshot`](crate::observability::FixedHistogram::snapshot).
    #[must_use]
    pub fn snapshot(&self, bounds: &'static [f64]) -> HistogramSnapshot {
        let mut cumulative = Vec::with_capacity(bounds.len() + 1);
        let mut running = 0u64;
        for slot in self.counts.iter().take(bounds.len() + 1) {
            running = running.saturating_add(slot.load(Ordering::Relaxed));
            cumulative.push(running);
        }
        #[allow(clippy::cast_precision_loss)]
        let sum_seconds = self.sum.load(Ordering::Relaxed) as f64 / 1e9;
        HistogramSnapshot {
            bounds,
            cumulative,
            count: running,
            sum_seconds,
        }
    }

    /// Move every observation out of `self` and into `to`.
    fn drain_into(&self, to: &Self) {
        for (from, into) in self.counts.iter().zip(&to.counts) {
            into.fetch_add(from.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        }
        to.sum
            .fetch_add(self.sum.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }

    /// Drop every observation; returns how many there were.
    fn discard(&self) -> u64 {
        self.sum.store(0, Ordering::Relaxed);
        self.counts
            .iter()
            .map(|c| c.swap(0, Ordering::Relaxed))
            .sum()
    }
}

fn hist_family<const N: usize>(
    tokens: &[&'static str],
    hists: &[AtomicHistogram; N],
    bounds: &'static [f64],
) -> HashMap<String, HistogramSnapshot> {
    tokens
        .iter()
        .zip(hists)
        .map(|(t, h)| ((*t).to_string(), h.snapshot(bounds)))
        .collect()
}

fn counter_family<const N: usize>(
    tokens: &[&'static str],
    counters: &[AtomicU64; N],
) -> HashMap<String, u64> {
    tokens
        .iter()
        .zip(counters)
        .map(|(t, c)| ((*t).to_string(), c.load(Ordering::Relaxed)))
        .collect()
}

fn arr<T: Default, const N: usize>() -> [T; N] {
    std::array::from_fn(|_| T::default())
}

/// One class's window: what is pending, and what has been published.
#[derive(Debug, Default)]
struct ClassWindow {
    pending_real: AtomicU64,
    pending_wait: AtomicHistogram,
    published_real: AtomicU64,
    published_wait: AtomicHistogram,
    withheld: AtomicU64,
    closes_at_ms: AtomicU64,
}

/// Real frames and row wait, held back per class until a window closes.
///
/// `frames_real` on a live counter is a clock of the node's real traffic, which
/// is what rung 2 hides (`FSD/PRIVACY_MODES.md` §5). So nothing here is
/// readable until [`Self::tick`] publishes a whole window, and a window from a
/// class under [`SHAPING_CLASS_FLOOR`] links is dropped, not carried: carried,
/// it would reach the bundle later as the same per-peer figure.
#[derive(Debug, Default)]
pub struct ShapingWindows {
    classes: [ClassWindow; ShapingClass::COUNT],
}

impl ShapingWindows {
    /// One real frame left on a link of `class`.
    pub fn note_real(&self, class: ShapingClass) {
        self.classes[class as usize]
            .pending_real
            .fetch_add(1, Ordering::Relaxed);
    }

    /// One row left a link of `class` after waiting `d`.
    pub fn note_row_wait(&self, class: ShapingClass, d: Duration) {
        self.classes[class as usize]
            .pending_wait
            .observe(SHAPING_ROW_WAIT_BUCKETS, d);
    }

    /// Close every class's window that is due at `now_ms`. `links` says how
    /// many links a class holds now, `window_of` how long its window runs.
    pub fn tick(
        &self,
        now_ms: u64,
        links: impl Fn(ShapingClass) -> usize,
        window_of: impl Fn(ShapingClass) -> Duration,
    ) {
        for class in ShapingClass::ALL {
            let c = &self.classes[*class as usize];
            let closes = c.closes_at_ms.load(Ordering::Relaxed);
            let window_ms = u64::try_from(window_of(*class).as_millis()).unwrap_or(u64::MAX);
            if closes == 0 {
                c.closes_at_ms
                    .store(now_ms.saturating_add(window_ms), Ordering::Relaxed);
                continue;
            }
            if now_ms < closes {
                continue;
            }
            c.closes_at_ms
                .store(now_ms.saturating_add(window_ms), Ordering::Relaxed);
            let real = c.pending_real.swap(0, Ordering::Relaxed);
            if links(*class) >= SHAPING_CLASS_FLOOR {
                c.published_real
                    .fetch_add(real - real % SHAPING_REAL_ROUNDING, Ordering::Relaxed);
                c.pending_wait.drain_into(&c.published_wait);
            } else if real + c.pending_wait.discard() > 0 {
                c.withheld.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn published_real(&self) -> HashMap<String, u64> {
        ShapingClass::ALL
            .iter()
            .map(|c| {
                let v = self.classes[*c as usize]
                    .published_real
                    .load(Ordering::Relaxed);
                (c.token().to_string(), v)
            })
            .collect()
    }

    fn withheld(&self) -> HashMap<String, u64> {
        ShapingClass::ALL
            .iter()
            .map(|c| {
                let v = self.classes[*c as usize].withheld.load(Ordering::Relaxed);
                (c.token().to_string(), v)
            })
            .collect()
    }

    fn published_wait(&self) -> HashMap<String, HistogramSnapshot> {
        ShapingClass::ALL
            .iter()
            .map(|c| {
                let h = &self.classes[*c as usize].published_wait;
                (c.token().to_string(), h.snapshot(SHAPING_ROW_WAIT_BUCKETS))
            })
            .collect()
    }
}

/// A snapshot of every family this module owns. The bundle takes these field
/// by field; see the catalogue for what each means.
#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub event_handler_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub seal_keying_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub replication_inbound_wait_seconds: HashMap<String, HistogramSnapshot>,
    pub replication_reply_wait_seconds: HashMap<String, HistogramSnapshot>,
    pub shaping_row_wait_seconds: HashMap<String, HistogramSnapshot>,
    pub alm_failover_gap_seconds: HashMap<String, HistogramSnapshot>,
    pub call_setup_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub first_contact_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub refusal_attempts: HashMap<String, HistogramSnapshot>,
    pub wake_first_round_duration_seconds: HistogramSnapshot,
    pub seal_keyer_queued: HashMap<String, u64>,
    pub seal_keyer_workers: HashMap<String, u64>,
    pub seal_awaiting_links: u64,
    pub seal_awaiting_bytes: u64,
    pub seal_held_bytes: u64,
    pub replication_reply_queued: HashMap<String, u64>,
    pub load_tier: u64,
    pub load_host_pressure: u64,
    pub load_pressure_report_age_seconds: f64,
    pub load_tier_changes_total: HashMap<String, u64>,
    pub load_lever_level: HashMap<String, u64>,
    pub load_lever_lease_seconds: HashMap<String, u64>,
    pub load_lever_changes_total: HashMap<String, u64>,
    pub forward_links_live: u64,
    pub forward_admitted_total: u64,
    pub forward_refusals_total: HashMap<String, u64>,
    pub forward_packets_per_second: u64,
    pub forward_bits_per_second: u64,
    pub shaping_enabled: u64,
    pub av_datagrams_enabled: u64,
    pub shaping_links: HashMap<String, u64>,
    pub shaping_free_slots: u64,
    pub shaping_seat_roster_age_seconds: f64,
    pub shaping_frames_real_windowed: HashMap<String, u64>,
    pub shaping_windows_withheld: HashMap<String, u64>,
    pub leviculum_events_queued: HashMap<String, u64>,
    pub leviculum_events_capacity: HashMap<String, u64>,
    pub leviculum_events_dropped: HashMap<String, u64>,
    pub leviculum_shed_packets: u64,
    pub direct_link_proposing: u64,
    pub alm_active_calls: u64,
    pub alm_c3_peers: u64,
    pub alm_uplink_backlog_ms: u64,
    pub alm_media_budget_bps: u64,
    pub decision_row_unheard_total: HashMap<String, u64>,
    pub decision_row_subscribers: u64,
    pub group_backfill_rows_read_total: u64,
    pub group_backfill_rows_kept_total: u64,
    pub group_backfill_completed_total: u64,
    pub apply_refusals: HashMap<String, u64>,
    pub loop_last_progress_age_seconds: HashMap<String, f64>,
    pub node_alive: u64,
    pub call_legs: Vec<call_legs::CallLegSeries>,
    pub call_legs_overflow: u64,
}

/// The token of `apply_refusals` for a row moved from the transient schedule
/// to the terminal one.
pub const APPLY_REFUSAL_MOVED_TO_TERMINAL: &str = "moved_to_terminal";
/// The token prefix of `apply_refusals` for a row refused and later admitted.
pub const APPLY_REFUSAL_REFUSED_THEN_ADMITTED: &str = "refused_then_admitted";

/// The `to:cause` keys of `load_tier_changes_total`.
#[must_use]
pub fn load_tier_change_keys() -> Vec<String> {
    let mut out = Vec::with_capacity(LOAD_TIER_TOS.len() * LOAD_TIER_CAUSES.len());
    for to in LOAD_TIER_TOS {
        for cause in LOAD_TIER_CAUSES {
            out.push(format!("{to}:{cause}"));
        }
    }
    out
}

/// The tiers a change can land on.
pub const LOAD_TIER_TOS: &[&str] = &["load_tier:0", "load_tier:1", "load_tier:2"];
/// Why a tier changed.
pub const LOAD_TIER_CAUSES: &[&str] = &[
    "host:warning",
    "host:critical",
    "host:normal",
    "edge:transit_pps",
    "edge:relay_commit",
    "edge:av_queue_age",
    "cooldown",
];

/// The telemetry the event path and the loops record into. One per
/// [`EdgeMetrics`](crate::observability::EdgeMetrics) bag, shared by every
/// clone of it.
#[derive(Debug)]
pub struct EdgeTelemetry {
    epoch: Instant,
    event_handler: [AtomicHistogram; EventLabel::COUNT],
    seal_keying: [AtomicHistogram; StandingLabel::COUNT],
    inbound_wait: [AtomicHistogram; EnvelopeKind::ALL.len()],
    reply_wait: [AtomicHistogram; EnvelopeKind::ALL.len()],
    alm_failover_gap: [AtomicHistogram; FailoverCause::COUNT],
    call_setup: [AtomicHistogram; CallSetupOutcome::COUNT],
    first_contact: [AtomicHistogram; FirstContactOutcome::COUNT],
    refusal_attempts: [AtomicHistogram; DispositionLabel::COUNT],
    wake_first_round: AtomicHistogram,
    /// When a resume waits on its first completed round, ms past `epoch` + 1.
    woken_at_ms: AtomicU64,
    keyer_queued: [AtomicU64; StandingLabel::COUNT],
    keyer_workers: AtomicU64,
    keyer_busy: AtomicU64,
    seal_awaiting_links: AtomicU64,
    seal_awaiting_bytes: AtomicU64,
    seal_held_bytes: AtomicU64,
    reply_lanes: Mutex<Vec<Weak<AtomicUsize>>>,
    load_tier: AtomicU64,
    load_host_pressure: AtomicU64,
    pressure_reported_at_ms: AtomicU64,
    load_tier_changes: Mutex<HashMap<String, u64>>,
    /// The host's shed levers, read by the scheduler, the bridge and the
    /// puller through this bag.
    pub levers: crate::load_levers::LoadLevers,
    forward_links_live: AtomicU64,
    forward_admitted: AtomicU64,
    forward_refused_capacity: AtomicU64,
    forward_pps: AtomicU64,
    forward_bps: AtomicU64,
    shaping_enabled: AtomicU64,
    av_datagrams_enabled: AtomicU64,
    shaping_links_counted: AtomicU64,
    shaping_links_seat: AtomicU64,
    shaping_free_slots: AtomicU64,
    seat_roster_read_at_ms: AtomicU64,
    /// Real frames and row wait, per class and per window.
    pub shaping_windows: ShapingWindows,
    leviculum_events_queued: [AtomicU64; PlaneLabel::COUNT],
    leviculum_events_capacity: [AtomicU64; PlaneLabel::COUNT],
    leviculum_events_dropped: [AtomicU64; PlaneLabel::COUNT],
    leviculum_shed_packets: AtomicU64,
    direct_link_proposing: AtomicU64,
    alm_active_calls: AtomicU64,
    alm_c3_peers: AtomicU64,
    alm_uplink_backlog_ms: AtomicU64,
    alm_media_budget_bps: AtomicU64,
    decision_row_unheard: [AtomicU64; DECISION_ROW_KINDS.len()],
    decision_rows: RwLock<Option<DecisionRowSender>>,
    group_backfill_rows_read: AtomicU64,
    group_backfill_rows_kept: AtomicU64,
    group_backfill_completed: AtomicU64,
    moved_to_terminal: AtomicU64,
    refused_then_admitted: Mutex<HashMap<&'static str, u64>>,
    loop_stamps: [AtomicU64; LoopName::COUNT],
    /// v45.1.7 — the live calls whose legs `call_legs` reads.
    pub call_legs: call_legs::CallLegRegistry,
}

impl Default for EdgeTelemetry {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            event_handler: arr(),
            seal_keying: arr(),
            inbound_wait: arr(),
            reply_wait: arr(),
            alm_failover_gap: arr(),
            call_setup: arr(),
            first_contact: arr(),
            refusal_attempts: arr(),
            wake_first_round: AtomicHistogram::default(),
            woken_at_ms: AtomicU64::new(0),
            keyer_queued: arr(),
            keyer_workers: AtomicU64::new(0),
            keyer_busy: AtomicU64::new(0),
            seal_awaiting_links: AtomicU64::new(0),
            seal_awaiting_bytes: AtomicU64::new(0),
            seal_held_bytes: AtomicU64::new(0),
            reply_lanes: Mutex::new(Vec::new()),
            load_tier: AtomicU64::new(0),
            load_host_pressure: AtomicU64::new(0),
            pressure_reported_at_ms: AtomicU64::new(0),
            load_tier_changes: Mutex::new(HashMap::new()),
            levers: crate::load_levers::LoadLevers::default(),
            forward_links_live: AtomicU64::new(0),
            forward_admitted: AtomicU64::new(0),
            forward_refused_capacity: AtomicU64::new(0),
            forward_pps: AtomicU64::new(0),
            forward_bps: AtomicU64::new(0),
            shaping_enabled: AtomicU64::new(0),
            av_datagrams_enabled: AtomicU64::new(1),
            shaping_links_counted: AtomicU64::new(0),
            shaping_links_seat: AtomicU64::new(0),
            shaping_free_slots: AtomicU64::new(0),
            seat_roster_read_at_ms: AtomicU64::new(0),
            shaping_windows: ShapingWindows::default(),
            leviculum_events_queued: arr(),
            leviculum_events_capacity: arr(),
            leviculum_events_dropped: arr(),
            leviculum_shed_packets: AtomicU64::new(0),
            direct_link_proposing: AtomicU64::new(0),
            alm_active_calls: AtomicU64::new(0),
            alm_c3_peers: AtomicU64::new(0),
            alm_uplink_backlog_ms: AtomicU64::new(0),
            alm_media_budget_bps: AtomicU64::new(0),
            decision_row_unheard: arr(),
            decision_rows: RwLock::new(None),
            group_backfill_rows_read: AtomicU64::new(0),
            group_backfill_rows_kept: AtomicU64::new(0),
            group_backfill_completed: AtomicU64::new(0),
            moved_to_terminal: AtomicU64::new(0),
            refused_then_admitted: Mutex::new(HashMap::new()),
            loop_stamps: arr(),
            call_legs: call_legs::CallLegRegistry::default(),
        }
    }
}

/// The `kind` tokens of `ciris.edge.decision_row.unheard`, in
/// [`DecisionRowKind`](crate::decision_rows::DecisionRowKind)'s order.
pub const DECISION_ROW_KINDS: [&str; 9] = [
    "membership_proposal",
    "membership_reply",
    "objection",
    "roster_landed",
    "moderation_action",
    "accord_halt",
    "contact_request",
    // persist 61.3.0 (CIRISPersist#1252): a held widening/removal and one
    // member's cosignature on it.
    "cosign_pending",
    "cosign_signature",
];

fn kind_slot(kind: EnvelopeKind) -> usize {
    EnvelopeKind::ALL
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(0)
}

fn envelope_kind_tokens() -> Vec<&'static str> {
    EnvelopeKind::ALL.iter().map(|k| k.as_wire_str()).collect()
}

impl EdgeTelemetry {
    /// Milliseconds past this bag's epoch, plus one: 0 stays "never".
    fn stamp(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    /// Milliseconds past this bag's epoch.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.stamp()
    }

    /// Whole seconds since `stamp`, or `-1.0` for "never".
    fn age_seconds(&self, stamp: &AtomicU64) -> f64 {
        match stamp.load(Ordering::Relaxed) {
            0 => -1.0,
            at => {
                #[allow(clippy::cast_precision_loss)]
                let s = (self.stamp().saturating_sub(at) / 1000) as f64;
                s
            }
        }
    }

    /// One turn of the event loop took `d`. Past [`EVENT_LOOP_SLOW`] it says
    /// so, throttled per label.
    pub fn observe_event(&self, label: EventLabel, d: Duration) {
        self.event_handler[label as usize].observe(EVENT_HANDLER_BUCKETS, d);
        if d >= EVENT_LOOP_SLOW {
            use crate::log_throttle::ThrottleDecision;
            if let ThrottleDecision::Emit { suppressed_prev } = slow_log().check(label.token()) {
                tracing::warn!(
                    target: "edge.event_loop.slow",
                    event = label.token(),
                    ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                    suppressed_prev,
                    "one event held the Reticulum event loop: everything queued waited behind it"
                );
            }
        }
    }

    /// One keying took `d` from its admission to its outcome.
    pub fn observe_keying(&self, standing: bool, d: Duration) {
        self.seal_keying[usize::from(!standing)].observe(SEAL_KEYING_BUCKETS, d);
    }

    /// A responder frame of `kind` sat `d` in the inbox.
    pub fn observe_inbound_wait(&self, kind: EnvelopeKind, d: Duration) {
        self.inbound_wait[kind_slot(kind)].observe(REPLICATION_WAIT_BUCKETS, d);
    }

    /// A reply of `kind` sat `d` in its lane.
    pub fn observe_reply_wait(&self, kind: EnvelopeKind, d: Duration) {
        self.reply_wait[kind_slot(kind)].observe(REPLICATION_WAIT_BUCKETS, d);
    }

    /// A failover left this node with no primary for `d`.
    pub fn observe_failover_gap(&self, cause: FailoverCause, d: Duration) {
        self.alm_failover_gap[cause as usize].observe(ALM_FAILOVER_GAP_BUCKETS, d);
    }

    /// A call's setup ended.
    pub fn observe_call_setup(&self, outcome: CallSetupOutcome, d: Duration) {
        self.call_setup[outcome as usize].observe(CALL_SETUP_BUCKETS, d);
    }

    /// A first-contact request ended.
    pub fn observe_first_contact(&self, outcome: FirstContactOutcome, d: Duration) {
        self.first_contact[outcome as usize].observe(FIRST_CONTACT_BUCKETS, d);
    }

    /// A row landed after `attempts` refusals on `disposition`'s schedule.
    pub fn observe_refusal_attempts(&self, disposition: DispositionLabel, attempts: u64) {
        self.refusal_attempts[disposition as usize]
            .observe_count(REFUSAL_ATTEMPT_BUCKETS, attempts);
    }

    /// The node resumed: the next completed round closes the clock.
    pub fn note_woken(&self) {
        self.woken_at_ms.store(self.stamp(), Ordering::Relaxed);
    }

    /// A round completed.
    pub fn note_round_completed(&self) {
        let woken = self.woken_at_ms.swap(0, Ordering::Relaxed);
        if woken != 0 {
            let ms = self.stamp().saturating_sub(woken);
            self.wake_first_round
                .observe(WAKE_FIRST_ROUND_BUCKETS, Duration::from_millis(ms));
        }
    }

    /// The keyer's queues now.
    pub fn set_keyer_queued(&self, standing: usize, strangers: usize) {
        self.keyer_queued[StandingLabel::Standing as usize]
            .store(standing as u64, Ordering::Relaxed);
        self.keyer_queued[StandingLabel::Stranger as usize]
            .store(strangers as u64, Ordering::Relaxed);
    }

    /// The keyer's workers now.
    pub fn set_keyer_workers(&self, configured: usize, busy: usize) {
        self.keyer_workers
            .store(configured as u64, Ordering::Relaxed);
        self.keyer_busy.store(busy as u64, Ordering::Relaxed);
    }

    /// The `Awaiting` ledger now.
    pub fn set_seal_awaiting(&self, links: usize, bytes: usize) {
        self.seal_awaiting_links
            .store(links as u64, Ordering::Relaxed);
        self.seal_awaiting_bytes
            .store(bytes as u64, Ordering::Relaxed);
    }

    /// Frames held during keying now, bytes.
    pub fn set_seal_held(&self, bytes: usize) {
        self.seal_held_bytes.store(bytes as u64, Ordering::Relaxed);
    }

    /// A new reply lane; `queued` is its depth, kept by the lane.
    pub fn register_reply_lane(&self, queued: &Arc<AtomicUsize>) {
        self.reply_lanes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::downgrade(queued));
    }

    fn reply_queued(&self) -> HashMap<String, u64> {
        let (mut sum, mut max) = (0u64, 0u64);
        self.reply_lanes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|l| {
                let Some(lane) = l.upgrade() else {
                    return false;
                };
                let n = lane.load(Ordering::Relaxed) as u64;
                sum += n;
                max = max.max(n);
                true
            });
        HashMap::from([("sum".to_string(), sum), ("max".to_string(), max)])
    }

    /// The ladder's tier and the host's pressure now.
    pub fn set_load(&self, tier: u8, host_pressure: u8) {
        self.load_tier.store(u64::from(tier), Ordering::Relaxed);
        self.load_host_pressure
            .store(u64::from(host_pressure), Ordering::Relaxed);
    }

    /// The host reported its pressure just now.
    pub fn note_pressure_report(&self) {
        self.pressure_reported_at_ms
            .store(self.stamp(), Ordering::Relaxed);
    }

    /// The tier changed.
    pub fn note_tier_change(&self, to: &str, cause: &str) {
        *self
            .load_tier_changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(format!("{to}:{cause}"))
            .or_insert(0) += 1;
    }

    /// What this node forwards for others, from its one-second reading.
    #[cfg(feature = "_reticulum-module")]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn set_forward(
        &self,
        counts: crate::transport::relay_tier::ForwardCounts,
        load: &crate::transport::relay_tier::ForwardLoad,
    ) {
        self.forward_links_live
            .store(counts.live, Ordering::Relaxed);
        self.forward_admitted
            .store(counts.admitted, Ordering::Relaxed);
        self.forward_refused_capacity
            .store(counts.refused_capacity, Ordering::Relaxed);
        self.forward_pps.store(load.pps as u64, Ordering::Relaxed);
        self.forward_bps.store(load.bps as u64, Ordering::Relaxed);
    }

    /// CIRISEdge#968 — one page of a late joiner's group-history backfill:
    /// `read` rows of the history families, `kept` of them placed in a group
    /// the peer joined, and whether the backfill reached the end.
    pub fn record_group_backfill_page(&self, read: u64, kept: u64, finished: bool) {
        self.group_backfill_rows_read
            .fetch_add(read, Ordering::Relaxed);
        self.group_backfill_rows_kept
            .fetch_add(kept, Ordering::Relaxed);
        if finished {
            self.group_backfill_completed
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// What the shaped links look like now.
    pub fn set_shaping(&self, enabled: bool, counted: usize, seat: usize, free_slots: u8) {
        self.shaping_enabled
            .store(u64::from(enabled), Ordering::Relaxed);
        self.shaping_links_counted
            .store(counted as u64, Ordering::Relaxed);
        self.shaping_links_seat
            .store(seat as u64, Ordering::Relaxed);
        self.shaping_free_slots
            .store(u64::from(free_slots), Ordering::Relaxed);
    }

    /// leviculum#102 — whether new A/V legs may use unordered datagrams (the
    /// host's `set_av_datagrams_enabled` lever).
    pub fn set_av_datagrams_enabled(&self, enabled: bool) {
        self.av_datagrams_enabled
            .store(u64::from(enabled), Ordering::Relaxed);
    }

    /// The seat roster was read just now.
    pub fn note_seat_roster_read(&self) {
        self.seat_roster_read_at_ms
            .store(self.stamp(), Ordering::Relaxed);
    }

    /// Mirror leviculum's plane counters.
    pub fn set_leviculum_planes(
        &self,
        queued: [usize; 2],
        capacity: [usize; 2],
        dropped: [u64; 2],
        shed_packets: u64,
    ) {
        for i in 0..PlaneLabel::COUNT {
            self.leviculum_events_queued[i].store(queued[i] as u64, Ordering::Relaxed);
            self.leviculum_events_capacity[i].store(capacity[i] as u64, Ordering::Relaxed);
            self.leviculum_events_dropped[i].store(dropped[i], Ordering::Relaxed);
        }
        self.leviculum_shed_packets
            .store(shed_packets, Ordering::Relaxed);
    }

    /// Whether this node proposes direct links now.
    pub fn set_direct_link_proposing(&self, on: bool) {
        self.direct_link_proposing
            .store(u64::from(on), Ordering::Relaxed);
    }

    /// A call began.
    pub fn call_began(&self) {
        self.alm_active_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// A call ended, taking its `c3_peers` with it.
    pub fn call_ended(&self, c3_peers: u64) {
        let dec = |a: &AtomicU64, by: u64| {
            let _ = a.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(by))
            });
        };
        dec(&self.alm_active_calls, 1);
        dec(&self.alm_c3_peers, c3_peers);
    }

    /// A call's C3-speaking members went from `before` to `after`.
    pub fn move_c3_peers(&self, before: u64, after: u64) {
        self.alm_c3_peers.fetch_add(after, Ordering::Relaxed);
        let _ = self
            .alm_c3_peers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(before))
            });
    }

    /// 45.3 row DR — a call's uplink backlog reading this watch tick (ms past
    /// the RTT floor; 0 when nothing is outstanding).
    pub fn set_uplink_backlog_ms(&self, ms: u64) {
        self.alm_uplink_backlog_ms.store(ms, Ordering::Relaxed);
    }

    /// 45.3 — what the node's egress budget leaves media after control
    /// (bits/s; 0 when no budget is in force).
    pub fn set_media_budget_bps(&self, bps: u64) {
        self.alm_media_budget_bps.store(bps, Ordering::Relaxed);
    }

    /// A decision row found nobody listening.
    pub fn note_decision_row_unheard(&self, kind: crate::decision_rows::DecisionRowKind) {
        let slot = DECISION_ROW_KINDS
            .iter()
            .position(|k| *k == kind.as_str())
            .unwrap_or(0);
        self.decision_row_unheard[slot].fetch_add(1, Ordering::Relaxed);
    }

    /// The signal whose receivers `decision_row_subscribers` counts.
    pub fn watch_decision_rows(&self, sender: DecisionRowSender) {
        *self
            .decision_rows
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
    }

    /// A refused row moved to the terminal schedule.
    pub fn note_moved_to_terminal(&self) {
        self.moved_to_terminal.fetch_add(1, Ordering::Relaxed);
    }

    /// A refused row was admitted; `class` is the last refusal's class, if it
    /// had one.
    pub fn note_refused_then_admitted(&self, class: Option<&'static str>) {
        *self
            .refused_then_admitted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(class.unwrap_or(REFUSAL_CLASS_OTHER))
            .or_insert(0) += 1;
    }

    /// `name` turned just now.
    pub fn beat(&self, name: LoopName) {
        self.loop_stamps[name as usize].store(self.stamp(), Ordering::Relaxed);
    }

    /// `name` has stopped on purpose: its age reads `-1` ("not running"), so a
    /// parked node is not read as a wedged one.
    pub fn beat_off(&self, name: LoopName) {
        self.loop_stamps[name as usize].store(0, Ordering::Relaxed);
    }

    /// The two loops [`NODE_ALIVE_BOUND`] watches both turned within it.
    fn alive(&self) -> bool {
        [LoopName::Event, LoopName::Ladder].iter().all(|l| {
            let age = self.age_seconds(&self.loop_stamps[*l as usize]);
            (0.0..NODE_ALIVE_BOUND.as_secs_f64()).contains(&age)
        })
    }

    /// Project everything.
    // Straight-line field projection; its length grows with the bundle.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let kinds = envelope_kind_tokens();
        let mut changes: HashMap<String, u64> = load_tier_change_keys()
            .into_iter()
            .map(|k| (k, 0))
            .collect();
        for (k, v) in self
            .load_tier_changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            changes.insert(k.clone(), *v);
        }
        let levers = self.levers.status();
        let mut lever_changes: HashMap<String, u64> = crate::load_levers::lever_change_keys()
            .into_iter()
            .map(|k| (k, 0))
            .collect();
        lever_changes.extend(self.levers.changes());
        let mut apply_refusals: HashMap<String, u64> = REFUSAL_CLASSES
            .iter()
            .map(|c| (format!("{APPLY_REFUSAL_REFUSED_THEN_ADMITTED}:{c}"), 0))
            .collect();
        for (c, n) in self
            .refused_then_admitted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            apply_refusals.insert(format!("{APPLY_REFUSAL_REFUSED_THEN_ADMITTED}:{c}"), *n);
        }
        apply_refusals.insert(
            APPLY_REFUSAL_MOVED_TO_TERMINAL.to_string(),
            self.moved_to_terminal.load(Ordering::Relaxed),
        );
        let subscribers = self
            .decision_rows
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, DecisionRowSender::receiver_count);
        let (legs, legs_over) = self.call_legs.rows(call_legs::CALL_LEG_ROWS_MAX);
        TelemetrySnapshot {
            event_handler_duration_seconds: hist_family(
                EventLabel::TOKENS,
                &self.event_handler,
                EVENT_HANDLER_BUCKETS,
            ),
            seal_keying_duration_seconds: hist_family(
                StandingLabel::TOKENS,
                &self.seal_keying,
                SEAL_KEYING_BUCKETS,
            ),
            replication_inbound_wait_seconds: hist_family(
                &kinds,
                &self.inbound_wait,
                REPLICATION_WAIT_BUCKETS,
            ),
            replication_reply_wait_seconds: hist_family(
                &kinds,
                &self.reply_wait,
                REPLICATION_WAIT_BUCKETS,
            ),
            shaping_row_wait_seconds: self.shaping_windows.published_wait(),
            alm_failover_gap_seconds: hist_family(
                FailoverCause::TOKENS,
                &self.alm_failover_gap,
                ALM_FAILOVER_GAP_BUCKETS,
            ),
            call_setup_duration_seconds: hist_family(
                CallSetupOutcome::TOKENS,
                &self.call_setup,
                CALL_SETUP_BUCKETS,
            ),
            first_contact_duration_seconds: hist_family(
                FirstContactOutcome::TOKENS,
                &self.first_contact,
                FIRST_CONTACT_BUCKETS,
            ),
            refusal_attempts: hist_family(
                DispositionLabel::TOKENS,
                &self.refusal_attempts,
                REFUSAL_ATTEMPT_BUCKETS,
            ),
            wake_first_round_duration_seconds: self
                .wake_first_round
                .snapshot(WAKE_FIRST_ROUND_BUCKETS),
            seal_keyer_queued: counter_family(StandingLabel::TOKENS, &self.keyer_queued),
            seal_keyer_workers: HashMap::from([
                (
                    "configured".to_string(),
                    self.keyer_workers.load(Ordering::Relaxed),
                ),
                ("busy".to_string(), self.keyer_busy.load(Ordering::Relaxed)),
            ]),
            seal_awaiting_links: self.seal_awaiting_links.load(Ordering::Relaxed),
            seal_awaiting_bytes: self.seal_awaiting_bytes.load(Ordering::Relaxed),
            seal_held_bytes: self.seal_held_bytes.load(Ordering::Relaxed),
            replication_reply_queued: self.reply_queued(),
            load_tier: self.load_tier.load(Ordering::Relaxed),
            load_host_pressure: self.load_host_pressure.load(Ordering::Relaxed),
            load_pressure_report_age_seconds: self.age_seconds(&self.pressure_reported_at_ms),
            load_tier_changes_total: changes,
            load_lever_level: levers
                .iter()
                .map(|l| (l.lever.clone(), u64::from(l.level)))
                .collect(),
            load_lever_lease_seconds: levers
                .iter()
                .map(|l| (l.lever.clone(), l.lease_ms_left / 1_000))
                .collect(),
            load_lever_changes_total: lever_changes,
            forward_links_live: self.forward_links_live.load(Ordering::Relaxed),
            forward_admitted_total: self.forward_admitted.load(Ordering::Relaxed),
            forward_refusals_total: HashMap::from([(
                crate::observability::FORWARD_REFUSED_CAPACITY.to_string(),
                self.forward_refused_capacity.load(Ordering::Relaxed),
            )]),
            forward_packets_per_second: self.forward_pps.load(Ordering::Relaxed),
            forward_bits_per_second: self.forward_bps.load(Ordering::Relaxed),
            shaping_enabled: self.shaping_enabled.load(Ordering::Relaxed),
            av_datagrams_enabled: self.av_datagrams_enabled.load(Ordering::Relaxed),
            shaping_links: HashMap::from([
                (
                    "counted".to_string(),
                    self.shaping_links_counted.load(Ordering::Relaxed),
                ),
                (
                    "seat".to_string(),
                    self.shaping_links_seat.load(Ordering::Relaxed),
                ),
            ]),
            shaping_free_slots: self.shaping_free_slots.load(Ordering::Relaxed),
            shaping_seat_roster_age_seconds: self.age_seconds(&self.seat_roster_read_at_ms),
            shaping_frames_real_windowed: self.shaping_windows.published_real(),
            shaping_windows_withheld: self.shaping_windows.withheld(),
            leviculum_events_queued: counter_family(
                PlaneLabel::TOKENS,
                &self.leviculum_events_queued,
            ),
            leviculum_events_capacity: counter_family(
                PlaneLabel::TOKENS,
                &self.leviculum_events_capacity,
            ),
            leviculum_events_dropped: counter_family(
                PlaneLabel::TOKENS,
                &self.leviculum_events_dropped,
            ),
            leviculum_shed_packets: self.leviculum_shed_packets.load(Ordering::Relaxed),
            direct_link_proposing: self.direct_link_proposing.load(Ordering::Relaxed),
            alm_active_calls: self.alm_active_calls.load(Ordering::Relaxed),
            alm_c3_peers: self.alm_c3_peers.load(Ordering::Relaxed),
            alm_uplink_backlog_ms: self.alm_uplink_backlog_ms.load(Ordering::Relaxed),
            alm_media_budget_bps: self.alm_media_budget_bps.load(Ordering::Relaxed),
            decision_row_unheard_total: counter_family(
                &DECISION_ROW_KINDS,
                &self.decision_row_unheard,
            ),
            decision_row_subscribers: subscribers as u64,
            group_backfill_rows_read_total: self.group_backfill_rows_read.load(Ordering::Relaxed),
            group_backfill_rows_kept_total: self.group_backfill_rows_kept.load(Ordering::Relaxed),
            group_backfill_completed_total: self.group_backfill_completed.load(Ordering::Relaxed),
            apply_refusals,
            node_alive: u64::from(self.alive()),
            loop_last_progress_age_seconds: LoopName::ALL
                .iter()
                .map(|l| {
                    (
                        l.token().to_string(),
                        self.age_seconds(&self.loop_stamps[*l as usize]),
                    )
                })
                .collect(),
            call_legs: legs
                .iter()
                .flat_map(call_legs::CallLegRow::series)
                .collect(),
            call_legs_overflow: legs_over,
        }
    }
}

fn slow_log() -> &'static crate::log_throttle::LogThrottle {
    static LOG: std::sync::OnceLock<crate::log_throttle::LogThrottle> = std::sync::OnceLock::new();
    LOG.get_or_init(|| crate::log_throttle::LogThrottle::new(4, Duration::from_mins(1), 64))
}

/// The class token of a refusal edge could not classify.
pub const REFUSAL_CLASS_OTHER: &str = "other";
/// The classes `refused_then_admitted` carries: every
/// [`ApplyRefusalClass`](crate::replication::bridge::ApplyRefusalClass) token
/// and [`REFUSAL_CLASS_OTHER`].
pub const REFUSAL_CLASSES: &[&str] = &[
    "community_roster_fork",
    "retry_after_roster",
    "roster_authority_unauthorized",
    "retry_after_standing",
    "not_a_community_member",
    "not_a_family_member",
    "third_party_row",
    "retry_after_consent",
    "membership_consent_refused",
    REFUSAL_CLASS_OTHER,
];

/// What a catalogue row measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Monotonic since the node started.
    Counter,
    /// A level read now.
    Gauge,
    /// Cumulative `le` buckets, a count and a sum.
    Histogram,
}

/// A catalogue row's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Things.
    Count,
    /// Seconds. An age of `-1` means "never" or "not running".
    Seconds,
    /// Milliseconds.
    Milliseconds,
    /// Nanoseconds and samples, in pairs.
    Nanoseconds,
    /// Bytes.
    Bytes,
    /// A ratio in `[0, 1]`.
    Ratio,
    /// v45.1.7 — bits per second.
    BitsPerSecond,
}

/// Who may read a field. The server enforces this: `PublicSafe` may stay on
/// the unauthenticated route, `OperatorOnly` needs the owner or loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    /// Liveness only; carries no traffic, peer or load.
    PublicSafe,
    /// Everything else.
    OperatorOnly,
}

/// The values a label takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelValues {
    /// Exactly these, each present at zero from the first snapshot.
    Closed(&'static [&'static str]),
    /// One of the `kind` tokens of [`EnvelopeKind`], each present at zero.
    EnvelopeKinds,
    /// A compile-time token at each increment site, or persist's refusal
    /// token: bounded by the source, not listed here, and absent until first
    /// seen.
    Tokens,
    /// Keyed by a peer. Only `peer_reachability_ratio` and `recent_withholds`,
    /// both operator-only, and neither may be joined by a new field.
    PeerKeyed,
    /// v45.1.7 — one live call leg's series ([`call_legs`]): a room, a call,
    /// a member (`ciris.call.member`, a peer key: a named exception to "no
    /// peer in a label", by Eric's decision), a stream and a media kind,
    /// with each instrument's own attributes. Only the `call_legs` field's
    /// rows (one per instrument), operator-only (the host serves them to the
    /// owner session only), live legs only, at most
    /// [`call_legs::CALL_LEG_ROWS_MAX`] rows.
    CallLeg,
}

/// One bundle field.
#[derive(Debug, Clone, Copy)]
pub struct TelemetrySpec {
    /// The [`EdgeMetricsBundle`](crate::observability::EdgeMetricsBundle) field.
    pub field: &'static str,
    /// Its name: `ciris.edge.*`, dotted.
    pub name: &'static str,
    /// What it measures.
    pub kind: Kind,
    /// In what.
    pub unit: Unit,
    /// Its label key and values, when labelled.
    pub label: Option<(&'static str, LabelValues)>,
    /// Who may read it.
    pub exposure: Exposure,
    /// One line for an operator.
    pub description: &'static str,
}

const fn spec(
    field: &'static str,
    name: &'static str,
    kind: Kind,
    unit: Unit,
    label: Option<(&'static str, LabelValues)>,
    description: &'static str,
) -> TelemetrySpec {
    TelemetrySpec {
        field,
        name,
        kind,
        unit,
        label,
        exposure: Exposure::OperatorOnly,
        description,
    }
}

const REASON: Option<(&str, LabelValues)> = Some(("reason", LabelValues::Tokens));
const CALL_LEG: Option<(&str, LabelValues)> = Some(("ciris.call.member", LabelValues::CallLeg));
const LEVER_TOKENS: &[&str] = &["walk", "page", "bulk"];
const FORWARD_REFUSAL_REASONS: &[&str] = &[obs::FORWARD_REFUSED_CAPACITY];
const KINDS: Option<(&str, LabelValues)> = Some(("kind", LabelValues::EnvelopeKinds));

// A catalogue row's label is an `Option`; this is its closed spelling.
#[allow(clippy::unnecessary_wraps)]
const fn closed(
    key: &'static str,
    v: &'static [&'static str],
) -> Option<(&'static str, LabelValues)> {
    Some((key, LabelValues::Closed(v)))
}

use Kind::{Counter, Gauge, Histogram};
use Unit::{BitsPerSecond, Bytes, Count, Milliseconds, Nanoseconds, Ratio, Seconds};

/// Every bundle field, one row each. See the module docs.
pub const TELEMETRY_CATALOGUE: &[TelemetrySpec] = &[
    spec("envelopes_sent_total", "ciris.edge.envelopes.sent", Counter, Count, Some(("message_type", LabelValues::Tokens)), "Envelopes signed and offered, by message type."),
    spec("envelopes_received_total", "ciris.edge.envelopes.received", Counter, Count, Some(("message_type", LabelValues::Tokens)), "Envelopes verified inbound, by message type."),
    spec("send_failures_total", "ciris.edge.send.failures", Counter, Count, REASON, "Failed sends, by transport and error class."),
    spec("verify_failures_total", "ciris.edge.verify.failures", Counter, Count, REASON, "Inbound verifications refused, by class."),
    spec("durable_enqueued_total", "ciris.edge.durable.enqueued", Counter, Count, Some(("class", LabelValues::Tokens)), "Durable sends enqueued, by delivery class."),
    spec("transport_bytes_in_total", "ciris.edge.transport.bytes.in", Counter, Bytes, Some(("transport", LabelValues::Tokens)), "Bytes received, by transport."),
    spec("transport_bytes_out_total", "ciris.edge.transport.bytes.out", Counter, Bytes, Some(("transport", LabelValues::Tokens)), "Bytes sent, by transport."),
    spec("transport_wire_bytes_in_total", "ciris.edge.transport.wire.bytes.in", Counter, Bytes, Some(("transport:plane", LabelValues::Tokens)), "Bytes received on the wire, by closed transport and plane (11 x 11 at most); a transport's planes sum to what its interfaces carried, and `other` is what edge did not attribute."),
    spec("transport_wire_bytes_out_total", "ciris.edge.transport.wire.bytes.out", Counter, Bytes, Some(("transport:plane", LabelValues::Tokens)), "Bytes sent on the wire, by closed transport and plane (11 x 11 at most); a transport's planes sum to what its interfaces carried, and `other` is what edge did not attribute."),
    spec("links_active", "ciris.edge.links.active", Gauge, Count, closed("transport:direction", &crate::link_census::LINKS_ACTIVE_KEYS), "Established Reticulum links now, by the medium they ride (the wire-bytes transport tokens; a punched link is `udp-direct`) and which end opened them: 20 keys."),
    spec("distinct_peers_1h", "ciris.edge.peers.distinct.1h", Gauge, Count, None, "Distinct authenticated peers with a link here in the last hour: a HyperLogLog of 2^12 registers per five-minute bucket, 12 buckets, about 1.6 % standard error. No peer is kept or exported."),
    spec("distinct_peers_24h", "ciris.edge.peers.distinct.24h", Gauge, Count, None, "The same over 24 hourly buckets."),
    spec("top_peers_by_bytes", "ciris.edge.peers.top_by_bytes", Gauge, Bytes, Some(("rank", LabelValues::Tokens)), "The 10 heaviest peers by wire bytes since start (Space-Saving, 64 counters), each keyed in the bundle by a per-process salted hash, never a label; the flat form carries ranks 0-9 only."),
    spec("link_duration_seconds", "ciris.edge.link.duration", Histogram, Seconds, Some(("class:cause", LabelValues::Tokens)), "Established to closed, by the peer_activity class it came up under (else `dialled` or `unidentified`) and its close cause: at most 8 x 13 label sets, buckets 1 s to 6 h."),
    spec("peer_reachability_ratio", "ciris.edge.peer.reachability", Gauge, Ratio, Some(("peer", LabelValues::PeerKeyed)), "Per-peer send success. Names peers: never public."),
    spec("inbound_dropped_low_trust", "ciris.edge.inbound.dropped_low_trust", Counter, Count, None, "Envelopes dropped by the trust short-circuit."),
    spec("replication_round_outcomes_total", "ciris.edge.round.outcomes", Counter, Count, closed("outcome", &["completed", "refused", "timed_out", "error", "no_route"]), "Anti-entropy rounds, by outcome."),
    spec("replication_inbound_backpressure_drops", "ciris.edge.replication.inbound.backpressure_drops", Counter, Count, None, "Frames dropped at a full coordinator inbox."),
    spec("replication_inbound_backpressure_drops_by_role", "ciris.edge.replication.inbound.backpressure_drops_by_role", Counter, Count, Some(("role", LabelValues::Tokens)), "The same, by role."),
    spec("blob_route_refusals", "ciris.edge.blob.route_refusals", Counter, Count, REASON, "Blob holders dropped from a pull, by refusal."),
    spec("blob_serve_refusals", "ciris.edge.blob.serve_refusals", Counter, Count, REASON, "Blob serves refused, by reason."),
    spec("blob_serve_legacy_dag_walks", "ciris.edge.blob.serve_legacy_dag_walks", Counter, Count, None, "Chunk serves that fell back to the legacy DAG walk."),
    spec("blob_scoped_carriers", "ciris.edge.blob.scoped_carriers", Counter, Count, Some(("carrier", LabelValues::Tokens)), "Scoped blob carriage, by carrier."),
    spec("blob_pull_sources", "ciris.edge.blob.pull_sources", Counter, Count, Some(("source", LabelValues::Tokens)), "Blob pulls, by source."),
    spec("blob_pull_refusals", "ciris.edge.blob.pull_refusals", Counter, Count, REASON, "Blob pulls refused, by reason."),
    spec("blob_dag_phases", "ciris.edge.blob.dag.phases", Counter, Nanoseconds, Some(("phase", LabelValues::Tokens)), "Chunk-DAG time by phase: total nanoseconds and samples."),
    spec("blob_dag_chunks", "ciris.edge.blob.dag.chunks", Counter, Count, Some(("outcome", LabelValues::Tokens)), "Chunks by outcome."),
    spec("durability_custody", "ciris.edge.durability.custody", Counter, Count, Some(("outcome", LabelValues::Tokens)), "Custody claims by outcome."),
    spec("delivery_receipts", "ciris.edge.delivery.receipts", Counter, Count, Some(("outcome", LabelValues::Tokens)), "Delivery receipts by outcome."),
    spec("bootstrap_door_outcomes", "ciris.edge.bootstrap_door.outcomes", Counter, Count, Some(("decision", LabelValues::Tokens)), "Bootstrap door decisions."),
    spec("transport_inbound_drops", "ciris.edge.transport.inbound_drops", Counter, Count, REASON, "Frames dropped at the transport's inbound, by reason."),
    spec("first_contact_outcomes", "ciris.edge.first_contact.outcomes", Counter, Count, REASON, "First-contact outcomes on this node's opaque plane."),
    spec("av_plane", "ciris.edge.av.plane", Counter, Count, closed("reason", obs::AV_PLANE_LABELS), "A/V and ALM events; `alm_failover`, `alm_switch`, `alm_epoch_resync`, `alm_loop_detected`, `alm_over_claim` among them."),
    spec("link_seal", "ciris.edge.link_seal", Counter, Count, closed("reason", obs::LINK_SEAL_LABELS), "Link seal outcomes. A key with a `:` refines the key before it."),
    spec("link_shaping", "ciris.edge.link_shaping", Counter, Count, closed("reason", obs::LINK_SHAPING_LABELS), "Shaping outcomes. Raw real frames are not here: see `shaping_frames_real_windowed`."),
    spec("direct_link", "ciris.edge.direct_link", Counter, Count, closed("reason", obs::DIRECT_LINK_LABELS), "Direct-link attempts and outcomes."),
    spec("peer_binding", "ciris.edge.peer_binding", Counter, Count, closed("reason", obs::PEER_BINDING_LABELS), "Peer binding outcomes."),
    spec("key_plane_sweep", "ciris.edge.key_plane.sweep", Counter, Count, REASON, "Key-plane sweep counts."),
    spec("sweep_permits", "ciris.edge.sweep_permits", Counter, Count, REASON, "Sweep-gate acquires by the call site that took one (holdings index pages, feed pages, key-plane subject reads, the send-set read, advertise pages, subject Pulls)."),
    spec("holdings_index", "ciris.edge.holdings_index", Counter, Count, REASON, "Holdings index: answers from the set or a drain, fallbacks, boots, audits, drift both ways, write-throughs, feed probes."),
    spec("holdings_index_gauge", "ciris.edge.holdings_index.gauge", Gauge, Count, REASON, "Holdings index gauges: set size, status (0 unbooted, 1 booting, 2 ready, 3 suspect), source of the last answer (1 set, 2 drain), last drain milliseconds."),
    spec("persisted_standing", "ciris.edge.persisted_standing", Counter, Count, REASON, "Persisted-standing refresh: passes, pass milliseconds, ticks skipped, passes cut, sweeps and rows walked."),
    spec("link_stall", "ciris.edge.link_stall", Counter, Count, closed("reason", obs::LINK_STALL_LABELS), "Stalled-link guard outcomes."),
    spec("direct_link_upgrade_guarded", "ciris.edge.direct_link.upgrade_guarded", Counter, Count, closed("reason", obs::UPGRADE_GUARDED_LABELS), "Resources kept off a link with an upgrade in flight. `upgrade_guarded_ship` growing steadily means sends keep arriving on links mid-upgrade and waiting; `direct_link_failed_held` in `direct_link` is the wedge this guards, on a peer or a retry the guard cannot see."),
    spec("advertise", "ciris.edge.advertise", Counter, Count, closed("reason", obs::ADVERTISE_LABELS), "The advertise sweep. `advertise_watermark_evicted` growing steadily means the cursor map is thrashing; `advertise_read_failed` is a page whose read failed, with its cursor held."),
    spec("replication_reach", "ciris.edge.replication.reach", Counter, Count, closed("reason", obs::REPLICATION_REACH_LABELS), "How replication frames reached their peer (on a link the peer opened, or dialled), sends and rounds refused before any seek toward a peer E1 never dials, and the path seeks and requests a dial raised (CIRISEdge#971)."),
    spec("bundle_pull", "ciris.edge.replication.bundle_pull", Counter, Count, closed("reason", obs::BUNDLE_PULL_LABELS), "Bundle-seat Pull cycles by cause (first contact, timer, host kick, local write), the Pulls they sent by subject (self, seat, owner), Pulls held back by a throttle hint, and answers from no-consent seats by subject kind (self, seat, owner, other) and throttled (CIRISEdge#971 (d))."),
    spec("initiator_peers", "ciris.edge.replication.initiator_peers", Gauge, Count, closed("source", obs::INITIATOR_PEERS_LABELS), "Distinct peers this node opens replication rounds toward, by source: host (consent), bundle (#881), homed. All zero: this node rounds with nobody (CIRISEdge#971)."),
    spec("memo_reads", "ciris.edge.memo.reads", Counter, Count, closed("memo.reason", obs::MEMO_READ_LABELS), "Every lookup through a hot-path memo (owner, announce, own set, the four key planes, accord relay), by `<memo>.<reason>`: `hit`, `joined` (waited on another read), and the reads by cause, `miss` (never filled), `ttl` (expired) or `invalidated` (an event dropped it live). A memo's reads are its last three; the consent send set's are `advertise_send_set_lookup_*` / `_read_*` / `_expired`."),
    spec("structure_sizes", "ciris.edge.structure.sizes", Gauge, Count, closed("structure", obs::STRUCTURE_SIZE_LABELS), "Entries in the sets and indexes hot paths walk, set where each changes: the last send set (named, owner-routed, collective-routed), the owner, announce and own-set memos, the accord relay verdicts, the advertise watermarks (against 8192), the signers rows are parked on, and each key plane's store-feed inbox (against 4096)."),
    spec("direct_links_active", "ciris.edge.direct_links.active", Gauge, Count, None, "Links on a punched interface now."),
    spec("replication_routed_to_responder_total", "ciris.edge.replication.routed.responder", Counter, Count, None, "Frames routed to a responder."),
    spec("replication_routed_to_initiator_total", "ciris.edge.replication.routed.initiator", Counter, Count, None, "Frames routed to an initiator."),
    spec("replication_reply_dropped_total", "ciris.edge.replication.reply_dropped", Counter, Count, None, "Replies with no round to land in."),
    spec("announce_intake_evictions", "ciris.edge.announce.intake_evictions", Counter, Count, None, "Announce intake entries evicted at capacity."),
    spec("transport_packets_dropped", "ciris.edge.transport.packets_dropped", Counter, Count, None, "Packets the transport reported dropped."),
    spec("known_destination_evictions", "ciris.edge.known_destination.evictions", Gauge, Count, None, "leviculum's known-destination evictions, mirrored."),
    spec("transport_signer_id_mismatch", "ciris.edge.transport.signer_id_mismatch", Gauge, Count, None, "1 when the transport's signer is not the identity the node announces. This node's own wiring: the harm lands on peers as `link_seal_refused_no_pair`, so 0 here says nothing of peers failing to key to it."),
    spec("link_pool_links", "ciris.edge.link_pool.links", Gauge, Count, None, "Pooled links now."),
    spec("link_pool_max_per_destination", "ciris.edge.link_pool.max_per_destination", Gauge, Count, None, "The busiest destination's pooled links."),
    spec("link_pool_closed_by_reason", "ciris.edge.link_pool.closed", Counter, Count, REASON, "Pooled links closed, by reason."),
    spec("inbound_links", "ciris.edge.links.inbound", Gauge, Count, None, "Links peers dialled here."),
    spec("outbound_links", "ciris.edge.links.outbound", Gauge, Count, None, "Links this node dialled."),
    spec("inbound_link_closed_by_reason", "ciris.edge.links.inbound.closed", Counter, Count, REASON, "Inbound links closed, by cause."),
    spec("outbound_link_closed_by_reason", "ciris.edge.links.outbound.closed", Counter, Count, REASON, "Outbound links closed, by cause."),
    spec("link_before_binding", "ciris.edge.link.before_binding", Counter, Count, None, "Links identified before their announcer's binding."),
    spec("announce_queue_drop_first_seen", "ciris.edge.announce.queue_drop_first_seen", Counter, Count, None, "First-seen announces dropped at a full lane."),
    spec("channel_first_skipped_over_cap", "ciris.edge.channel_first.skipped_over_cap", Counter, Count, None, "Reverse-path frames too big for Channel-first."),
    spec("announce_to_binding_ms_last", "ciris.edge.announce.to_binding_last", Gauge, Milliseconds, None, "The latest first-seen bind's latency."),
    spec("withholds_by_reason", "ciris.edge.withholds", Counter, Count, REASON, "Rows withheld from a peer, by reason."),
    spec("recent_withholds", "ciris.edge.withholds.recent", Gauge, Count, Some(("peer", LabelValues::PeerKeyed)), "The latest withholds with their peer. Names peers: never public."),
    spec("replication_envelopes_served_total", "ciris.edge.replication.envelopes_served", Counter, Count, KINDS, "Envelopes sent on the replication plane, pushed or delivered, by kind."),
    spec("apply_refusals_by_kind", "ciris.edge.apply_refusals.by_kind", Counter, Count, KINDS, "Apply refusals, by kind."),
    spec("key_apply_refusals_by_reason", "ciris.edge.apply_refusals.key", Counter, Count, REASON, "Key-plane refusals, by persist token."),
    spec("attestation_apply_refusals_by_reason", "ciris.edge.apply_refusals.attestation", Counter, Count, REASON, "Attestation refusals, by persist token."),
    spec("apply_refusals_by_class", "ciris.edge.apply_refusals.by_class", Counter, Count, REASON, "Apply refusals, by edge's class."),
    spec("envelope_kind_retired_refusals", "ciris.edge.apply_refusals.kind_retired", Counter, Count, REASON, "Rows of a retired kind refused."),
    spec("rows_parked_on_signer", "ciris.edge.rows.parked_on_signer", Counter, Count, KINDS, "Rows parked on an absent signer, by kind."),
    spec("signer_releases", "ciris.edge.rows.signer_releases", Counter, Count, None, "Rows released when their signer landed."),
    spec("retry_suppressions", "ciris.edge.retry.suppressions", Counter, Count, None, "Asks the refusal memory suppressed."),
    spec("signer_park_evictions", "ciris.edge.rows.signer_park_evictions", Counter, Count, None, "Parked rows evicted at the cap."),
    spec("refusal_memory_len", "ciris.edge.refusal_memory.len", Gauge, Count, None, "Rows remembered as refused."),
    spec("refusal_memory_capacity", "ciris.edge.refusal_memory.capacity", Gauge, Count, None, "The bound on that."),
    spec("parked_on_signer_len", "ciris.edge.rows.parked_on_signer.len", Gauge, Count, None, "Rows parked on a signer now."),
    spec("parked_on_signer_capacity", "ciris.edge.rows.parked_on_signer.capacity", Gauge, Count, None, "The bound on that."),
    spec("replication_applied_total", "ciris.edge.replication.applied", Counter, Count, KINDS, "Rows applied, by kind."),
    spec("replication_duplicate_total", "ciris.edge.replication.duplicate", Counter, Count, KINDS, "Rows already held, by kind."),
    spec("removal_delivery", "ciris.edge.removal.delivery", Gauge, Count, Some(("state", LabelValues::Tokens)), "Tracked removals: offered, acked, unacked. Rows, not peers."),
    spec("replication_round_duration_seconds", "ciris.edge.round.duration", Histogram, Seconds, KINDS, "Anti-entropy round time, by kind."),
    spec("sweep_permit_wait_seconds", "ciris.edge.sweep.permit_wait", Histogram, Seconds, None, "Time an advertise sweep waited for its permit."),
    spec("responder_rounds_total", "ciris.edge.responder.rounds", Counter, Count, Some(("outcome", LabelValues::Tokens)), "Responder rounds by `kind:outcome`, including `reply_shed`, `reply_shed_node` and `reply_expired`, and `opened_*` for the message that opened a round (summary, pull, cursor_pull, fetch, deliver, diff)."),
    spec("peer_activity", "ciris.edge.peer.activity", Counter, Count, Some(("label", LabelValues::Tokens)), "Per peer class (the attestation send-set axis that last resolved the peer, or `unknown`): initiator round outcomes (`initiator.<class>.<outcome>`), links identified and closed (`link_up.<class>`, `link_down.<class>.<cause>`), and each peer's replication frame level once per process (`wire.v3` / `wire.legacy`)."),
    spec("persist_reads", "ciris.edge.persist.reads", Counter, Count, Some(("label", LabelValues::Tokens)), "persist's read counters by door and caller label (`<door>:<caller>.<reads|rows|bytes>`), from persist's own snapshot: which edge site each store read was made for."),
    spec("replication_io", "ciris.edge.replication.io", Counter, Count, Some(("label", LabelValues::Tokens)), "Replication rows and envelope bytes moved, by `kind:label`: Deliver rows and bytes in and out (an answer or a proactive push), Summary refs and Diff wants in and out, Pulls in and out."),
    spec("responder_link_up_seconds", "ciris.edge.responder.link_up", Histogram, Seconds, Some(("stage", LabelValues::Tokens)), "Responder link-up time, by stage."),
    spec("responder_link_up_total", "ciris.edge.responder.link_up.outcomes", Counter, Count, Some(("outcome", LabelValues::Closed(&obs::LINK_UP_OUTCOMES))), "Responder link-ups, by outcome."),
    spec("recovered_links_total", "ciris.edge.links.recovered", Counter, Count, None, "Links rebuilt after a lost `LinkEstablished`."),
    spec("unclaimed_ship_refused_total", "ciris.edge.links.unclaimed_ship_refused", Counter, Count, None, "Ships refused on a claimed lane. Non-zero is a regression."),
    // v44
    spec("event_handler_duration_seconds", "ciris.edge.event.handler.duration", Histogram, Seconds, closed("event", EventLabel::TOKENS), "Time one event held the Reticulum event loop, timer arms included. Spans the frames a keying replays."),
    spec("seal_keying_duration_seconds", "ciris.edge.seal.keying.duration", Histogram, Seconds, closed("standing", StandingLabel::TOKENS), "A handshake's time from the keyer's queue to its outcome, decapsulation included."),
    spec("replication_inbound_wait_seconds", "ciris.edge.replication.inbound.wait", Histogram, Seconds, KINDS, "A frame's time in a responder's inbox, before its step."),
    spec("replication_reply_wait_seconds", "ciris.edge.replication.reply.wait", Histogram, Seconds, KINDS, "A reply's time in its lane, before its send. Every job, expired ones too; the count is the lane's jobs done."),
    spec("shaping_row_wait_seconds", "ciris.edge.shaping.row.wait", Histogram, Seconds, closed("class", ShapingClass::TOKENS), "Time a row took to leave a shaped link. Published per class per window W, only at 3 or more links."),
    spec("alm_failover_gap_seconds", "ciris.edge.alm.failover.gap", Histogram, Seconds, closed("cause", FailoverCause::TOKENS), "Time this node held a stream with no primary after a failover."),
    spec("call_setup_duration_seconds", "ciris.edge.call.setup.duration", Histogram, Seconds, closed("outcome", CallSetupOutcome::TOKENS), "Join to first frame heard, or to the call's end."),
    spec("first_contact_duration_seconds", "ciris.edge.first_contact.duration", Histogram, Seconds, closed("outcome", FirstContactOutcome::TOKENS), "A first-contact request's time to its end, as the requester saw it."),
    spec("refusal_attempts", "ciris.edge.refusal.attempts", Histogram, Count, closed("disposition", DispositionLabel::TOKENS), "Refusals a row took before it landed. Sum is in refusals, not seconds."),
    spec("wake_first_round_duration_seconds", "ciris.edge.wake.first_round.duration", Histogram, Seconds, None, "A resume's time to its first completed round."),
    spec("seal_keyer_queued", "ciris.edge.seal.keyer.queued", Gauge, Count, closed("standing", StandingLabel::TOKENS), "Handshakes waiting for a worker."),
    spec("seal_keyer_workers", "ciris.edge.seal.keyer.workers", Gauge, Count, closed("state", KEYER_WORKER_STATES), "The keyer's pool: its size, and how many run. A pool of 0 is a keyer never reached."),
    spec("seal_awaiting_links", "ciris.edge.seal.awaiting.links", Gauge, Count, None, "Links awaiting a handshake."),
    spec("seal_awaiting_bytes", "ciris.edge.seal.awaiting.bytes", Gauge, Bytes, None, "Handshake bytes held for them."),
    spec("seal_held_bytes", "ciris.edge.seal.held.bytes", Gauge, Bytes, None, "Frame bytes held during keying, against 8 × `HELD_BYTES_MAX`."),
    spec("replication_reply_queued", "ciris.edge.replication.reply.queued", Gauge, Count, closed("stat", REPLY_QUEUED_STATS), "Replies in every lane, and in the fullest."),
    spec("load_tier", "ciris.edge.load.tier", Gauge, Count, None, "The service tier: 0, 1 or 2."),
    spec("load_host_pressure", "ciris.edge.load.host_pressure", Gauge, Count, None, "The host's last verdict: 0, 1 or 2."),
    spec("load_pressure_report_age_seconds", "ciris.edge.load.pressure_report_age", Gauge, Seconds, None, "Age of the host's last verdict. -1: it never spoke, and tier 0 is not a calm reading."),
    spec("load_tier_changes_total", "ciris.edge.load.tier_changes", Counter, Count, Some(("to:cause", LabelValues::Tokens)), "Tier changes, by where to and who put it there. Every key present at zero."),
    spec("load_lever_level", "ciris.edge.load.lever.level", Gauge, Count, closed("lever", LEVER_TOKENS), "A host's shed lever: 0 serves in full, 3 is its top step."),
    spec("load_lever_lease_seconds", "ciris.edge.load.lever.lease", Gauge, Seconds, closed("lever", LEVER_TOKENS), "Whole seconds left on a lever's lease. 0 with a level above 0: the host stopped renewing, and it is walking home."),
    spec("load_lever_changes_total", "ciris.edge.load.lever.changes", Counter, Count, Some(("lever:cause", LabelValues::Tokens)), "Lever moves, by lever and by `host`, `released` or `lease_expired`. Every key present at zero."),
    spec("forward_links_live", "ciris.edge.forward.links", Gauge, Count, None, "Links this node forwards for others now."),
    spec("forward_admitted_total", "ciris.edge.forward.admitted", Counter, Count, None, "Forwarded links admitted."),
    spec("forward_refusals_total", "ciris.edge.forward.refused", Counter, Count, closed("reason", FORWARD_REFUSAL_REASONS), "Link requests refused at a configured bound. The service tier refuses none."),
    spec("forward_packets_per_second", "ciris.edge.forward.packets", Gauge, Count, None, "Packets forwarded per second, over the last reading."),
    spec("forward_bits_per_second", "ciris.edge.forward.bits", Gauge, Count, None, "Bits forwarded per second, over the last reading."),
    spec("shaping_enabled", "ciris.edge.shaping.enabled", Gauge, Count, None, "1 when this node offers shaping. 0 explains a silent `link_shaping` family."),
    spec("av_datagrams_enabled", "ciris.edge.av.datagrams.enabled", Gauge, Count, None, "1 when new A/V legs may carry media as unordered link datagrams (leviculum#102; the host's `set_av_datagrams_enabled` lever, default on). 0 explains `av_sent_datagram_fallback` on legs whose peer takes datagrams."),
    spec("shaping_links", "ciris.edge.shaping.links", Gauge, Count, closed("kind", SHAPING_LINK_KINDS), "Shaped links: those that count toward the bound, and seat links."),
    spec("shaping_free_slots", "ciris.edge.shaping.free_slots", Gauge, Count, None, "Slots a new peer could take here."),
    spec("shaping_seat_roster_age_seconds", "ciris.edge.shaping.seat_roster.age", Gauge, Seconds, None, "Age of the last roster read that worked. -1: none has."),
    spec("shaping_frames_real_windowed", "ciris.edge.shaping.frames_real", Counter, Count, closed("class", ShapingClass::TOKENS), "Real frames, per class, per window W, rounded down to 16, only at 3 or more links."),
    spec("shaping_windows_withheld", "ciris.edge.shaping.windows_withheld", Counter, Count, closed("class", ShapingClass::TOKENS), "Windows with data that a class under 3 links did not publish."),
    spec("leviculum_events_queued", "ciris.edge.leviculum.events.queued", Gauge, Count, closed("plane", PlaneLabel::TOKENS), "Bridges `leviculum.events.queued`: events waiting for this loop."),
    spec("leviculum_events_capacity", "ciris.edge.leviculum.events.capacity", Gauge, Count, closed("plane", PlaneLabel::TOKENS), "Bridges `leviculum.events.capacity`."),
    spec("leviculum_events_dropped", "ciris.edge.leviculum.events.dropped", Counter, Count, closed("plane", PlaneLabel::TOKENS), "Bridges `leviculum.events.dropped`: events this loop did not drain in time."),
    spec("leviculum_shed_packets", "ciris.edge.leviculum.shed.packets", Counter, Count, None, "Bridges `leviculum.shed.packets`: packets shed by a per-peer breaker."),
    spec("direct_link_proposing", "ciris.edge.direct_link.proposing", Gauge, Count, None, "1 when this node proposes direct links. 0 explains a silent `direct_link` family."),
    spec("alm_active_calls", "ciris.edge.alm.active_calls", Gauge, Count, None, "Calls live on this node. 0 explains a silent ALM."),
    spec("alm_c3_peers", "ciris.edge.alm.c3_peers", Gauge, Count, None, "Call members that speak C3, across live calls."),
    spec("alm_uplink_backlog_ms", "ciris.edge.alm.uplink_backlog", Gauge, Milliseconds, None, "The newest call watch tick's uplink backlog: its kept legs' oldest unproved Channel message, aged from its send, past the RTT floor. Over 400 the node's egress budget decreases; under 100 it increases (45.3)."),
    spec("alm_media_budget_bps", "ciris.edge.alm.media_budget", Gauge, BitsPerSecond, None, "What the node's egress budget leaves call media after control, the rate a host's encoder sizes itself to; 0 while no budget is in force (45.3)."),
    spec("decision_row_unheard_total", "ciris.edge.decision_row.unheard", Counter, Count, closed("kind", &DECISION_ROW_KINDS), "Decision-row events with no receiver."),
    spec("decision_row_subscribers", "ciris.edge.decision_row.subscribers", Gauge, Count, None, "Receivers of decision-row events now. 0 explains a silent decision-row family."),
    spec("group_backfill_rows_read_total", "ciris.edge.group_backfill.rows_read", Counter, Count, None, "Rows of the group-history families a join backfill read (CIRISEdge#968). Bounded per round per peer by the `page` lever."),
    spec("group_backfill_rows_kept_total", "ciris.edge.group_backfill.rows_kept", Counter, Count, None, "Of those, rows placed in a group the peer joined, handed to the gates."),
    spec("group_backfill_completed_total", "ciris.edge.group_backfill.completed", Counter, Count, None, "Join backfills that read to the end of the history families."),
    spec("apply_refusals", "ciris.edge.apply_refusals", Counter, Count, Some(("state", LabelValues::Tokens)), "`moved_to_terminal` and `refused_then_admitted:<class>`: a refusal's life, not its reason. Every key present at zero."),
    spec("loop_last_progress_age_seconds", "ciris.edge.loop.last_progress_age", Gauge, Seconds, closed("loop", LoopName::TOKENS), "Whole seconds since each loop turned. -1: not running, a parked node included. Stamped on each loop's own cadence, not per event. Not public: a dispatcher busy with a batch turns late."),
    // v45.1.7 — the per-leg call instruments: one row each, every one the
    // `call_legs` field (its series carry the instrument name), keyed by a
    // live call leg by Eric's decision: owner-session only.
    spec("call_legs", call_legs::CALL_PATH, Gauge, Count, CALL_LEG, "1 per live call leg; `path` direct or relayed, `relay.key_id` (empty unless a member relay carries it), `transport` (datagram or channel), `punched`, `nat.local_type` and `nat.peer_type` (`unknown` on 45.1.x), `direction`. Names rooms and members: owner-session only."),
    spec("call_legs", call_legs::CALL_RTT, Gauge, Milliseconds, CALL_LEG, "The leg link's smoothed RTT, by `direction`."),
    spec("call_legs", call_legs::CALL_BITRATE, Gauge, BitsPerSecond, CALL_LEG, "Media bits per second on the leg, `direction` send or recv: each chunk's plaintext payload both ways (never its wire form), re-measured at most once a second."),
    spec("call_legs", call_legs::CALL_FRAMES_LOST, Counter, Count, CALL_LEG, "Receive rows: frames of a framed stream never received (gaps in `frame_seq`)."),
    spec("call_legs", call_legs::CALL_FRAMES_SKIPPED, Counter, Count, CALL_LEG, "Receive rows: chunks the reorder window gave up waiting for."),
    spec("call_legs", call_legs::CALL_JITTER, Gauge, Milliseconds, CALL_LEG, "Receive rows: RFC 3550 interarrival jitter against the signed source timestamp."),
    spec("call_legs", call_legs::CALL_REORDER_WINDOW, Gauge, Count, CALL_LEG, "Receive rows: the most chunks the reorder window held in the last second."),
    spec("call_legs", call_legs::CALL_CODEC, Gauge, Count, CALL_LEG, "1, with `codec` the stream's registered codec for the media kind, or its class, and `direction`."),
    spec("call_legs_overflow", "ciris.edge.call.legs_overflow", Gauge, Count, None, "Leg rows left out of this reading past the cap of 64. Non-zero: the panel is missing legs."),
    TelemetrySpec { exposure: Exposure::PublicSafe, ..spec("node_alive", "ciris.edge.node.alive", Gauge, Count, None, "1 when the event loop and the ladder both turned within 60 s. A bound this coarse says the node runs and nothing of its traffic: the one field for an unauthenticated route.") },
];

/// The row for a field, or `None` when it has none.
#[must_use]
pub fn spec_of(field: &str) -> Option<&'static TelemetrySpec> {
    TELEMETRY_CATALOGUE.iter().find(|s| s.field == field)
}

#[cfg(test)]
#[path = "telemetry/tests.rs"]
mod tests;
