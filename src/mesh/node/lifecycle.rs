//! The host's lifecycle verbs on a running node: `suspend`, `resume` and
//! `set_load_pressure`, and the state they share with the loops.
//!
//! # `suspend(deadline)`, in order
//!
//! 1. **Stop starting.** `quiet` turns on: the periodic loops (the dial
//!    ticker, the room tick, the call retry, the media keeper) stop their
//!    timers, a link that comes up is closed, a replication session is not
//!    started. The dial policy is parked (`DialEvent::Suspend`) and the send
//!    gate refuses new work (`Lifecycle::drain`).
//! 2. **Drain.** In-flight sends and dials finish, up to the deadline.
//! 3. **Cancel and close.** The gate closes hard (whatever is still in flight
//!    is cancelled), every link is closed while the interfaces can still
//!    carry the closes, and the call waits (to the deadline) for the link
//!    tasks and replication sessions to end: they own the in-flight store
//!    writes, so their end is the flush. Nothing is torn down: keys, the peer
//!    table, each peer's replication cursor and the room grants stay in
//!    memory.
//! 4. **Stop the transport** (`LinkLayer::suspend_transport`): no socket stays
//!    open.
//!
//! It returns whether every count reached zero before the deadline. When it
//! did not, the same cancel happened and nothing runs, but the answer is
//! `false`. The deadline is never widened.
//!
//! # What may wake a suspended node: nothing it owns
//!
//! Every periodic loop parks on the `quiet` signal with no timer
//! (`pressure::tick_unless_quiet` / `sleep_unless_quiet`), by owner:
//! the dial ticker, room tick, call retry and media keeper (`node.rs`), the
//! pace loop, onion fetch and tick, shaper, mail live tick (`node.rs`), the
//! `PacerTask`, `BlobWireTask` and `DirectWireTask` timers, and the link
//! loop's admission tick (`peer.rs`). Per-link and per-session tickers
//! (`peer.rs` link ticker, `driver.rs` session ticker) end with their link and
//! session, which suspend waits for. The bulk agreement retry parks too. The
//! reaper timer of `RnsLink` parks on `paused`. The set of timers a suspended
//! node owns is therefore empty (witness:
//! `a_suspended_node_owns_no_wake_ups`, which compares the runtime's parks to a
//! no-node baseline, second by second, for an hour). The only thing that can
//! run is an inbound event, and the one that can arrive, a link coming up, is
//! closed and counted `mesh_node_link_closed_suspended`.
//!
//! # `resume()`
//!
//! Reopens the transport, opens the gate, turns `quiet` off, tells the dial
//! policy (`DialEvent::Resume`: it announces and redials at once the peers
//! that were preferred, wanted or linked), and kicks every replication
//! session. The new links start their sessions with a first round at once;
//! kicks coalesce to one per session (a peer and a lane) however many
//! `resume` calls came in.
//!
//! # `network_changed()`
//!
//! The device is on another network. Where `resume` leaves what is up alone,
//! this ends what cannot live on: the transport drops and redials every
//! connection it opened and closes the links that ran over one or over a
//! punched path ([`LinkLayer::network_changed`]). A link is bound to its
//! connection at both ends and at the transport node between them, so there is
//! nothing to test: it never survives. When the connections are back every
//! backoff of the old network ends (identity, media and direct), the node
//! announces and redials, a running call's media link first. At most one run
//! per [`NETWORK_CHANGE_GAP`]: the calls inside it make one more run at its
//! end. While suspended it does nothing, since `resume` reopens everything.
//!
//! # `set_load_pressure(p)`
//!
//! Hands the host's verdict to the [`SharedLadder`] (on the node's clock) and
//! applies the effective tier's [`ShedPlan`] (see `mesh::pressure` for the
//! table). The ladder lowers one tier at a time after its cooldowns; the dial
//! tick settles it, so a tier falls on time with no further host call.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use super::{DialEvent, MeshHandle, Scope, Shared};
use crate::load_ladder::{
    EdgeLoadSignals, LadderConfig, LoadPressure, ServiceTier, SharedLadder, TierChange, TimeFn,
};
use crate::mesh::awake::AwakeClock;
use crate::mesh::driver::Clock;
#[cfg(doc)]
use crate::mesh::link::LinkLayer;
use crate::mesh::path_events::PathEventKind;
use crate::mesh::pressure::{
    ShedPlan, TOKEN_CALL_ENDED_SUSPENDED, TOKEN_NETWORK_CHANGED, TOKEN_NETWORK_COALESCED,
    TOKEN_NETWORK_LINKS_CLOSED, TOKEN_PRESSURE_CRITICAL, TOKEN_PRESSURE_NORMAL,
    TOKEN_PRESSURE_WARNING, TOKEN_RESUMED, TOKEN_SUSPENDED, TOKEN_SUSPEND_CLOSES_CUT,
    TOKEN_SUSPEND_DEADLINE, TOKEN_SUSPEND_QUIESCENT, TOKEN_SUSPEND_STOP_LATE,
};
use crate::transport::lifecycle::{settle, Lifecycle, SuspendReport};

/// At most one full run of `network_changed` per this long.
pub(super) const NETWORK_CHANGE_GAP: Duration = Duration::from_secs(10);

/// How long a run waits for the tasks of the links it closed to end: a peer
/// with a link in the books is not redialled.
const NETWORK_LINKS_GONE_BY: Duration = Duration::from_secs(1);

/// The runs of `network_changed`.
#[derive(Debug, Default)]
pub(super) struct NetworkRuns {
    last: Option<tokio::time::Instant>,
    /// A run waits for the end of the gap.
    queued: bool,
}

/// What the lifecycle verbs and the loops share.
pub(super) struct LifeState {
    /// The send gate and the task counts.
    pub gate: Arc<Lifecycle>,
    /// The node's clock: frozen from the end of a suspend to the start of the
    /// next resume.
    pub awake: Arc<AwakeClock>,
    /// `true` from the start of a suspend to the end of the next resume.
    pub quiet: watch::Sender<bool>,
    /// Bumped by `resume`: every running session takes one kick.
    pub kick: watch::Sender<u64>,
    /// The load ladder, on the node's clock.
    pub ladder: SharedLadder,
    /// The least time between two feed reads of one session, in
    /// milliseconds; `0` is no wait.
    pub page_pause_ms: Arc<AtomicU64>,
    /// New bulk-plane dials are held (the ladder's top tier).
    pub bulk_held: AtomicBool,
    /// The hold was counted this episode.
    pub bulk_held_counted: AtomicBool,
    /// The dial loop has taken the suspend (it dials and announces nothing).
    pub dial_parked: AtomicBool,
    /// The tier the plan was last applied for.
    pub applied: Mutex<ServiceTier>,
    /// The last tier change put on the path feed: the cursor into the ladder's
    /// log, so each change is fed once.
    pub tier_fed: Mutex<Option<TierChange>>,
    /// The transport stop a suspend left running past its deadline: `resume`
    /// waits for it before it reopens the transport, so a late stop never
    /// lands on a resumed node.
    pub stopping: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// When `network_changed` last ran, and whether one is owed.
    pub network: Mutex<NetworkRuns>,
}

impl LifeState {
    pub(super) fn new(gate: Arc<Lifecycle>, awake: Arc<AwakeClock>) -> Self {
        let clock = Arc::clone(&awake);
        let time = TimeFn(Arc::new(move || clock.now_ms()));
        Self {
            gate,
            awake,
            quiet: watch::Sender::new(false),
            kick: watch::Sender::new(0),
            ladder: SharedLadder::with_time(LadderConfig::default(), time),
            page_pause_ms: Arc::new(AtomicU64::new(0)),
            bulk_held: AtomicBool::new(false),
            bulk_held_counted: AtomicBool::new(false),
            dial_parked: AtomicBool::new(false),
            applied: Mutex::new(ServiceTier::FullOps),
            tier_fed: Mutex::new(None),
            stopping: Mutex::new(None),
            network: Mutex::new(NetworkRuns::default()),
        }
    }

    /// Whether a suspend is under way or done.
    pub(super) fn is_quiet(&self) -> bool {
        *self.quiet.borrow()
    }
}

/// Apply the plan of `tier`: the dial policy's holds, the page cap, the bulk
/// dial hold and the blob pull hold. Counted once per entry into a tier.
pub(super) fn apply_tier(sh: &Shared, tier: ServiceTier) {
    feed_tier_changes(sh);
    let mut applied = sh
        .life
        .applied
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *applied == tier {
        return;
    }
    *applied = tier;
    sh.rec.count(ShedPlan::tier_token(tier), Scope::Node);
    let plan = ShedPlan::of(tier);
    sh.life
        .page_pause_ms
        .store(plan.page_pause_ms.unwrap_or(0), Ordering::Relaxed);
    sh.life
        .bulk_held
        .store(plan.bulk_dials_held, Ordering::Release);
    sh.life.bulk_held_counted.store(false, Ordering::Release);
    if let Some(b) = sh.blobs.get() {
        b.hold_pulls(plan.blob_pulls_held);
    }
    sh.dial_event(DialEvent::Shed {
        announce: plan.announce_held,
        strangers: plan.strangers_held,
        now_ms: sh.clock.now_ms(),
    });
}

/// Put every tier change the ladder has logged since the last call on the path
/// feed, once each, oldest first. Called wherever the ladder may have moved.
pub(super) fn feed_tier_changes(sh: &Shared) {
    let changes = sh.life.ladder.changes();
    let mut fed = sh
        .life
        .tier_fed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let from = fed
        .as_ref()
        .and_then(|last| changes.iter().rposition(|c| c == last))
        .map_or(0, |i| i + 1);
    for c in &changes[from..] {
        sh.rec
            .path_event(None, None, PathEventKind::TierChanged(c.clone()));
    }
    if let Some(last) = changes.last() {
        *fed = Some(last.clone());
    }
}

/// One settle of the ladder on the node's clock, from the dial tick: a tier
/// that is held up only by a cooldown falls when the cooldown ends.
pub(super) fn ladder_tick(sh: &Shared) {
    if sh.life.ladder.tier() == ServiceTier::FullOps
        && *sh
            .life
            .applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == ServiceTier::FullOps
    {
        return;
    }
    let tier = sh.life.ladder.report(EdgeLoadSignals::default());
    apply_tier(sh, tier);
}

/// One full run of `network_changed`.
async fn network_run(sh: &Arc<Shared>) {
    sh.rec.count(TOKEN_NETWORK_CHANGED, Scope::Node);
    let closed = sh.layer.network_changed().await;
    sh.rec.count_by(
        TOKEN_NETWORK_LINKS_CLOSED,
        Scope::Node,
        u64::try_from(closed.len()).unwrap_or(u64::MAX),
    );
    let by = tokio::time::Instant::now() + NETWORK_LINKS_GONE_BY;
    while closed.iter().any(|l| sh.lock().links.contains_key(l)) && tokio::time::Instant::now() < by
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if sh.life.is_quiet() {
        return;
    }
    sh.dial_event(DialEvent::NetworkMoved {
        now_ms: sh.clock.now_ms(),
    });
    if let Some(d) = &sh.direct {
        d.network_changed();
    }
    {
        let mut st = sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.fails.clear();
        st.no_media.clear();
        st.moves.clear();
    }
    if let Some(call) = sh.call.get() {
        call.network_changed();
    }
    sh.media_wake.notify_one();
    sh.life.kick.send_modify(|n| *n = n.wrapping_add(1));
}

impl MeshHandle {
    /// The host's app went to the background: stop dialling and replicating,
    /// finish or abandon what is in flight, close every link and stop the
    /// transport, all within `deadline`. The session is NOT torn down: keys,
    /// the peer table and the room grants stay in memory. Returns whether
    /// nothing was left running before the deadline; either way nothing runs
    /// when it returns. See the module docs for the order.
    pub async fn suspend(&self, deadline: Duration) -> bool {
        self.suspend_report(deadline).await.quiescent
    }

    /// [`Self::suspend`], with what it measured.
    pub async fn suspend_report(&self, deadline: Duration) -> SuspendReport {
        let sh = &self.sh;
        let gate = &sh.life.gate;
        let _op = gate.lock_op().await;
        let end = tokio::time::Instant::now() + deadline;
        sh.rec.count(TOKEN_SUSPENDED, Scope::Node);
        let measure = |already: bool, quiescent: bool| SuspendReport {
            already_suspended: already,
            quiescent,
            links_open: sh.lock().links.len(),
            sends_in_flight: gate.sends_in_flight(),
            dials_running: gate.dials(),
            sessions_running: gate.sessions(),
            link_tasks_running: gate.link_tasks(),
        };
        let idle = || {
            gate.sends_in_flight() == 0
                && gate.dials() == 0
                && gate.sessions() == 0
                && gate.link_tasks() == 0
                && sh.lock().links.is_empty()
        };
        if sh.life.is_quiet() && gate.is_suspended() {
            return measure(true, idle());
        }
        // 0. A running call is over: its signed `Backgrounded` end goes out
        // while the links can carry it, and the host hears `Ended`. A call
        // cannot go on through a sleep (no timer, no link), and one that
        // resumed on its own would report an hour-old attendee as lost.
        if let Some(call) = sh.call.get() {
            if let Some(done) = call.end_call_backgrounded() {
                sh.rec.count(TOKEN_CALL_ENDED_SUSPENDED, Scope::Node);
                let _ = tokio::time::timeout_at(end, done).await;
            }
        }
        // 1. Stop starting.
        sh.life.quiet.send_replace(true);
        gate.drain();
        sh.dial_event(DialEvent::Suspend {
            now_ms: sh.clock.now_ms(),
        });
        // 2. Drain: what is in flight finishes, or the deadline comes.
        let drained = settle(end, || {
            let v = sh.life.dial_parked.load(Ordering::Acquire)
                && gate.sends_in_flight() == 0
                && gate.dials() == 0;
            async move { v }
        })
        .await;
        // 3. Cancel the rest, close every link (all at once, to the
        // deadline), wait for their tasks.
        gate.close_gate();
        let links: Vec<_> = sh.lock().links.keys().copied().collect();
        let layer = Arc::clone(&sh.layer);
        let mut close_task = tokio::spawn(async move {
            futures::future::join_all(links.into_iter().map(|l| {
                let layer = Arc::clone(&layer);
                async move { layer.close(l).await }
            }))
            .await;
        });
        let closed = tokio::time::timeout_at(end, &mut close_task).await.is_ok();
        let settled = settle(end, || {
            let v = idle();
            async move { v }
        })
        .await;
        // 4. No socket stays open. A link that came up in between is closed
        // by the transport stopping (and by the up-handler, which refuses it).
        // The closes still running at the deadline are cut, and the stop is
        // bounded by the deadline too: past it, it finishes on its own task,
        // which the next resume waits for.
        if !closed {
            close_task.abort();
            sh.rec.count(TOKEN_SUSPEND_CLOSES_CUT, Scope::Node);
        }
        let layer = Arc::clone(&sh.layer);
        let mut stop = tokio::spawn(async move { layer.suspend_transport().await });
        let stopped = tokio::time::timeout_at(end, &mut stop).await.is_ok();
        if !stopped {
            sh.rec.count(TOKEN_SUSPEND_STOP_LATE, Scope::Node);
            *sh.life
                .stopping
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stop);
        }
        let settled = settled || idle();
        let quiescent = drained && settled && closed && stopped;
        // 5. Nothing runs: time stops counting until the resume.
        sh.life.awake.freeze();
        sh.rec.count(
            if quiescent {
                TOKEN_SUSPEND_QUIESCENT
            } else {
                TOKEN_SUSPEND_DEADLINE
            },
            Scope::Node,
        );
        measure(false, quiescent)
    }

    /// The host's app is in the foreground again: reopen the transport,
    /// announce, redial the peers that were preferred, wanted or linked, and
    /// kick every replication round at once. A session starts its round the
    /// moment its link is up; one already running takes at most one kick per
    /// peer and lane, however many times this is called.
    pub async fn resume(&self) {
        let sh = &self.sh;
        let gate = &sh.life.gate;
        let _op = gate.lock_op().await;
        sh.rec.count(TOKEN_RESUMED, Scope::Node);
        if gate.is_suspended() {
            // The sleep is not time: no deadline stamped before it counts it.
            sh.life.awake.thaw();
            // A stop the suspend left running ends first: the transport is
            // reopened after it, never under it.
            let late = sh
                .life
                .stopping
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(stop) = late {
                let _ = stop.await;
            }
            sh.layer.resume_transport().await;
            gate.open_gate();
            sh.life.dial_parked.store(false, Ordering::Release);
            sh.life.quiet.send_replace(false);
            sh.dial_event(DialEvent::Resume {
                now_ms: sh.clock.now_ms(),
            });
        } else {
            // Not suspended: the network may still have changed under a
            // running node. Announce and redial what has no link.
            sh.dial_event(DialEvent::NetworkChanged {
                now_ms: sh.clock.now_ms(),
            });
        }
        if let Some(d) = &sh.direct {
            d.network_changed();
        }
        sh.life.kick.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The device is on another network (Wi-Fi to mobile, or another Wi-Fi):
    /// drop and redial every connection, close the links that ran over them,
    /// end every backoff and announce. A running call is back on a new link,
    /// through the relay first. Returns when the old links are closed and the
    /// connections are back (or given up waiting for). Harmless when nothing
    /// changed, and at most one full run in ten seconds: a call
    /// inside it returns at once and one more run follows at its end.
    pub async fn network_changed(&self) {
        let sh = &self.sh;
        if sh.life.is_quiet() {
            return;
        }
        let now = tokio::time::Instant::now();
        let wait_until = {
            let mut n = sh
                .life
                .network
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match n.last.map(|l| l + NETWORK_CHANGE_GAP) {
                Some(_) if n.queued => {
                    sh.rec.count(TOKEN_NETWORK_COALESCED, Scope::Node);
                    return;
                }
                Some(end) if now < end => {
                    n.queued = true;
                    Some(end)
                }
                _ => {
                    n.last = Some(now);
                    None
                }
            }
        };
        let Some(end) = wait_until else {
            network_run(sh).await;
            return;
        };
        sh.rec.count(TOKEN_NETWORK_COALESCED, Scope::Node);
        let sh2 = Arc::clone(sh);
        sh.spawn(async move {
            let mut quiet = sh2.life.quiet.subscribe();
            let run = tokio::select! {
                () = tokio::time::sleep_until(end) => true,
                // Suspended meanwhile: resume reopens everything.
                _ = quiet.wait_for(|q| *q) => false,
            };
            {
                let mut n = sh2
                    .life
                    .network
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                n.queued = false;
                if run {
                    n.last = Some(tokio::time::Instant::now());
                }
            }
            if run {
                network_run(&sh2).await;
            }
        });
    }

    /// The serve seats the host names, for the shaper (every serve node of
    /// the trust root it holds). Joined with the store's seats in force; the
    /// shaper takes the new list on the next link it negotiates.
    pub fn set_serve_seats(&self, seats: Vec<crate::store_port::PeerRef>) {
        let mut g = self
            .sh
            .host_seats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.0 = g.0.wrapping_add(1);
        g.1 = seats;
    }

    /// The host's load verdict. Edge picks what to shed (the table in
    /// `mesh::pressure`) and returns the tier now applied: a raise is at
    /// once, a lowering is one tier per cooldown (the ladder's hysteresis),
    /// so returning to `Normal` may answer a higher tier until the cooldown
    /// has run, and the sheds follow that tier.
    pub fn set_load_pressure(&self, p: LoadPressure) -> ServiceTier {
        let sh = &self.sh;
        sh.rec.count(
            match p {
                LoadPressure::Normal => TOKEN_PRESSURE_NORMAL,
                LoadPressure::Warning => TOKEN_PRESSURE_WARNING,
                LoadPressure::Critical => TOKEN_PRESSURE_CRITICAL,
            },
            Scope::Node,
        );
        let tier = sh.life.ladder.set_host_pressure(p);
        apply_tier(sh, tier);
        tier
    }

    /// Every tier change still in the ladder's log (the newest 64), oldest
    /// first, with the cause of each. Each is also put on the path feed as it
    /// happens ([`MeshHandle::path_events`]).
    #[must_use]
    pub fn tier_changes(&self) -> Vec<TierChange> {
        self.sh.life.ladder.changes()
    }

    /// The tier the node runs at now.
    #[must_use]
    pub fn service_tier(&self) -> ServiceTier {
        self.sh.life.ladder.tier()
    }
}
