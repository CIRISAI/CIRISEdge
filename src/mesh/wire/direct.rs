//! The direct-link policy connected to the runtime.
//!
//! [`crate::mesh::direct::DirectLinks`] decides; this file runs it. It takes
//! the four direct link events (`DirectRequested`, `DirectUp`, `DirectFailed`,
//! `DirectDown`) plus the keyed/attributed/closed facts the runtime already
//! has, feeds the core, and executes what the core asks against the link
//! layer and the store. Nothing here decides policy: when to propose, whom, how
//! often, whether to accept and when to retire are the core's, and every
//! store question is asked afresh each time (`DirectStanding`, `PunchTrust`).
//!
//! # What it does, in the runtime's terms
//!
//! * **A request is answered inside the layer's 5 seconds.** `DirectRequested`
//!   on an attributed link asks the store `may_show_address`; `Yes` accepts
//!   (escalation and the upgrade guard are set first), `Waiting` is held up to
//!   `standing_wait_ms` (4 s) and then refused as a *not yet*, never booked as
//!   a refusal by the proposer. An unattributed link is refused at once.
//! * **A forwarded, attributed link is proposed on** (proposing is ON by
//!   default, CC 5.4.6): the initiator at once, the responder after the glare
//!   wait. Retries ask the store again first.
//! * **`DirectUp` tells the runtime to re-read.** The link's part size only
//!   goes down on a move; the runtime gets a [`DirectNotice::Reprofile`] with
//!   the new part size and the layer's [`LinkProfile`], and a
//!   [`DirectNotice::PathIs`] for the dialler and the shaper.
//! * **A one-sided punch is retired.** The stall guard reports a direct link
//!   that stopped acking with [`DirectWire::stalled`]; the core retires it to
//!   the relay (`retire_direct`) and backs off by the base.
//! * **A store that cannot answer is a wait**: it never refuses a request and
//!   never shows an address (`standing_of`).
//! * **An address goes out on a yes given at that moment.** The layer asks
//!   ([`LinkEvent::DirectAddressDue`]) when the probe is done and the address
//!   would go to the peer, for a proposal and for an accept alike. A no or a
//!   wait then ends the attempt, and a no while the probe runs ends it at once.
//!
//! # "Not yet"
//!
//! The core's [`Verdict::NotYet`] (a request held, and the store said no yes)
//! is answered with [`DirectAnswer::NotYet`] (reject reason
//! [`REJECT_NOT_YET`]), and so ends an attempt whose peer lost its standing on
//! the way. A layer that answers [`LinkError::Unsupported`] gets a plain
//! reject instead, counted `direct_wire_not_yet_as_reject`.
//!
//! # RUNTIME HOOKUP
//!
//! Nothing below is applied; the runtime owner (`node.rs`, `peer.rs`) does it.
//!
//! **1. `MeshConfig` gains** `pub direct: Option<DirectWireConfig>` (`None`:
//! the runtime keeps today's behaviour, where the layer refuses an unanswered
//! request itself). `DirectWireConfig::default()` has proposing and accepting
//! ON; the host sets `core.has_facilitator` from its Reticulum direct settings.
//!
//! **2. `Mesh::start`**, after `layer` and `store` and `clock` exist and the
//! shutdown watch is made, before events are taken:
//! ```ignore
//! let (notice_tx, notice_rx) = mpsc::channel::<DirectNotice>(64);
//! let direct = match direct_cfg {
//!     Some(c) => {
//!         let counter_rec = rec.clone();
//!         let count: CountFn = Arc::new(move |t| counter_rec.count(t, Scope::Node));
//!         let (wire, task) = DirectWire::new(
//!             c, layer.clone(), store.clone(), clock.clone(),
//!             notice_tx, count, shutdown_tx.subscribe());
//!         let task = task.with_me(me.clone());
//!         sh.spawn(task.run());
//!         Some(Arc::new(wire))
//!     }
//!     None => None,
//! };
//! ```
//! `Shared` gains `direct: Option<Arc<DirectWire>>`. One more task drains
//! `notice_rx` (below, hook 6).
//!
//! **3. `peer.rs`, `run_links_full`**: `RunOptions` gains
//! `pub direct: Option<Arc<DirectWire>>`; the loop binds it next to `notes`.
//! The current decline is this arm:
//! ```ignore
//! LinkEvent::DirectRequested { .. }
//! | LinkEvent::DirectUp { .. }
//! | LinkEvent::DirectFailed { .. }
//! | LinkEvent::DirectDown { .. } => stats.bump("mesh_peer_direct_event_ignored"),
//! ```
//! Replace it with:
//! ```ignore
//! ev @ (LinkEvent::DirectRequested { .. }
//! | LinkEvent::DirectUp { .. }
//! | LinkEvent::DirectFailed { .. }
//! | LinkEvent::DirectDown { .. }) => match &direct {
//!     Some(d) => d.link_event(ev),
//!     None => stats.bump("mesh_peer_direct_event_ignored"),
//! },
//! ```
//! and `node.rs` passes `RunOptions { direct: direct.clone(), .. }`. The
//! layer's events are read in order on that loop, so `DirectUp` for a link is
//! never delivered before its `Up`.
//!
//! **4. `node.rs`, `link_task`, `on_state`** (the place that sets `attributed`
//! and sends `DialEvent::LinkAttributed`): after it, add
//! ```ignore
//! if let Some(d) = &sh.direct {
//!     d.attributed(link, peer.clone(), initiator, destination);
//! }
//! ```
//! and where the task ends and sends `DialEvent::LinkClosed`:
//! `if let Some(d) = &sh.direct { d.closed(link); }` (always, attributed or
//! not: the core ignores a link it does not hold).
//!
//! **5. Standing changes.** Wherever the runtime wakes replication on a store
//! change (`MeshHandle::store_changed`, the `changed` wake), also call
//! `direct.standing_changed(None)`. A room or contact change for one peer may
//! call `standing_changed(Some(peer))`. The core re-asks on its own 5 s
//! cadence too, so a missed call costs at most 5 s.
//!
//! **6. Notices.** One task owns `notice_rx`:
//! * `DirectNotice::PathIs { link, path }`: forward to the dialler (`D16`,
//!   direct beats relayed: the dialler reads the path when it picks between two
//!   links) and to the shaper (`D17`: a shaped link whose path becomes
//!   `Forwarded` closes, a shaper is offered only on `Neighbour`/`Direct`).
//! * `DirectNotice::Reprofile { link, part_size, profile }`: update the link's
//!   part size in the replication driver, the pacer's `LinkProfile`
//!   (`PacerHandle`/the budget core read `profile.mtu` and `bitrate_bps`), and
//!   `blob::LinkFacts.piece_max` (`blob::wire::piece_max(part_size)`). A part
//!   size never rises (D13): the runtime must not cache the old one.
//!
//! **7. Stall guard.** The stall guard (a link that landed nothing: 3
//! zero-landing sends or 30 s) calls `direct.stalled(link)` for a link whose
//! path is direct *before* it closes anything; a link that is not direct is
//! the guard's to close.
//!
//! **8. `MeshHandle` gains** `pub fn direct_links(&self) -> usize` (reads the
//! core's `direct_count`; optional, for the host) via a shared atomic the task
//! keeps current ([`DirectWire::direct_count`]).
//!
//! **Store port verbs used:** `may_show_address` only. **Link layer calls
//! used:** `path_of`, `part_size`, `link_profile`, `propose_direct`,
//! `answer_direct`, `retire_direct`, `set_escalation`, `set_upgrade_guard`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinSet;

use crate::mesh::direct::PeerDirect;
use crate::mesh::direct::{
    standing_of, DirectAction, DirectConfig, DirectEvent, DirectLinks, NotDirect, Standing,
    Verdict, REJECT_NOT_YET, REQUEST_NOT_YET, REQUEST_REFUSED_NO_STANDING,
};
use crate::mesh::driver::Clock;
use crate::mesh::link::PunchStats;
use crate::mesh::link::{
    DirectAnswer, LinkError, LinkEvent, LinkHandle, LinkLayer, LinkProfile, PathKind,
};
use crate::mesh::path_events::PathEventKind;
use crate::store_port::{MayShow, PeerRef, PortError, StorePort, WaitKind};

/// The sink for a count: the runtime passes its recorder.
pub type CountFn = Arc<dyn Fn(&'static str) + Send + Sync>;

/// Where the wire reports a path event: the link, the attributed peer if it
/// is known, and what happened. The runtime stamps it with its clock, counts
/// the peer-scoped tokens and puts it on the host's feed.
pub type PathSink = Arc<dyn Fn(LinkHandle, Option<PeerRef>, PathEventKind) + Send + Sync>;

/// A request answered `NotYet` by the core could not be answered so (the
/// layer cannot carry it) and was refused instead.
pub const NOT_YET_AS_REJECT: &str = "direct_wire_not_yet_as_reject";
/// An address was not sent: the store said no right before it would go.
pub const ADDRESS_HELD_NO: &str = "direct_wire_address_held_no";
/// An address was not sent: the store could not say right before it would go.
pub const ADDRESS_HELD_WAITING: &str = "direct_wire_address_held_waiting";
/// The layer failed to answer a request.
pub const ANSWER_FAILED: &str = "direct_wire_answer_failed";
/// The layer failed to retire a direct link.
pub const RETIRE_FAILED: &str = "direct_wire_retire_failed";
/// The layer refused or failed a proposal.
pub const PROPOSE_FAILED: &str = "direct_wire_propose_failed";
/// A notice for the runtime was lost because its channel was full.
pub const NOTICE_LOST: &str = "direct_wire_notice_lost";
/// An input was lost because the wire's inbox was full or its task ended.
pub const INBOX_FULL: &str = "direct_wire_inbox_full";
/// A request could not reach the core and was refused directly.
pub const REQUEST_REFUSED_DIRECT: &str = "direct_wire_request_refused_direct";

/// A standing read the store failed or could not answer, read as a wait.
pub const STANDING_UNREADABLE: &str = "direct_standing_unreadable";

/// Why a peer is or is not on a direct path, for the host
/// ([`DirectWire::status`]). It holds no address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectStatus {
    /// Why the peer's identity link is not direct; `None` when it is.
    pub not_direct: Option<NotDirect>,
    /// What this node's store lacked when it last said no or not yet: a row
    /// or key it does not hold (shortened), or a fixed name.
    pub lacks: Option<String>,
}

/// The store's answer named no contact, own device or other standing.
const LACKS_STANDING: &str = "no_standing";

/// The last part of an identity reference or key, cut to 8 characters.
fn short(id: &str) -> String {
    id.rsplit(':')
        .next()
        .unwrap_or(id)
        .chars()
        .take(8)
        .collect()
}

/// What the store lacked, for the log and the host. A store's error text is
/// never passed on.
fn lacks_of(read: &Result<MayShow, PortError>) -> Option<String> {
    match read {
        Ok(MayShow::Yes) => None,
        Ok(MayShow::No) => Some(LACKS_STANDING.to_owned()),
        Ok(MayShow::Waiting(WaitKind::MissingRow(id))) => {
            Some(format!("row {}", short(&hex::encode(id.0))))
        }
        Ok(MayShow::Waiting(WaitKind::MissingKey(k))) => Some(format!("key {}", short(k))),
        Ok(MayShow::Waiting(WaitKind::Other(what))) => Some(what.to_string()),
        Err(PortError::Unavailable(_)) => Some("store_unavailable".to_owned()),
        Err(PortError::Corrupt(_)) => Some("store_corrupt".to_owned()),
    }
}

/// The wire's settings.
#[derive(Debug, Clone)]
pub struct DirectWireConfig {
    /// The core's limits and delays (proposing and accepting ON).
    pub core: DirectConfig,
    /// Depth of the input queue.
    pub inbox: usize,
}

impl Default for DirectWireConfig {
    fn default() -> Self {
        Self {
            core: DirectConfig::default(),
            inbox: 256,
        }
    }
}

/// What the runtime is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectNotice {
    /// This link's path is now this (for the dialler and the shaper).
    PathIs {
        /// The link.
        link: LinkHandle,
        /// Its path.
        path: PathKind,
    },
    /// The link moved onto a punched path: re-read what depends on its size.
    Reprofile {
        /// The link.
        link: LinkHandle,
        /// The link's new (lower) part size.
        part_size: usize,
        /// What the link rides on now.
        profile: LinkProfile,
    },
}

enum WireIn {
    Requested {
        link: LinkHandle,
    },
    Up {
        link: LinkHandle,
        proposed: bool,
        part_size: usize,
        punch: PunchStats,
    },
    Failed {
        link: LinkHandle,
        failure: crate::mesh::link::DirectFailure,
        proposed: bool,
        punch: PunchStats,
    },
    Probed {
        link: LinkHandle,
        class: &'static str,
        evidence: &'static str,
        predicted: u8,
        birthday: bool,
    },
    Down {
        link: LinkHandle,
    },
    Attributed {
        link: LinkHandle,
        peer: PeerRef,
        initiator: bool,
        destination: Option<[u8; 16]>,
    },
    Closed {
        link: LinkHandle,
    },
    AddressDue {
        link: LinkHandle,
    },
    Standing {
        peer: PeerRef,
        answer: Standing,
        lacks: Option<String>,
    },
    Status {
        peer: PeerRef,
        reply: oneshot::Sender<DirectStatus>,
    },
    StandingChanged {
        peer: Option<PeerRef>,
    },
    NetworkChanged,
    RouteLanded,
    ProposeRefused {
        link: LinkHandle,
    },
    Stalled {
        link: LinkHandle,
    },
}

/// What the runtime calls. Cloneable through an `Arc`; every method is
/// synchronous and never waits.
pub struct DirectWire {
    tx: mpsc::Sender<WireIn>,
    layer: Arc<dyn LinkLayer>,
    count: CountFn,
    direct: Arc<AtomicUsize>,
    /// Woken for a standing change the full inbox could not take.
    missed: Arc<Notify>,
    /// Set for a network change the full inbox could not take.
    missed_network: Arc<AtomicBool>,
    /// Whether some link's path is unknown: only then is a route of interest.
    unknown: Arc<AtomicBool>,
}

impl DirectWire {
    /// A wire and the task that runs it. Spawn [`DirectWireTask::run`] on the
    /// runtime's task set.
    #[must_use]
    pub fn new(
        cfg: DirectWireConfig,
        layer: Arc<dyn LinkLayer>,
        store: Arc<dyn StorePort>,
        clock: Arc<dyn Clock>,
        notices: mpsc::Sender<DirectNotice>,
        count: CountFn,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, DirectWireTask) {
        let (tx, rx) = mpsc::channel(cfg.inbox.max(1));
        let direct = Arc::new(AtomicUsize::new(0));
        let missed = Arc::new(Notify::new());
        let missed_network = Arc::new(AtomicBool::new(false));
        let unknown = Arc::new(AtomicBool::new(false));
        let wire = Self {
            tx: tx.clone(),
            layer: Arc::clone(&layer),
            count: Arc::clone(&count),
            direct: Arc::clone(&direct),
            missed: Arc::clone(&missed),
            missed_network: Arc::clone(&missed_network),
            unknown: Arc::clone(&unknown),
        };
        let task = DirectWireTask {
            core: DirectLinks::new(cfg.core),
            rx,
            tx,
            layer,
            store,
            clock,
            notices,
            count,
            shutdown,
            jobs: JoinSet::new(),
            wake: None,
            direct,
            missed,
            missed_network,
            unknown,
            quiet: crate::mesh::pressure::never_quiet(),
            paths: None,
            tracks: HashMap::new(),
            read_at: None,
            me: None,
        };
        (wire, task)
    }

    /// Links on a punched path now.
    #[must_use]
    pub fn direct_count(&self) -> usize {
        self.direct.load(Ordering::Relaxed)
    }

    fn send(&self, input: WireIn) -> bool {
        if self.tx.try_send(input).is_err() {
            (self.count)(INBOX_FULL);
            return false;
        }
        true
    }

    /// One of the four direct link events from the layer's event loop. Any
    /// other event is ignored. A request that cannot be queued is refused
    /// directly: an unanswered request is refused by the layer anyway, and a
    /// refusal now is cheaper than the wait.
    // The runtime hands its event over; a by-reference signature would make every
    // caller borrow a value it is done with.
    #[allow(clippy::needless_pass_by_value)]
    pub fn link_event(&self, ev: LinkEvent) {
        match ev {
            LinkEvent::DirectRequested { link } => {
                if !self.send(WireIn::Requested { link }) {
                    (self.count)(REQUEST_REFUSED_DIRECT);
                    let layer = Arc::clone(&self.layer);
                    tokio::spawn(async move {
                        let _ = layer.answer_direct(link, DirectAnswer::Reject).await;
                    });
                }
            }
            // Lost to a full inbox, the layer ends the attempt by itself.
            LinkEvent::DirectAddressDue { link } => {
                self.send(WireIn::AddressDue { link });
            }
            LinkEvent::DirectUp {
                link,
                proposed,
                part_size,
                punch,
            } => {
                self.send(WireIn::Up {
                    link,
                    proposed,
                    part_size,
                    punch,
                });
            }
            LinkEvent::DirectFailed {
                link,
                failure,
                proposed,
                punch,
            } => {
                self.send(WireIn::Failed {
                    link,
                    failure,
                    proposed,
                    punch,
                });
            }
            LinkEvent::DirectProbed {
                link,
                class,
                evidence,
                predicted,
                birthday,
            } => {
                self.send(WireIn::Probed {
                    link,
                    class,
                    evidence,
                    predicted,
                    birthday,
                });
            }
            LinkEvent::DirectDown { link } => {
                self.send(WireIn::Down { link });
            }
            _ => {}
        }
    }

    /// A link was attributed to `peer`. `destination` is the destination the
    /// link reaches (the dialled one, or the dialler's from the link-open
    /// frame), for the layer's `path_of`.
    pub fn attributed(
        &self,
        link: LinkHandle,
        peer: PeerRef,
        initiator: bool,
        destination: Option<[u8; 16]>,
    ) {
        self.send(WireIn::Attributed {
            link,
            peer,
            initiator,
            destination,
        });
    }

    /// A link closed (its punched interface went with it).
    pub fn closed(&self, link: LinkHandle) {
        self.send(WireIn::Closed { link });
    }

    /// A room, contact or tier changed (`None`: for everyone).
    ///
    /// Never lost: a peer whose last answer was No is asked again only on
    /// this, so a change the full inbox cannot take is kept as a wake.
    pub fn standing_changed(&self, peer: Option<PeerRef>) {
        if !self.send(WireIn::StandingChanged { peer }) {
            self.missed.notify_one();
        }
    }

    /// The layer heard a route: a link that came up before it has a path now.
    /// A route lost to a full inbox is read on the timer.
    pub fn route_landed(&self) {
        if self.unknown.load(Ordering::Relaxed) {
            self.send(WireIn::RouteLanded);
        }
    }

    /// The network changed under this node: no peer waits out a failure of the
    /// old one. Never lost, as [`Self::standing_changed`].
    pub fn network_changed(&self) {
        if !self.send(WireIn::NetworkChanged) {
            self.missed_network.store(true, Ordering::Release);
            self.missed.notify_one();
        }
    }

    /// Why `peer` is or is not direct now, from the task that decides it.
    /// `None` when the task has ended. This is the peer's identity link; a
    /// call's media link reports its own path in the call's gauges.
    pub async fn status(&self, peer: PeerRef) -> Option<DirectStatus> {
        let (reply, rx) = oneshot::channel();
        self.tx.send(WireIn::Status { peer, reply }).await.ok()?;
        rx.await.ok()
    }

    /// The stall guard saw a direct link stop acking.
    pub fn stalled(&self, link: LinkHandle) {
        self.send(WireIn::Stalled { link });
    }
}

/// How soon the unknown path of a new link is read again.
pub const PATH_READ_SOON_MS: u64 = 2_000;
/// How many times that soon: the first minute.
const PATH_READS_SOON: u32 = 30;
/// How often after that.
const PATH_READ_LATER_MS: u64 = 15_000;

/// The task that owns the core. See [`DirectWire::new`].
pub struct DirectWireTask {
    core: DirectLinks,
    rx: mpsc::Receiver<WireIn>,
    tx: mpsc::Sender<WireIn>,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    clock: Arc<dyn Clock>,
    notices: mpsc::Sender<DirectNotice>,
    count: CountFn,
    shutdown: watch::Receiver<bool>,
    jobs: JoinSet<()>,
    wake: Option<u64>,
    direct: Arc<AtomicUsize>,
    missed: Arc<Notify>,
    missed_network: Arc<AtomicBool>,
    unknown: Arc<AtomicBool>,
    /// True while the node is suspended: no timer runs.
    quiet: watch::Receiver<bool>,
    paths: Option<PathSink>,
    tracks: HashMap<LinkHandle, Track>,
    /// When the unknown paths are read again, if there are any.
    read_at: Option<u64>,
    /// This node, as the store names it: whose address a direct link shows.
    me: Option<PeerRef>,
}

/// What the task remembers of one link, for the events it reports. Bounded by
/// the links the layer holds: dropped when the link closes.
struct Track {
    peer: Option<PeerRef>,
    /// Where the link leads, for reading its path again.
    destination: Option<[u8; 16]>,
    path: PathKind,
    /// How often an unknown path was read again.
    reads: u32,
    /// When an upgrade began here, and whether this node proposed it.
    started: Option<(u64, bool)>,
    /// When the link went onto a punched path.
    up_since: Option<u64>,
    /// Why the core retired the punched path, if it did.
    retired: Option<&'static str>,
    /// What the store lacked when it last said no or not yet.
    lacks: Option<String>,
    /// The refusal last logged on this link: one line per change, so a peer
    /// that keeps asking does not fill the log.
    logged: Option<(&'static str, Option<String>)>,
}

impl DirectWireTask {
    /// Report each path event to `sink` (see [`PathSink`]).
    #[must_use]
    pub fn with_path_events(mut self, sink: PathSink) -> Self {
        self.paths = Some(sink);
        self
    }

    /// Name this node. With it the standing read is the store's
    /// `may_go_direct(me, peer)` ("may a link between `me` and `peer` go
    /// direct"); without it, `may_show_address(peer)` (an in-memory store's
    /// one table).
    #[must_use]
    pub fn with_me(mut self, me: PeerRef) -> Self {
        self.me = Some(me);
        self
    }

    /// Park the task's timer while `quiet` is true (the node is suspended).
    pub fn set_quiet(&mut self, quiet: watch::Receiver<bool>) {
        self.quiet = quiet;
    }

    fn emit(&self, link: LinkHandle, kind: PathEventKind) {
        if let Some(sink) = &self.paths {
            let peer = self.tracks.get(&link).and_then(|t| t.peer.clone());
            sink(link, peer, kind);
        }
    }

    /// Run until shutdown or until every [`DirectWire`] is dropped. Store
    /// questions and layer calls run as short jobs that report back through
    /// the inbox, so this loop never waits on either. When it returns, no
    /// job is left: one that outlived the wire would still ask the store
    /// after the node was told to stop.
    pub async fn run(mut self) {
        self.run_until_stopped().await;
        self.jobs.shutdown().await;
    }

    async fn run_until_stopped(&mut self) {
        loop {
            let sleep = match self.wake.into_iter().chain(self.read_at).min() {
                Some(at) => Duration::from_millis(at.saturating_sub(self.clock.now_ms())),
                None => Duration::from_hours(1),
            };
            tokio::select! {
                r = self.shutdown.changed() => {
                    if r.is_err() || *self.shutdown.borrow() {
                        return;
                    }
                }
                inb = self.rx.recv() => match inb {
                    None => return,
                    Some(i) => self.handle(i),
                },
                () = self.missed.notified() => {
                    let now_ms = self.clock.now_ms();
                    if self.missed_network.swap(false, Ordering::AcqRel) {
                        self.feed(DirectEvent::NetworkChanged { now_ms });
                    }
                    self.feed(DirectEvent::StandingChanged { peer: None, now_ms });
                }
                () = crate::mesh::pressure::sleep_unless_quiet(sleep, &self.quiet) => {
                    let now_ms = self.clock.now_ms();
                    if self.read_at.is_some_and(|t| t <= now_ms) {
                        self.read_paths(now_ms);
                    }
                    self.feed(DirectEvent::Tick { now_ms });
                }
            }
            while self.jobs.try_join_next().is_some() {}
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per input
    fn handle(&mut self, input: WireIn) {
        let now_ms = self.clock.now_ms();
        match input {
            WireIn::Requested { link } => self.feed(DirectEvent::Requested { link, now_ms }),
            WireIn::Up {
                link,
                proposed,
                part_size,
                punch,
            } => {
                self.report_up(link, proposed, punch, now_ms);
                self.feed(DirectEvent::Up {
                    link,
                    proposed,
                    now_ms,
                });
                // The link's part size only goes down on a move: tell the
                // runtime to read it again, with what the link rides on now.
                let profile = self.layer.link_profile(link);
                self.notice(DirectNotice::Reprofile {
                    link,
                    part_size,
                    profile,
                });
            }
            WireIn::Failed {
                link,
                failure,
                proposed,
                punch,
            } => {
                self.feed(DirectEvent::Failed {
                    link,
                    failure,
                    proposed,
                    now_ms,
                });
                self.report_failed(link, failure, proposed, punch, now_ms);
            }
            WireIn::Probed {
                link,
                class,
                evidence,
                predicted,
                birthday,
            } => self.report_probed(link, class, evidence, predicted, birthday),
            WireIn::Down { link } => {
                self.feed(DirectEvent::Down { link, now_ms });
                self.report_down(link, now_ms);
                let part_size = self.layer.part_size(link);
                let profile = self.layer.link_profile(link);
                self.notice(DirectNotice::Reprofile {
                    link,
                    part_size,
                    profile,
                });
            }
            WireIn::Attributed {
                link,
                peer,
                initiator,
                destination,
            } => {
                let path = destination.map_or(PathKind::Unknown, |d| self.layer.path_of(link, d));
                self.tracks.insert(
                    link,
                    Track {
                        peer: Some(peer.clone()),
                        destination,
                        path,
                        reads: 0,
                        started: None,
                        up_since: None,
                        retired: None,
                        lacks: None,
                        logged: None,
                    },
                );
                self.feed(DirectEvent::LinkAttributed {
                    link,
                    peer,
                    initiator,
                    path,
                    now_ms,
                });
                self.book_read(now_ms);
            }
            WireIn::Closed { link } => {
                self.report_closed(link, now_ms);
                self.feed(DirectEvent::LinkClosed { link, now_ms });
                self.tracks.remove(&link);
            }
            WireIn::Standing {
                peer,
                answer,
                lacks,
            } => {
                for t in self.tracks.values_mut() {
                    if t.peer.as_ref() == Some(&peer) {
                        t.lacks.clone_from(&lacks);
                    }
                }
                self.feed(DirectEvent::Standing {
                    peer,
                    answer,
                    now_ms,
                });
            }
            WireIn::Status { peer, reply } => {
                let status = DirectStatus {
                    not_direct: self.core.why(&peer),
                    lacks: self
                        .tracks
                        .values()
                        .find(|t| t.peer.as_ref() == Some(&peer))
                        .and_then(|t| t.lacks.clone()),
                };
                let _ = reply.send(status);
            }
            WireIn::AddressDue { link } => self.address_due(link),
            WireIn::StandingChanged { peer } => {
                self.feed(DirectEvent::StandingChanged { peer, now_ms });
            }
            WireIn::RouteLanded => self.read_paths(now_ms),
            WireIn::NetworkChanged => self.feed(DirectEvent::NetworkChanged { now_ms }),
            WireIn::ProposeRefused { link } => {
                self.feed(DirectEvent::ProposeRefused { link, now_ms });
            }
            WireIn::Stalled { link } => self.feed(DirectEvent::StalledDirect { link, now_ms }),
        }
    }

    /// An address is about to go out: the store is asked now, and only its yes
    /// to this question sends it. An answer asked for earlier says nothing about
    /// the seconds since.
    fn address_due(&mut self, link: LinkHandle) {
        let peer = self.tracks.get(&link).and_then(|t| t.peer.clone());
        let store = Arc::clone(&self.store);
        let layer = Arc::clone(&self.layer);
        let (tx, me) = (self.tx.clone(), self.me.clone());
        let count = Arc::clone(&self.count);
        self.jobs.spawn(async move {
            let Some(peer) = peer else {
                count(ADDRESS_HELD_NO);
                let _ = layer.end_direct(link, DirectAnswer::Reject).await;
                return;
            };
            let (answer, lacks) = ask(&*store, me.as_ref(), &peer, &count).await;
            // An error: the attempt is over already, and nothing is sent.
            let _ = match answer {
                Standing::Yes => layer.show_address(link).await,
                Standing::No => {
                    count(ADDRESS_HELD_NO);
                    layer.end_direct(link, DirectAnswer::NotYet).await
                }
                Standing::Waiting => {
                    count(ADDRESS_HELD_WAITING);
                    layer.end_direct(link, DirectAnswer::NotYet).await
                }
            };
            let _ = tx
                .send(WireIn::Standing {
                    peer,
                    answer,
                    lacks,
                })
                .await;
        });
    }

    /// Read every unknown path again: the route may have come since.
    fn read_paths(&mut self, now_ms: u64) {
        let mut known = Vec::new();
        for (link, t) in &mut self.tracks {
            let (PathKind::Unknown, Some(d)) = (t.path, t.destination) else {
                continue;
            };
            t.reads = t.reads.saturating_add(1);
            let path = self.layer.path_of(*link, d);
            if path != PathKind::Unknown {
                known.push((*link, path));
            }
        }
        known.sort_by_key(|(l, _)| l.0);
        for (link, path) in known {
            self.feed(DirectEvent::PathRead { link, path, now_ms });
        }
        self.read_at = None;
        self.book_read(now_ms);
    }

    /// Book the next read of the unknown paths: soon while a link is new, then
    /// seldom, and none when every path is known.
    fn book_read(&mut self, now_ms: u64) {
        let next = self
            .tracks
            .values()
            .filter(|t| t.path == PathKind::Unknown && t.destination.is_some())
            .map(|t| {
                if t.reads < PATH_READS_SOON {
                    PATH_READ_SOON_MS
                } else {
                    PATH_READ_LATER_MS
                }
            })
            .min()
            .map(|d| now_ms.saturating_add(d));
        self.read_at = self.read_at.into_iter().chain(next).min();
        self.unknown.store(next.is_some(), Ordering::Relaxed);
    }

    /// An upgrade began on `link`: this node proposed it, or accepted the
    /// peer's.
    fn report_begun(&mut self, link: LinkHandle, by_us: bool) {
        let now_ms = self.clock.now_ms();
        let Some(t) = self.tracks.get_mut(&link) else {
            return;
        };
        t.started = Some((now_ms, by_us));
        let attempt = t.peer.as_ref().map_or(0, |p| self.core.attempts(p));
        self.emit(
            link,
            PathEventKind::DirectProposed {
                proposed_by_us: by_us,
                attempt: attempt.saturating_add(1),
            },
        );
    }

    fn report_probed(
        &self,
        link: LinkHandle,
        class: &'static str,
        evidence: &'static str,
        predicted: u8,
        birthday: bool,
    ) {
        self.emit(
            link,
            PathEventKind::NatProbed {
                class,
                evidence,
                predicted,
                birthday,
            },
        );
    }

    fn report_up(&mut self, link: LinkHandle, proposed: bool, punch: PunchStats, now_ms: u64) {
        if let Some(t) = self.tracks.get_mut(&link) {
            let took_ms = t
                .started
                .take()
                .map_or(0, |(at, _)| now_ms.saturating_sub(at));
            t.up_since = Some(now_ms);
            t.retired = None;
            self.emit(
                link,
                PathEventKind::DirectUp {
                    proposed_by_us: proposed,
                    took_ms,
                    knocks: punch.knocks,
                    sprayed_ports: punch.sprayed_ports,
                    birthday_sockets: punch.birthday_sockets,
                },
            );
        }
    }

    fn report_failed(
        &mut self,
        link: LinkHandle,
        failure: crate::mesh::link::DirectFailure,
        proposed: bool,
        punch: PunchStats,
        now_ms: u64,
    ) {
        if let Some(t) = self.tracks.get_mut(&link) {
            t.started = None;
            let peer = t.peer.clone();
            let (attempt, retry_in_ms) = peer.as_ref().map_or((0, None), |p| {
                let retry = match self.core.state(p) {
                    Some(PeerDirect::BackingOff { until_ms }) => {
                        Some(until_ms.saturating_sub(now_ms))
                    }
                    _ => None,
                };
                (self.core.attempts(p), retry)
            });
            self.emit(
                link,
                PathEventKind::DirectFailed {
                    failure: failure.token(),
                    reject_reason: match failure {
                        crate::mesh::link::DirectFailure::Rejected(b)
                        | crate::mesh::link::DirectFailure::Ended(b) => Some(b),
                        _ => None,
                    },
                    proposed_by_us: proposed,
                    attempt,
                    retry_in_ms,
                    knocks: punch.knocks,
                    sprayed_ports: punch.sprayed_ports,
                    birthday_sockets: punch.birthday_sockets,
                },
            );
        }
    }

    fn report_down(&mut self, link: LinkHandle, now_ms: u64) {
        if let Some(t) = self.tracks.get_mut(&link) {
            if let Some(since) = t.up_since.take() {
                let back_on = t.path;
                let cause = t.retired.take().unwrap_or("lost");
                self.emit(
                    link,
                    PathEventKind::DirectDown {
                        up_for_ms: now_ms.saturating_sub(since),
                        back_on,
                        cause,
                    },
                );
            }
        }
    }

    fn report_closed(&mut self, link: LinkHandle, now_ms: u64) {
        if let Some(t) = self.tracks.get(&link) {
            if let Some(since) = t.up_since {
                self.emit(
                    link,
                    PathEventKind::DirectDown {
                        up_for_ms: now_ms.saturating_sub(since),
                        back_on: PathKind::Unknown,
                        cause: "link_closed",
                    },
                );
            }
        }
    }

    /// Say once, until it changes, that this node refused a peer's request:
    /// whose (shortened), no or not yet, why, and what the store lacked.
    fn log_refusal(&mut self, link: LinkHandle, verdict: Verdict, why: &'static str) {
        let answer = match verdict {
            Verdict::Accept => return,
            Verdict::NotYet if why == REQUEST_NOT_YET => "waiting",
            Verdict::Reject | Verdict::NotYet => "no",
        };
        let Some(t) = self.tracks.get_mut(&link) else {
            tracing::debug!(link = link.0, answer, why, "direct link: refused a request");
            return;
        };
        // The store's lack explains a standing answer only.
        let lacks = match why {
            REQUEST_NOT_YET | REQUEST_REFUSED_NO_STANDING => t.lacks.clone(),
            _ => None,
        };
        let said = (why, lacks);
        if t.logged.as_ref() == Some(&said) {
            return;
        }
        let peer = t.peer.as_ref().map(|p| short(&p.0)).unwrap_or_default();
        tracing::info!(
            peer = %peer,
            answer,
            why,
            lacks = said.1.as_deref().unwrap_or("-"),
            "direct link: refused a peer's request; the link stays relayed"
        );
        t.logged = Some(said);
    }

    fn notice(&self, n: DirectNotice) {
        if self.notices.try_send(n).is_err() {
            (self.count)(NOTICE_LOST);
        }
    }

    fn feed(&mut self, ev: DirectEvent) {
        let actions = self.core.on(ev);
        self.direct
            .store(self.core.direct_count(), Ordering::Relaxed);
        self.wake = None;
        for a in actions {
            self.exec(a);
        }
    }

    fn exec(&mut self, action: DirectAction) {
        match action {
            DirectAction::AskStanding { peer } => {
                let store = Arc::clone(&self.store);
                let tx = self.tx.clone();
                let me = self.me.clone();
                let count = Arc::clone(&self.count);
                self.jobs.spawn(async move {
                    let (answer, lacks) = ask(&*store, me.as_ref(), &peer, &count).await;
                    let _ = tx
                        .send(WireIn::Standing {
                            peer,
                            answer,
                            lacks,
                        })
                        .await;
                });
            }
            DirectAction::SetEscalation { link, allowed } => {
                self.layer.set_escalation(link, allowed);
            }
            DirectAction::Guard { link, on } => self.layer.set_upgrade_guard(link, on),
            DirectAction::Propose { link } => {
                self.report_begun(link, true);
                let layer = Arc::clone(&self.layer);
                let tx = self.tx.clone();
                let count = Arc::clone(&self.count);
                self.jobs.spawn(async move {
                    if let Err(e) = layer.propose_direct(link).await {
                        count(PROPOSE_FAILED);
                        count(e.token());
                        let _ = tx.send(WireIn::ProposeRefused { link }).await;
                    }
                });
            }
            DirectAction::Answer { link, verdict, why } => {
                if let Some(why) = why {
                    self.log_refusal(link, verdict, why);
                }
                if verdict == Verdict::Accept {
                    self.report_begun(link, false);
                }
                let answer = match verdict {
                    Verdict::Accept => DirectAnswer::Accept,
                    Verdict::Reject => DirectAnswer::Reject,
                    Verdict::NotYet => DirectAnswer::NotYet,
                };
                let layer = Arc::clone(&self.layer);
                let count = Arc::clone(&self.count);
                self.jobs.spawn(async move {
                    match layer.answer_direct(link, answer).await {
                        Ok(()) => {}
                        // A layer that cannot carry "not yet" says so and
                        // changed nothing: the request is then refused, and
                        // counted, so the proposer's backoff is visible as
                        // the layer's limit and not as a wire fault.
                        Err(LinkError::Unsupported) if verdict == Verdict::NotYet => {
                            count(NOT_YET_AS_REJECT);
                            if layer
                                .answer_direct(link, DirectAnswer::Reject)
                                .await
                                .is_err()
                            {
                                count(ANSWER_FAILED);
                            }
                        }
                        Err(_) => count(ANSWER_FAILED),
                    }
                });
            }
            DirectAction::End { link } => {
                let layer = Arc::clone(&self.layer);
                self.jobs.spawn(async move {
                    // Nothing running any more is what was asked for.
                    let _ = layer.end_direct(link, DirectAnswer::NotYet).await;
                });
            }
            DirectAction::Retire { link, token } => {
                (self.count)(token);
                if let Some(t) = self.tracks.get_mut(&link) {
                    t.retired = Some(retire_cause(token));
                }
                let layer = Arc::clone(&self.layer);
                let count = Arc::clone(&self.count);
                self.jobs.spawn(async move {
                    if layer.retire_direct(link).await.is_err() {
                        count(RETIRE_FAILED);
                    }
                });
            }
            DirectAction::PathIs { link, path } => {
                if let Some(t) = self.tracks.get_mut(&link) {
                    let from = std::mem::replace(&mut t.path, path);
                    if from != path {
                        self.emit(link, PathEventKind::PathChanged { from, to: path });
                    }
                }
                self.notice(DirectNotice::PathIs { link, path });
            }
            DirectAction::Count { token } => (self.count)(token),
            DirectAction::WakeAt { now_ms } => self.wake = Some(now_ms),
        }
    }
}

/// Ask the store whether the link to `peer` may go direct, and what is lacking.
/// An unavailable store reads as Waiting, never No and never Yes.
async fn ask(
    store: &dyn StorePort,
    me: Option<&PeerRef>,
    peer: &PeerRef,
    count: &CountFn,
) -> (Standing, Option<String>) {
    let read = match me {
        Some(me) => store.may_go_direct(me, peer).await,
        None => store.may_show_address(peer).await,
    };
    if read.is_err() {
        count(STANDING_UNREADABLE);
    }
    (standing_of(&read), lacks_of(&read))
}

/// The path event's cause for a core retire token.
fn retire_cause(token: &'static str) -> &'static str {
    match token {
        crate::mesh::direct::RETIRED_STALLED => "retired_stalled",
        crate::mesh::direct::RETIRED_NO_STANDING => "retired_no_standing",
        crate::mesh::direct::RETIRED_STANDING_WAITING => "retired_standing_waiting",
        _ => "retired",
    }
}

/// The reject reason the core would send for a held request, for the layer
/// owner: see the module's "Known gap".
pub const NOT_YET_REASON: u8 = REJECT_NOT_YET;

#[cfg(test)]
#[path = "direct/tests.rs"]
mod tests;
