//! The host-facing handle of a call: a thin async driver over the core.
//!
//! [`Call::join`] starts a call (starting a call is the first join) and returns
//! the handle and its driver; the host spawns [`CallDriver::run`]. Everything the
//! core needs from outside is a small trait defined here or in [`super::port`]:
//!
//! - [`MediaOut`]: one link's way out for media, never
//!   waiting;
//! - [`PaceIntake`]: the node pacer's intake. A unit the
//!   pacer lets go comes back through [`Call::released`], and the driver seals
//!   its hop and sends it;
//! - [`CallControlOut`]: reliable control messages;
//! - [`MemberAsker`]: the store's membership question, answered later through a
//!   [`MemberReply`]. Nothing awaits it;
//! - [`CallKeys`]: the room keys, read synchronously;
//! - `Clock`: time.
//!
//! **The receive path never waits.** [`Call::on_datagram`] and
//! [`Call::on_control`] hand their input to the driver with a `try_send` and
//! return at once; a full queue drops the input and counts it
//! (`call_input_shed`). The driver hands the datagram to the core synchronously.
//! Frames for the host go to a bounded queue that drops its oldest when the host
//! reads nothing, so a host that never reads stalls neither the call nor its
//! relaying.
//!
//! There is no ring: ringing is the host's.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Notify};

use super::auth::{CodecMap, Framing, MemberAnswer, StreamKind};
use super::core::{CallCore, CallEvent, CallStart, CoreError, CoreIn, CoreOut, HostCmd, Roster};
use super::inner::{HopKey, LINK_ID_LEN};
use super::keys::CallKeys;
use super::port::{
    require_base_mtu, HopLink, HopSent, LinkId, MediaOut, Offered, PaceIntake, PaceUnit,
};
use super::recv::{FrameQueue, LinkRx};
use super::send::MediaFrame;
use super::types::{KeyName, LayerPolicy, MemberIx, ReceivedFrame, StreamId};
use crate::store_port::PeerRef;

/// Commands the handle may have waiting for the driver.
pub const COMMAND_QUEUE: usize = 1024;
/// Events the host may have waiting.
pub const EVENT_QUEUE: usize = 256;

/// Why a control message was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ControlSendError {
    /// The link is closed.
    #[error("control link is closed")]
    Closed,
    /// The link would not take it now.
    #[error("control link is busy")]
    Busy,
}

/// The reliable way out for control messages (`Frame::Call` on the peer's link).
pub trait CallControlOut: Send + Sync + 'static {
    /// Send `message` (`ver || kind || body`) on `link`. Never waits.
    fn send(&self, link: LinkId, message: &[u8]) -> Result<(), ControlSendError>;
}

/// The store's membership question.
pub trait MemberAsker: Send + Sync + 'static {
    /// Is `publisher` a member of the room? Answer later through `reply`. Never
    /// waits.
    fn ask(&self, publisher: PeerRef, reply: MemberReply);
}

/// Where the store's answer goes.
#[derive(Clone)]
pub struct MemberReply {
    tx: mpsc::Sender<Cmd>,
    publisher: PeerRef,
}

impl MemberReply {
    /// Hand the answer to the call. Never waits.
    pub fn answer(&self, answer: MemberAnswer) {
        let _ = self.tx.try_send(Cmd::Member {
            publisher: self.publisher.clone(),
            answer,
        });
    }
}

/// Time, in milliseconds.
pub trait Clock: Send + Sync + 'static {
    /// The call's clock, which is also the publisher's source clock.
    fn now_ms(&self) -> u64;
}

/// The clock of a tokio runtime: a wall-time base plus the runtime's own
/// elapsed time, so a paused runtime has a paused clock.
pub struct TokioClock {
    base_ms: u64,
    start: tokio::time::Instant,
}

impl TokioClock {
    /// A clock that reads `base_ms` now.
    pub fn new(base_ms: u64) -> Self {
        Self {
            base_ms,
            start: tokio::time::Instant::now(),
        }
    }
}

impl Clock for TokioClock {
    fn now_ms(&self) -> u64 {
        self.base_ms
            .saturating_add(u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

/// The system's wall clock, in milliseconds since the Unix epoch. A publisher's
/// source time is on this clock, so a running node uses it.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A shareable media link.
pub type SharedMediaOut = Arc<dyn MediaOut + Send + Sync>;

/// What the driver is built on.
pub struct Ports {
    /// The node pacer's intake.
    pub pace: Arc<dyn PaceIntake + Send + Sync>,
    /// Reliable control.
    pub control: Arc<dyn CallControlOut>,
    /// The store's membership question.
    pub members: Arc<dyn MemberAsker>,
    /// The room keys.
    pub keys: Arc<dyn CallKeys>,
    /// Time.
    pub clock: Arc<dyn Clock>,
}

/// A link coming up or going away.
pub enum LinkEvent {
    /// A link to member `m` came up, attributed and sealed.
    Up {
        /// The member.
        m: MemberIx,
        /// The link.
        link: LinkId,
        /// The receiving direction's hop state.
        rx: LinkRx,
        /// The sending direction's hop key.
        tx_key: HopKey,
        /// The link id both hop seals bind to.
        link_id: [u8; LINK_ID_LEN],
        /// The link's way out for media.
        out: SharedMediaOut,
    },
    /// One link to member `m` is gone. If it is the link the call is using for
    /// the member the member is down; any other link of the member (an older
    /// one, a second one) is only forgotten.
    Down {
        /// The member.
        m: MemberIx,
        /// The link that closed.
        link: LinkId,
    },
    /// The link's key phase changed: both hop keys move, and the open
    /// direction keeps the old key for datagrams in flight.
    Rekey {
        /// The link.
        link: LinkId,
        /// The new key for what this end sends.
        tx_key: HopKey,
        /// The new key for what this end receives.
        rx_key: HopKey,
        /// The previous phase's key for what this end receives.
        rx_previous: Option<HopKey>,
    },
}

/// Why a command could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CallError {
    /// The call has ended.
    #[error("the call has ended")]
    Ended,
    /// The driver's queue is full; the command was dropped.
    #[error("the call is busy")]
    Busy,
    /// The publish was refused, by this token.
    #[error("publish refused: {0}")]
    PublishRefused(&'static str),
}

enum Cmd {
    Host(HostCmd),
    Publish(
        oneshot::Sender<Result<StreamId, CallError>>,
        CodecMap,
        Framing,
        StreamKind,
    ),
    Link(LinkEvent),
    Datagram {
        link: LinkId,
        seq: u32,
        bytes: Vec<u8>,
    },
    Control {
        from: MemberIx,
        bytes: Vec<u8>,
    },
    Member {
        publisher: PeerRef,
        answer: MemberAnswer,
    },
    Roster(Roster),
    Attendees(Vec<PeerRef>),
    Released(PaceUnit),
    Reach(oneshot::Sender<Vec<PeerRef>>),
    Estimate {
        rate_bps: Option<f64>,
        media_bps: Option<f64>,
        stall: bool,
        backlog_ms: Option<u64>,
        estimate_age_ms: u32,
    },
    Rtt(MemberIx, f64),
    End,
}

struct Shared {
    frames: Mutex<FrameQueue>,
    notify: Notify,
    counts: Mutex<BTreeMap<&'static str, u64>>,
    /// The core's and its pipelines' counters, copied after every step.
    core_counts: Mutex<BTreeMap<&'static str, u64>>,
}

impl Shared {
    fn bump(&self, token: &'static str) {
        *self
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(token)
            .or_insert(0) += 1;
    }
}

/// The handle a host holds. Cheap to clone.
#[derive(Clone)]
pub struct Call {
    tx: mpsc::Sender<Cmd>,
    shared: Arc<Shared>,
    events: Arc<tokio::sync::Mutex<mpsc::Receiver<CallEvent>>>,
}

impl Call {
    /// Start a call: build its core and its driver. The host spawns the driver.
    pub fn join(
        start: CallStart,
        ports: Ports,
        seed: u64,
    ) -> Result<(Call, CallDriver), CoreError> {
        let core = CallCore::new(start, seed)?;
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let (etx, erx) = mpsc::channel(EVENT_QUEUE);
        let shared = Arc::new(Shared {
            frames: Mutex::new(FrameQueue::new()),
            notify: Notify::new(),
            counts: Mutex::new(BTreeMap::new()),
            core_counts: Mutex::new(BTreeMap::new()),
        });
        let call = Call {
            tx: tx.clone(),
            shared: Arc::clone(&shared),
            events: Arc::new(tokio::sync::Mutex::new(erx)),
        };
        let driver = CallDriver {
            core,
            ports,
            rx,
            tx,
            events: etx,
            shared,
            out_links: HashMap::new(),
            links: HashMap::new(),
            link_member: HashMap::new(),
            pending_publish: VecDeque::new(),
        };
        Ok((call, driver))
    }

    fn send(&self, cmd: Cmd) -> Result<(), CallError> {
        self.tx.try_send(cmd).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => CallError::Busy,
            mpsc::error::TrySendError::Closed(_) => CallError::Ended,
        })
    }

    /// Publish a track. The reply is the new stream's id.
    pub async fn publish(
        &self,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
    ) -> Result<StreamId, CallError> {
        let (tx, rx) = oneshot::channel();
        self.send(Cmd::Publish(tx, codecs, framing, kind))?;
        rx.await.map_err(|_| CallError::Ended)?
    }

    /// Stop publishing a stream.
    pub fn unpublish(&self, stream: StreamId) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Unpublish { stream }))
    }

    /// One encoded frame of an own stream. Never waits.
    pub fn media(&self, stream: StreamId, frame: MediaFrame) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Media { stream, frame }))
    }

    /// Take another member's stream, at most `cap`.
    pub fn subscribe(&self, stream: StreamId, cap: Option<LayerPolicy>) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Subscribe { stream, cap }))
    }

    /// Stop handing a stream to the host.
    pub fn unsubscribe(&self, stream: StreamId) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Unsubscribe { stream }))
    }

    /// The host names a new key for this node's own streams.
    pub fn use_key(&self, key: KeyName) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::UseKey(key)))
    }

    /// The room's roster changed.
    pub fn roster_changed(&self, roster: Roster) -> Result<(), CallError> {
        self.send(Cmd::Roster(roster))
    }

    /// Who attends now.
    pub fn set_attendees(&self, attendees: Vec<PeerRef>) -> Result<(), CallError> {
        self.send(Cmd::Attendees(attendees))
    }

    /// Start or stop offering to relay.
    pub fn set_relay(&self, on: bool) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::SetRelay(on)))
    }

    /// Who this node has a link to now.
    pub async fn reach(&self) -> Result<Vec<PeerRef>, CallError> {
        let (tx, rx) = oneshot::channel();
        self.send(Cmd::Reach(tx))?;
        rx.await.map_err(|_| CallError::Ended)
    }

    /// Leave the call: every own stream ends on a signed word.
    pub fn leave(&self, backgrounded: bool) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Leave { backgrounded }))
    }

    /// Leave and stop the driver.
    pub fn end(&self) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Leave {
            backgrounded: false,
        }))?;
        self.send(Cmd::End)
    }

    /// A link came up or went away.
    pub fn link_event(&self, ev: LinkEvent) -> Result<(), CallError> {
        self.send(Cmd::Link(ev))
    }

    /// A media datagram arrived. Never waits: a full queue drops it.
    pub fn on_datagram(&self, link: LinkId, link_seq: u32, bytes: &[u8]) {
        if self
            .tx
            .try_send(Cmd::Datagram {
                link,
                seq: link_seq,
                bytes: bytes.to_vec(),
            })
            .is_err()
        {
            self.shared.bump("call_input_shed");
        }
    }

    /// A control message arrived from member `from`. Never waits.
    pub fn on_control(&self, from: MemberIx, bytes: &[u8]) {
        if self
            .tx
            .try_send(Cmd::Control {
                from,
                bytes: bytes.to_vec(),
            })
            .is_err()
        {
            self.shared.bump("call_input_shed");
        }
    }

    /// The pacer lets `unit` go: the driver seals its hop and sends it.
    pub fn released(&self, unit: PaceUnit) {
        if self.tx.try_send(Cmd::Released(unit)).is_err() {
            self.shared.bump("call_input_shed");
        }
    }

    /// The node budget's reading.
    pub fn estimate(
        &self,
        rate_bps: Option<f64>,
        media_bps: Option<f64>,
        stall: bool,
        backlog_ms: Option<u64>,
        estimate_age_ms: u32,
    ) {
        let _ = self.tx.try_send(Cmd::Estimate {
            rate_bps,
            media_bps,
            stall,
            backlog_ms,
            estimate_age_ms,
        });
    }

    /// The smoothed round trip to member `m`.
    pub fn rtt(&self, m: MemberIx, ms: f64) {
        let _ = self.tx.try_send(Cmd::Rtt(m, ms));
    }

    /// The next frame for the host, waiting for one. `None` when the call ended
    /// and nothing is left.
    pub async fn next_frame(&self) -> Option<ReceivedFrame> {
        loop {
            let notified = self.shared.notify.notified();
            {
                let mut q = self
                    .shared
                    .frames
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(f) = q.pop() {
                    return Some(f);
                }
            }
            if self.tx.is_closed() {
                return None;
            }
            notified.await;
        }
    }

    /// Frames waiting for the host, and how many were dropped because it was
    /// behind.
    pub fn frames_waiting(&self) -> (usize, u64) {
        let q = self
            .shared
            .frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (q.len(), q.dropped())
    }

    /// The next event for the host.
    pub async fn next_event(&self) -> Option<CallEvent> {
        self.events.lock().await.recv().await
    }

    /// An event if one is waiting.
    pub async fn try_event(&self) -> Option<CallEvent> {
        self.events.lock().await.try_recv().ok()
    }

    /// Every token the driver, the core or its pipelines counted.
    pub fn counts(&self) -> BTreeMap<&'static str, u64> {
        let mut all = self
            .shared
            .core_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for (k, v) in self
            .shared
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            let e = all.entry(*k).or_insert(0);
            *e = (*e).max(*v);
        }
        all
    }

    /// How many times the driver, the core or its pipelines counted a token.
    pub fn count(&self, token: &str) -> u64 {
        let own = self
            .shared
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .copied()
            .unwrap_or(0);
        let core = self
            .shared
            .core_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .copied()
            .unwrap_or(0);
        // A token the core bumped is in both maps with one value; a pipeline's
        // is only in the core's, the tree's only in the driver's.
        own.max(core)
    }
}

/// The one async task of a call. Spawn [`CallDriver::run`].
pub struct CallDriver {
    core: CallCore,
    ports: Ports,
    rx: mpsc::Receiver<Cmd>,
    tx: mpsc::Sender<Cmd>,
    events: mpsc::Sender<CallEvent>,
    shared: Arc<Shared>,
    out_links: HashMap<LinkId, (HopLink, SharedMediaOut)>,
    links: HashMap<MemberIx, LinkId>,
    link_member: HashMap<LinkId, MemberIx>,
    pending_publish: VecDeque<oneshot::Sender<Result<StreamId, CallError>>>,
}

impl CallDriver {
    /// Run the call until [`Call::end`] or until every handle is dropped.
    pub async fn run(mut self) {
        loop {
            let now = self.ports.clock.now_ms();
            let wait = self
                .core
                .poll_timeout()
                .map_or(Duration::from_millis(250), |d| {
                    Duration::from_millis(d.saturating_sub(now))
                });
            tokio::select! {
                cmd = self.rx.recv() => match cmd {
                    None | Some(Cmd::End) => break,
                    Some(c) => self.on_cmd(c),
                },
                () = tokio::time::sleep(wait) => self.step(CoreIn::Tick),
            }
        }
        // Drain what is left so a waiting host sees the end.
        self.shared.notify.notify_waiters();
    }

    fn step(&mut self, input: CoreIn<'_>) {
        let now = self.ports.clock.now_ms();
        let mut out = Vec::new();
        self.core.handle(now, input, &*self.ports.keys, &mut out);
        *self
            .shared
            .core_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = self.core.counts_all();
        self.exec(now, out);
    }

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Host(h) => self.step(CoreIn::Host(h)),
            Cmd::Publish(reply, codecs, framing, kind) => {
                self.pending_publish.push_back(reply);
                self.step(CoreIn::Host(HostCmd::Publish {
                    codecs,
                    framing,
                    kind,
                }));
            }
            Cmd::Link(LinkEvent::Up {
                m,
                link,
                rx,
                tx_key,
                link_id,
                out,
            }) => {
                if require_base_mtu(&*out).is_err() {
                    self.shared.bump("call_link_too_small");
                    return;
                }
                self.out_links
                    .insert(link, (HopLink::new(tx_key, link_id, 0), out));
                self.links.insert(m, link);
                self.link_member.insert(link, m);
                self.step(CoreIn::LinkUp { m, link, rx });
            }
            Cmd::Link(LinkEvent::Rekey {
                link,
                tx_key,
                rx_key,
                rx_previous,
            }) => {
                if let Some((hop, _)) = self.out_links.get_mut(&link) {
                    let next = hop.next_seq();
                    hop.rekey(tx_key, next);
                }
                self.step(CoreIn::Rekey {
                    link,
                    key: rx_key,
                    previous: rx_previous,
                });
            }
            Cmd::Link(LinkEvent::Down { m, link }) => {
                // Only the link in use takes the member down; another link of
                // the same member closing leaves the member's link alone.
                if self.links.get(&m) == Some(&link) {
                    self.links.remove(&m);
                }
                self.out_links.remove(&link);
                self.link_member.remove(&link);
                self.step(CoreIn::LinkDown { m, link });
            }
            Cmd::Datagram { link, seq, bytes } => self.step(CoreIn::Media {
                link,
                link_seq: seq,
                bytes: &bytes,
            }),
            Cmd::Control { from, bytes } => self.step(CoreIn::Control {
                from,
                bytes: &bytes,
            }),
            Cmd::Member { publisher, answer } => self.step(CoreIn::Member { publisher, answer }),
            Cmd::Roster(r) => {
                // The driver's tables are keyed by member index; when the
                // roster shifts indexes they follow their members, by identity.
                let by_peer: Vec<(PeerRef, LinkId)> = self
                    .links
                    .iter()
                    .filter_map(|(m, l)| self.core.peer_of(*m).map(|p| (p, *l)))
                    .collect();
                self.step(CoreIn::Roster(r));
                self.links.clear();
                self.link_member.clear();
                for (peer, link) in by_peer {
                    if let Some(n) = self.core.member_ix(&peer) {
                        self.links.insert(n, link);
                        self.link_member.insert(link, n);
                    }
                }
            }
            Cmd::Attendees(a) => self.step(CoreIn::Attendees(a)),
            Cmd::Released(unit) => self.on_released(&unit),
            Cmd::Reach(reply) => {
                let _ = reply.send(self.core.linked());
            }
            Cmd::Estimate {
                rate_bps,
                media_bps,
                stall,
                backlog_ms,
                estimate_age_ms,
            } => self.step(CoreIn::Estimate {
                rate_bps,
                media_bps,
                stall,
                backlog_ms,
                estimate_age_ms,
            }),
            Cmd::Rtt(m, ms) => self.step(CoreIn::Rtt { m, ms }),
            Cmd::End => {}
        }
    }

    /// The hop seal and the send, at the moment the pacer lets a unit go.
    fn on_released(&mut self, unit: &PaceUnit) {
        let now = self.ports.clock.now_ms();
        let Some(m) = self.link_member.get(&unit.link).copied() else {
            self.shared.bump("call_link_unknown");
            return;
        };
        let bytes = u64::try_from(unit.wire_bytes).unwrap_or(u64::MAX);
        let Some((hop, out)) = self.out_links.get_mut(&unit.link) else {
            return;
        };
        let sent = hop.send(now, unit, &**out);
        match sent {
            Ok(HopSent::Sent) => {
                // The link layer's own delivery gauge is not wired yet: a unit
                // handed to the link is read as delivered.
                self.step(CoreIn::EgressSent { to: m, bytes });
                self.step(CoreIn::EgressDelivered { bytes });
            }
            Ok(HopSent::Stale) => {
                self.shared.bump("call_unit_stale");
                self.step(CoreIn::EgressDropped { bytes });
            }
            Ok(HopSent::Refused(e)) => {
                self.shared.bump(e.token());
                self.step(CoreIn::EgressDropped { bytes });
            }
            Err(e) => self.shared.bump(e.token()),
        }
    }

    fn exec(&mut self, now: u64, outs: Vec<CoreOut>) {
        for o in outs {
            match o {
                CoreOut::Pace(unit) => {
                    if let Offered::Dropped(why) = self.ports.pace.offer(now, unit) {
                        self.shared.bump(why);
                    }
                }
                CoreOut::Control { to, bytes } => {
                    let Some(link) = self.links.get(&to).copied() else {
                        self.shared.bump("call_no_link");
                        continue;
                    };
                    if self.ports.control.send(link, &bytes).is_err() {
                        self.shared.bump("call_control_refused");
                    }
                }
                CoreOut::Frame(f) => {
                    let dropped = self
                        .shared
                        .frames
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(f);
                    if dropped {
                        self.shared.bump("call_frames_dropped_host_behind");
                    }
                    self.shared.notify.notify_waiters();
                    self.shared.notify.notify_one();
                }
                CoreOut::Event(e) => self.event(e),
                CoreOut::AskMember { publisher } => {
                    self.ports.members.ask(
                        publisher.clone(),
                        MemberReply {
                            tx: self.tx.clone(),
                            publisher,
                        },
                    );
                }
                CoreOut::NeedLink(_) => self.shared.bump("call_need_link"),
                CoreOut::Count(t) => self.shared.bump(t),
            }
        }
    }

    fn event(&mut self, e: CallEvent) {
        match &e {
            CallEvent::TrackPublished { stream } => {
                if let Some(r) = self.pending_publish.pop_front() {
                    let _ = r.send(Ok(*stream));
                }
            }
            CallEvent::PublishRefused { reason } => {
                if let Some(r) = self.pending_publish.pop_front() {
                    let _ = r.send(Err(CallError::PublishRefused(reason)));
                }
            }
            _ => {}
        }
        if self.events.try_send(e).is_err() {
            self.shared.bump("call_events_shed");
        }
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
