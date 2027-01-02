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
//! - [`CallKeys`]: the call group's keys, read synchronously;
//! - `Clock`: time.
//!
//! **The receive path never waits.** [`Call::on_datagram`] and
//! [`Call::on_control`] hand their input to the driver with a `try_send` and
//! return at once; a full queue drops the input and counts it
//! (`call_input_shed_datagram`, `_control` or `_released`). The driver hands the datagram to the core synchronously.
//! Frames for the host go to a bounded queue that drops its oldest when the host
//! reads nothing, so a host that never reads stalls neither the call nor its
//! relaying.
//!
//! There is no ring: ringing is the host's.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Notify};

use super::auth::{CodecMap, Framing, MemberAnswer, StreamKind};
use super::core::{
    capped, CallCore, CallEvent, CallStart, CallSummary, CoreError, CoreIn, CoreOut, FirstSound,
    HostCmd, LegMs, LegPath, LegStats, Roster, StreamStats, StreamTotals, TimedEvent,
    CALL_LEG_ROWS_MAX, CALL_STREAM_ROWS_MAX, STATS_ROLL_MS,
};
use super::inner::{HopKey, LINK_ID_LEN};
use super::keeper::Keep;
use super::kept::{Kept, RoomKeeping, KEEPING_FELL_BEHIND};
use super::keys::CallKeys;
use super::picture::{PictureEnd, PictureKey, PictureOut, PictureUnit};
use super::port::{
    require_base_mtu, HopCounter, HopLink, HopSent, LinkId, MediaOut, Offered, PaceIntake, PaceUnit,
};
use super::recv::{FrameQueue, LinkRx};
use super::send::MediaFrame;
use super::thin::{Goes, Signs};
use super::types::{CallId, Class, LayerPolicy, MemberIx, ReceivedFrame, StreamId};
use crate::mesh::budget::{LineReading, LINE_FULL_MS};
use crate::mesh::pace::{Spread, VIDEO_FRESH_MS};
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
#[derive(Debug)]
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
/// A link's way out for pictures that go as streams.
pub type SharedPictureOut = Arc<dyn PictureOut>;

/// What the driver is built on.
pub struct Ports {
    /// The node pacer's intake.
    pub pace: Arc<dyn PaceIntake + Send + Sync>,
    /// Reliable control.
    pub control: Arc<dyn CallControlOut>,
    /// The store's membership question.
    pub members: Arc<dyn MemberAsker>,
    /// The call group's keys.
    pub keys: Arc<dyn CallKeys>,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// The keeper of this node's own streams ([`super::keeper`]). `None`: this
    /// node keeps nothing, and a host that asks is refused by name.
    pub keeper: Option<Arc<dyn Keep>>,
    /// Who brings up a link the call asks for ([`LinkAsker`]). `None`: nobody,
    /// and the ask is counted alone.
    pub links: Option<Arc<dyn LinkAsker>>,
}

/// The node's side of a link the call asks for beyond those it was started
/// with.
pub trait LinkAsker: Send + Sync {
    /// Nobody offers this node a stream its viewer shows: a link to `peer`,
    /// the stream's publisher, is wanted. Said again every few seconds while
    /// that holds, so it is neither an error to lose one nor to hear many.
    fn want(&self, peer: &PeerRef);
}

/// A link coming up or going away.
// One per link coming up, never per datagram: the size of the largest is no cost.
#[allow(clippy::large_enum_variant)]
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
        /// The link's own hop counter for what this end sends.
        tx_counter: HopCounter,
        /// The link's way out for media.
        out: SharedMediaOut,
        /// The link's way out for pictures as streams, where the link layer
        /// has streams and this node uses them.
        pictures: Option<SharedPictureOut>,
        /// The path the link travels.
        path: LegPath,
        /// How long the media link took to open from its dial, if the runtime
        /// dialled it.
        opened_ms: Option<u64>,
    },
    /// One link to member `m` is gone. If it is the link the call is using for
    /// the member the member is down; any other link of the member (an older
    /// one, a second one) is only forgotten.
    Down {
        /// The member.
        m: MemberIx,
        /// The link.
        link: LinkId,
        /// Why, as [`CallEvent::LegDown`] says it.
        cause: &'static str,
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

// The link events are rare and the datagrams are not boxed on purpose.
#[allow(clippy::large_enum_variant)]
enum Cmd {
    Host(HostCmd),
    Publish(
        oneshot::Sender<Result<StreamId, CallError>>,
        CodecMap,
        Framing,
        StreamKind,
        // Keep the stream from its first unit.
        bool,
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
    Unit {
        link: LinkId,
        bytes: Vec<u8>,
        last: bool,
    },
    PictureLost {
        stream: StreamId,
        base: bool,
    },
    PictureEnded {
        end: PictureEnd,
        bytes: u64,
    },
    Member {
        publisher: PeerRef,
        answer: MemberAnswer,
    },
    Roster(Roster),
    Attendees(Vec<PeerRef>),
    GroupMoved,
    Coming(bool),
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
    Leg {
        m: MemberIx,
        queue_ms: f64,
        busy: bool,
    },
    Path {
        link: LinkId,
        path: LegPath,
    },
    End,
}

struct Shared {
    /// What the others say of the line, over all links.
    line: Mutex<Option<LineReading>>,
    frames: Mutex<FrameQueue>,
    notify: Notify,
    counts: Mutex<BTreeMap<&'static str, u64>>,
    /// The core's and its pipelines' counters, copied after every step.
    core_counts: Mutex<BTreeMap<&'static str, u64>>,
    /// The legs, read once a window.
    legs: Mutex<Vec<LegStats>>,
    /// The streams, read once a window.
    streams: Mutex<Vec<StreamStats>>,
    /// What the call came to so far, replaced each window.
    summary: Mutex<Option<CallSummary>>,
    /// What the call came to, once the driver stopped.
    final_summary: Mutex<Option<CallSummary>>,
    /// The driver stopped: a host waiting for a frame is told the call is over.
    ended: std::sync::atomic::AtomicBool,
    /// Refusals with the time they happened, for the runtime's feed.
    refusals: Mutex<VecDeque<(u64, &'static str)>>,
    clock: Arc<dyn Clock>,
}

/// Refusals the driver keeps for the runtime's timestamped feed.
pub const REFUSALS_KEPT: usize = 256;

/// Whether a token the call counted is a refusal (a door that said no, or a
/// drop that lost something), as against a wait or a plain count.
pub fn is_refusal(token: &str) -> bool {
    token.starts_with("av_binding_")
        || token.starts_with("call_input_shed_")
        || matches!(
            token,
            "call_link_too_small"
                | "call_link_closed"
                | "call_link_unknown_member"
                | "call_links_full"
                | "call_link_unknown"
                | "call_no_link"
                | "call_need_link"
                | "call_binding_needs_over"
                | "call_binding_names_full"
                | "call_binding_not_given"
                | "call_control_busy"
                | "call_control_closed"
                | "call_key_not_held"
                | "call_epoch_exhausted"
                | "call_seal_failed"
                | "call_inner_open_failed"
                | "av_chunk_key_wrong_epoch"
                | "av_hop_open_failed"
                | "av_hop_behind"
        )
}

impl Shared {
    fn set_line(&self, line: Option<LineReading>) {
        *self.line.lock().unwrap_or_else(PoisonError::into_inner) = line;
    }

    /// Count `n` of what is no refusal.
    fn add(&self, token: &'static str, n: usize) {
        if n > 0 {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            *counts.entry(token).or_insert(0) += u64::try_from(n).unwrap_or(u64::MAX);
        }
    }

    fn bump(&self, token: &'static str) {
        *self
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(token)
            .or_insert(0) += 1;
        if is_refusal(token) {
            let at = self.clock.now_ms();
            let mut q = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
            if q.len() >= REFUSALS_KEPT {
                // The feed's reader is behind: the newest is dropped and the
                // counter above still has it.
                return;
            }
            q.push_back((at, token));
        }
    }
}

/// The handle a host holds. Cheap to clone.
#[derive(Clone)]
pub struct Call {
    tx: mpsc::Sender<Cmd>,
    shared: Arc<Shared>,
    events: Arc<tokio::sync::Mutex<mpsc::Receiver<TimedEvent>>>,
    id: CallId,
}

impl Call {
    /// Start a call: build its core and its driver. The host spawns the driver.
    pub fn join(
        start: CallStart,
        ports: Ports,
        seed: u64,
    ) -> Result<(Call, CallDriver), CoreError> {
        let call_id = start.call_id;
        let mut core = CallCore::new(start, seed)?;
        core.set_keeper(ports.keeper.is_some());
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let (etx, erx) = mpsc::channel(EVENT_QUEUE);
        let shared = Arc::new(Shared {
            line: Mutex::new(None),
            frames: Mutex::new(FrameQueue::new()),
            notify: Notify::new(),
            counts: Mutex::new(BTreeMap::new()),
            core_counts: Mutex::new(BTreeMap::new()),
            legs: Mutex::new(Vec::new()),
            streams: Mutex::new(Vec::new()),
            summary: Mutex::new(None),
            final_summary: Mutex::new(None),
            ended: std::sync::atomic::AtomicBool::new(false),
            refusals: Mutex::new(VecDeque::new()),
            clock: Arc::clone(&ports.clock),
        });
        let started_ms = ports.clock.now_ms();
        let call = Call {
            tx: tx.clone(),
            shared: Arc::clone(&shared),
            events: Arc::new(tokio::sync::Mutex::new(erx)),
            id: call_id,
        };
        let driver = CallDriver {
            core,
            ports,
            rx,
            tx,
            events: etx,
            shared,
            out_links: HashMap::new(),
            picture_links: HashMap::new(),
            held: HashMap::new(),
            silent: HashSet::new(),
            signs: Signs::default(),
            left: VecDeque::new(),
            between: VecDeque::new(),
            links: HashMap::new(),
            link_member: HashMap::new(),
            pending_publish: VecDeque::new(),
            stats: CallStats::new(started_ms),
            last_roll_ms: started_ms,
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
        self.publish_as(codecs, framing, kind, false).await
    }

    /// Publish a track and keep it from its first unit ([`super::kept`]): the
    /// sealed units as they go out, for this member alone. Where the room
    /// forbids keeping or this node has nowhere to keep, the track is
    /// published all the same and [`CallEvent::KeepingStopped`] names why.
    pub async fn publish_kept(
        &self,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
    ) -> Result<StreamId, CallError> {
        self.publish_as(codecs, framing, kind, true).await
    }

    async fn publish_as(
        &self,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
        keep: bool,
    ) -> Result<StreamId, CallError> {
        let (tx, rx) = oneshot::channel();
        self.send(Cmd::Publish(tx, codecs, framing, kind, keep))?;
        rx.await.map_err(|_| CallError::Ended)?
    }

    /// Keep an own stream from its next unit on, or stop keeping it at once.
    /// [`CallEvent::Keeping`] or [`CallEvent::KeepingStopped`] follows.
    pub fn keep(&self, stream: StreamId, on: bool) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Keep { stream, on }))
    }

    /// What the room says of keeping, as the node read it from the room's
    /// rows.
    pub fn room_keeping(&self, room: RoomKeeping) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::RoomKeeping(room)))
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

    /// The viewer looks at `stream`, or no longer does. The end the stream
    /// comes from then sends its base layer before the base layers of the
    /// others, where it sends pictures as streams; nobody else is told.
    pub fn look_at(&self, stream: StreamId, on: bool) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::LookAt { stream, on }))
    }

    /// Stop handing a stream to the host.
    pub fn unsubscribe(&self, stream: StreamId) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Unsubscribe { stream }))
    }

    /// Seal this node's own streams at `epoch` of the call group from now on.
    pub fn use_epoch(&self, epoch: u64) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::UseEpoch(epoch)))
    }

    /// Seal nothing more (`true`), or go on.
    pub fn hold_media(&self, on: bool) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::HoldMedia(on)))
    }

    /// The call group changed.
    pub fn group_moved(&self) -> Result<(), CallError> {
        self.send(Cmd::GroupMoved)
    }

    /// Of the others who attend nobody has had a link in the call yet (`true`), or somebody
    /// has.
    pub fn coming(&self, coming: bool) -> Result<(), CallError> {
        self.send(Cmd::Coming(coming))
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

    /// Leave on a signed `Backgrounded` word and stop the driver: the node is
    /// going to sleep.
    pub fn end_backgrounded(&self) -> Result<(), CallError> {
        self.send(Cmd::Host(HostCmd::Leave { backgrounded: true }))?;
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
            self.shared.bump("call_input_shed_datagram");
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
            self.shared.bump("call_input_shed_control");
        }
    }

    /// A chunk of a picture arrived as a stream of `link`
    /// ([`super::picture`]). Never waits: a full queue drops it, and the picture
    /// it is of stays incomplete.
    pub fn on_unit(&self, link: LinkId, bytes: Vec<u8>, last: bool) {
        if self.tx.try_send(Cmd::Unit { link, bytes, last }).is_err() {
            self.shared.bump("call_input_shed_unit");
        }
    }

    /// A picture that came as a stream was given up before it was whole.
    /// `base`: it is of the base layer.
    pub fn on_picture_lost(&self, stream: StreamId, base: bool) {
        if self.tx.try_send(Cmd::PictureLost { stream, base }).is_err() {
            self.shared.bump("call_input_shed_unit");
        }
    }

    /// What became of a picture that went out as a stream, and the bytes of
    /// it that were handed over.
    pub fn picture_ended(&self, end: PictureEnd, bytes: u64) {
        if self.tx.try_send(Cmd::PictureEnded { end, bytes }).is_err() {
            self.shared.bump("call_input_shed_released");
        }
    }

    /// The pacer lets `unit` go: the driver seals its hop and sends it.
    pub fn released(&self, unit: PaceUnit) {
        if self.tx.try_send(Cmd::Released(unit)).is_err() {
            self.shared.bump("call_input_shed_released");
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

    /// The queue gauge of the leg to member `m`: its queueing delay above the
    /// propagation floor, and whether a message is outstanding on it.
    pub fn leg(&self, m: MemberIx, queue_ms: f64, busy: bool) {
        let _ = self.tx.try_send(Cmd::Leg { m, queue_ms, busy });
    }

    /// The path `link` travels changed (it went direct, or fell back).
    pub fn path_changed(&self, link: LinkId, path: LegPath) {
        let _ = self.tx.try_send(Cmd::Path { link, path });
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
            // Ended is read after the queue: what the driver queued before it
            // stopped is still handed out. A waiter woken at the end, before the
            // driver's receiver is dropped, sees it here and does not park again.
            if self.tx.is_closed() || self.shared.ended.load(std::sync::atomic::Ordering::Acquire) {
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
        self.next_timed_event().await.map(|t| t.event)
    }

    /// An event if one is waiting.
    pub async fn try_event(&self) -> Option<CallEvent> {
        self.try_timed_event().await.map(|t| t.event)
    }

    /// The next event for the host, with the time it happened on the call's
    /// clock.
    pub async fn next_timed_event(&self) -> Option<TimedEvent> {
        self.events.lock().await.recv().await
    }

    /// A timed event if one is waiting.
    pub async fn try_timed_event(&self) -> Option<TimedEvent> {
        self.events.lock().await.try_recv().ok()
    }

    /// One row per live leg, as of the last window (once a second). Empty
    /// before the first window and after the legs went down. At most
    /// [`CALL_LEG_ROWS_MAX`] rows; the rest are counted `call_leg_stats_overflow`.
    pub fn leg_stats(&self) -> Vec<LegStats> {
        self.shared
            .legs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One row per stream sent or heard, as of the last window, an ended stream
    /// for 30 s after it ended. At most [`CALL_STREAM_ROWS_MAX`] rows; the rest
    /// are counted `call_stream_stats_overflow`.
    pub fn stream_stats(&self) -> Vec<StreamStats> {
        self.shared
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What the call came to: the final summary once the driver stopped, else
    /// the last window's. `cause` is `call_end_host` until the runtime names it.
    pub fn summary(&self) -> Option<CallSummary> {
        let fin = self
            .shared
            .final_summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        fin.or_else(|| {
            self.shared
                .summary
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// The refusals counted since the last call, each with the time it
    /// happened on the call's clock. At most [`REFUSALS_KEPT`] wait.
    pub fn drain_refusals(&self) -> Vec<(u64, &'static str)> {
        self.shared
            .refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    /// The host's handle for the call.
    pub fn call_id(&self) -> CallId {
        self.id
    }

    /// Whether the driver stopped and left its final summary.
    pub fn is_finished(&self) -> bool {
        self.shared
            .final_summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// What the others say of the line this node's media goes out on: the longest of
    /// the links' queues, in the kernel and in every router on the way, the most that
    /// one of them loses, and what gets through on all. `None` where nobody says it,
    /// or nothing was sent of late.
    pub fn line(&self) -> Option<LineReading> {
        *self
            .shared
            .line
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
    events: mpsc::Sender<TimedEvent>,
    shared: Arc<Shared>,
    out_links: HashMap<LinkId, (HopLink, SharedMediaOut)>,
    /// The links that have a way out for pictures as streams.
    picture_links: HashMap<LinkId, SharedPictureOut>,
    /// Pieces of pictures that wait for room on their link.
    held: HashMap<LinkId, Held>,
    /// The links whose far end was told to the core as silent, while that lasts.
    silent: HashSet<LinkId>,
    /// Signs of life of the voices sent in reserve.
    signs: Signs,
    /// Links that are gone, and whose they were: units still come for them.
    left: VecDeque<(LinkId, MemberIx)>,
    /// Units for members between two links.
    between: VecDeque<(MemberIx, PaceUnit)>,
    links: HashMap<MemberIx, LinkId>,
    link_member: HashMap<LinkId, MemberIx>,
    /// Each publish that waits for its answer, and whether it is kept.
    pending_publish: VecDeque<(oneshot::Sender<Result<StreamId, CallError>>, bool)>,
    stats: CallStats,
    last_roll_ms: u64,
}

/// What the driver tallies from the events it forwards, for the summary.
struct CallStats {
    started_ms: u64,
    members: HashSet<PeerRef>,
    legs_up: u32,
    legs_down: u32,
    path_changes: u32,
    key_rolls: u32,
    keyframes: u64,
    leg_ms: LegMs,
    /// The leg each member holds now: since when, on which path.
    open: HashMap<PeerRef, (u64, LegPath)>,
    /// Each stream as last counted, so a stream pruned from the live rows is
    /// still in the summary.
    totals: BTreeMap<(bool, StreamId), StreamTotals>,
}

impl CallStats {
    fn new(started_ms: u64) -> Self {
        Self {
            started_ms,
            members: HashSet::new(),
            legs_up: 0,
            legs_down: 0,
            path_changes: 0,
            key_rolls: 0,
            keyframes: 0,
            leg_ms: LegMs::default(),
            open: HashMap::new(),
            totals: BTreeMap::new(),
        }
    }

    fn add_ms(ms: &mut LegMs, path: LegPath, span: u64) {
        match path {
            LegPath::Direct => ms.direct += span,
            LegPath::Forwarded { .. } => ms.forwarded += span,
            LegPath::Neighbour => ms.neighbour += span,
            LegPath::Unknown => ms.unknown += span,
        }
    }

    fn observe(&mut self, e: &CallEvent) {
        match e {
            CallEvent::LegUp {
                peer, path, at_ms, ..
            } => {
                self.legs_up += 1;
                if self.members.len() < super::core::MAX_ROSTER {
                    self.members.insert(peer.clone());
                }
                self.open.insert(peer.clone(), (*at_ms, *path));
            }
            CallEvent::LegDown { peer, at_ms, .. } => {
                self.legs_down += 1;
                if let Some((since, path)) = self.open.remove(peer) {
                    Self::add_ms(&mut self.leg_ms, path, at_ms.saturating_sub(since));
                }
            }
            CallEvent::LegPathChanged {
                peer, to, at_ms, ..
            } => {
                self.path_changes += 1;
                if let Some((since, path)) = self.open.get_mut(peer) {
                    Self::add_ms(&mut self.leg_ms, *path, at_ms.saturating_sub(*since));
                    *since = *at_ms;
                    *path = *to;
                }
            }
            CallEvent::KeyRolled { .. } => self.key_rolls += 1,
            CallEvent::KeyframeWanted { .. } => self.keyframes += 1,
            _ => {}
        }
    }

    fn note_streams(&mut self, rows: &[StreamStats]) {
        for r in rows {
            if self.totals.len() >= 256 && !self.totals.contains_key(&(r.own, r.stream)) {
                continue;
            }
            self.totals.insert(
                (r.own, r.stream),
                StreamTotals {
                    kind: r.kind,
                    codec_class: r.codec_class,
                    chunks: r.chunks,
                    bytes: r.bytes,
                    frames: r.frames,
                    skipped: r.skipped,
                    truncated: r.truncated,
                },
            );
        }
    }
}

/// How often the queue on the lines is read, in milliseconds: the pacer asks for it
/// every hundred.
const LINE_EVERY_MS: u64 = 50;
/// The most units kept for members between two links, and links remembered.
const MAX_BETWEEN: usize = 64;
/// While a large frame is being sealed, this many other inputs go between two
/// slices of it.
const INPUTS_PER_SLICE: u32 = 16;

/// What two links together say of the line they share. One on which nothing is heard
/// speaks for its own far end, as long as the other is heard: somebody in a tunnel
/// doesn't make the picture small for all.
fn whole_line(a: LineReading, b: LineReading) -> LineReading {
    match (a.silent, b.silent) {
        (true, false) => return b,
        (false, true) => return a,
        _ => {}
    }
    LineReading {
        queue_ms: a.queue_ms.max(b.queue_ms),
        now_ms: a.now_ms.max(b.now_ms),
        lost: a.lost.max(b.lost),
        through_bps: match (a.through_bps, b.through_bps) {
            (Some(a), Some(b)) => Some(a + b),
            (a, b) => a.or(b),
        },
        silent: a.silent,
        limited: a.limited || b.limited,
    }
}

/// How soon it is looked again whether there is room, in milliseconds. A report looks
/// at once.
const LOOK_AGAIN_MS: u64 = 20;
/// Pieces wait for room in earnest once some have waited for this long without a
/// break, in milliseconds: a large picture waits a moment on any line.
const WAITS_MS: u64 = 300;
/// So short a time without one is no break: all that waited may just have been let go.
const WAITS_BREAK_MS: u64 = 100;

const _: () = assert!(2 * VIDEO_FRESH_MS == super::send::VIDEO_DEADLINE_MS);

/// Pieces of pictures that wait until less is on the way of their link, the oldest
/// first. Sound does not wait.
#[derive(Default)]
struct Held {
    units: VecDeque<(u64, PaceUnit)>,
    /// Since when there is always one, but for [`WAITS_BREAK_MS`].
    since_ms: u64,
    /// Since when the far end is heard of again, for as long as there is always one: what
    /// piles up while a line stands still says nothing of what it carries.
    heard: Option<u64>,
    /// When there last was one.
    last_ms: u64,
    /// When one was last given up for want of room, and how long it had waited.
    gave_up: Option<(u64, u64)>,
    /// Those that are good until then or less are dropped, as the pacer does it
    /// ([`VIDEO_FRESH_MS`]).
    from_ms: u64,
    /// What has waited goes out spread, as the pacer let it go: all at once it is a
    /// burst that overtakes itself, and what comes 64 places late is lost.
    spread: Spread,
}

impl Held {
    fn push(&mut self, now_ms: u64, unit: PaceUnit) {
        if self.units.is_empty() && now_ms.saturating_sub(self.last_ms) > WAITS_BREAK_MS {
            self.since_ms = now_ms;
            self.heard = None;
        }
        self.last_ms = now_ms;
        self.units.push_back((now_ms, unit));
    }

    /// The far end last reported at `at`.
    fn hears(&mut self, now_ms: u64, at: Option<u64>) {
        if at.is_some_and(|at| at > self.since_ms) {
            self.heard.get_or_insert(now_ms);
        }
    }

    /// What waits here waits for room, and not because the line stands still.
    fn for_room(&self, now_ms: u64) -> bool {
        self.heard
            .is_some_and(|at| now_ms.saturating_sub(at) >= WAITS_BREAK_MS)
    }

    /// `line` with what waits here: it is the end of the same queue.
    fn with(&mut self, now_ms: u64, mut line: LineReading) -> LineReading {
        if line.silent {
            // What piles up meanwhile says nothing of the line afterwards.
            self.since_ms = now_ms;
            self.heard = None;
            return line;
        }
        // What was given up says it by itself: the bound keeps the queue on the line
        // short, and with what waited thrown away nothing else would. The encoder was
        // told nothing and sent four times what the line takes.
        let gave_up = self
            .gave_up
            .filter(|(at, _)| now_ms.saturating_sub(*at) < WAITS_MS);
        if let Some((_, waited)) = gave_up {
            line.now_ms += waited;
            line.queue_ms += waited;
        } else if let Some((at, _)) = self.units.front().filter(|_| self.for_room(now_ms)) {
            let waits = now_ms.saturating_sub(*at);
            line.now_ms += waits;
            if now_ms.saturating_sub(self.since_ms) >= WAITS_MS {
                line.queue_ms += waits;
            }
        }
        line
    }
}

impl CallDriver {
    /// Run the call until [`Call::end`] or until every handle is dropped.
    pub async fn run(mut self) {
        // Commands since the last slice of a large frame was sealed.
        let mut since = 0;
        let mut ticked = 0;
        let mut read = 0;
        loop {
            let now = self.ports.clock.now_ms();
            let due = self.core.poll_timeout();
            // What is due does not wait for the queue to be empty.
            if due.is_some_and(|d| d <= now) && now != ticked {
                ticked = now;
                self.step(CoreIn::Tick);
            }
            if now.saturating_sub(read) >= LINE_EVERY_MS {
                read = now;
                self.keeper_ended();
                let limited = self.core.is_limited(now);
                let held = &mut self.held;
                let lines = self.out_links.iter().filter_map(|(link, (hop, _))| {
                    let line = hop.line(now)?;
                    Some(match held.get_mut(link) {
                        Some(held) => {
                            held.hears(now, hop.heard_ms());
                            held.with(now, line)
                        }
                        None => line,
                    })
                });
                let line = lines.reduce(whole_line);
                self.core.on_line(now, line.as_ref());
                self.shared
                    .set_line(line.map(|l| LineReading { limited, ..l }));
                for link in self.newly_silent(now) {
                    self.step(CoreIn::LegSilent { link });
                }
            }
            self.let_go(now);
            let sealing = self.core.is_sealing();
            if sealing && since >= INPUTS_PER_SLICE {
                since = 0;
                self.step(CoreIn::Seal);
            }
            let held = self.held.values_mut().filter(|h| !h.units.is_empty());
            // For room a report wakes this; the spread is a matter of milliseconds.
            let look = held
                .map(|h| match h.spread.wait_ms(now) {
                    0 => LOOK_AGAIN_MS,
                    ms => ms.min(LOOK_AGAIN_MS),
                })
                .min();
            let wait = due.map_or(250, |d| d.saturating_sub(now).max(1));
            let wait = Duration::from_millis(look.map_or(wait, |l| wait.min(l)));
            tokio::select! {
                biased;
                cmd = self.rx.recv() => match cmd {
                    None | Some(Cmd::End) => break,
                    Some(c) => {
                        since += 1;
                        self.on_cmd(c);
                    }
                },
                () = tokio::task::yield_now(), if sealing => {
                    since = 0;
                    self.step(CoreIn::Seal);
                }
                () = tokio::time::sleep(wait) => {}
            }
            if self.ports.clock.now_ms().saturating_sub(self.last_roll_ms) >= STATS_ROLL_MS {
                self.publish_stats();
            }
        }
        // The call is over: its legs go down, its counters are final.
        self.shared.set_line(None);
        self.step(CoreIn::Ended);
        self.publish_stats();
        let now = self.ports.clock.now_ms();
        *self
            .shared
            .final_summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(self.summary_at(now));
        // Drain what is left so a waiting host sees the end: the flag first, so
        // a waiter woken here (or one about to park) reads the call as over, and
        // a permit for one that has not parked yet.
        self.shared
            .ended
            .store(true, std::sync::atomic::Ordering::Release);
        self.shared.notify.notify_waiters();
        self.shared.notify.notify_one();
    }

    /// Roll the window: bitrates, jitter, stream rows and the summary so far.
    fn publish_stats(&mut self) {
        let now = self.ports.clock.now_ms();
        self.last_roll_ms = now;
        self.core.roll_stats(now);
        let (legs, over) = capped(self.core.leg_stats(now), CALL_LEG_ROWS_MAX);
        for _ in 0..over {
            self.shared.bump("call_leg_stats_overflow");
        }
        let all = self.core.stream_stats();
        self.stats.note_streams(&all);
        let (streams, over) = capped(all, CALL_STREAM_ROWS_MAX);
        for _ in 0..over {
            self.shared.bump("call_stream_stats_overflow");
        }
        *self
            .shared
            .legs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = legs;
        *self
            .shared
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = streams;
        let summary = self.summary_at(now);
        *self
            .shared
            .summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(summary);
    }

    /// What the call came to at `now`.
    fn summary_at(&self, now: u64) -> CallSummary {
        let mut leg_ms = self.stats.leg_ms;
        for (since, path) in self.stats.open.values() {
            CallStats::add_ms(&mut leg_ms, *path, now.saturating_sub(*since));
        }
        let mut own = Vec::new();
        let mut received = Vec::new();
        for ((is_own, _), t) in &self.stats.totals {
            if *is_own {
                own.push(t.clone());
            } else {
                received.push(t.clone());
            }
        }
        let counts = {
            let mut all = self.core.counts_all();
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
        };
        CallSummary {
            call_id: self.core.call_id(),
            room: self.core.room().clone(),
            cause: "call_end_host",
            started_at_ms: self.stats.started_ms,
            ended_at_ms: now,
            members_seen: u16::try_from(self.stats.members.len()).unwrap_or(u16::MAX),
            legs_up: self.stats.legs_up,
            legs_down: self.stats.legs_down,
            leg_ms_by_path: leg_ms,
            path_changes: self.stats.path_changes,
            failovers: counts.get("call_failover").copied().unwrap_or(0),
            stranded_ms: self.core.stranded_ms(now),
            paused_ms: self.core.held_ms(now),
            first_sound: FirstSound::default(),
            key_rolls: self.stats.key_rolls,
            last_epoch: self.core.last_epoch(),
            own,
            received,
            keyframes_wanted: self.stats.keyframes,
            target_bitrate_last_bps: self.core.last_target_bps(),
            frames_dropped_host_behind: self
                .shared
                .frames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .dropped(),
            counts,
        }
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

    #[allow(clippy::too_many_lines)] // one arm per command, in one place
    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Host(h) => self.step(CoreIn::Host(h)),
            Cmd::Publish(reply, codecs, framing, kind, keep) => {
                self.pending_publish.push_back((reply, keep));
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
                tx_counter,
                out,
                pictures,
                path,
                opened_ms,
            }) => {
                if let Err(e) = require_base_mtu(&*out) {
                    // A closed link by its own name, never as too small.
                    self.shared.bump(e.token());
                    return;
                }
                match pictures {
                    Some(p) => self.picture_links.insert(link, p),
                    None => self.picture_links.remove(&link),
                };
                self.out_links.insert(
                    link,
                    (HopLink::on_counter(tx_key, link_id, tx_counter), out),
                );
                self.links.insert(m, link);
                self.link_member.insert(link, m);
                // What the link before this one took no more goes out on this.
                let (mine, others) = std::mem::take(&mut self.between)
                    .into_iter()
                    .partition::<VecDeque<_>, _>(|(of, _)| *of == m);
                self.between = others;
                for (_, mut unit) in mine {
                    unit.link = link;
                    let _ = self.tx.try_send(Cmd::Released(unit));
                }
                self.step(CoreIn::LinkUp {
                    m,
                    link,
                    rx,
                    path,
                    opened_ms,
                });
            }
            Cmd::Link(LinkEvent::Rekey {
                link,
                tx_key,
                rx_key,
                rx_previous,
            }) => {
                if let Some((hop, _)) = self.out_links.get_mut(&link) {
                    hop.rekey(tx_key);
                }
                self.step(CoreIn::Rekey {
                    link,
                    key: rx_key,
                    previous: rx_previous,
                });
            }
            Cmd::Link(LinkEvent::Down { m, link, cause }) => {
                // Only the link in use takes the member down; another link of
                // the same member closing leaves the member's link alone.
                if self.links.get(&m) == Some(&link) {
                    self.links.remove(&m);
                }
                self.out_links.remove(&link);
                self.picture_links.remove(&link);
                if let Some(m) = self.link_member.remove(&link) {
                    if self.left.len() >= MAX_BETWEEN {
                        self.left.pop_front();
                    }
                    self.left.push_back((link, m));
                }
                self.step(CoreIn::LinkDown { m, link, cause });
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
            Cmd::Unit { link, bytes, last } => self.step(CoreIn::Unit {
                link,
                bytes: &bytes,
                last,
            }),
            Cmd::PictureLost { stream, base } => {
                self.step(CoreIn::PictureLost { stream, base });
            }
            // The link layer's word, where a datagram has none: a picture the
            // far end has whole was delivered, one given up was not.
            Cmd::PictureEnded { end, bytes } => match end {
                PictureEnd::Whole => self.step(CoreIn::EgressDelivered { bytes }),
                PictureEnd::GivenUp => self.step(CoreIn::EgressDropped { bytes }),
            },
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
                self.left.clear();
                self.between.clear();
                self.held.clear();
                for (peer, link) in by_peer {
                    if let Some(n) = self.core.member_ix(&peer) {
                        self.links.insert(n, link);
                        self.link_member.insert(link, n);
                    }
                }
            }
            Cmd::Attendees(a) => self.step(CoreIn::Attendees(a)),
            Cmd::GroupMoved => self.step(CoreIn::GroupMoved),
            Cmd::Coming(coming) => self.step(CoreIn::Coming(coming)),
            Cmd::Released(unit) => self.on_released(unit),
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
            Cmd::Leg { m, queue_ms, busy } => self.step(CoreIn::Leg { m, queue_ms, busy }),
            Cmd::Path { link, path } => self.step(CoreIn::PathChanged { link, path }),
            Cmd::End => {}
        }
    }

    /// The member at the other end of `link`, or who was there.
    fn member_on(&self, link: LinkId) -> Option<MemberIx> {
        let left = || self.left.iter().find(|(l, _)| *l == link).map(|(_, m)| *m);
        self.link_member.get(&link).copied().or_else(left)
    }

    /// The pacer lets a unit go.
    fn on_released(&mut self, mut unit: PaceUnit) {
        let now = self.ports.clock.now_ms();
        let known = self.link_member.get(&unit.link).copied();
        let Some(m) = self.member_on(unit.link) else {
            self.shared.bump("call_link_unknown");
            return;
        };
        // The call has moved to another link of the member meanwhile, or that link
        // has just closed and the other is not up yet.
        if known.is_none()
            || self
                .out_links
                .get(&unit.link)
                .is_none_or(|(_, o)| o.mtu().is_none())
        {
            match self.links.get(&m) {
                Some(link) if *link != unit.link => unit.link = *link,
                _ => {
                    if self.between.len() >= MAX_BETWEEN {
                        self.between.pop_front();
                        self.shared.bump("call_link_closed");
                    }
                    self.between.push_back((m, unit));
                    return;
                }
            }
        }
        // Where not even the sound fits, one that goes over is left out. In a queue it
        // would be late, and make all that come after it late too.
        if unit.class == Class::Audio {
            // A chunk's header starts with its stream.
            let of = unit.bytes.first_chunk().copied().map(StreamId);
            let spare = of.is_some_and(|s| self.core.in_reserve(s, m));
            let hop = self.out_links.get_mut(&unit.link).map(|(hop, _)| hop);
            let goes = hop.zip(of).map(|(hop, of)| hop.sound(now, of, spare));
            if let (true, Some(of), Some(goes)) = (spare, of, goes) {
                for sign in self.signs.next(now, of, &unit, goes) {
                    self.hand_over(now, &sign);
                }
            }
            // The tree is not told: it takes a drop for an uplink that has promised
            // too much, and throws out whole listeners, who then hear nothing of
            // this speaker to the end of the call. All a little thinner is better.
            match goes {
                Some(Goes::Over) => return self.shared.bump("call_sound_over"),
                Some(Goes::Spare | Goes::Sign) => return self.shared.bump("call_sound_spare"),
                Some(Goes::Out) | None => {}
            }
        }
        // Only so much of a picture is on the way as the line takes: what is with the
        // kernel can't be taken back, and the sound stands behind it.
        if unit.class == Class::Video {
            let held = self.held.entry(unit.link).or_default();
            let room = self
                .out_links
                .get_mut(&unit.link)
                .is_none_or(|(hop, _)| hop.room(now));
            // One spread for what goes at once and for what has waited: two make a
            // burst together.
            if !held.units.is_empty() || !room || !held.spread.take(now, unit.wire_bytes) {
                held.push(now, unit);
                return;
            }
        }
        self.hand_over(now, &unit);
    }

    /// The links that pieces go out on and whose far end has begun to say nothing for
    /// [`CallCore::leg_gone_ms`].
    ///
    /// Only a far end that did report: a peer from before 47.9.0 reports nothing of its
    /// line at all, and its silence says nothing of it. A piece goes out at least every
    /// 200 ms however much is on the way, so the silence is counted for as long as the
    /// call has something for that member.
    fn newly_silent(&mut self, now: u64) -> Vec<LinkId> {
        let gone = self.core.leg_gone_ms();
        let mut begun = Vec::new();
        for (link, (hop, _)) in &self.out_links {
            let line = hop.line(now).filter(|_| hop.heard_ms().is_some());
            if !line.is_some_and(|l| l.silent && l.queue_ms >= gone) {
                self.silent.remove(link);
            } else if self.silent.insert(*link) {
                begun.push(*link);
            }
        }
        self.silent.retain(|l| self.out_links.contains_key(l));
        begun
    }

    /// Hand over what has waited, as far as there is room, and drop what has grown too
    /// old meanwhile.
    fn let_go(&mut self, now: u64) {
        let links: Vec<LinkId> = self.held.keys().copied().collect();
        for link in links {
            while let Some(held) = self.held.get_mut(&link) {
                let Some((_, unit)) = held.units.front() else {
                    if !self.out_links.contains_key(&link) {
                        self.held.remove(&link);
                    }
                    break;
                };
                let open = self.out_links.get_mut(&link);
                let open = open.filter(|(_, out)| out.mtu().is_some());
                let gone = open.is_none();
                // One that would be too old when it is there is so now.
                let there = now + open.as_ref().map_or(0, |(hop, _)| hop.queue_ms());
                let old = unit
                    .deadline_ms
                    .is_some_and(|d| d <= there.max(held.from_ms));
                if unit.deadline_ms.is_some_and(|d| d <= there) {
                    held.from_ms = there + VIDEO_FRESH_MS;
                }
                let room = open.is_none_or(|(hop, _)| hop.room(now));
                let goes = old || gone || (room && held.spread.take(now, unit.wire_bytes));
                if !goes {
                    break;
                }
                let Some((at, unit)) = held.units.pop_front() else {
                    break;
                };
                held.last_ms = now;
                if old {
                    let waited = now.saturating_sub(at);
                    if waited > LINE_FULL_MS && held.for_room(now) {
                        held.gave_up = Some((now, waited));
                    }
                    self.shared.bump("call_unit_stale");
                    let bytes = u64::try_from(unit.wire_bytes).unwrap_or(u64::MAX);
                    self.step(CoreIn::EgressDropped { bytes });
                } else if gone {
                    // The member's other link takes it, or the next one.
                    self.on_released(unit);
                } else {
                    self.hand_over(now, &unit);
                }
            }
        }
    }

    /// Seal `unit` for its link and send it.
    fn hand_over(&mut self, now: u64, unit: &PaceUnit) {
        let Some(m) = self.member_on(unit.link) else {
            self.shared.bump("call_link_unknown");
            return;
        };
        let bytes = u64::try_from(unit.wire_bytes).unwrap_or(u64::MAX);
        let plain = u64::try_from(unit.bytes.len()).unwrap_or(u64::MAX);
        // Sound goes ahead at the link while the pictures of this link go as
        // streams: no other datagram of the call is then on it.
        let sound_first = unit.class == Class::Audio
            && self
                .picture_links
                .get(&unit.link)
                .is_some_and(|p| p.ready());
        let Some((hop, out)) = self.out_links.get_mut(&unit.link) else {
            return;
        };
        let sent = hop.send_as(now, unit, &**out, sound_first);
        match sent {
            Ok(HopSent::Sent) => {
                if sound_first {
                    self.shared.bump("call_sound_first");
                }
                // The link layer's own delivery gauge is not wired yet: a unit
                // handed to the link is read as delivered.
                self.step(CoreIn::EgressSent {
                    to: m,
                    bytes,
                    plain,
                });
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

    /// Whether `unit` is a chunk of a picture that goes out as a stream: the
    /// core marked it, and its link has streams and is ready for one now. Any
    /// other goes to the pacer and out as datagrams, as before.
    fn goes_as_stream(&self, unit: &PaceUnit) -> bool {
        unit.picture.is_some()
            && self
                .picture_links
                .get(&unit.link)
                .is_some_and(|p| p.ready())
    }

    /// Hand a chunk of a picture to its link's streams. It passes by the
    /// pacer and the budget: the link layer paces a stream by what its path
    /// takes, and orders it by its rank.
    fn offer_picture(&mut self, now: u64, unit: &PaceUnit) {
        let (Some(mark), Some(key), Some(deadline_ms)) = (
            unit.picture,
            PictureKey::of_unit(&unit.bytes),
            unit.deadline_ms,
        ) else {
            self.shared.bump("call_unit_malformed");
            return;
        };
        let bytes = u64::try_from(unit.wire_bytes).unwrap_or(u64::MAX);
        let plain = u64::try_from(unit.bytes.len()).unwrap_or(u64::MAX);
        let taken = self.picture_links.get(&unit.link).is_some_and(|p| {
            p.offer(
                now,
                PictureUnit {
                    key,
                    bytes: Arc::clone(&unit.bytes),
                    mark,
                    deadline_ms,
                    wire_bytes: unit.wire_bytes,
                },
            )
        });
        let Some(m) = self.member_on(unit.link) else {
            return;
        };
        if taken {
            self.shared.bump("call_picture_chunk_out");
            self.step(CoreIn::EgressSent {
                to: m,
                bytes,
                plain,
            });
        } else {
            self.shared.bump("call_picture_chunk_not_taken");
            self.step(CoreIn::EgressDropped { bytes });
        }
    }

    fn exec(&mut self, now: u64, outs: Vec<CoreOut>) {
        for o in outs {
            match o {
                CoreOut::Pace(unit) if self.goes_as_stream(&unit) => {
                    self.offer_picture(now, &unit);
                }
                CoreOut::Pace(mut unit) => {
                    if let Some((hop, out)) = self.out_links.get(&unit.link) {
                        unit.wire_bytes = hop.wire_bytes(&unit, || out.mtu());
                    }
                    if let Offered::Dropped(why) = self.ports.pace.offer(now, unit) {
                        self.shared.bump(why);
                    }
                }
                CoreOut::Control { to, bytes } => {
                    let Some(link) = self.links.get(&to).copied() else {
                        self.shared.bump("call_no_link");
                        continue;
                    };
                    match self.ports.control.send(link, &bytes) {
                        Ok(()) => {}
                        // The link's queue was full: the sender may try again.
                        Err(ControlSendError::Busy) => self.shared.bump("call_control_busy"),
                        // The link is closed, or its consumer is gone.
                        Err(ControlSendError::Closed) => self.shared.bump("call_control_closed"),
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
                CoreOut::WantLink(peer) => {
                    self.shared.bump("call_link_wanted");
                    if let Some(links) = &self.ports.links {
                        links.want(&peer);
                    }
                }
                CoreOut::UseParts { link } => {
                    if let Some((hop, _)) = self.out_links.get_mut(&link) {
                        hop.use_parts();
                    }
                }
                CoreOut::UsePictures { link } => {
                    if let Some(p) = self.picture_links.get(&link) {
                        p.peer_reads();
                    }
                }
                CoreOut::Ask { link, bytes } => {
                    let to = self.out_links.get(&link);
                    if to.is_some_and(|(_, out)| out.try_send(&bytes).is_ok()) {
                        self.shared.bump("call_datagrams_asked_for");
                    }
                }
                CoreOut::Report { link, bytes } => {
                    // One that is refused says nothing the next one doesn't.
                    if let Some((_, out)) = self.out_links.get(&link) {
                        let _ = out.try_send(&bytes);
                    }
                }
                CoreOut::Reported { link, report } => {
                    if let Some((hop, _)) = self.out_links.get_mut(&link) {
                        hop.reported(now, &report);
                    }
                }
                CoreOut::Again { link, seqs } => {
                    if let Some((hop, out)) = self.out_links.get_mut(&link) {
                        let (sent, held) = hop.send_again(now, &seqs, &**out);
                        self.shared.add("call_datagram_sent_again", sent);
                        self.shared.add("call_datagram_not_sent_again", held);
                    }
                }
                CoreOut::Count(t) => self.shared.bump(t),
                CoreOut::Keep(kept) => self.keep(kept),
            }
        }
    }

    fn event(&mut self, e: CallEvent) {
        self.stats.observe(&e);
        let mut keep = None;
        match &e {
            CallEvent::TrackPublished { stream } => {
                if let Some((r, kept)) = self.pending_publish.pop_front() {
                    let _ = r.send(Ok(*stream));
                    keep = kept.then_some(*stream);
                }
            }
            CallEvent::PublishRefused { reason } => {
                if let Some((r, _)) = self.pending_publish.pop_front() {
                    let _ = r.send(Err(CallError::PublishRefused(reason)));
                }
            }
            _ => {}
        }
        let at_ms = self.ports.clock.now_ms();
        if self
            .events
            .try_send(TimedEvent { at_ms, event: e })
            .is_err()
        {
            self.shared.bump("call_events_shed");
        }
        if let Some(stream) = keep {
            // Before any unit of it is sealed: the stream is kept from unit 0.
            self.step(CoreIn::Host(HostCmd::Keep { stream, on: true }));
        }
    }

    /// Hand the keeper what the core produced for it. Never waits: an item
    /// the keeper does not take ends the keeping of that stream.
    fn keep(&mut self, kept: Kept) {
        let Some(keeper) = self.ports.keeper.clone() else {
            return;
        };
        let stream = kept.stream();
        let key = match &kept {
            Kept::Epoch { epoch, .. } => self.ports.keys.stream_dek(*epoch, &stream),
            _ => None,
        };
        if !keeper.offer(kept, key) {
            self.step(CoreIn::KeepLost {
                stream,
                reason: KEEPING_FELL_BEHIND,
            });
        }
    }

    /// Tell the core of each stream whose keeping the keeper ended on its own.
    fn keeper_ended(&mut self) {
        let ended = self
            .ports
            .keeper
            .as_ref()
            .map(|k| k.ended())
            .unwrap_or_default();
        for (stream, reason) in ended {
            self.step(CoreIn::KeepLost { stream, reason });
        }
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
