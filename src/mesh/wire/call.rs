//! The call core connected to the runtime.
//!
//! One [`CallWire`] per node holds the node's one call (a [`Call`] and its
//! driver), the attributed links it may ride, and the adapters between the call's
//! small ports and the mesh's real components. The runtime calls the functions
//! below on its events; nothing in this file touches `node.rs` or `peer.rs`.
//!
//! # RUNTIME HOOKUP
//!
//! The integrator wires these, and only these.
//!
//! **Config** (add to `MeshConfig`, all optional; no call without them):
//! - `call_keys: Option<Arc<dyn CallKeys>>`: in production
//!   `Arc::new(call::keys::RoomsKeys(rooms))`, the only key source a host may use.
//! - `call_members: Option<Arc<dyn RoomMembers>>`: the store's membership answer
//!   (see the store verb below).
//! - `call_signer: Option<Arc<dyn BindingSigner + Send + Sync>>`: signs this
//!   node's stream bindings (the node's federation signer, composite form).
//! - `call_clock: Option<Arc<dyn call::api::Clock>>`: `call::api::SystemClock`.
//!   Source times are on this clock, so it is the wall clock.
//!
//! **Construction** in `Mesh::start`, after the pacer exists:
//! 1. `let wire = CallWire::new(CallWireConfig { me, keys, members, signer, clock })`.
//! 2. `wire.set_pacer(pacer_handle.clone())` with the node's one `PacerHandle`.
//! 3. In the node's `PaceSink` router: items of lane `Datagram` whose link is a call
//!    link go to `wire.pace_sink()`; everything else goes where it went before.
//!    Keep `Arc<CallWire>` in `Shared`.
//!
//! **Events the runtime must call** (all synchronous, none awaits):
//! - `link_task`, when a link becomes `LinkState::Attributed` and is NOT shaped:
//!   `wire.on_link_attributed(CallLinkInput { link, peer, link_id, frames_out,
//!   media, media_in, seal, shaped })`. The fields come from `LinkUp` once the
//!   runtime owner's branch adds `media: MediaPort`, `media_in:
//!   mpsc::Receiver<MediaIn>` and the link's `SharedSeal`; `link_id` is
//!   `LinkUp::link_id`. `media`'s gate must already be open (opened after
//!   attribution and when no promotion is in flight, rule R3). A shaped link is
//!   passed with `shaped: true` and is ignored (counted `call_link_shaped`):
//!   calls ride unshaped links only.
//! - `link_task`, when the link closes: `wire.on_link_closed(link)`.
//! - `route_inbound`, for `Frame::Call { bytes }` on an attributed link (today
//!   it falls into the replication arm, which ignores it):
//!   `wire.on_call_frame(link, &bytes)`.
//! - a timer, every 2 s and on `MeshHandle::store_changed`:
//!   `wire.retry_pending().await` (a call whose start waited for the store).
//!
//! **`MeshHandle` methods** (each is the `CallWire` method of the same name):
//! `join_call(JoinSpec) -> Result<JoinOutcome, CallWireError>` (async),
//! `end_call()`, `leave_call(backgrounded)`, `publish_track(codecs, framing,
//! kind) -> StreamId` (async), `unpublish_track(stream)`, `push_media(stream,
//! MediaFrame)`, `subscribe_track(stream, cap)`, `unsubscribe_track(stream)`,
//! `use_call_key(KeyName)`, `call_roster_changed(Roster)`,
//! `set_call_attendees(Vec<PeerRef>)`, `set_call_relay(bool)`,
//! `call_reach() -> Vec<PeerRef>` (async), `next_call_frame() ->
//! Option<ReceivedFrame>` (async), `next_call_event() -> Option<WireEvent>`
//! (async), `call_counts()`.
//!
//! **Telemetry**: `wire.count(token)` and `wire.counts()`; the runtime adds them to
//! `metrics_totals` under `Scope::Node`. Tokens carry no names or addresses.
//!
//! **Store verb**: [`StoreRoomMembers`] serves `RoomMembers` from the store port's
//! `room_member` (the real adapter reads persist's `ask::seats::room_member`).
//! A store that cannot say (`Unavailable`) makes a call start a named wait
//! (`WireEvent::Waiting`), never a refusal, and `retry_pending` asks again. A
//! binding's publisher is asked the same way.
//!
//! **Not done here, the runtime owner's**: the per-link media endpoint
//! (`media_endpoint(link, layer, seal)`), the select over `take_datagrams()` into
//! `MediaSink::on_datagram`, opening the gate, and the pacer's `PaceSink` router.
//!
//! # What this file assumes of `LinkUp` and the media types
//!
//! - `MediaPort::try_send(&[u8]) -> Result<u32, MediaSendError>` never waits and,
//!   on `NotReady`, `Congested`, `TooLarge` and `Closed`, sends nothing.
//! - `SharedSeal::hop_keys()` gives the keys of the current phase and
//!   `phase_watch()` fires when it changes.
//! - A bounded `mpsc::Sender<Frame>` is the reliable ordered path for control.
//! - One call per node at a time: a control message carries no room, so a second
//!   room's call would need a room tag on the wire. A second `join_call` is
//!   refused by name (`call_already_in_a_call`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use ciris_crypto::composite::CompositePublicKey;
use rand::RngCore;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::call::api::{
    Call, CallControlOut, CallDriver, CallError, Clock as CallClock, ControlSendError, LinkEvent,
    MemberAsker, MemberReply, Ports, SharedMediaOut,
};
use crate::call::auth::{BindingSigner, CodecMap, Framing, MemberAnswer, StreamKind};
use crate::call::core::{
    CallEvent, CallStart, CallSummary, CoreError, LegMs, LegPath, LegStats, Roster, StreamStats,
};
use crate::call::inner::HopKey as CallHopKey;
use crate::call::keys::CallKeys;
use crate::call::port::{
    HopCounter, Lane as CallLane, LinkId as CallLinkId, MediaOut, MediaSendError as CallMediaError,
    Offered, PaceIntake, PaceUnit,
};
use crate::call::recv::LinkRx;
use crate::call::send::{deadline_after, MediaFrame};
use crate::call::types::{CallId, Class as CallClass, KeyName, LayerPolicy, ReceivedFrame};
use crate::call::types::{MemberIx, RoomRef, StreamId};
use crate::call::wire::{trailer_source_ms, TRAILER_LEN};
use crate::mesh::budget::Class as PaceClass;
use crate::mesh::frame::Frame;
use crate::mesh::gauge::{RefusalFeed, Scope, TelemetryEvent};
use crate::mesh::link::{LinkHandle, PathKind};
use crate::mesh::media::{MediaIn, MediaPort, MediaSendError, SharedSeal};
use crate::mesh::pace::{Lane as PaceLane, PaceSink, PacerHandle, Queued};
use crate::store_port::{PeerRef, PortError};

/// Events the host may have waiting.
pub const WIRE_EVENT_QUEUE: usize = 256;
/// How long `end_call` lets the driver send the signed end of each own stream
/// before the links are released.
pub const END_DRAIN: std::time::Duration = std::time::Duration::from_secs(3);
/// Control frames waiting per link before the call's sender is told it is busy.
pub const CONTROL_BACKLOG: usize = 64;
/// How long a started call's pending retry waits between asks.
pub const RETRY_EVERY: Duration = Duration::from_secs(2);
/// How often the call reads the node's budget and drains its refusals.
pub const GAUGE_EVERY: Duration = Duration::from_millis(250);
/// A leg whose oldest unproved message has waited this long is stalled
/// (the relay tree's `UPLINK_STALL_MS`).
pub const LEG_STALL_MS: f64 = 400.0;
/// Stalled legs that make it the uplink that is stalled, not one slow peer
/// (the relay tree's `UPLINK_STALL_LEGS`).
pub const UPLINK_STALL_LEGS: usize = 2;
/// The link gauges (round trip, queue age) are read every this many
/// [`GAUGE_EVERY`] ticks: once a second.
pub const LEG_GAUGE_TICKS: u64 = 4;

/// Refusal and drop tokens of this file. None carries a name or an address.
pub mod token {
    /// A second call while one is running.
    pub const ALREADY_IN_A_CALL: &str = "call_already_in_a_call";
    /// A call start in a room with no epoch key (a public room): refused by
    /// rule until CIRISConstitution#245 closes.
    pub const ROOM_HAS_NO_KEY: &str = "call_room_has_no_key";
    /// A call function with no call running.
    pub const NO_CALL: &str = "call_no_call";
    /// This node is not on the roster, or the store says it is not a member.
    pub const NOT_A_MEMBER: &str = "call_not_a_member";
    /// A shaped link was passed: calls ride unshaped links only.
    pub const LINK_SHAPED: &str = "call_link_shaped";
    /// A link whose peer is not on the roster.
    pub const LINK_NOT_ON_ROSTER: &str = "call_link_not_on_roster";
    /// A control frame on a link the wire does not know.
    pub const FRAME_UNKNOWN_LINK: &str = "call_frame_unknown_link";
    /// A control frame with no call running.
    pub const FRAME_NO_CALL: &str = "call_frame_no_call";
    /// The pacer was not set, or refused.
    pub const NO_PACER: &str = "call_no_pacer";
    /// A released unit with no call to take it.
    pub const RELEASED_NO_CALL: &str = "call_released_no_call";
    /// A call start waited for the store.
    pub const START_WAITING: &str = "call_start_waiting";
    /// A call start while the node is suspended: refused, it owns no timer and
    /// no link.
    pub const REFUSED_SUSPENDED: &str = "call_refused_suspended";
    /// A start still waiting for the store when the node went to sleep: it is
    /// dropped, not started an hour later.
    pub const START_DROPPED_SUSPENDED: &str = "call_start_dropped_suspended";
    /// A call started after waiting.
    pub const STARTED: &str = "call_started";
    /// An event for the host was dropped because its queue was full.
    pub const EVENT_SHED: &str = "call_wire_events_shed";
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------- the store

/// What the store says of a peer in a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberVerdict {
    /// A member now, with its composite verifying key (ML-DSA-65 then Ed25519,
    /// 1984 bytes) and the roster version the answer is read at.
    Member {
        /// The key bytes.
        key: Vec<u8>,
        /// The roster version.
        roster_version: u64,
    },
    /// Not a member.
    NotMember,
    /// The store cannot say yet. Never read as "not a member".
    Waiting,
}

/// The store's membership answer, as an input. The node's adapter maps the
/// design's `StorePort::room_member(room, key)` onto it; the room is the host's
/// text, the peer's key is its identity thumbprint.
#[async_trait]
pub trait RoomMembers: Send + Sync + 'static {
    /// Is `peer` a member of `room`?
    ///
    /// # Errors
    /// `PortError::Unavailable` when the store cannot answer now: the caller
    /// waits, it never refuses.
    async fn room_member(&self, room: &RoomRef, peer: &PeerRef)
        -> Result<MemberVerdict, PortError>;
}

/// The call's membership answer, read from the node's own store
/// (`StorePort::node_member`): the room is a `group-...` text, the peer an
/// identity reference whose thumbprint is the key asked about. Anything the
/// store cannot say, or a room or peer that does not name a group or key, is a
/// wait, never "not a member".
pub struct StoreRoomMembers(pub Arc<dyn crate::store_port::StorePort>);

#[async_trait]
impl RoomMembers for StoreRoomMembers {
    async fn room_member(
        &self,
        room: &RoomRef,
        peer: &PeerRef,
    ) -> Result<MemberVerdict, PortError> {
        use crate::store_port::{peer_thumbprint, room_group_id, NodeStanding, RoomMember};
        let (Some(group), Some(key)) = (room_group_id(room), peer_thumbprint(peer)) else {
            return Err(PortError::Unavailable(
                "node_member: the room or the peer names no group or key".to_owned(),
            ));
        };
        // A NODE's standing: its own key, or an in-room owner binding to a
        // member room key. A private room's members are room keys, so the
        // node's key alone answers NotMember there.
        let member = match self.0.node_member(&group, &key).await? {
            NodeStanding::Itself(m) | NodeStanding::Through { member: m, .. } => m,
            NodeStanding::NotMember => return Ok(MemberVerdict::NotMember),
            NodeStanding::Waiting(_) => return Ok(MemberVerdict::Waiting),
        };
        Ok(match member {
            RoomMember::Member {
                verifying_key,
                over,
                ..
            } => MemberVerdict::Member {
                key: verifying_key,
                // The answer is read over this set: its id stands for the version.
                roster_version: u64::from_be_bytes([
                    over[0], over[1], over[2], over[3], over[4], over[5], over[6], over[7],
                ]),
            },
            RoomMember::NotMember => MemberVerdict::NotMember,
            RoomMember::Waiting(_) => MemberVerdict::Waiting,
        })
    }
}

// ------------------------------------------------------------------ the config

/// What the wire is built on.
pub struct CallWireConfig {
    /// This node's identity reference.
    pub me: PeerRef,
    /// The room keys. In production `call::keys::RoomsKeys`.
    pub keys: Arc<dyn CallKeys>,
    /// The store's membership answer.
    pub members: Arc<dyn RoomMembers>,
    /// Signs this node's bindings.
    pub signer: Arc<dyn BindingSigner + Send + Sync>,
    /// The call's clock: the wall clock.
    pub clock: Arc<dyn CallClock>,
    /// The seed of the call's own choices. `None`: from the OS. A test names
    /// one. The field exists only in test and `mesh-harness` builds: a release
    /// host cannot set it.
    #[cfg(any(test, feature = "mesh-harness"))]
    pub seed: Option<u64>,
}

/// What the host gives to start a call.
#[derive(Clone)]
pub struct JoinSpec {
    /// The room.
    pub room: RoomRef,
    /// The host's handle for the call.
    pub call_id: CallId,
    /// This node's own current key.
    pub key: KeyName,
    /// The room's roster, with each member's thumbprint and verifying key.
    pub roster: Roster,
    /// Who has joined.
    pub attendees: Vec<PeerRef>,
    /// Offer to relay.
    pub relay: bool,
    /// The default receive policy.
    pub layers: LayerPolicy,
}

/// What [`CallWire::join`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinOutcome {
    /// The call is running.
    Started,
    /// The store could not say yet: the start waits and is retried.
    Waiting {
        /// Why, as a stable token.
        cause: &'static str,
    },
}

/// What the host hears besides frames.
#[derive(Debug, Clone, PartialEq)]
pub enum WireEvent {
    /// The call start is waiting for the store.
    Waiting {
        /// Why.
        cause: &'static str,
        /// When, on the node clock.
        at_ms: u64,
    },
    /// The call started (after a wait).
    Started {
        /// When, on the node clock.
        at_ms: u64,
    },
    /// An event of the running call, with the time it happened.
    Call {
        /// When, on the node clock.
        at_ms: u64,
        /// What.
        event: CallEvent,
    },
    /// The call ended, with what it came to.
    Ended(Box<CallSummary>),
}

impl WireEvent {
    /// When the event happened, on the node clock.
    #[must_use]
    pub fn at_ms(&self) -> u64 {
        match self {
            WireEvent::Waiting { at_ms, .. }
            | WireEvent::Started { at_ms }
            | WireEvent::Call { at_ms, .. } => *at_ms,
            WireEvent::Ended(s) => s.ended_at_ms,
        }
    }
}

/// The node budget as a running call reads it. The call feeds it to the relay
/// tree, which sheds and drains on it, and turns its media share into the
/// encoder's target.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CallBudget {
    /// The rate in force, if a budget is engaged.
    pub rate_bps: Option<f64>,
    /// The media share of it.
    pub media_bps: Option<f64>,
    /// The uplink-stall verdict.
    pub stall: bool,
    /// The egress backlog: the age of the oldest queued unit (`None`: nothing
    /// queued).
    pub backlog_ms: Option<u64>,
    /// How old the reading is.
    pub age_ms: u32,
}

/// What the node knows that the call cannot: the budget, and each link's round
/// trip and queue age. Polled, never pushed: the call asks every
/// [`GAUGE_EVERY`] and at [`LEG_GAUGE_TICKS`] times that for the links.
pub trait CallGauges: Send + Sync + 'static {
    /// The node budget's reading now; `None` when there is none to give.
    fn budget(&self) -> Option<CallBudget>;
    /// The smoothed round trip of `link`, in milliseconds.
    fn rtt_ms(&self, link: LinkHandle) -> Option<f64>;
    /// The age of the oldest unproved message on `link`, in milliseconds past
    /// the link's propagation floor (0: nothing outstanding).
    fn queue_age_ms(&self, link: LinkHandle) -> Option<f64>;
}

/// The call's path kind for the mesh's.
#[must_use]
pub const fn leg_path(p: PathKind) -> LegPath {
    match p {
        PathKind::Neighbour => LegPath::Neighbour,
        PathKind::Forwarded { hops } => LegPath::Forwarded { hops },
        PathKind::Direct => LegPath::Direct,
        PathKind::Unknown => LegPath::Unknown,
    }
}

/// Why a call function was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CallWireError {
    /// A call is already running.
    #[error("a call is already running")]
    AlreadyInACall,
    /// No call is running.
    #[error("no call is running")]
    NoCall,
    /// This node is not a member of the room.
    #[error("not a member of the room")]
    NotAMember,
    /// This node holds no call, and says why by name: it only shapes
    /// (shaped-only) or is in anonymous mode.
    #[error("this node holds no call: {0}")]
    Refused(&'static str),
    /// The core refused the start.
    #[error("the call core refused: {0}")]
    Core(CoreError),
    /// The call refused the command.
    #[error("{0}")]
    Call(CallError),
}

impl CallWireError {
    /// A stable lowercase token for telemetry.
    pub fn token(&self) -> &'static str {
        match self {
            CallWireError::AlreadyInACall => token::ALREADY_IN_A_CALL,
            CallWireError::NoCall => token::NO_CALL,
            CallWireError::NotAMember => token::NOT_A_MEMBER,
            CallWireError::Refused(t) => t,
            CallWireError::Core(e) => e.token(),
            CallWireError::Call(_) => "call_refused",
        }
    }
}

/// One attributed link, as the runtime hands it to the call.
pub struct CallLinkInput {
    /// The link layer's handle.
    pub link: LinkHandle,
    /// The attributed peer.
    pub peer: PeerRef,
    /// The id both ends derived for the link; the hop seal binds to it.
    pub link_id: [u8; 16],
    /// Frames to seal and send on the link.
    pub frames_out: mpsc::Sender<Frame>,
    /// The link's media port, with its gate open.
    pub media: MediaPort,
    /// The link's inbound media, already opened on the datagram lane.
    pub media_in: mpsc::Receiver<MediaIn>,
    /// The link's seal, for the hop keys and their phase.
    pub seal: SharedSeal,
    /// The link is shaped. Calls ride unshaped links only.
    pub shaped: bool,
    /// The path the link travels now.
    pub path: PathKind,
    /// Milliseconds from the media dial to this link coming up, if the runtime
    /// dialled it. Elapsed time, not a clock reading: the dial and the call
    /// read different clocks.
    pub dial_ms: Option<u64>,
}

// -------------------------------------------------------------------- adapters

/// `MediaOut` over the link's media port.
struct MediaAdapter(MediaPort);

impl MediaOut for MediaAdapter {
    fn try_send(&self, d: &[u8]) -> Result<(), CallMediaError> {
        self.0.try_send(d).map(|_| ()).map_err(|e| match e {
            MediaSendError::NotReady => CallMediaError::NotReady,
            MediaSendError::Congested => CallMediaError::Congested,
            MediaSendError::TooLarge { max } => CallMediaError::TooLarge { max },
            // A seal refusal may have let something leave: the safe reading.
            MediaSendError::Closed | MediaSendError::Seal(_) => CallMediaError::Closed,
        })
    }

    fn mtu(&self) -> Option<usize> {
        self.0.max_plaintext()
    }
}

/// `CallControlOut` over each link's frame channel.
struct ControlAdapter {
    out: Arc<Mutex<HashMap<CallLinkId, mpsc::Sender<Frame>>>>,
}

impl CallControlOut for ControlAdapter {
    fn send(&self, link: CallLinkId, message: &[u8]) -> Result<(), ControlSendError> {
        let tx = lock(&self.out)
            .get(&link)
            .cloned()
            .ok_or(ControlSendError::Closed)?;
        tx.try_send(Frame::Call {
            bytes: message.to_vec(),
        })
        .map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => ControlSendError::Busy,
            mpsc::error::TrySendError::Closed(_) => ControlSendError::Closed,
        })
    }
}

const fn pace_class(c: CallClass) -> PaceClass {
    match c {
        CallClass::Control => PaceClass::Control,
        CallClass::Audio => PaceClass::Audio,
        CallClass::Video => PaceClass::Video,
        CallClass::Bulk => PaceClass::Bulk,
    }
}

const fn call_class(c: PaceClass) -> CallClass {
    match c {
        PaceClass::Control => CallClass::Control,
        PaceClass::Audio => CallClass::Audio,
        PaceClass::Video => CallClass::Video,
        _ => CallClass::Bulk,
    }
}

/// `PaceIntake` over the node's `PacerHandle`. The unit waits in the pacer
/// unsealed; its hop seal is made when the pacer lets it go. The deadline is the
/// call's own (source time plus the class budget, read off the chunk's trailer at
/// release), because the pacer keeps its own clock.
struct PaceAdapter {
    pacer: Arc<Mutex<Option<PacerHandle>>>,
}

impl PaceIntake for PaceAdapter {
    fn offer(&self, _now_ms: u64, unit: PaceUnit) -> Offered {
        let Some(handle) = lock(&self.pacer).clone() else {
            return Offered::Dropped(token::NO_PACER);
        };
        let mut q = Queued::new(
            pace_class(unit.class),
            LinkHandle(unit.link.0),
            Arc::clone(&unit.bytes),
            PaceLane::Datagram,
            None,
        );
        // The datagram is the unit and the 16-byte outer tag the hop seal adds.
        q.wire_bytes = crate::mesh::pace::wire_cost(unit.bytes.len() + 16, 0);
        match handle.offer(q) {
            Ok(()) => Offered::Queued,
            Err(_) => Offered::Dropped(crate::mesh::pace::PACE_OVERFLOW),
        }
    }
}

/// What the node's pacer router hands the call's datagram-lane units to.
struct CallPaceSink {
    shared: Arc<Shared>,
}

#[async_trait]
impl PaceSink for CallPaceSink {
    async fn send(&self, item: Queued) {
        let call = lock(&self.shared.state)
            .active
            .as_ref()
            .map(|a| a.call.clone());
        let Some(call) = call else {
            self.shared.refuse(token::RELEASED_NO_CALL);
            return;
        };
        let class = call_class(item.class);
        // Source time is the first eight bytes of the trailer, the last 72.
        let deadline_ms = item
            .bytes
            .len()
            .checked_sub(TRAILER_LEN)
            .and_then(|at| item.bytes.get(at..))
            .and_then(|t| <&[u8; TRAILER_LEN]>::try_from(t).ok())
            .map(|t| trailer_source_ms(t).saturating_add(deadline_after(class)));
        call.released(PaceUnit {
            class,
            link: CallLinkId(item.link.0),
            bytes: item.bytes,
            wire_bytes: item.wire_bytes,
            deadline_ms,
            lane: CallLane::Datagram,
        });
    }

    fn dropped(&self, _item: Queued, why: &'static str) {
        self.shared.bump(why);
    }
}

/// `MemberAsker` over the store's membership answer.
struct StoreAsker {
    members: Arc<dyn RoomMembers>,
    room: RoomRef,
    /// The call's roster now: a roster change replaces it, so an answer
    /// carries the member's current index.
    roster: Arc<Mutex<Roster>>,
}

impl MemberAsker for StoreAsker {
    fn ask(&self, publisher: PeerRef, reply: MemberReply) {
        let (members, room) = (Arc::clone(&self.members), self.room.clone());
        let (ix, roster_key) = {
            let r = lock(&self.roster);
            (
                r.index_of(&publisher),
                r.members
                    .iter()
                    .find(|m| m.peer == publisher)
                    .map(|m| (*m.key).clone()),
            )
        };
        tokio::spawn(async move {
            let answer = match members.room_member(&room, &publisher).await {
                Ok(MemberVerdict::Member {
                    key,
                    roster_version,
                }) => match (
                    ix,
                    // The key that signs the publisher's binding is the one the
                    // roster names for it: in a private room the store's key is
                    // the room key that seats the node, not the node's own.
                    roster_key
                        .ok_or(())
                        .or_else(|()| CompositePublicKey::from_bytes(&key)),
                ) {
                    (Some(ix), Ok(key)) => MemberAnswer::Member {
                        ix,
                        key: Box::new(key),
                        roster_version,
                    },
                    // A member the call's own roster does not list, or a key
                    // that is not a key: not an answer we can use yet.
                    (None, _) => MemberAnswer::NotMember,
                    (_, Err(_)) => MemberAnswer::Waiting,
                },
                Ok(MemberVerdict::NotMember) => MemberAnswer::NotMember,
                // A wait is never a refusal.
                Ok(MemberVerdict::Waiting) | Err(_) => MemberAnswer::Waiting,
            };
            reply.answer(answer);
        });
    }
}

// ----------------------------------------------------------------------- state

/// The call a link is bound to now: what the link's own two tasks (its inbound
/// media, its key phase) feed. `None` between calls: inbound media is dropped.
type Bound = Arc<Mutex<Option<Call>>>;

/// One held link. Everything but `up_ix` and `bound` is the link's own and
/// outlives a call: the hop counter, and the tasks that read the link.
struct LinkRec {
    peer: PeerRef,
    link_id: [u8; 16],
    frames_out: mpsc::Sender<Frame>,
    media: MediaPort,
    /// Taken by the link's reader, which starts with the first call.
    media_in: Option<mpsc::Receiver<MediaIn>>,
    seal: SharedSeal,
    hop: HopCounter,
    up_ix: Option<MemberIx>,
    bound: Bound,
    tasks: Vec<JoinHandle<()>>,
    path: PathKind,
    dial_ms: Option<u64>,
}

impl LinkRec {
    /// The link is no call's: the next one brings it up anew.
    fn unbind(&mut self) {
        self.up_ix = None;
        *lock(&self.bound) = None;
    }
}

struct Active {
    call: Call,
    room: RoomRef,
    roster: Roster,
    asker_roster: Arc<Mutex<Roster>>,
    tasks: Vec<JoinHandle<()>>,
    /// Why this node left, once it did: `call_end_left` or
    /// `call_end_backgrounded`.
    left: Option<&'static str>,
}

#[derive(Default)]
struct State {
    links: HashMap<LinkHandle, LinkRec>,
    active: Option<Active>,
    pending: Option<JoinSpec>,
    /// Closes when the last call that ended has said its last event.
    ending: Option<oneshot::Receiver<()>>,
    /// The link the call is using for each peer: the last one announced (a
    /// peer may hold two at once, an identity link and a media link).
    current: HashMap<PeerRef, LinkHandle>,
    /// Calls started, so a fixed seed differs from call to call.
    #[cfg(any(test, feature = "mesh-harness"))]
    starts: u64,
}

/// Where a peer stands against the running call's roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterState {
    /// No call is running here.
    NoCall,
    /// The peer is on the call's roster.
    OnRoster,
    /// A call is running and the peer is not on its roster.
    NotOnRoster,
}

/// What the call asks of the runtime: a media-plane link to a peer the call
/// needs, and its release when the call no longer does. The runtime opens the
/// link on demand beside the identity link and closes it after an idle bound.
pub trait MediaLinks: Send + Sync {
    /// The call, in `room`, needs a media link to `peer`. Idempotent.
    fn want(&self, peer: &PeerRef, room: &RoomRef);
    /// The call no longer needs a media link to `peer`.
    fn release(&self, peer: &PeerRef);
}

struct Shared {
    cfg: CallWireConfig,
    media_links: Mutex<Option<Arc<dyn MediaLinks>>>,
    refusal: Mutex<Option<&'static str>>,
    wanted: Mutex<std::collections::HashSet<PeerRef>>,
    state: Mutex<State>,
    pacer: Arc<Mutex<Option<PacerHandle>>>,
    control: Arc<Mutex<HashMap<CallLinkId, mpsc::Sender<Frame>>>>,
    events_tx: mpsc::Sender<WireEvent>,
    events_rx: tokio::sync::Mutex<mpsc::Receiver<WireEvent>>,
    counts: Mutex<BTreeMap<&'static str, u64>>,
    gauges: Mutex<Option<Arc<dyn CallGauges>>>,
    /// `true` while the node is suspended: the gauge feed has no timer then.
    quiet: Mutex<tokio::sync::watch::Receiver<bool>>,
    refusals: RefusalFeed,
    /// Moves each time [`CallWire::roster_state`] can answer otherwise: a
    /// call starts or ends, its roster changes, or its attendees do.
    roster_moved: tokio::sync::watch::Sender<u64>,
}

impl Shared {
    fn bump(&self, token: &'static str) {
        *lock(&self.counts).entry(token).or_insert(0) += 1;
    }

    /// Count a refusal and put it on the timestamped feed.
    fn refuse(&self, token: &'static str) {
        self.bump(token);
        self.refusals.push(TelemetryEvent {
            token,
            scope: Scope::Node,
            at_ms: self.cfg.clock.now_ms(),
        });
    }

    fn event(&self, e: WireEvent) {
        if self.events_tx.try_send(e).is_err() {
            self.bump(token::EVENT_SHED);
        }
    }

    /// Wake every reader of the roster watch.
    fn roster_moved(&self) {
        self.roster_moved.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// The node's call, connected to the runtime. Cheap to clone.
#[derive(Clone)]
pub struct CallWire {
    shared: Arc<Shared>,
}

impl CallWire {
    /// A wire with no call and no links.
    #[must_use]
    pub fn new(cfg: CallWireConfig) -> Self {
        let (events_tx, events_rx) = mpsc::channel(WIRE_EVENT_QUEUE);
        Self {
            shared: Arc::new(Shared {
                cfg,
                media_links: Mutex::new(None),
                refusal: Mutex::new(None),
                wanted: Mutex::new(std::collections::HashSet::new()),
                state: Mutex::new(State::default()),
                pacer: Arc::new(Mutex::new(None)),
                control: Arc::new(Mutex::new(HashMap::new())),
                events_tx,
                events_rx: tokio::sync::Mutex::new(events_rx),
                counts: Mutex::new(BTreeMap::new()),
                gauges: Mutex::new(None),
                quiet: Mutex::new(crate::mesh::pressure::never_quiet()),
                refusals: RefusalFeed::new(),
                roster_moved: tokio::sync::watch::channel(0).0,
            }),
        }
    }

    /// This node holds no call, for this stable reason: every start is refused
    /// by that name.
    pub fn refuse_calls(&self, why: &'static str) {
        *lock(&self.shared.refusal) = Some(why);
    }

    /// How the call asks for media-plane links. Without it the call rides the
    /// links it is handed and asks for none.
    pub fn set_media_links(&self, links: Arc<dyn MediaLinks>) {
        *lock(&self.shared.media_links) = Some(links);
    }

    /// Ask for a media link to each attendee (not this node) and release the
    /// ones no longer named.
    fn sync_media(&self, attendees: &[PeerRef], room: Option<&RoomRef>) {
        let Some(ml) = lock(&self.shared.media_links).clone() else {
            return;
        };
        let me = &self.shared.cfg.me;
        let want: std::collections::HashSet<PeerRef> =
            attendees.iter().filter(|p| *p != me).cloned().collect();
        let gone: Vec<PeerRef> = {
            let mut have = lock(&self.shared.wanted);
            let gone = have.difference(&want).cloned().collect();
            have.clone_from(&want);
            gone
        };
        // Every one, also those wanted before: the call before this one may
        // have wanted them for another room.
        if let Some(room) = room {
            for p in &want {
                ml.want(p, room);
            }
        }
        for p in &gone {
            ml.release(p);
        }
    }

    /// Whether `peer` is on the roster of the call running now: a media link
    /// from a peer not on it is not a member's.
    #[must_use]
    pub fn roster_state(&self, peer: &PeerRef) -> RosterState {
        match lock(&self.shared.state).active.as_ref() {
            None => RosterState::NoCall,
            Some(a) if a.roster.index_of(peer).is_some() => RosterState::OnRoster,
            Some(_) => RosterState::NotOnRoster,
        }
    }

    /// Changes each time [`CallWire::roster_state`] can answer otherwise (a
    /// call starts or ends, the host hands a new roster or new attendees): a
    /// media open held for the roster is read again then, never on a poll.
    #[must_use]
    pub fn roster_watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.shared.roster_moved.subscribe()
    }

    /// The node's one pacer, once it exists.
    pub fn set_pacer(&self, handle: PacerHandle) {
        *lock(&self.shared.pacer) = Some(handle);
    }

    /// Where the node's pacer router sends the call's datagram-lane units.
    #[must_use]
    pub fn pace_sink(&self) -> Arc<dyn PaceSink> {
        Arc::new(CallPaceSink {
            shared: Arc::clone(&self.shared),
        })
    }

    /// How many times a token was counted.
    #[must_use]
    pub fn count(&self, token: &str) -> u64 {
        let own = lock(&self.shared.counts).get(token).copied().unwrap_or(0);
        own + self.call().map_or(0, |c| c.count(token))
    }

    /// Every counter of the running call (driver, core, pipelines).
    #[must_use]
    pub fn call_counters(&self) -> BTreeMap<&'static str, u64> {
        self.call().map(|c| c.counts()).unwrap_or_default()
    }

    /// Every counter of this file.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&'static str, u64> {
        lock(&self.shared.counts).clone()
    }

    fn call(&self) -> Option<Call> {
        lock(&self.shared.state)
            .active
            .as_ref()
            .map(|a| a.call.clone())
    }

    fn need_call(&self) -> Result<Call, CallWireError> {
        self.call().ok_or(CallWireError::NoCall)
    }

    // -------------------------------------------------------------- the start

    /// Start a call. The store is asked whether this node is a member of the
    /// room: a member starts it, a non-member is refused by name, and a store
    /// that cannot say yet makes the start a named wait, retried by
    /// [`Self::retry_pending`].
    ///
    /// # Errors
    /// [`CallWireError`].
    pub async fn join(&self, spec: JoinSpec) -> Result<JoinOutcome, CallWireError> {
        if let Some(why) = *lock(&self.shared.refusal) {
            self.shared.refuse(why);
            return Err(CallWireError::Refused(why));
        }
        if *lock(&self.shared.quiet).borrow() {
            self.shared.refuse(token::REFUSED_SUSPENDED);
            return Err(CallWireError::Refused(token::REFUSED_SUSPENDED));
        }
        {
            let g = lock(&self.shared.state);
            if g.active.is_some() || g.pending.is_some() {
                self.shared.refuse(token::ALREADY_IN_A_CALL);
                return Err(CallWireError::AlreadyInACall);
            }
        }
        if spec.roster.index_of(&self.shared.cfg.me).is_none() {
            self.shared.refuse(token::NOT_A_MEMBER);
            return Err(CallWireError::NotAMember);
        }
        match self.ask_me(&spec.room).await {
            Ask::Member => {
                self.start(spec)?;
                Ok(JoinOutcome::Started)
            }
            Ask::NotMember => {
                self.shared.refuse(token::NOT_A_MEMBER);
                Err(CallWireError::NotAMember)
            }
            Ask::Wait(cause) => {
                lock(&self.shared.state).pending = Some(spec);
                self.shared.bump(token::START_WAITING);
                self.shared.event(WireEvent::Waiting {
                    cause,
                    at_ms: self.shared.cfg.clock.now_ms(),
                });
                Ok(JoinOutcome::Waiting { cause })
            }
        }
    }

    async fn ask_me(&self, room: &RoomRef) -> Ask {
        match self
            .shared
            .cfg
            .members
            .room_member(room, &self.shared.cfg.me)
            .await
        {
            Ok(MemberVerdict::Member { .. }) => Ask::Member,
            Ok(MemberVerdict::NotMember) => Ask::NotMember,
            Ok(MemberVerdict::Waiting) => Ask::Wait("call_store_waiting"),
            Err(_) => Ask::Wait("call_store_unavailable"),
        }
    }

    /// Ask again for a start that waited. The runtime calls it on a timer and
    /// when the store changes.
    pub async fn retry_pending(&self) {
        let Some(spec) = lock(&self.shared.state).pending.clone() else {
            return;
        };
        match self.ask_me(&spec.room).await {
            Ask::Wait(_) => {}
            Ask::NotMember => {
                lock(&self.shared.state).pending = None;
                self.shared.refuse(token::NOT_A_MEMBER);
                self.shared.event(WireEvent::Ended(Box::new(
                    self.unstarted_summary(&spec, token::NOT_A_MEMBER),
                )));
            }
            Ask::Member => {
                lock(&self.shared.state).pending = None;
                if self.start(spec.clone()).is_ok() {
                    self.shared.bump(token::STARTED);
                    self.shared.event(WireEvent::Started {
                        at_ms: self.shared.cfg.clock.now_ms(),
                    });
                } else {
                    self.shared.event(WireEvent::Ended(Box::new(
                        self.unstarted_summary(&spec, "call_start_failed"),
                    )));
                }
            }
        }
    }

    fn start(&self, spec: JoinSpec) -> Result<(), CallWireError> {
        // A room with no epoch key (a public room) is refused here, by one
        // token, before any key is derived and before any link is asked for.
        if !self.shared.cfg.keys.holds(&spec.key) {
            self.shared.refuse(token::ROOM_HAS_NO_KEY);
            return Err(CallWireError::Refused(token::ROOM_HAS_NO_KEY));
        }
        let cfg = &self.shared.cfg;
        // A fixed seed repeats a run; each call of it still has its own
        // randomness, as two calls of one node have in production.
        #[cfg(any(test, feature = "mesh-harness"))]
        let seed = {
            let mut g = lock(&self.shared.state);
            g.starts += 1;
            cfg.seed.map_or_else(
                || rand::rngs::OsRng.next_u64(),
                |s| s.wrapping_add((g.starts - 1) << 32),
            )
        };
        #[cfg(not(any(test, feature = "mesh-harness")))]
        let seed = rand::rngs::OsRng.next_u64();
        let start = CallStart {
            room: spec.room.clone(),
            call_id: spec.call_id,
            me: cfg.me.clone(),
            signer: Arc::clone(&cfg.signer),
            key: spec.key.clone(),
            roster: spec.roster.clone(),
            attendees: spec.attendees.clone(),
            relay: spec.relay,
            layers: spec.layers,
        };
        let (attendees_now, room_now) = (spec.attendees.clone(), spec.room.clone());
        let asker_roster = Arc::new(Mutex::new(spec.roster.clone()));
        let ports = Ports {
            pace: Arc::new(PaceAdapter {
                pacer: Arc::clone(&self.shared.pacer),
            }),
            control: Arc::new(ControlAdapter {
                out: Arc::clone(&self.shared.control),
            }),
            members: Arc::new(StoreAsker {
                members: Arc::clone(&cfg.members),
                room: spec.room.clone(),
                roster: Arc::clone(&asker_roster),
            }),
            keys: Arc::clone(&cfg.keys),
            clock: Arc::clone(&cfg.clock),
        };
        let (call, driver) = Call::join(start, ports, seed).map_err(CallWireError::Core)?;
        let driver_task = tokio::spawn(run_driver(driver));
        let shared = Arc::clone(&self.shared);
        let pump_call = call.clone();
        let before = lock(&self.shared.state).ending.take();
        let pump = tokio::spawn(async move {
            // The host hears the call that ended to its `Ended` before it hears
            // this one: a leg the old call takes down is not this call's.
            if let Some(b) = before {
                let _ = b.await;
            }
            while let Some(t) = pump_call.next_timed_event().await {
                shared.event(WireEvent::Call {
                    at_ms: t.at_ms,
                    event: t.event,
                });
            }
        });
        let quiet = lock(&self.shared.quiet).clone();
        let gauge_task = tokio::spawn(run_gauges(Arc::clone(&self.shared), call.clone(), quiet));
        {
            let mut g = lock(&self.shared.state);
            g.active = Some(Active {
                call,
                room: spec.room.clone(),
                roster: spec.roster,
                asker_roster,
                tasks: vec![driver_task, pump, gauge_task],
                left: None,
            });
        }
        self.shared.roster_moved();
        // The media links are wanted once the roster is on the call: the
        // caller's standing is read off it.
        self.sync_media(&attendees_now, Some(&room_now));
        // Links attributed before the call started come up now.
        let ready: Vec<LinkHandle> = lock(&self.shared.state).links.keys().copied().collect();
        for l in ready {
            self.bring_up(l);
        }
        Ok(())
    }

    /// End the call: every own stream ends on a signed word, then the driver
    /// stops.
    ///
    /// # Errors
    /// [`CallWireError::NoCall`].
    pub fn end_call(&self) -> Result<(), CallWireError> {
        self.end_with(false).map(|_| ())
    }

    /// The node is going to sleep: a suspended node owns no timer and no link,
    /// so a call cannot go on. Every own stream ends on a signed `Backgrounded`
    /// word (the far end hears `TrackEnded { leave }`, not a lost attendee five
    /// seconds on), the driver stops, the host hears `Ended` with the cause
    /// `call_end_backgrounded`, and a start still waiting for the store is
    /// dropped. After the resume no call is running: the host joins again. The
    /// returned task finishes when the end has been sent and `Ended` raised;
    /// `None` when there was no call.
    pub fn end_call_backgrounded(&self) -> Option<JoinHandle<()>> {
        self.end_with(true).ok().flatten()
    }

    fn end_with(&self, backgrounded: bool) -> Result<Option<JoinHandle<()>>, CallWireError> {
        // The links are no longer this call's from here on, not once its end has
        // been sent: a call joined meanwhile finds them free and brings them up.
        let (ended_tx, ended_rx) = oneshot::channel();
        let active = {
            let mut g = lock(&self.shared.state);
            let active = g.active.take();
            if active.is_some() {
                g.current.clear();
                g.links.values_mut().for_each(LinkRec::unbind);
                g.ending = Some(ended_rx);
            }
            active
        };
        if active.is_some() {
            self.shared.roster_moved();
        }
        let had_pending = lock(&self.shared.state).pending.take().is_some();
        if had_pending && backgrounded {
            self.shared.bump(token::START_DROPPED_SUSPENDED);
        }
        let Some(mut active) = active else {
            return if backgrounded {
                Ok(None)
            } else {
                Err(CallWireError::NoCall)
            };
        };
        if backgrounded {
            active.left = Some("call_end_backgrounded");
            let _ = active.call.end_backgrounded();
        } else {
            let _ = active.call.end();
        }
        // The signed end of each own stream (with its final sequence) is sent
        // by the call's driver AFTER `end`, over the links. The control senders
        // and the media links are released only when the driver has finished
        // sending (it ends by itself on `End`), or after a bound: tearing them
        // down at once would outrun the end message. The host's `Ended` follows
        // the drain, so the summary holds its counts.
        let wire = self.clone();
        let call = active.call.clone();
        let cause = active.left.unwrap_or("call_end_host");
        let (room, call_id) = (active.room.clone(), call.call_id());
        let mut tasks = active.tasks.into_iter();
        let task = tokio::spawn(async move {
            let driver = tasks.next();
            let pump = tasks.next();
            let finished = match driver {
                Some(d) => tokio::time::timeout(END_DRAIN, d).await.is_ok(),
                None => true,
            };
            // The events the drain made reach the host before `Ended`.
            if let Some(p) = pump {
                let _ = tokio::time::timeout(Duration::from_millis(500), p).await;
            }
            let now = wire.shared.cfg.clock.now_ms();
            let mut summary = call.summary().unwrap_or_else(|| CallSummary {
                call_id,
                room,
                cause,
                started_at_ms: now,
                ended_at_ms: now,
                members_seen: 0,
                legs_up: 0,
                legs_down: 0,
                leg_ms_by_path: LegMs::default(),
                path_changes: 0,
                failovers: 0,
                stranded_ms: 0,
                paused_ms: 0,
                key_rolls: 0,
                last_epoch: 0,
                own: Vec::new(),
                received: Vec::new(),
                keyframes_wanted: 0,
                target_bitrate_last_bps: None,
                frames_dropped_host_behind: 0,
                counts: BTreeMap::new(),
            });
            summary.cause = cause;
            if !finished {
                // The driver did not stop in time: the last window's reading.
                summary.ended_at_ms = now;
            }
            wire.shared.event(WireEvent::Ended(Box::new(summary)));
            drop(ended_tx);
            wire.release_after_end();
            // The gauge feed ends with no call running; a call joined meanwhile
            // would keep this one's going.
            tasks.for_each(|t| t.abort());
        });
        Ok(Some(task))
    }

    /// What a call that never ran came to.
    fn unstarted_summary(&self, spec: &JoinSpec, cause: &'static str) -> CallSummary {
        let now = self.shared.cfg.clock.now_ms();
        CallSummary {
            call_id: spec.call_id,
            room: spec.room.clone(),
            cause,
            started_at_ms: now,
            ended_at_ms: now,
            members_seen: 0,
            legs_up: 0,
            legs_down: 0,
            leg_ms_by_path: LegMs::default(),
            path_changes: 0,
            failovers: 0,
            stranded_ms: 0,
            paused_ms: 0,
            key_rolls: 0,
            last_epoch: 0,
            own: Vec::new(),
            received: Vec::new(),
            keyframes_wanted: 0,
            target_bitrate_last_bps: None,
            frames_dropped_host_behind: 0,
            counts: BTreeMap::new(),
        }
    }

    /// The control senders and the media links go once the end has been sent. A
    /// call started again meanwhile keeps its own: the state is held throughout,
    /// so a call cannot start between the look and the release.
    fn release_after_end(&self) {
        let g = lock(&self.shared.state);
        if g.active.is_some() {
            return;
        }
        lock(&self.shared.control).clear();
        self.sync_media(&[], None);
        drop(g);
    }

    // ------------------------------------------------------------------ links

    /// A link became attributed. A shaped link is ignored; an unshaped one is
    /// kept, and brought into the call if one is running and the peer is on its
    /// roster.
    pub fn on_link_attributed(&self, input: CallLinkInput) {
        if input.shaped {
            self.shared.refuse(token::LINK_SHAPED);
            return;
        }
        let CallLinkInput {
            link,
            peer,
            link_id,
            frames_out,
            media,
            media_in,
            seal,
            shaped: _,
            path,
            dial_ms,
        } = input;
        lock(&self.shared.state).links.insert(
            link,
            LinkRec {
                peer,
                link_id,
                frames_out,
                media,
                media_in: Some(media_in),
                seal,
                hop: HopCounter::default(),
                up_ix: None,
                bound: Bound::default(),
                tasks: Vec::new(),
                path,
                dial_ms,
            },
        );
        self.bring_up(link);
    }

    /// The path `link` travels changed (it went direct, or fell back). A link
    /// the call does not hold is ignored.
    pub fn on_path_changed(&self, link: LinkHandle, path: PathKind) {
        let call = {
            let mut g = lock(&self.shared.state);
            let Some(rec) = g.links.get_mut(&link) else {
                return;
            };
            rec.path = path;
            if rec.up_ix.is_none() {
                return;
            }
            g.active.as_ref().map(|a| a.call.clone())
        };
        if let Some(call) = call {
            call.path_changed(CallLinkId(link.0), leg_path(path));
        }
    }

    fn bring_up(&self, link: LinkHandle) {
        let mut g = lock(&self.shared.state);
        let State {
            links,
            active,
            current,
            ..
        } = &mut *g;
        let Some(active) = active.as_ref() else {
            return;
        };
        let Some(rec) = links.get_mut(&link) else {
            return;
        };
        if rec.up_ix.is_some() {
            return;
        }
        let Some(ix) = active.roster.index_of(&rec.peer) else {
            self.shared.refuse(token::LINK_NOT_ON_ROSTER);
            return;
        };
        // Held until the call has the link: a key change in between waits for it
        // and reaches this call, after the link does.
        let mut bound = lock(&rec.bound);
        let keys = rec.seal.hop_keys();
        let id = CallLinkId(link.0);
        lock(&self.shared.control).insert(id, rec.frames_out.clone());
        let rx = LinkRx::new(
            ix,
            CallHopKey::from_bytes(*keys.open.as_bytes()),
            rec.link_id,
        )
        .with_previous(
            keys.open_previous
                .as_ref()
                .map(|k| CallHopKey::from_bytes(*k.as_bytes())),
        );
        let out: SharedMediaOut = Arc::new(MediaAdapter(rec.media.clone()));
        let up = LinkEvent::Up {
            m: ix,
            link: id,
            rx,
            tx_key: CallHopKey::from_bytes(*keys.seal.as_bytes()),
            link_id: rec.link_id,
            tx_counter: rec.hop.clone(),
            out,
            path: leg_path(rec.path),
            opened_ms: rec.dial_ms,
        };
        let call = active.call.clone();
        if call.link_event(up).is_err() {
            self.shared.refuse("call_link_event_refused");
            return;
        }
        rec.up_ix = Some(ix);
        *bound = Some(call);
        drop(bound);
        let peer = rec.peer.clone();
        current.insert(peer, link);
        // The first call on the link takes the inbound queue and starts the
        // link's two tasks. They live as long as the link and feed the call it is
        // bound to: a later call, or a re-announcement (its peer's other link
        // closed), finds them running.
        let Some(media_in) = rec.media_in.take() else {
            return;
        };
        // Inbound media: the link's queue into the call, never waiting.
        let to = Arc::clone(&rec.bound);
        let reader = tokio::spawn(async move {
            let mut rx = media_in;
            while let Some(MediaIn { link_seq, bytes }) = rx.recv().await {
                let call = lock(&to).clone();
                if let Some(call) = call {
                    call.on_datagram(id, link_seq, &bytes);
                }
            }
        });
        // The key phase: re-read the hop keys when it changes.
        let (seal, to) = (rec.seal.clone(), Arc::clone(&rec.bound));
        let phase = tokio::spawn(async move {
            let mut watch = seal.phase_watch();
            while watch.changed().await.is_ok() {
                let Some(call) = lock(&to).clone() else {
                    continue;
                };
                let k = seal.hop_keys();
                let ev = LinkEvent::Rekey {
                    link: id,
                    tx_key: CallHopKey::from_bytes(*k.seal.as_bytes()),
                    rx_key: CallHopKey::from_bytes(*k.open.as_bytes()),
                    rx_previous: k
                        .open_previous
                        .as_ref()
                        .map(|p| CallHopKey::from_bytes(*p.as_bytes())),
                };
                // Refused: that call has ended, and the next one reads the keys
                // when it brings the link up.
                let _ = call.link_event(ev);
            }
        });
        rec.tasks.push(reader);
        rec.tasks.push(phase);
    }

    /// The link closed.
    pub fn on_link_closed(&self, link: LinkHandle) {
        let mut g = lock(&self.shared.state);
        let Some(mut rec) = g.links.remove(&link) else {
            return;
        };
        for t in rec.tasks.drain(..) {
            t.abort();
        }
        let call = g.active.as_ref().map(|a| a.call.clone());
        let ix = g
            .active
            .as_ref()
            .and_then(|a| rec.up_ix.and_then(|_| a.roster.index_of(&rec.peer)));
        // The link in use for the peer closing takes the member down, and the
        // peer's other held link (if any) is announced in its place; any other
        // link closing is only forgotten.
        let was_current = g.current.get(&rec.peer) == Some(&link);
        let successor = if was_current {
            g.current.remove(&rec.peer);
            let next = g
                .links
                .iter()
                .filter(|(_, r)| r.peer == rec.peer && r.up_ix.is_some())
                .map(|(l, _)| *l)
                .max_by_key(|l| l.0);
            if let Some(n) = next {
                if let Some(r) = g.links.get_mut(&n) {
                    r.up_ix = None;
                }
            }
            next
        } else {
            None
        };
        drop(g);
        lock(&self.shared.control).remove(&CallLinkId(link.0));
        if let (Some(call), Some(m)) = (call, ix) {
            let _ = call.link_event(LinkEvent::Down {
                m,
                link: CallLinkId(link.0),
            });
        }
        if let Some(n) = successor {
            self.bring_up(n);
        }
    }

    /// A `Frame::Call` arrived on an attributed link.
    pub fn on_call_frame(&self, link: LinkHandle, bytes: &[u8]) {
        let (call, ix) = {
            let g = lock(&self.shared.state);
            let Some(rec) = g.links.get(&link) else {
                self.shared.refuse(token::FRAME_UNKNOWN_LINK);
                return;
            };
            // The member index is read from the roster now, not kept from when
            // the link was announced: a roster change can shift indexes.
            let ix = g
                .active
                .as_ref()
                .and_then(|a| rec.up_ix.and_then(|_| a.roster.index_of(&rec.peer)));
            (g.active.as_ref().map(|a| a.call.clone()), ix)
        };
        match (call, ix) {
            (Some(call), Some(ix)) => call.on_control(ix, bytes),
            _ => self.shared.refuse(token::FRAME_NO_CALL),
        }
    }

    // ------------------------------------------------------------ the host's

    /// Publish a track.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub async fn publish_track(
        &self,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
    ) -> Result<StreamId, CallWireError> {
        self.need_call()?
            .publish(codecs, framing, kind)
            .await
            .map_err(CallWireError::Call)
    }

    /// Stop publishing a stream.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn unpublish_track(&self, stream: StreamId) -> Result<(), CallWireError> {
        self.need_call()?
            .unpublish(stream)
            .map_err(CallWireError::Call)
    }

    /// One encoded frame of an own stream. Never waits.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn push_media(&self, stream: StreamId, frame: MediaFrame) -> Result<(), CallWireError> {
        self.need_call()?
            .media(stream, frame)
            .map_err(CallWireError::Call)
    }

    /// Take another member's stream, at most `cap`.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn subscribe_track(
        &self,
        stream: StreamId,
        cap: Option<LayerPolicy>,
    ) -> Result<(), CallWireError> {
        self.need_call()?
            .subscribe(stream, cap)
            .map_err(CallWireError::Call)
    }

    /// Stop handing a stream to the host.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn unsubscribe_track(&self, stream: StreamId) -> Result<(), CallWireError> {
        self.need_call()?
            .unsubscribe(stream)
            .map_err(CallWireError::Call)
    }

    /// The host names a new key for this node's own streams.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn use_call_key(&self, key: KeyName) -> Result<(), CallWireError> {
        self.need_call()?.use_key(key).map_err(CallWireError::Call)
    }

    /// The room's roster changed.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn call_roster_changed(&self, roster: Roster) -> Result<(), CallWireError> {
        let call = {
            let mut g = lock(&self.shared.state);
            let a = g.active.as_mut().ok_or(CallWireError::NoCall)?;
            a.roster = roster.clone();
            *lock(&a.asker_roster) = roster.clone();
            a.call.clone()
        };
        self.shared.roster_moved();
        let r = call.roster_changed(roster).map_err(CallWireError::Call);
        // A link held since before its peer was on the roster is taken in now:
        // every held link not yet in the call is tried against the new roster.
        let held: Vec<LinkHandle> = lock(&self.shared.state).links.keys().copied().collect();
        for l in held {
            self.bring_up(l);
        }
        r
    }

    /// Who attends now.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn set_call_attendees(&self, attendees: Vec<PeerRef>) -> Result<(), CallWireError> {
        let room = lock(&self.shared.state)
            .active
            .as_ref()
            .map(|a| a.room.clone());
        self.sync_media(&attendees, room.as_ref());
        let r = self
            .need_call()?
            .set_attendees(attendees)
            .map_err(CallWireError::Call);
        self.shared.roster_moved();
        r
    }

    /// Start or stop offering to relay.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn set_call_relay(&self, on: bool) -> Result<(), CallWireError> {
        self.need_call()?.set_relay(on).map_err(CallWireError::Call)
    }

    /// Who this node has a link to now.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub async fn call_reach(&self) -> Result<Vec<PeerRef>, CallWireError> {
        self.need_call()?.reach().await.map_err(CallWireError::Call)
    }

    /// Leave the call: every own stream ends on a signed word.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn leave_call(&self, backgrounded: bool) -> Result<(), CallWireError> {
        let r = self
            .need_call()?
            .leave(backgrounded)
            .map_err(CallWireError::Call);
        if let Some(a) = lock(&self.shared.state).active.as_mut() {
            a.left = Some(if backgrounded {
                "call_end_backgrounded"
            } else {
                "call_end_left"
            });
        }
        if !backgrounded {
            self.sync_media(&[], None);
        }
        r
    }

    /// The next frame for the host, waiting for one.
    pub async fn next_call_frame(&self) -> Option<ReceivedFrame> {
        let call = self.call()?;
        call.next_frame().await
    }

    /// Frames waiting for the host, and how many were dropped because it was
    /// behind.
    #[must_use]
    pub fn call_frames_waiting(&self) -> (usize, u64) {
        self.call().map_or((0, 0), |c| c.frames_waiting())
    }

    /// The next event for the host.
    pub async fn next_call_event(&self) -> Option<WireEvent> {
        self.shared.events_rx.lock().await.recv().await
    }

    /// An event if one is waiting.
    pub async fn try_call_event(&self) -> Option<WireEvent> {
        self.shared.events_rx.lock().await.try_recv().ok()
    }

    /// Where the call reads the node's budget and each link's round trip and
    /// queue age. Without it the call hears none of them and the encoder target
    /// and the shed never fire; the runtime sets it once the pacer exists.
    pub fn set_gauges(&self, gauges: Arc<dyn CallGauges>) {
        *lock(&self.shared.gauges) = Some(gauges);
    }

    /// Park the gauge feed's timer while `quiet` is true (the node is
    /// suspended): a suspended node owns no timers.
    pub fn set_quiet(&self, quiet: tokio::sync::watch::Receiver<bool>) {
        *lock(&self.shared.quiet) = quiet;
    }

    /// The call's refusals with the time each happened, once: the reading end
    /// of a bounded feed that never blocks the call (a full feed drops the new
    /// event and counts `mesh_telemetry_events_dropped`). A wait is not a
    /// refusal and is not on it.
    #[must_use]
    pub fn refusals(&self) -> Option<mpsc::Receiver<TelemetryEvent>> {
        self.shared.refusals.take_receiver()
    }

    /// One row per live leg of the running call (empty with no call), once a
    /// second: path, round trip, bitrates, loss, jitter, and the media link's
    /// own congestion counters.
    #[must_use]
    pub fn call_leg_stats(&self) -> Vec<LegStats> {
        let Some(call) = self.call() else {
            return Vec::new();
        };
        let mut rows = call.leg_stats();
        let g = lock(&self.shared.state);
        for r in &mut rows {
            if let Some(rec) = g.links.get(&LinkHandle(r.link)) {
                let c = rec.media.counters();
                r.media_congested = c.congested;
                r.media_in_shed = c.in_shed;
            }
        }
        rows
    }

    /// One row per stream the running call sent or heard, an ended stream for
    /// 30 s after it ended (empty with no call).
    #[must_use]
    pub fn call_stream_stats(&self) -> Vec<StreamStats> {
        self.call().map(|c| c.stream_stats()).unwrap_or_default()
    }

    /// Whether a call start is waiting for the store.
    #[must_use]
    pub fn start_pending(&self) -> bool {
        lock(&self.shared.state).pending.is_some()
    }
}

enum Ask {
    Member,
    NotMember,
    Wait(&'static str),
}

/// The running call's feed from the node: the budget every [`GAUGE_EVERY`],
/// each link's round trip and queue age every [`LEG_GAUGE_TICKS`] ticks, and the
/// refusals the call made, put on the timestamped feed. Ends with the call.
async fn run_gauges(shared: Arc<Shared>, call: Call, quiet: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(GAUGE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n = 0u64;
    // Legs whose oldest unproved message is stalled, as of the last link read.
    let mut stalled_legs = 0usize;
    loop {
        crate::mesh::pressure::tick_unless_quiet(&mut tick, &quiet).await;
        if lock(&shared.state).active.is_none() {
            break;
        }
        n += 1;
        for (at_ms, token) in call.drain_refusals() {
            shared.refusals.push(TelemetryEvent {
                token,
                scope: Scope::Node,
                at_ms,
            });
        }
        let Some(g) = lock(&shared.gauges).clone() else {
            continue;
        };
        if let Some(b) = g.budget() {
            // The stall verdict is the node's, or the legs': two or more legs
            // whose oldest unproved message has waited past the stall bound.
            let stall = b.stall || stalled_legs >= UPLINK_STALL_LEGS;
            call.estimate(b.rate_bps, b.media_bps, stall, b.backlog_ms, b.age_ms);
        }
        if !n.is_multiple_of(LEG_GAUGE_TICKS) {
            continue;
        }
        let legs: Vec<(LinkHandle, MemberIx)> = {
            let st = lock(&shared.state);
            let Some(a) = st.active.as_ref() else { break };
            st.links
                .iter()
                .filter(|(_, r)| r.up_ix.is_some())
                .filter_map(|(l, r)| Some((*l, a.roster.index_of(&r.peer)?)))
                .collect()
        };
        stalled_legs = 0;
        for (link, ix) in legs {
            if let Some(ms) = g.rtt_ms(link) {
                call.rtt(ix, ms);
            }
            if let Some(q) = g.queue_age_ms(link) {
                call.leg(ix, q, q > 0.0);
                if q >= LEG_STALL_MS {
                    stalled_legs += 1;
                }
            }
        }
    }
}

async fn run_driver(driver: CallDriver) {
    driver.run().await;
}

#[cfg(test)]
#[path = "call_tests.rs"]
mod tests;
