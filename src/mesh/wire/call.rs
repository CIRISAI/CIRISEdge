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
//! - `call_members: Option<Arc<dyn RoomMembers>>`: the store's membership answer
//!   (see the store verb below).
//! - `call_signer: Option<Arc<dyn BindingSigner + Send + Sync>>`: signs this
//!   node's stream bindings (the node's federation signer, composite form).
//! - `call_clock: Option<Arc<dyn call::api::Clock>>`: `call::api::SystemClock`.
//!   Source times are on this clock, so it is the wall clock.
//!
//! **Construction** in `Mesh::start`, after the pacer exists:
//! 1. `let wire = CallWire::new(CallWireConfig { me, members, signer, clock })`.
//! 2. `wire.set_pacer(pacer_handle.clone())` with the node's one `PacerHandle`,
//!    and `wire.set_pictures(true)` where the node reads sealed streams.
//! 3. In the node's `PaceSink` router: items of lane `Datagram` whose link is a call
//!    link go to `wire.pace_sink()`; everything else goes where it went before.
//!    Keep `Arc<CallWire>` in `Shared`.
//!
//! **Events the runtime must call** (all synchronous, none awaits):
//! - `link_task`, when a link becomes `LinkState::Attributed` and is NOT shaped:
//!   `wire.on_link_attributed(CallLinkInput { link, peer, link_id, frames_out,
//!   media, media_in, seal, shaped, streams })`. `streams` is the link's
//!   sealed-stream port with nothing said on it (`StreamPort::apart`), or
//!   `None` where the link carries no streams. The fields come from `LinkUp` once the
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
//! - the link's stream reader, for a stream whose meta names a picture
//!   ([`PictureKey::is_ours`]): `wire.on_picture_stream(link, stream)`.
//!
//! **`MeshHandle` methods** (each is the `CallWire` method of the same name):
//! `join_call(JoinSpec) -> Result<JoinOutcome, CallWireError>` (async),
//! `end_call()`, `leave_call(backgrounded)`, `publish_track(codecs, framing,
//! kind) -> StreamId` (async), `publish_track_kept(..)` (the same, kept from
//! its first unit), `keep_track(stream, on)`, `unpublish_track(stream)`,
//! `push_media(stream, MediaFrame)`, `subscribe_track(stream, cap)`,
//! `unsubscribe_track(stream)`,
//! `look_at_track(stream, on)`, `picture_times()`,
//! `call_roster_changed(Roster)`,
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
//! # Pictures as streams
//!
//! Sound goes as datagrams. A picture goes as one stream of the link for each
//! picture, layer and child ([`pictures`], [`crate::call::picture`]), to an
//! end that said in its `Carries` that it reads them so, and as datagrams to
//! any other end; a tree holds both. The stream is sealed as every stream of
//! the link is (`CIRIS-E1-LINK-STREAM-V1`), so its meta, which names the
//! picture, and its chunks are read by the two ends of the link and by nobody
//! between them.
//!
//! The rank a stream is opened at is said to this node's own link layer and is
//! written nowhere: the base layer of the stream the far end's viewer looks at
//! first, other base layers next, upper layers after them, files last. The far
//! end says whom its viewer looks at on the link's sealed channel
//! (`LooksAt`), to the end the stream comes from and to nobody else; the host
//! says it with `look_at_track`. A node that passes a stream on ranks it by
//! what its own child said, so a look travels one link and no further.
//!
//! A picture that is not whole by its deadline, or that a slow child leaves
//! waiting behind [`crate::call::picture::PICTURES_WAITING`] newer ones of its
//! layer, is given up; the reader is told by the stream's end, and a base
//! layer lost so is asked for at once. [`CallWire::picture_times`] keeps how
//! long each picture took from its capture until it was whole here.
//!
//! # The call group
//!
//! A call has an MLS group of its own ([`CallGroups`], the node's MLS runtime).
//! The node that drew the call id founds it; everybody else is let in by a member
//! already there. Each end of a link to a member of the room says which call
//! group it is in ([`Hello`]), and the link becomes a leg of the call only when
//! both named the same group and the peer's device is a leaf of it. A hello of a
//! device that holds no leaf asks for one. A peer in another call gets no leg and
//! is told to the host once ([`CallEvent::PeerInOtherCall`]). An attendee nobody
//! can let in, for want of a KeyPackage, is told as
//! [`CallEvent::PeerMustUpdate`].
//!
//! A device may have two links here for a while (a call moving from a relay to a
//! direct path). Both say the hello; the newer one is the leg, and the device is
//! one leaf and one member of the call throughout.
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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use ciris_crypto::composite::CompositePublicKey;
use rand::RngCore;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::call::api::{
    Call, CallControlOut, CallDriver, CallError, Clock as CallClock, ControlSendError, LinkAsker,
    LinkEvent, MemberAsker, MemberReply, Ports, SharedMediaOut, SharedPictureOut,
};
use crate::call::auth::{BindingSigner, CodecMap, Framing, MemberAnswer, StreamKind};
use crate::call::core::{
    CallEvent, CallStart, CallSummary, CoreError, FirstSound, LegMs, LegPath, LegStats, Roster,
    RosterMember, StreamStats, MAX_ATTENDEES,
};
use crate::call::group::{
    CallGroupError, CallGroupState, CallGroupView, CallGroups, CallReach, CallSaid,
};
use crate::call::inner::HopKey as CallHopKey;
use crate::call::keeper::Keep;
use crate::call::kept::RoomKeeping;
use crate::call::keys::GroupKeys;
use crate::call::picture::{PictureKey, PICTURES_READING, REFUSED_FULL, REFUSED_NO_CALL};
use crate::call::port::{
    HopCounter, Lane as CallLane, LinkId as CallLinkId, MediaOut, MediaSendError as CallMediaError,
    Offered, PaceIntake, PaceUnit,
};
use crate::call::recv::{LinkRx, MAX_LINKS};
use crate::call::send::MediaFrame;
use crate::call::types::{CallId, Class as CallClass, LayerPolicy, ReceivedFrame};
use crate::call::types::{MemberIx, RoomRef, StreamId};
use crate::call::wire::Hello;
use crate::mesh::budget::Class as PaceClass;
use crate::mesh::frame::Frame;
use crate::mesh::gauge::{RefusalFeed, Scope, TelemetryEvent};
use crate::mesh::link::{DatagramKind, LinkHandle, PathKind};
use crate::mesh::media::{MediaIn, MediaPort, MediaSendError, SharedSeal};
use crate::mesh::pace::{Lane as PaceLane, PaceSink, PacerHandle, Queued};
use crate::mesh::streams::{SealedIn, StreamPort, REFUSED_NO_READER};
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

/// How long a join waits to be let into the call group before it ends with
/// [`token::NOT_LET_IN`]. Nobody in the call is reachable, or nobody can add this
/// device; the host may open a new call, and one that knows sooner that nobody is
/// there ends the join itself.
///
/// The same whether a member is reached or not: the Commit and the Welcome come over
/// the mesh, also while the call's own link is dialled, and a busy device takes half a
/// minute to make them. It was 20 s without a link, and the joiner gave up a second
/// before they came (CIRISServer#1121).
pub const LET_IN_WITHIN: Duration = Duration::from_mins(1);
/// How often a node that holds no leaf asks again to be let in, and how soon a
/// hello a busy link did not take is tried again.
pub const ASK_AGAIN_EVERY: Duration = Duration::from_secs(2);
const HELLO_RETRY: Duration = Duration::from_millis(250);
/// How long own streams stay at the epoch before, while a connected peer has not
/// said it opens the new one. After a removal it counts from when the removal
/// was first held, and then nothing more is sealed at the old epoch.
pub const OLD_EPOCH_FOR: Duration = Duration::from_secs(2);
/// The same where nobody is removed: whoever opens the old one is still in the call. One who
/// comes in hears the others that much later where somebody is slow, and nobody loses them in
/// the middle of a conversation (#1278).
pub const ADDED_EPOCH_FOR: Duration = Duration::from_secs(5);
/// Control messages kept per link between the peer's hello and the leg coming up
/// here: the peer may have brought its end up first.
const EARLY_FRAMES: usize = 32;

#[path = "call_pictures.rs"]
pub mod pictures;

/// Refusal and drop tokens of this file. None carries a name or an address.
pub mod token {
    /// A second call while one is running.
    pub const ALREADY_IN_A_CALL: &str = "call_already_in_a_call";
    /// As an epoch began, the store could not say what the room says of
    /// keeping: the last answer stands.
    pub const KEEPING_NOT_READ: &str = "call_keeping_not_read_again";
    /// A call start in a room this device has no MLS seat in (a public room
    /// has none until CIRISConstitution#245 closes): it can hold no call group
    /// there, so no key.
    pub const ROOM_HAS_NO_KEY: &str = "call_room_has_no_key";
    /// A call start on a node that runs no MLS groups.
    pub const NO_GROUPS: &str = "call_no_groups";
    /// The join waits for a member of the call to let this device in.
    pub const WAITING_LET_IN: &str = "call_waiting_to_be_let_in";
    /// Nobody let this device into the call group in time: the call ended.
    pub const NOT_LET_IN: &str = "call_not_let_in";
    /// This device's leaf was removed from the call group: the call ended.
    pub const GROUP_LEFT: &str = "call_group_left";
    /// This device cannot follow the call group's line: the call ended.
    pub const GROUP_STRANDED: &str = "call_group_stranded";
    /// The call group went on without this device, by the rows it holds
    /// ([`super::WireEvent::GroupWentOn`]). The call is not ended.
    pub const GROUP_WENT_ON: &str = "call_group_went_on";
    /// An attendee left no KeyPackage: it cannot be let in.
    pub const NO_KEY_PACKAGE: &str = "call_peer_has_no_key_package";
    /// A linked member is in another call: no leg.
    pub const LEG_OTHER_CALL: &str = "call_leg_other_call";
    /// Nobody offered this node a stream its viewer shows, and the runtime
    /// was asked for a link to the stream's publisher, beyond the links of the
    /// call's plan.
    pub const LINK_ON_DEMAND: &str = "call_link_on_demand";
    /// Such a link was not asked for: the node wants as many links as a call
    /// holds already.
    pub const LINKS_ON_DEMAND_FULL: &str = "call_links_on_demand_full";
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

    /// What `room` says of keeping the streams of its calls: the policy
    /// member `stream_keeping` of the newest version of the room's record
    /// this node holds. A record that names none allows it.
    ///
    /// The default is for a store that does not read the member: it cannot
    /// say, and a node that cannot read what the room says keeps nothing.
    ///
    /// # Errors
    /// `PortError::Unavailable` when the store cannot say.
    async fn stream_keeping(&self, _room: &RoomRef) -> Result<RoomKeeping, PortError> {
        Err(PortError::Unavailable(
            "stream_keeping: this store does not read a room's policy".to_owned(),
        ))
    }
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
    /// The store's membership answer.
    pub members: Arc<dyn RoomMembers>,
    /// Signs this node's bindings where a join names no signer of its own.
    pub signer: Arc<dyn BindingSigner + Send + Sync>,
    /// The call's clock: the wall clock.
    pub clock: Arc<dyn CallClock>,
    /// The seed of the call's own choices. `None`: from the OS. A test names
    /// one. The field exists only in test and `mesh-harness` builds: a release
    /// host cannot set it.
    #[cfg(any(test, feature = "mesh-harness"))]
    pub seed: Option<u64>,
    /// Call groups to use in place of the node's MLS runtime: a test double's.
    /// The field exists only in test and `mesh-harness` builds.
    #[cfg(any(test, feature = "mesh-harness"))]
    pub groups: Option<Arc<dyn CallGroups>>,
    /// The keeper of this node's own streams ([`crate::call::keeper`]). The
    /// field exists only in test and `mesh-harness` builds: the store has no
    /// doors for a kept stream yet, so a release node has no keeper and a
    /// host that asks to keep is told so by name.
    #[cfg(any(test, feature = "mesh-harness"))]
    pub keeper: Option<Arc<dyn Keep>>,
}

/// What the host gives to start a call.
#[derive(Clone)]
pub struct JoinSpec {
    /// The room.
    pub room: RoomRef,
    /// The id of the call: 32 random bytes whoever starts it draws.
    pub call_id: CallId,
    /// This node drew the call id: it founds the call's group. Everybody else
    /// waits to be let in. At most one node may say so for a call id.
    pub opened: bool,
    /// Signs this node's stream bindings in this room (the device's own key
    /// there); `None` for the node's.
    pub signer: Option<Arc<dyn BindingSigner + Send + Sync>>,
    /// The room's roster, with each member's thumbprint, device and that
    /// device's verifying key.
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
    /// The first frame of another member was opened, and how long the way to it
    /// took. Once a call.
    FirstSound {
        /// When, on the node clock.
        at_ms: u64,
        /// The steps.
        steps: FirstSound,
    },
    /// The call group went on without this device: two members committed at
    /// once, and the branch this device is on was decided against. It hears
    /// nobody of the other branch; a new call brings everybody together. Told
    /// once. The call is not ended: the rows that say so are any member's to
    /// write.
    GroupWentOn {
        /// When, on the node clock.
        at_ms: u64,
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
            | WireEvent::GroupWentOn { at_ms }
            | WireEvent::FirstSound { at_ms, .. }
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
    /// Opens sealed streams on the link, for the call's pictures; `None`
    /// where the link has none or the node reads none. Nothing is said on it
    /// yet: the far end of the leg says so in the call's own word.
    pub streams: Option<StreamPort>,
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

impl MediaAdapter {
    fn put(&self, d: &[u8], kind: DatagramKind) -> Result<u32, CallMediaError> {
        self.0.try_send_as(d, kind).map_err(|e| match e {
            MediaSendError::NotReady => CallMediaError::NotReady,
            MediaSendError::Congested => CallMediaError::Congested,
            MediaSendError::TooLarge { max } => CallMediaError::TooLarge { max },
            // A seal refusal may have let something leave: the safe reading.
            MediaSendError::Closed | MediaSendError::Seal(_) => CallMediaError::Closed,
        })
    }
}

impl MediaOut for MediaAdapter {
    fn try_send(&self, d: &[u8]) -> Result<u32, CallMediaError> {
        self.put(d, DatagramKind::Plain)
    }

    fn try_send_sound(&self, d: &[u8]) -> Result<u32, CallMediaError> {
        self.put(d, DatagramKind::Sound)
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
/// unsealed; its hop seal is made when the pacer lets it go. The pacer keeps its own
/// clock, so it is told how long the unit is good for, and says what is left of that:
/// without that it paid for every unit that had grown too old, out
/// of a budget that was small because of the same jam, and the picture stood still for
/// half a minute on a free line (CIRISServer#1130).
struct PaceAdapter {
    pacer: Arc<Mutex<Option<PacerHandle>>>,
}

impl PaceIntake for PaceAdapter {
    fn offer(&self, now_ms: u64, unit: PaceUnit) -> Offered {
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
        q.good_for_ms = unit.deadline_ms.map(|at| at.saturating_sub(now_ms));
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
        let now = self.shared.cfg.clock.now_ms();
        let deadline_ms = item.good_for_ms.map(|ms| now.saturating_add(ms));
        call.released(PaceUnit {
            class,
            link: CallLinkId(item.link.0),
            bytes: item.bytes,
            wire_bytes: item.wire_bytes,
            deadline_ms,
            lane: CallLane::Datagram,
            picture: None,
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
    /// The call group: who publishes is a leaf of it.
    view: watch::Receiver<CallGroupView>,
}

impl MemberAsker for StoreAsker {
    fn ask(&self, publisher: PeerRef, reply: MemberReply) {
        let (members, room) = (Arc::clone(&self.members), self.room.clone());
        let (ix, named) = {
            let r = lock(&self.roster);
            (
                r.index_of(&publisher),
                r.members
                    .iter()
                    .find(|m| m.peer == publisher)
                    .map(|m| ((*m.key).clone(), Arc::clone(&m.device))),
            )
        };
        if let Some((_, device)) = &named {
            let v = self.view.borrow();
            if !v.admits(device) {
                // A removed member publishes nothing here. A device that is no
                // leaf may have been added by a Commit not read yet: its binding
                // waits, is asked about again when the group changes, and is
                // refused when the wait runs out.
                let gone = v
                    .leaves
                    .iter()
                    .any(|l| l.device == *device && v.removing.contains(&l.member));
                drop(v);
                reply.answer(if gone {
                    MemberAnswer::NotMember
                } else {
                    MemberAnswer::Waiting
                });
                return;
            }
        }
        let roster_key = named.map(|(key, _)| key);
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
    /// The link's way out for pictures as streams, where it has streams.
    pictures: Option<Arc<pictures::PictureWriter>>,
    /// Held by each picture of the link that is being read.
    reading: Arc<tokio::sync::Semaphore>,
    tasks: Vec<JoinHandle<()>>,
    path: PathKind,
    dial_ms: Option<u64>,
    /// What the peer said last of the call group it is in. Kept between calls.
    heard: Option<Hello>,
    /// Its asking to be let in was not passed on yet.
    asks: bool,
    /// What this end said last, and when.
    said: Option<(Hello, Instant)>,
    /// Control messages that came before the leg was up here.
    early: Vec<Vec<u8>>,
    /// Counted as off the running call's roster.
    off_roster: bool,
}

impl LinkRec {
    /// The link is no call's: the next one brings it up anew.
    fn unbind(&mut self) {
        self.up_ix = None;
        self.said = None;
        self.early.clear();
        self.off_roster = false;
        *lock(&self.bound) = None;
    }
}

/// The running call's side of its MLS group.
struct Gate {
    groups: Arc<dyn CallGroups>,
    /// The group's id, as the hello names it.
    group: [u8; 32],
    view: watch::Receiver<CallGroupView>,
    /// The epoch own streams are sealed at.
    own: Option<u64>,
    /// A higher epoch this node holds, and since when.
    next: Option<(u64, Instant)>,
    /// The removed members the epoch in use still has: since when each removal is
    /// held, and the epoch that realised it once one did.
    removed: BTreeMap<Arc<str>, (Instant, Option<u64>)>,
    /// Own media is held.
    holding: bool,
    /// The host is told when the call starts.
    announce: bool,
    /// When the host's join was accepted.
    joined: Instant,
    first: Arc<Mutex<FirstSound>>,
    /// What was last said of who is reached.
    reach: Option<CallReach>,
    /// The devices that had a link in this call.
    met: HashSet<Arc<str>>,
    /// Members in another call: no link is asked for.
    other_call: HashSet<PeerRef>,
    /// Attendees whose KeyPackage was asked about, and who were let in at once where
    /// this device is the only one that can.
    looked: HashSet<PeerRef>,
    /// What the call was last told: whether of the others who attend nobody has had a
    /// link in it yet.
    coming: Option<bool>,
    /// The host was told that the group went on without this device.
    told_went_on: bool,
}

impl Gate {
    /// Since when the oldest removal is held that the epoch in use has not
    /// realised.
    fn first_held(&self) -> Option<Instant> {
        self.removed.values().map(|(since, _)| *since).min()
    }
}

fn since_ms(at: Instant) -> u64 {
    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// What one look at the group asks of the rest, done once the state is let go.
#[derive(Default)]
struct Turn {
    /// The start it was taken for.
    run: u64,
    /// When to look again.
    again: Option<Instant>,
    /// The call is over, for this cause.
    end: Option<&'static str>,
    /// Members and their devices.
    let_in: Vec<(Arc<str>, Arc<str>)>,
    /// Attendees that are no leaf, with member and device: can they be let in?
    look: Vec<(PeerRef, Arc<str>, Arc<str>)>,
    reach: Option<CallReach>,
    release: Vec<PeerRef>,
    want: Vec<PeerRef>,
    events: Vec<WireEvent>,
    /// Own streams moved to a new epoch: what the room says of keeping is
    /// read again.
    epoch_began: bool,
}

impl Turn {
    fn look_at(&mut self, at: Instant) {
        self.again = Some(self.again.map_or(at, |a| a.min(at)));
    }
}

/// Whom `me` asks for a media link in a call of `attendees`. In a call of one
/// cell that is every attendee. In a larger one it is the members of its own
/// cell and a few of every other part of the call
/// ([`crate::call::cut::Plan`]): every node cuts the same list the same way, so
/// a link is wanted at both of its ends, and a stream whose publisher is not
/// among them is asked for along these links (`crate::call::wire::Wants`).
/// An end that wants a link to this node alone still gets it: a media link
/// from a member on the roster is accepted.
fn planned_links(me: &PeerRef, attendees: &[PeerRef]) -> HashSet<PeerRef> {
    let others = || attendees.iter().filter(|p| *p != me).cloned();
    if others().count() < crate::call::cut::CELL {
        return others().collect();
    }
    let mut all: Vec<PeerRef> = attendees.to_vec();
    all.push(me.clone());
    crate::call::cut::Plan::of(&all)
        .links_of(me)
        .into_iter()
        .collect()
}

struct Active {
    call: Call,
    room: RoomRef,
    roster: Roster,
    attendees: Vec<PeerRef>,
    /// Whom this node links to among them ([`planned_links`]).
    planned: HashSet<PeerRef>,
    asker_roster: Arc<Mutex<Roster>>,
    gate: Gate,
    /// Which start this is: a call id may be joined again.
    run: u64,
    tasks: Vec<JoinHandle<()>>,
    /// Why this node left, once it did.
    left: Option<&'static str>,
    /// The store has said in this call what the room says of keeping.
    keeping_read: bool,
}

#[derive(Default)]
struct State {
    links: HashMap<LinkHandle, LinkRec>,
    active: Option<Active>,
    /// A start the store could not answer for yet, and when it was asked for.
    pending: Option<(JoinSpec, Instant)>,
    runs: u64,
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
    groups: Mutex<Option<Arc<dyn CallGroups>>>,
    /// Held while a call enters its group or leaves it, so a call joined again
    /// is not left by the end of the one before.
    entering: tokio::sync::Mutex<()>,
    /// Something the call's group is read against moved.
    moved: Notify,
    refusal: Mutex<Option<&'static str>>,
    wanted: Mutex<std::collections::HashSet<PeerRef>>,
    /// Of `wanted`, the links the running call asked for beyond its plan
    /// ([`Shared::want_on_demand`]). Locked inside `wanted`, never around it.
    on_demand: Mutex<HashSet<PeerRef>>,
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
    /// This node reads a call's pictures as streams, and sends them so to an
    /// end that says the same ([`CallWire::set_pictures`]).
    pictures: std::sync::atomic::AtomicBool,
    /// How long the pictures that came as streams took.
    picture_times: Arc<pictures::PictureTimes>,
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

    /// The running call asks for a media link to `peer` beyond its plan:
    /// nobody offers this node a stream its viewer shows, so it is taken from
    /// its publisher ([`LinkAsker`]). That is the case where the members
    /// between them are devices that pass nothing on.
    ///
    /// The link is kept until the call ends or `peer` attends no longer: a
    /// stream taken over it would stop with it, and be asked for again. No
    /// more links are wanted than a call holds ([`MAX_LINKS`]); past that the
    /// ask is refused by name, and said again by the call while it holds.
    fn want_on_demand(&self, peer: &PeerRef) {
        let Some(ml) = lock(&self.media_links).clone() else {
            return;
        };
        let room = {
            let g = lock(&self.state);
            let Some(a) = g.active.as_ref() else {
                return;
            };
            if !a.attendees.contains(peer) || a.gate.other_call.contains(peer) {
                return;
            }
            a.room.clone()
        };
        let mut have = lock(&self.wanted);
        if have.contains(peer) {
            return;
        }
        if have.len() >= MAX_LINKS {
            drop(have);
            self.refuse(token::LINKS_ON_DEMAND_FULL);
            return;
        }
        have.insert(peer.clone());
        lock(&self.on_demand).insert(peer.clone());
        ml.want(peer, &room);
        drop(have);
        self.bump(token::LINK_ON_DEMAND);
    }
}

/// The call's ask for a link beyond its plan, handed to the runtime's media
/// links ([`Shared::want_on_demand`]). It holds the wire weakly: the call's
/// driver holds this, and the wire holds the call.
struct OnDemandLinks(std::sync::Weak<Shared>);

impl LinkAsker for OnDemandLinks {
    fn want(&self, peer: &PeerRef) {
        if let Some(shared) = self.0.upgrade() {
            shared.want_on_demand(peer);
        }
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
                groups: Mutex::new(None),
                entering: tokio::sync::Mutex::new(()),
                moved: Notify::new(),
                refusal: Mutex::new(None),
                wanted: Mutex::new(std::collections::HashSet::new()),
                on_demand: Mutex::new(HashSet::new()),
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
                pictures: std::sync::atomic::AtomicBool::new(false),
                picture_times: Arc::default(),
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

    /// The node's MLS runtime. Without it a call start is refused by name.
    pub fn set_call_groups(&self, groups: Arc<dyn CallGroups>) {
        *lock(&self.shared.groups) = Some(groups);
    }

    /// Ask for a media link to each attendee this node links to
    /// ([`planned_links`]) but those in `skip`, and release the ones no longer
    /// wanted.
    fn sync_media(&self, attendees: &[PeerRef], skip: &HashSet<PeerRef>, room: Option<&RoomRef>) {
        let Some(ml) = lock(&self.shared.media_links).clone() else {
            return;
        };
        let me = &self.shared.cfg.me;
        let mut want = planned_links(me, attendees);
        want.retain(|p| !skip.contains(p));
        let gone: Vec<PeerRef> = {
            let mut have = lock(&self.shared.wanted);
            // The links the call asked for beyond its plan stay while their
            // ends attend, and go with the call.
            {
                let mut extra = lock(&self.shared.on_demand);
                extra.retain(|p| attendees.contains(p) && !skip.contains(p));
                want.extend(extra.iter().cloned());
            }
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

    /// Whether this node reads a call's pictures as streams of a link
    /// ([`crate::call::picture`]). Off until the runtime says so: it does
    /// where the node reads streams at all. A call takes it as it starts.
    pub fn set_pictures(&self, on: bool) {
        self.shared
            .pictures
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// How long the pictures that came as streams took, for a reader that
    /// wants the longest of a span.
    #[must_use]
    pub fn picture_times(&self) -> Arc<pictures::PictureTimes> {
        Arc::clone(&self.shared.picture_times)
    }

    /// A stream arrived on `link` whose meta says it is a picture's. It is
    /// read in a task of its own, into the call the link is bound to. Where
    /// no call is, the link reads as many as it may, or the meta names no
    /// picture, the stream is refused by name and the link lives on.
    pub fn on_picture_stream(&self, link: LinkHandle, stream: SealedIn) {
        use std::sync::atomic::Ordering;
        if !self.shared.pictures.load(Ordering::Relaxed) {
            self.shared.refuse(pictures::TOKEN_IN_NO_CALL);
            stream.refuse(REFUSED_NO_READER);
            return;
        }
        let Some(key) = PictureKey::from_meta(stream.meta()) else {
            self.shared.refuse(pictures::TOKEN_IN_OTHER);
            stream.refuse(crate::call::picture::REFUSED_OTHER);
            return;
        };
        let held = {
            let g = lock(&self.shared.state);
            g.links.get(&link).and_then(|rec| {
                let call = lock(&rec.bound).clone()?;
                Some((call, Arc::clone(&rec.reading).try_acquire_owned()))
            })
        };
        let Some((call, permit)) = held else {
            self.shared.refuse(pictures::TOKEN_IN_NO_CALL);
            stream.refuse(REFUSED_NO_CALL);
            return;
        };
        let Ok(permit) = permit else {
            self.shared.refuse(pictures::TOKEN_IN_FULL);
            stream.refuse(REFUSED_FULL);
            return;
        };
        let shared = Arc::downgrade(&self.shared);
        let ctx = pictures::ReadCtx {
            call,
            link: CallLinkId(link.0),
            clock: Arc::clone(&self.shared.cfg.clock),
            times: Arc::clone(&self.shared.picture_times),
            count: Arc::new(move |token| {
                if let Some(s) = shared.upgrade() {
                    s.bump(token);
                }
            }),
            permit,
        };
        tokio::spawn(pictures::read_picture(stream, key, ctx));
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

    /// What the others say of the line the running call goes out on
    /// ([`Call::line`]).
    #[must_use]
    pub fn line(&self) -> Option<crate::mesh::budget::LineReading> {
        self.call()?.line()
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
        let joined = Instant::now();
        match self.begin(&spec, joined).await? {
            Begun::Started => Ok(JoinOutcome::Started),
            Begun::Wait(cause) => {
                if cause != token::WAITING_LET_IN {
                    lock(&self.shared.state).pending = Some((spec, joined));
                    self.shared.bump(token::START_WAITING);
                }
                self.shared.event(WireEvent::Waiting {
                    cause,
                    at_ms: self.shared.cfg.clock.now_ms(),
                });
                Ok(JoinOutcome::Waiting { cause })
            }
        }
    }

    /// Ask the store, enter the call's group and start the call. A store or a
    /// group that cannot answer yet is a wait with nothing started; a call that
    /// waits to be let in is running, and [`WireEvent::Started`] follows.
    async fn begin(&self, spec: &JoinSpec, joined: Instant) -> Result<Begun, CallWireError> {
        match self.ask_me(&spec.room).await {
            Ask::Member => {}
            Ask::NotMember => {
                self.shared.refuse(token::NOT_A_MEMBER);
                return Err(CallWireError::NotAMember);
            }
            Ask::Wait(cause) => return Ok(Begun::Wait(cause)),
        }
        // What the room says of keeping. A store that cannot say does not
        // hold up the call: nothing is kept until it can.
        let keeping = self
            .shared
            .cfg
            .members
            .stream_keeping(&spec.room)
            .await
            .unwrap_or(RoomKeeping::Unread);
        let groups = lock(&self.shared.groups).clone();
        #[cfg(any(test, feature = "mesh-harness"))]
        let groups = self.shared.cfg.groups.clone().or(groups);
        let Some(groups) = groups else {
            self.shared.refuse(token::NO_GROUPS);
            return Err(CallWireError::Refused(token::NO_GROUPS));
        };
        let _entering = self.shared.entering.lock().await;
        let entered = match groups.enter(&spec.room, spec.call_id, spec.opened).await {
            Ok(e) => e,
            Err(CallGroupError::NoSeat) => {
                self.shared.refuse(token::ROOM_HAS_NO_KEY);
                return Err(CallWireError::Refused(token::ROOM_HAS_NO_KEY));
            }
            Err(CallGroupError::Unavailable(_)) => {
                return Ok(Begun::Wait("call_group_unavailable"))
            }
        };
        let gate = Gate {
            groups,
            group: entered.group,
            view: entered.view,
            own: None,
            next: None,
            removed: BTreeMap::new(),
            holding: false,
            announce: false,
            joined,
            first: Arc::default(),
            reach: None,
            met: HashSet::new(),
            other_call: HashSet::new(),
            looked: HashSet::new(),
            coming: Some(false),
            told_went_on: false,
        };
        self.start(spec, gate, keeping)?;
        let mut g = lock(&self.shared.state);
        Ok(match g.active.as_mut() {
            Some(a) if a.gate.own.is_none() => {
                a.gate.announce = true;
                Begun::Wait(token::WAITING_LET_IN)
            }
            _ => Begun::Started,
        })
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
        let Some((spec, joined)) = lock(&self.shared.state).pending.clone() else {
            return;
        };
        let begun = self.begin(&spec, joined).await;
        if matches!(begun, Ok(Begun::Wait(cause)) if cause != token::WAITING_LET_IN) {
            return;
        }
        lock(&self.shared.state).pending = None;
        match begun {
            Ok(Begun::Started) => {
                self.shared.bump(token::STARTED);
                self.shared.event(WireEvent::Started {
                    at_ms: self.shared.cfg.clock.now_ms(),
                });
            }
            Ok(Begun::Wait(cause)) => self.shared.event(WireEvent::Waiting {
                cause,
                at_ms: self.shared.cfg.clock.now_ms(),
            }),
            Err(e) => {
                let cause = match e {
                    CallWireError::NotAMember | CallWireError::Refused(_) => e.token(),
                    _ => "call_start_failed",
                };
                self.shared
                    .event(WireEvent::Ended(Box::new(self.empty_summary(
                        spec.call_id,
                        &spec.room,
                        cause,
                    ))));
            }
        }
    }

    /// This node's keeper. A release node has none: the store has no doors
    /// for a kept stream yet.
    #[cfg_attr(not(any(test, feature = "mesh-harness")), allow(clippy::unused_self))]
    fn keeper(&self) -> Option<Arc<dyn Keep>> {
        #[cfg(any(test, feature = "mesh-harness"))]
        {
            self.shared.cfg.keeper.clone()
        }
        #[cfg(not(any(test, feature = "mesh-harness")))]
        {
            None
        }
    }

    #[allow(clippy::too_many_lines)] // the start of a call, in its order
    fn start(
        &self,
        spec: &JoinSpec,
        gate: Gate,
        keeping: RoomKeeping,
    ) -> Result<(), CallWireError> {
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
            signer: Arc::clone(spec.signer.as_ref().unwrap_or(&cfg.signer)),
            epoch: None,
            roster: spec.roster.clone(),
            attendees: spec.attendees.clone(),
            relay: spec.relay,
            layers: spec.layers,
            pictures: self
                .shared
                .pictures
                .load(std::sync::atomic::Ordering::Relaxed),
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
                view: gate.view.clone(),
            }),
            keys: Arc::new(GroupKeys(gate.view.clone())),
            clock: Arc::clone(&cfg.clock),
            keeper: self.keeper(),
            links: Some(Arc::new(OnDemandLinks(Arc::downgrade(&self.shared)))),
        };
        let (call, driver) = Call::join(start, ports, seed).map_err(CallWireError::Core)?;
        // Before the host can ask for anything: the call knows what the room
        // says from its first command on.
        let _ = call.room_keeping(keeping);
        let driver_task = tokio::spawn(run_driver(driver));
        let shared = Arc::clone(&self.shared);
        let pump_call = call.clone();
        let before = lock(&self.shared.state).ending.take();
        let (first, joined, view) = (Arc::clone(&gate.first), gate.joined, gate.view.clone());
        let pump = tokio::spawn(async move {
            // The host hears the call that ended to its `Ended` before it hears
            // this one: a leg the old call takes down is not this call's.
            if let Some(b) = before {
                let _ = b.await;
            }
            while let Some(t) = pump_call.next_timed_event().await {
                if matches!(t.event, CallEvent::FirstFrame { .. }) {
                    let steps = {
                        let mut f = lock(&first);
                        f.heard_ms = Some(since_ms(joined));
                        *f
                    };
                    shared.event(WireEvent::FirstSound {
                        at_ms: t.at_ms,
                        steps,
                    });
                }
                shared.event(WireEvent::Call {
                    at_ms: t.at_ms,
                    event: t.event,
                });
            }
        });
        let quiet = lock(&self.shared.quiet).clone();
        {
            let mut g = lock(&self.shared.state);
            g.runs += 1;
            let run = g.runs;
            // Both read the state first, and end where it holds no call: they
            // start under its lock, so neither reads it before the call is in it.
            let gauges = run_gauges(Arc::clone(&self.shared), call.clone(), quiet);
            let gauge_task = tokio::spawn(gauges);
            let group_task = tokio::spawn(run_group(self.clone(), run, view));
            g.active = Some(Active {
                call,
                room: spec.room.clone(),
                roster: spec.roster.clone(),
                attendees: spec.attendees.clone(),
                planned: planned_links(&self.shared.cfg.me, &spec.attendees),
                asker_roster,
                gate,
                run,
                tasks: vec![driver_task, pump, gauge_task, group_task],
                left: None,
                keeping_read: keeping != RoomKeeping::Unread,
            });
        }
        self.shared.roster_moved();
        // The media links are wanted once the roster is on the call: the
        // caller's standing is read off it.
        self.sync_media(&attendees_now, &HashSet::new(), Some(&room_now));
        // Links attributed before the call started are read now.
        self.take_turn();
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
        let (groups, first) = (active.gate.groups, active.gate.first);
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
            let mut summary = call
                .summary()
                .unwrap_or_else(|| wire.empty_summary(call_id, &room, cause));
            summary.first_sound = *lock(&first);
            summary.cause = cause;
            if !finished {
                // The driver did not stop in time: the last window's reading.
                summary.ended_at_ms = now;
            }
            wire.shared.event(WireEvent::Ended(Box::new(summary)));
            drop(ended_tx);
            {
                let _entering = wire.shared.entering.lock().await;
                let again = lock(&wire.shared.state)
                    .active
                    .as_ref()
                    .is_some_and(|a| a.room == room && a.call.call_id() == call_id);
                if !again {
                    groups.leave(&room, call_id).await;
                }
            }
            wire.release_after_end();
            // The gauge feed ends with no call running; a call joined meanwhile
            // would keep this one's going.
            tasks.for_each(|t| t.abort());
        });
        Ok(Some(task))
    }

    /// What a call that never ran came to.
    fn empty_summary(&self, call_id: CallId, room: &RoomRef, cause: &'static str) -> CallSummary {
        let now = self.shared.cfg.clock.now_ms();
        CallSummary {
            call_id,
            room: room.clone(),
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
            first_sound: FirstSound::default(),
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
        self.sync_media(&[], &HashSet::new(), None);
        drop(g);
    }

    // ------------------------------------------------------------------ links

    /// A link became attributed. A shaped link is ignored; an unshaped one is
    /// kept. With a call running and the peer on its roster, this end says which
    /// call group it is in, and the link becomes a leg once both ends named the
    /// same one and the peer is a leaf of it.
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
            streams,
            path,
            dial_ms,
        } = input;
        let bound = Bound::default();
        // The leg's writer of pictures, where the link has streams and this
        // node uses them. It opens nothing until the far end says it reads
        // them.
        let reads = self
            .shared
            .pictures
            .load(std::sync::atomic::Ordering::Relaxed);
        let pictures = streams.filter(|_| reads).map(|port| {
            let (to, shared) = (Arc::clone(&bound), Arc::downgrade(&self.shared));
            pictures::PictureWriter::start(
                port,
                Arc::new(move |end, bytes| {
                    if let Some(call) = lock(&to).clone() {
                        call.picture_ended(end, bytes);
                    }
                }),
                Arc::new(move |token| {
                    if let Some(s) = shared.upgrade() {
                        s.bump(token);
                    }
                }),
            )
        });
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
                bound,
                pictures,
                reading: Arc::new(tokio::sync::Semaphore::new(PICTURES_READING)),
                tasks: Vec::new(),
                path,
                dial_ms,
                heard: None,
                asks: false,
                said: None,
                early: Vec::new(),
                off_roster: false,
            },
        );
        self.take_turn();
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

    /// Read the running call's links against its group, now.
    fn take_turn(&self) {
        let run = lock(&self.shared.state).active.as_ref().map(|a| a.run);
        if let Some(turn) = run.and_then(|r| self.group_turn(r)) {
            self.do_turn(turn);
        }
        // The call's own task sets its timer anew.
        self.shared.moved.notify_one();
    }

    /// One look at the call group and the links: say this end's hello where it
    /// changed, bring links up and down, choose the epoch own streams are sealed
    /// at. `None` once the start `run` is no longer the running call.
    #[allow(clippy::too_many_lines)] // one decision, read top to bottom
    fn group_turn(&self, run: u64) -> Option<Turn> {
        let now = Instant::now();
        let mut turn = Turn {
            run,
            ..Turn::default()
        };
        let mut g = lock(&self.shared.state);
        let State {
            links,
            active,
            current,
            ..
        } = &mut *g;
        let a = active.as_mut().filter(|a| a.run == run)?;
        if a.left.is_some() {
            return Some(turn);
        }
        let v = a.gate.view.borrow().clone();
        match v.state {
            CallGroupState::Waiting => {
                let until = a.gate.joined + LET_IN_WITHIN;
                if now >= until {
                    turn.end = Some(token::NOT_LET_IN);
                    return Some(turn);
                }
                turn.look_at(until);
            }
            CallGroupState::In => {}
            CallGroupState::Out => turn.end = Some(token::GROUP_LEFT),
            CallGroupState::Stranded => turn.end = Some(token::GROUP_STRANDED),
        }
        if turn.end.is_some() {
            return Some(turn);
        }
        if v.behind && !std::mem::replace(&mut a.gate.told_went_on, true) {
            self.shared.bump(token::GROUP_WENT_ON);
            turn.events.push(WireEvent::GroupWentOn {
                at_ms: self.shared.cfg.clock.now_ms(),
            });
        }
        let keyed = v.keyed_epoch();
        let mine = Hello {
            group: a.gate.group,
            epoch: keyed.unwrap_or(0),
            member: v.state == CallGroupState::In,
            making: v.making,
        };
        let mut order: Vec<LinkHandle> = links.keys().copied().collect();
        order.sort_unstable_by_key(|l| l.0);
        let mut reach = CallReach::default();
        // A peer with two links is in this call where either says so: the other
        // may be one nothing arrives on any more.
        let here: HashSet<PeerRef> = links
            .values()
            .filter(|r| r.heard.is_some_and(|h| h.group == a.gate.group))
            .map(|r| r.peer.clone())
            .collect();
        for link in order {
            let Some(rec) = links.get_mut(&link) else {
                continue;
            };
            let Some(ix) = a.roster.index_of(&rec.peer) else {
                if !std::mem::replace(&mut rec.off_roster, true) {
                    self.shared.refuse(token::LINK_NOT_ON_ROSTER);
                }
                continue;
            };
            let Some((member, device)) = a
                .roster
                .members
                .iter()
                .find(|m| m.peer == rec.peer)
                .map(|m| (Arc::clone(&m.member), Arc::clone(&m.device)))
            else {
                continue;
            };
            say_hello(rec, mine, now, &mut turn, &a.gate);
            let cause = match rec.heard {
                None => None,
                Some(h) if h.group != a.gate.group => {
                    if !here.contains(&rec.peer) && a.gate.other_call.insert(rec.peer.clone()) {
                        self.shared.bump(token::LEG_OTHER_CALL);
                        turn.release.push(rec.peer.clone());
                        turn.events.push(WireEvent::Call {
                            at_ms: self.shared.cfg.clock.now_ms(),
                            event: CallEvent::PeerInOtherCall {
                                peer: rec.peer.clone(),
                            },
                        });
                    }
                    Some("other_call")
                }
                Some(h) => {
                    if a.gate.other_call.remove(&rec.peer) && a.planned.contains(&rec.peer) {
                        turn.want.push(rec.peer.clone());
                    }
                    if v.state == CallGroupState::In && std::mem::take(&mut rec.asks) {
                        turn.let_in.push((member, Arc::clone(&device)));
                    }
                    if v.admits(&device) && h.member {
                        // Of two links to one device the later word counts.
                        let said = CallSaid {
                            epoch: h.epoch,
                            making: h.making,
                        };
                        let last = reach.linked.entry(device.to_string()).or_default();
                        *last = said.max(*last);
                        a.gate.met.insert(Arc::clone(&device));
                        if rec.up_ix.is_none() {
                            self.raise(link, rec, ix, &a.call, current);
                        }
                        None
                    } else if v.leaves.iter().any(|l| l.device == device) && h.member {
                        Some("member_removed")
                    } else {
                        Some("left_group")
                    }
                }
            };
            if let (Some(cause), Some(_)) = (cause, rec.up_ix) {
                self.lower(link, rec, ix, &a.call, current, cause);
            }
        }
        for m in &a.roster.members {
            if m.peer != self.shared.cfg.me
                && a.planned.contains(&m.peer)
                && !a.gate.met.contains(&m.device)
                && !a.gate.other_call.contains(&m.peer)
                && v.leaves.iter().any(|l| l.device == m.device)
            {
                reach.coming.insert(m.device.to_string());
            }
        }
        reach.at = a.gate.reach.as_ref().map_or(0, |r| r.at);
        if v.state == CallGroupState::In && a.gate.reach.as_ref() != Some(&reach) {
            reach.at += 1;
            a.gate.reach = Some(reach.clone());
            turn.reach = Some(reach);
        }
        let me = &self.shared.cfg.me;
        // Let in is not there yet: a busy device reads its Welcome half a minute later.
        let is_here = |m: &RosterMember| a.gate.met.contains(&m.device);
        let mut others = a.roster.members.iter().filter(|m| m.peer != *me);
        let coming = v.state == CallGroupState::In
            && a.attendees.iter().any(|p| p != me)
            && !others.any(|m| a.attendees.contains(&m.peer) && is_here(m));
        if a.gate.coming.replace(coming) != Some(coming) {
            let _ = a.call.coming(coming);
        }
        if v.state == CallGroupState::In {
            // Alone in the group, no other can commit at the same time: whoever attends
            // is let in at once, over the mesh, while the link to them is dialled.
            // Otherwise they ask over that link, and it goes by turns.
            let alone = v.leaves.len() == 1;
            for m in &a.roster.members {
                if a.attendees.contains(&m.peer)
                    && !v.leaves.iter().any(|l| l.device == m.device)
                    && a.gate.looked.insert(m.peer.clone())
                {
                    if alone {
                        turn.let_in
                            .push((Arc::clone(&m.member), Arc::clone(&m.device)));
                    }
                    turn.look
                        .push((m.peer.clone(), Arc::clone(&m.member), Arc::clone(&m.device)));
                }
            }
        }
        // Every connected peer said it opens this epoch, on whichever link.
        let all_open = |e: u64| {
            current.keys().all(|p| {
                links
                    .values()
                    .any(|r| r.peer == *p && r.heard.is_some_and(|h| h.epoch >= e))
            })
        };
        self.choose_epoch(a, &v, now, all_open, &mut turn);
        Some(turn)
    }

    /// The epoch own streams are sealed at: the first this node holds, at once;
    /// a later one when every connected peer opens it or after
    /// [`ADDED_EPOCH_FOR`]. With a removal held it is [`OLD_EPOCH_FOR`] from the removal,
    /// and when it is over nothing is sealed at an epoch the removed member
    /// opens.
    fn choose_epoch(
        &self,
        a: &mut Active,
        v: &CallGroupView,
        now: Instant,
        all_open: impl Fn(u64) -> bool,
        turn: &mut Turn,
    ) {
        let gate = &mut a.gate;
        let keyed = v.keyed_epoch();
        if gate.own.is_some() {
            for m in &v.removing {
                gate.removed.entry(Arc::clone(m)).or_insert((now, None)).1 = None;
            }
            for (m, (_, realised)) in &mut gate.removed {
                if !v.removing.contains(m) {
                    realised.get_or_insert(v.epoch);
                }
            }
        }
        match (gate.own, keyed) {
            // An epoch with a removed member in it is not started at.
            (None, Some(e)) if v.removing.is_empty() => {
                gate.own = Some(e);
                let _ = a.call.use_epoch(e);
                turn.epoch_began = true;
                lock(&gate.first)
                    .member_ms
                    .get_or_insert_with(|| since_ms(gate.joined));
                if std::mem::take(&mut gate.announce) {
                    self.shared.bump(token::STARTED);
                    turn.events.push(WireEvent::Started {
                        at_ms: self.shared.cfg.clock.now_ms(),
                    });
                }
            }
            (Some(own), Some(e)) if e > own => {
                let since = match gate.next {
                    Some((n, at)) if n == e => at,
                    _ => {
                        gate.next = Some((e, now));
                        now
                    }
                };
                let until = match gate.first_held() {
                    Some(removal) => removal.min(since) + OLD_EPOCH_FOR,
                    None => since + ADDED_EPOCH_FOR,
                };
                if now >= until || all_open(e) {
                    gate.own = Some(e);
                    gate.next = None;
                    let _ = a.call.use_epoch(e);
                    turn.epoch_began = true;
                } else {
                    turn.look_at(until);
                }
            }
            _ => {}
        }
        // Each removal has its own time: one that the epoch in use realised is
        // done with, whatever came after it.
        let own = gate.own;
        gate.removed
            .retain(|_, (_, realised)| realised.is_none_or(|e| own.is_none_or(|own| own < e)));
        let over = gate.first_held().map(|r| r + OLD_EPOCH_FOR);
        if let Some(at) = over.filter(|at| *at > now) {
            turn.look_at(at);
        }
        let hold = over.is_some_and(|at| at <= now);
        if hold != gate.holding {
            gate.holding = hold;
            let _ = a.call.hold_media(hold);
        }
    }

    /// Do what a look asked for. Nothing here waits.
    fn do_turn(&self, turn: Turn) {
        for e in turn.events {
            self.shared.event(e);
        }
        if let Some(cause) = turn.end {
            self.shared.bump(cause);
            let mine = lock(&self.shared.state)
                .active
                .as_mut()
                .filter(|a| a.run == turn.run)
                .map(|a| a.left = Some(cause));
            if mine.is_some() {
                let _ = self.end_with(false);
            }
            return;
        }
        let at = lock(&self.shared.state)
            .active
            .as_ref()
            .map(|a| (a.room.clone(), a.call.call_id(), Arc::clone(&a.gate.groups)));
        let Some((room, call, groups)) = at else {
            return;
        };
        if let Some(ml) = lock(&self.shared.media_links).clone() {
            let mut have = lock(&self.shared.wanted);
            for p in &turn.release {
                if have.remove(p) {
                    ml.release(p);
                }
            }
            for p in &turn.want {
                if have.insert(p.clone()) {
                    ml.want(p, &room);
                }
            }
        }
        if turn.epoch_began {
            // In a task of its own: nobody who waits to be let in, and no
            // key that waits to be handed on, waits for what the store says
            // of keeping.
            let (wire, room, run) = (self.clone(), room.clone(), turn.run);
            tokio::spawn(async move { wire.read_keeping(run, &room).await });
        }
        if turn.let_in.is_empty() && turn.reach.is_none() && turn.look.is_empty() {
            return;
        }
        let wire = self.clone();
        tokio::spawn(async move {
            if let Some(r) = turn.reach {
                groups.reach(&room, call, r).await;
            }
            for (member, device) in turn.let_in {
                groups.let_in(&room, call, &member, &device).await;
            }
            for (peer, member, device) in turn.look {
                let can = groups.can_be_let_in(&room, &member, &device).await;
                wire.looked(turn.run, peer, can);
            }
        });
    }

    /// Read again what the room says of keeping, as an epoch begins. A store
    /// that cannot say now changes nothing: the last answer stands until the
    /// next epoch, and that is counted. A store that has not said anything
    /// in this call is not counted: no answer stands, and the host was told.
    async fn read_keeping(&self, run: u64, room: &RoomRef) {
        let read = self.shared.cfg.members.stream_keeping(room).await;
        let mut g = lock(&self.shared.state);
        let Some(a) = g.active.as_mut().filter(|a| a.run == run) else {
            return;
        };
        if let Ok(keeping) = read {
            a.keeping_read = true;
            let _ = a.call.room_keeping(keeping);
            return;
        }
        let stands = a.keeping_read;
        drop(g);
        if stands {
            self.shared.bump(token::KEEPING_NOT_READ);
        }
    }

    /// What was read of an attendee's KeyPackage: none is told to the host, and
    /// no answer is asked for again at the next look.
    fn looked(&self, run: u64, peer: PeerRef, can: Option<bool>) {
        let mut g = lock(&self.shared.state);
        let Some(a) = g.active.as_mut().filter(|a| a.run == run) else {
            return;
        };
        match can {
            Some(true) => {}
            None => {
                a.gate.looked.remove(&peer);
            }
            Some(false) => {
                drop(g);
                self.shared.bump(token::NO_KEY_PACKAGE);
                self.shared.event(WireEvent::Call {
                    at_ms: self.shared.cfg.clock.now_ms(),
                    event: CallEvent::PeerMustUpdate { peer },
                });
            }
        }
    }

    /// Take a link out of the call. It is held on: the peer may come back.
    fn lower(
        &self,
        link: LinkHandle,
        rec: &mut LinkRec,
        ix: MemberIx,
        call: &Call,
        current: &mut HashMap<PeerRef, LinkHandle>,
        cause: &'static str,
    ) {
        rec.up_ix = None;
        rec.early.clear();
        *lock(&rec.bound) = None;
        let id = CallLinkId(link.0);
        lock(&self.shared.control).remove(&id);
        if current.get(&rec.peer) == Some(&link) {
            current.remove(&rec.peer);
        }
        let _ = call.link_event(LinkEvent::Down {
            m: ix,
            link: id,
            cause,
        });
    }

    /// Bring a held link into the call as the leg of the member at `ix`.
    fn raise(
        &self,
        link: LinkHandle,
        rec: &mut LinkRec,
        ix: MemberIx,
        call: &Call,
        current: &mut HashMap<PeerRef, LinkHandle>,
    ) {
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
        let pictures = rec.pictures.clone().map(|p| p as SharedPictureOut);
        let up = LinkEvent::Up {
            m: ix,
            link: id,
            rx,
            tx_key: CallHopKey::from_bytes(*keys.seal.as_bytes()),
            link_id: rec.link_id,
            tx_counter: rec.hop.clone(),
            out,
            pictures,
            path: leg_path(rec.path),
            opened_ms: rec.dial_ms,
        };
        if call.link_event(up).is_err() {
            self.shared.refuse("call_link_event_refused");
            return;
        }
        rec.up_ix = Some(ix);
        *bound = Some(call.clone());
        drop(bound);
        // What the peer said on the leg before it was up here.
        for m in rec.early.drain(..) {
            call.on_control(ix, &m);
        }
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
            if let Some(r) = next.and_then(|n| g.links.get_mut(&n)) {
                r.up_ix = None;
            }
            next.is_some()
        } else {
            false
        };
        drop(g);
        lock(&self.shared.control).remove(&CallLinkId(link.0));
        if let (Some(call), Some(m)) = (call, ix) {
            let _ = call.link_event(LinkEvent::Down {
                m,
                link: CallLinkId(link.0),
                cause: "link_closed",
            });
        }
        if successor {
            self.take_turn();
        } else {
            self.shared.moved.notify_one();
        }
    }

    /// A `Frame::Call` arrived on an attributed link.
    pub fn on_call_frame(&self, link: LinkHandle, bytes: &[u8]) {
        let (call, ix) = {
            let mut g = lock(&self.shared.state);
            let State { links, active, .. } = &mut *g;
            let Some(rec) = links.get_mut(&link) else {
                self.shared.refuse(token::FRAME_UNKNOWN_LINK);
                return;
            };
            if let Some(hello) = Hello::decode(bytes) {
                match hello {
                    Ok(h) => {
                        // Its first word on this link: what this end said before
                        // may have come when its call did not have the link yet
                        // and is lost. Said once more; a member's hello is not
                        // repeated otherwise.
                        if rec.heard.is_none() {
                            rec.said = None;
                        }
                        rec.heard = Some(h);
                        rec.asks = !h.member;
                        drop(g);
                        self.take_turn();
                    }
                    Err(e) => self.shared.refuse(e.token()),
                }
                return;
            }
            if let Some(a) = active.as_ref().filter(|_| rec.up_ix.is_none()) {
                // The peer brought its end up first: kept until this end is.
                if rec.heard.is_some_and(|h| h.group == a.gate.group)
                    && rec.early.len() < EARLY_FRAMES
                {
                    rec.early.push(bytes.to_vec());
                    return;
                }
            }
            // The member index is read from the roster now, not kept from when
            // the link was announced: a roster change can shift indexes.
            let ix = active
                .as_ref()
                .and_then(|a| rec.up_ix.and_then(|_| a.roster.index_of(&rec.peer)));
            (active.as_ref().map(|a| a.call.clone()), ix)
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

    /// Publish a track and keep it from its first unit: the sealed units as
    /// they are sent, for this member alone to read back. Where the room
    /// forbids keeping, this node could not read what the room says, or it
    /// has nowhere to keep, the track is published all the same and
    /// [`CallEvent::KeepingStopped`] names why.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub async fn publish_track_kept(
        &self,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
    ) -> Result<StreamId, CallWireError> {
        self.need_call()?
            .publish_kept(codecs, framing, kind)
            .await
            .map_err(CallWireError::Call)
    }

    /// Keep an own stream from its next unit on, or stop keeping it at once.
    /// [`CallEvent::Keeping`] or [`CallEvent::KeepingStopped`] follows.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn keep_track(&self, stream: StreamId, on: bool) -> Result<(), CallWireError> {
        self.need_call()?
            .keep(stream, on)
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

    /// The viewer looks at `stream`, or no longer does. Where the stream's
    /// pictures come as streams of a link, the end they come from sends its
    /// base layer before the base layers of the others. That end is told on
    /// the link's sealed channel, and nobody else is.
    ///
    /// # Errors
    /// [`CallWireError`].
    pub fn look_at_track(&self, stream: StreamId, on: bool) -> Result<(), CallWireError> {
        self.need_call()?
            .look_at(stream, on)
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
            let call = a.call.clone();
            g.links.values_mut().for_each(|r| r.off_roster = false);
            call
        };
        self.shared.roster_moved();
        let r = call.roster_changed(roster).map_err(CallWireError::Call);
        // A link held since before its peer was on the roster is read again.
        self.take_turn();
        r
    }

    /// Who attends now.
    ///
    /// # Errors
    /// [`CallWireError`]. A list of more than [`MAX_ATTENDEES`] is refused as
    /// [`CoreError::TooManyAttendees`], and the list before it stands.
    pub fn set_call_attendees(&self, attendees: Vec<PeerRef>) -> Result<(), CallWireError> {
        // A list the call would not take is refused here, by name and before
        // anything moves: the call can only count it, and by then this node
        // would have asked for the links of a list that does not stand.
        if attendees.len() > MAX_ATTENDEES {
            self.shared.refuse(CoreError::TooManyAttendees.token());
            return Err(CallWireError::Core(CoreError::TooManyAttendees));
        }
        let (call, room, skip) = {
            let mut g = lock(&self.shared.state);
            let a = g.active.as_mut().ok_or(CallWireError::NoCall)?;
            if a.attendees != attendees {
                // The host's word moved: a member that was in another call may
                // be in this one now.
                a.attendees.clone_from(&attendees);
                a.planned = planned_links(&self.shared.cfg.me, &attendees);
                a.gate.other_call.clear();
                a.gate.looked.clear();
            }
            (a.call.clone(), a.room.clone(), a.gate.other_call.clone())
        };
        self.sync_media(&attendees, &skip, Some(&room));
        let r = call.set_attendees(attendees).map_err(CallWireError::Call);
        self.shared.roster_moved();
        self.take_turn();
        r
    }

    /// The links of this device's old network are closed. A member that said on one of them
    /// that it is in another call may have come over since, and has no link to say so on: a
    /// link to it is asked for again. On its hello it is as before.
    pub fn network_changed(&self) {
        let (room, wanted) = {
            let mut g = lock(&self.shared.state);
            let Some(a) = g.active.as_mut() else { return };
            if a.gate.other_call.is_empty() {
                return;
            }
            a.gate.other_call.clear();
            (a.room.clone(), a.attendees.clone())
        };
        self.sync_media(&wanted, &HashSet::new(), Some(&room));
        self.take_turn();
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
            self.sync_media(&[], &HashSet::new(), None);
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

/// Say this end's hello on a link where it changed, or where this end still asks
/// to be let in and asked long enough ago.
fn say_hello(rec: &mut LinkRec, mine: Hello, now: Instant, turn: &mut Turn, gate: &Gate) {
    let due = match rec.said {
        Some((said, at)) if said == mine => {
            if mine.member {
                return;
            }
            at + ASK_AGAIN_EVERY
        }
        _ => now,
    };
    if due > now {
        turn.look_at(due);
        return;
    }
    let frame = Frame::Call {
        bytes: mine.encode(),
    };
    match rec.frames_out.try_send(frame) {
        Ok(()) => {
            rec.said = Some((mine, now));
            if !mine.member {
                lock(&gate.first)
                    .knocked_ms
                    .get_or_insert_with(|| since_ms(gate.joined));
                turn.look_at(now + ASK_AGAIN_EVERY);
            }
        }
        Err(mpsc::error::TrySendError::Full(_)) => turn.look_at(now + HELLO_RETRY),
        // The link closed; the runtime says so.
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

/// What a start came to.
enum Begun {
    /// Running, in the call's group.
    Started,
    /// Waiting, for this reason.
    Wait(&'static str),
}

/// Follow the call's group while the start `run` is the running call.
async fn run_group(wire: CallWire, run: u64, mut view: watch::Receiver<CallGroupView>) {
    loop {
        let again = {
            let turn = wire.group_turn(run);
            let Some(turn) = turn else { return };
            let again = turn.again;
            wire.do_turn(turn);
            again
        };
        tokio::select! {
            r = view.changed() => {
                if r.is_err() { return }
                if let Some(call) = wire.call() {
                    let _ = call.group_moved();
                }
            }
            () = wire.shared.moved.notified() => {}
            () = async {
                match again {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

enum Ask {
    Member,
    NotMember,
    Wait(&'static str),
}

/// The running call's feed from the node: the budget every [`GAUGE_EVERY`],
/// each link's round trip and queue age every [`LEG_GAUGE_TICKS`] ticks, and the
/// refusals the call made, put on the timestamped feed. Ends with the call: it
/// is started under the state's lock, with the call it is for not yet in the
/// state, and must find it there at its first read.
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
