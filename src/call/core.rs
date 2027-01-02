//! The call core: ONE pure core for a call.
//!
//! Events in, actions out, time passed in, every table bounded. It composes
//! what the other modules are:
//!
//! - [`Bindings`]: the bound chunk keys. A binding's
//!   publisher is asked about through [`CoreOut::AskMember`] and answered with
//!   [`CoreIn::Member`] (a member, not a member, or not yet). A binding waits in
//!   the bounded pending table meanwhile, and the chunks of its stream are
//!   counted unbound and dropped: chunks never wait.
//! - [`keys`](super::keys): the key per stream and epoch of the call's MLS
//!   group ([`CallKeys`]). A missing key is a wait.
//! - [`Sender`] and [`ReceiveStage`]: the two media pipelines.
//! - [`RoomTree`]: who relays whose media to whom. The
//!   core feeds it links, estimates, bound publishers, the roster, attendees and
//!   every chunk, and executes its `Send`, `Forward`, `OwnTargets` and
//!   `Subscribed`.
//!
//! **The roster.** The host gives members with their 32-byte identity
//! thumbprints and verifying keys. The core sorts them bytewise by thumbprint
//! before indexing, so every member indexes identically
//! ([`CallCore::roster_order`]). When a change moves a continuing member's index
//! the tables keyed by index are rebuilt, and bindings are learned again from
//! the re-announcements.
//!
//! **Revocation.** A member the roster drops loses its bindings and its links at
//! once. The call group's next epoch is made without it, every publisher moves its
//! own streams there ([`HostCmd::UseEpoch`]), and the removed member never holds a
//! key of that epoch. Until such an epoch stands own media may be held
//! ([`HostCmd::HoldMedia`]).
//!
//! Chunks and bytes: the core never touches a link. It names links by
//! [`LinkId`], emits [`CoreOut::Pace`] for a chunk and [`CoreOut::Control`] for a
//! control message, and the driver does the sealing for the hop and the sending.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use ciris_crypto::composite::CompositePublicKey;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::auth::{
    stream_id, Accepted, AuthError, BacklogStamp, BindingSigner, Bindings, ChunkSigner, CodecMap,
    EndStatement, Framing, MemberAnswer, Profile, SignedEnd, StreamKeyBinding, StreamKind,
    BINDING_REANNOUNCE_MS, FINAL_SEQ_NONE,
};
use super::fair::{Others, Say, Shares, Steady, Told, LEAST_TARGET_BPS};
use super::fragment::max_frame_len;
use super::inner::HopKey;
use super::kept::{self, Keeping, Kept, RoomKeeping};
use super::keys::CallKeys;
use super::picture::{rank, PictureMark};
use super::port::{wire_bytes, Lane, LinkId, PaceUnit};
use super::recv::{Ctx, LinkRx, ReceiveStage, RecvOut, Route};
use super::send::{class_of, MediaFrame, OwnStream, SealedUnit, Sender, SliceEnd};
use super::tree::{RoomTree, RosterEntry, RosterView, TreeConfig, TreeIn, TreeOut};
use super::types::{
    CallId, CodecClass, Layer, LayerPolicy, MemberIx, ReceivedFrame, Role, RoomRef, StreamId,
};
use super::wire::{
    binding_name, decode, encode, BindingName, BindingNames, CallFrame, Carries, LooksAt,
    PictureMissing, PictureRoom, Wants, BASE_FRAME_BUDGET, CHUNK_OVERHEAD, LARGE_FRAME_BUDGET,
    TAG_LEN,
};
use crate::mesh::budget::LineReading;
use crate::store_port::PeerRef;

/// Members one call attends at once: as many as the room's roster names. Up to
/// [`super::cut::CELL`] of them every pair is linked; above that
/// [`super::cut`] says who links to whom.
pub const MAX_ATTENDEES: usize = MAX_ROSTER;
/// How long a chunk of video may take on a line with a limit, in milliseconds.
pub const CHUNK_MS: f64 = 10.0;
/// What is passed on for others is counted over at least this long (ms), and an own
/// picture was sent of late if it was within it.
const PASSED_OVER_MS: u64 = 1_000;
/// As long as what is passed on for others is less than this of what the line leaves
/// media, the rest is this node's own picture, and that gives way.
const OWN_GIVES: f64 = 0.7;
/// Where less than this of what went out was media it was sound alone, and no measure for
/// a picture that starts. In the small pieces an older node needs it is half.
const MEDIA_SHARE_LEAST: f64 = 0.4;
/// The least time between two words that a picture of one stream did not come.
const PICTURE_MISSING_EVERY_MS: u64 = 500;
/// The media bytes sealed in one go, some half a millisecond of work.
const SLICE_BYTES: usize = 64 << 10;
/// Members of the room's roster.
pub const MAX_ROSTER: usize = 256;

// Bindings by name ([`BindingNames`]), in a call larger than one cell.

/// A new binding of this node's own goes whole to this many of its links, and
/// by name to the others: they take it from those, and the publisher's line
/// carries three copies, not one for each link.
const OWN_BINDING_WHOLE: usize = 3;
/// How long after that the other links are told its name. Whoever has not got
/// it from a neighbour by then asks its publisher.
const OWN_NAMES_AFTER_MS: u64 = 1_000;
/// How long a binding asked for by name may take before the next member that
/// holds it is asked.
const NEEDS_AGAIN_MS: u64 = 1_000;
/// How often a binding is asked for before it is given up. Named again by
/// anybody, it is asked for again.
const NEEDS_TRIES: u8 = 6;
/// Bindings lacked at one time, and the members remembered as holding one.
const MAX_LACKED: usize = super::auth::MAX_STREAMS;
const LACK_HOLDERS: usize = 8;
/// How long the end of a new link has to say what it takes before it is sent
/// every binding whole, as a build that knows no names is.
const VOUCH_WHOLE_AFTER_MS: u64 = 2_000;
/// How long a name stays after its binding was replaced: a signed end is held
/// under no stream, and is still asked for.
const NAME_KEPT_MS: u64 = 30_000;
/// How long a peer's link may be gone before the attendee is reported lost.
pub const ATTENDEE_LOST_AFTER_MS: u64 = 5_000;
/// How long with no link to anyone, while others attend, before the call is
/// reported stranded.
pub const STRANDED_AFTER_MS: u64 = 5_000;
/// The same while nobody who attends has been heard in the call: they are let in, and on
/// their way. As long as one who waits to be let in may wait.
pub const STRANDED_AFTER_COMING_MS: u64 = 60_000;
/// How long after a signed end the truncation verdict is taken: the reorder
/// window's ceiling.
pub const END_VERDICT_AFTER_MS: u64 = super::recv::REORDER_WINDOW_MAX_MS;
/// Ended streams awaiting their verdict.
pub const MAX_ENDING: usize = 32;
/// Streams this node remembers that somebody looks at: its own viewer, and each
/// child's.
pub const MAX_LOOKS: usize = 1_024;
/// Rows of per-leg stats one snapshot holds.
pub const CALL_LEG_ROWS_MAX: usize = 64;
/// Rows of per-stream stats one snapshot holds.
pub const CALL_STREAM_ROWS_MAX: usize = 64;
/// How long a stream's counters stay readable after it ended, so a short
/// session is still read.
pub const STREAM_STATS_KEEP_MS: u64 = 30_000;
/// How often the stats roll: bitrates are the bytes of the last such window.
pub const STATS_ROLL_MS: u64 = 1_000;

// ------------------------------------------------------------ what a call counts

/// Where a leg's packets travel, as the link layer sees it. The call crate does
/// not depend on the mesh, so the mesh's own path kind is mapped onto this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegPath {
    /// A punched point-to-point path.
    Direct,
    /// Through at least one transport node.
    Forwarded {
        /// Hops to the peer.
        hops: u8,
    },
    /// One hop over a shared interface.
    Neighbour,
    /// The layer cannot tell.
    Unknown,
}

impl LegPath {
    /// A stable lowercase name, with no hop count.
    pub const fn as_str(self) -> &'static str {
        match self {
            LegPath::Direct => "direct",
            LegPath::Forwarded { .. } => "forwarded",
            LegPath::Neighbour => "neighbour",
            LegPath::Unknown => "unknown",
        }
    }
}

/// One live leg of the call: the link to one member, read once a second.
#[derive(Debug, Clone, PartialEq)]
pub struct LegStats {
    /// The member on the far end.
    pub member: PeerRef,
    /// The link's id (the runtime's handle, never an address).
    pub link: u64,
    /// The stream last heard on this leg, if any.
    pub stream: Option<StreamId>,
    /// The path the leg travels.
    pub path: LegPath,
    /// How long the leg has been up, in milliseconds.
    pub up_for_ms: u64,
    /// How long the media link took to open from its dial, if the runtime
    /// dialled it.
    pub opened_ms: Option<u64>,
    /// The last smoothed round trip the host gave, in milliseconds.
    pub rtt_ms: Option<f64>,
    /// The last queueing delay the host gave for this leg, in milliseconds.
    pub queue_ms: Option<f64>,
    /// Plaintext payload bits per second sent on the leg in the last window.
    pub send_bps: u64,
    /// Plaintext payload bits per second received on the leg in the last
    /// window.
    pub recv_bps: u64,
    /// Datagrams the link lost (gaps in its sequence numbers), since it came up.
    pub datagrams_lost: u64,
    /// Datagrams refused as replays or as behind the newest, since it came up.
    pub datagrams_replayed: u64,
    /// Frames dropped whole because a fragment never came, on the streams last
    /// heard on this leg.
    pub frames_lost: u64,
    /// Chunks skipped by the reorder window, on the streams last heard on this
    /// leg.
    pub chunks_skipped: u64,
    /// RFC 3550 interarrival jitter against the publishers' signed source time,
    /// in milliseconds.
    pub jitter_ms: Option<f64>,
    /// The reorder window of the stream last heard, in milliseconds.
    pub reorder_window: u32,
    /// The layer class byte of the chunk last heard.
    pub codec: Option<u8>,
    /// Time the leg's media was paused for a key removal pending commit. Filled
    /// by the MLS key plane; 0 until then.
    pub paused_ms: u64,
    /// Sends the media link refused as congested, since it opened. Filled by
    /// the runtime (the call crate does not see the link); 0 here.
    pub media_congested: u64,
    /// Inbound datagrams the media link shed because its queue was full. Filled
    /// by the runtime; 0 here.
    pub media_in_shed: u64,
}

/// One stream of the call, own or received.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamStats {
    /// The stream.
    pub stream: StreamId,
    /// This node publishes it.
    pub own: bool,
    /// Who publishes it.
    pub publisher: PeerRef,
    /// Media or a share.
    pub kind: StreamKind,
    /// The layer class of the last chunk.
    pub codec_class: CodecClass,
    /// The layer class byte, as the chunk header carries it.
    pub codec_id: Option<u8>,
    /// The epoch of the last chunk.
    pub epoch: u64,
    /// Chunks sent, or heard and opened.
    pub chunks: u64,
    /// Media payload bytes of those chunks.
    pub bytes: u64,
    /// Frames sent, or delivered whole.
    pub frames: u64,
    /// Frames per second times 100, read off capture or source time and never
    /// off arrival. The host's decoder is authoritative.
    pub fps_x100: u32,
    /// Keyframe requests made to the encoder (own streams).
    pub keyframes_wanted: u64,
    /// Own: frames dropped at the source past their deadline. Received: chunks
    /// the reorder window skipped.
    pub skipped: u64,
    /// Chunks that arrived after their slot was released or skipped.
    pub late: u64,
    /// Second copies dropped.
    pub duplicates: u64,
    /// Received: frames dropped whole because a fragment never came.
    pub frames_incomplete: u64,
    /// The highest layer cell sent or heard.
    pub top_layer: Layer,
    /// The signed end left chunks that never all arrived.
    pub truncated: bool,
    /// When the stream started here, on the call clock.
    pub since_ms: u64,
    /// When it ended, on the call clock, if it did.
    pub ended_at_ms: Option<u64>,
}

/// What one stream came to, in a call's summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTotals {
    /// Media or a share.
    pub kind: StreamKind,
    /// The layer class.
    pub codec_class: CodecClass,
    /// Chunks.
    pub chunks: u64,
    /// Media payload bytes.
    pub bytes: u64,
    /// Frames.
    pub frames: u64,
    /// Skipped.
    pub skipped: u64,
    /// The signed end left chunks that never all arrived.
    pub truncated: bool,
}

/// Milliseconds a call's legs spent on each kind of path.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LegMs {
    /// On a punched direct path.
    pub direct: u64,
    /// Forwarded through a transport node.
    pub forwarded: u64,
    /// One hop over a shared interface.
    pub neighbour: u64,
    /// On a path the layer could not name.
    pub unknown: u64,
}

/// The way to the first sound, each step in milliseconds after the host's join
/// was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FirstSound {
    /// The first hello that asks to be let in was sent; `None` where this node
    /// held its leaf from the start.
    pub knocked_ms: Option<u64>,
    /// This node held a leaf of the call group and a key of it.
    pub member_ms: Option<u64>,
    /// The first frame of another member was opened.
    pub heard_ms: Option<u64>,
}

/// What a call came to, carried on `WireEvent::Ended`.
#[derive(Debug, Clone, PartialEq)]
pub struct CallSummary {
    /// The id of the call.
    pub call_id: CallId,
    /// The room.
    pub room: RoomRef,
    /// Why it ended: `call_end_host`, `call_end_left`, `call_end_backgrounded`,
    /// `call_not_a_member`, `call_start_failed`, `call_not_let_in` (nobody let
    /// this node into the call group in time), `call_group_left` (its leaf was
    /// removed) or `call_group_stranded` (it cannot follow the group's line).
    pub cause: &'static str,
    /// When the call started, on the node clock.
    pub started_at_ms: u64,
    /// When it ended, on the node clock.
    pub ended_at_ms: u64,
    /// Distinct members a leg was up to.
    pub members_seen: u16,
    /// Legs that came up.
    pub legs_up: u32,
    /// Legs that went down.
    pub legs_down: u32,
    /// Leg time by path kind.
    pub leg_ms_by_path: LegMs,
    /// Times a leg's path changed.
    pub path_changes: u32,
    /// Times a stream failed over to another parent.
    pub failovers: u64,
    /// Time with attendees to reach and a link to none, once it was reported
    /// stranded.
    pub stranded_ms: u64,
    /// Time own media was held because a member was removed from the room and no
    /// epoch of the call group without it stood yet.
    pub paused_ms: u64,
    /// How long the way to the first sound took.
    pub first_sound: FirstSound,
    /// Times this node's own streams rolled to a new key.
    pub key_rolls: u32,
    /// The epoch this node's own streams were sealed at last.
    pub last_epoch: u64,
    /// Own streams, each as last counted.
    pub own: Vec<StreamTotals>,
    /// Received streams, each as last counted.
    pub received: Vec<StreamTotals>,
    /// Keyframe requests made to the encoder.
    pub keyframes_wanted: u64,
    /// The last encoder target the budget gave, bits per second.
    pub target_bitrate_last_bps: Option<u64>,
    /// Frames dropped because the host was behind.
    pub frames_dropped_host_behind: u64,
    /// Every counter the call held at the end, after the drain.
    pub counts: BTreeMap<&'static str, u64>,
}

/// A call event and when it happened on the node clock.
#[derive(Debug, Clone, PartialEq)]
pub struct TimedEvent {
    /// When, in milliseconds on the call's clock.
    pub at_ms: u64,
    /// What.
    pub event: CallEvent,
}

/// Keep at most `max` rows; the second value is how many were cut.
pub fn capped<T>(mut rows: Vec<T>, max: usize) -> (Vec<T>, u64) {
    let over = rows.len().saturating_sub(max);
    rows.truncate(max);
    (rows, over as u64)
}

/// A byte counter read once a window: the bitrate is the bytes of the last
/// window.
#[derive(Debug, Default, Clone, Copy)]
struct Meter {
    mark_total: u64,
    mark_at: u64,
    bps: u64,
}

impl Meter {
    fn starting(total: u64, now_ms: u64) -> Self {
        Self {
            mark_total: total,
            mark_at: now_ms,
            bps: 0,
        }
    }

    fn roll(&mut self, total: u64, now_ms: u64) {
        let ms = now_ms.saturating_sub(self.mark_at);
        if ms == 0 {
            return;
        }
        self.bps = total
            .saturating_sub(self.mark_total)
            .saturating_mul(8_000)
            .checked_div(ms)
            .unwrap_or(0);
        self.mark_total = total;
        self.mark_at = now_ms;
    }
}

/// The leg to one member.
struct LegRec {
    link: LinkId,
    path: LegPath,
    up_at_ms: u64,
    opened_ms: Option<u64>,
    rtt_ms: Option<f64>,
    queue_ms: Option<f64>,
    /// What the far end takes, and the least of its other links ([`Carries`]),
    /// once it said so.
    carries: Option<(usize, usize)>,
    /// What this node last said to it of its own other links.
    said: Option<usize>,
    /// The far end said it reads a picture that comes as a stream.
    pictures: bool,
    /// The far end said its asks are whole: it is of a build that lists
    /// bindings by name.
    names: bool,
    /// It was told what this node holds, as every new link is.
    vouched: bool,
    /// Bindings given to it by name: since when, and how many.
    gave: (u64, u32),
    tx_total: u64,
    tx: Meter,
    rx: Meter,
}

/// A binding this node was told of by name and does not hold.
struct Lack {
    /// The members that said they hold it, in the order they said so.
    holders: Vec<MemberIx>,
    /// Which of them was asked last.
    at: usize,
    /// When, and how long the answer may take from then. A binding that came
    /// and waits for the store has the time a binding waits.
    asked_ms: u64,
    wait_ms: u64,
    /// How often it was asked for.
    tries: u8,
}

/// How a binding is said to the end of a link.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Says {
    /// The binding itself.
    Whole,
    /// Its name; the end asks for it if it lacks it.
    Names,
    /// Nothing yet: the link is new, and its end is told everything this node
    /// holds as soon as it has said what it takes.
    Later,
}

/// What the core remembers of a stream beyond its counters.
struct StreamMeta {
    publisher: PeerRef,
    kind: StreamKind,
}

// ------------------------------------------------------------- the host's view

/// One roster member as the host gives it.
#[derive(Clone, Debug)]
pub struct RosterMember {
    /// The member's identity reference.
    pub peer: PeerRef,
    /// The member's 32-byte identity thumbprint. The roster is indexed by it.
    pub thumbprint: [u8; 32],
    /// The key the member's device signs its stream bindings with.
    pub key: Box<CompositePublicKey>,
    /// The device: the reference of the key its leaf of the call group is vouched
    /// by.
    pub device: Arc<str>,
    /// Who that key signs as: its person, an agent itself, a private room's
    /// voice. It is the `sub` of the device's KeyPackage rows.
    pub member: Arc<str>,
}

/// The room's roster as the host gives it.
#[derive(Clone, Debug, Default)]
pub struct Roster {
    /// Monotone: an older version is ignored.
    pub version: u64,
    /// The members, in any order. At most [`MAX_ROSTER`].
    pub members: Vec<RosterMember>,
}

impl Roster {
    /// The index `peer` has once the roster is sorted bytewise by thumbprint:
    /// the same index every member gives it.
    pub fn index_of(&self, peer: &PeerRef) -> Option<MemberIx> {
        let mut sorted: Vec<&RosterMember> = self.members.iter().collect();
        sorted.sort_by_key(|m| m.thumbprint);
        let at = sorted.iter().position(|m| &m.peer == peer)?;
        u32::try_from(at).ok()
    }
}

/// What the host hands the call to start it.
pub struct CallStart {
    /// The room.
    pub room: RoomRef,
    /// The id of the call.
    pub call_id: CallId,
    /// This node's identity reference: the binding's publisher.
    pub me: PeerRef,
    /// Signs this node's bindings.
    pub signer: Arc<dyn BindingSigner + Send + Sync>,
    /// The epoch this node's own streams are sealed at from the start; `None`
    /// where this node is not in the call group yet ([`HostCmd::UseEpoch`]).
    pub epoch: Option<u64>,
    /// The roster.
    pub roster: Roster,
    /// Who has joined, the host's reading of its rows.
    pub attendees: Vec<PeerRef>,
    /// Offer to relay other members' streams.
    pub relay: bool,
    /// The default receive policy.
    pub layers: LayerPolicy,
    /// This node reads a picture that comes as a stream of a link
    /// ([`super::picture`]), and says so to each leg. `false` where the link
    /// layer has no streams, or the host turned them off.
    pub pictures: bool,
}

/// Why a call could not start or a roster could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CoreError {
    /// The roster is over [`MAX_ROSTER`].
    #[error("the roster is over {MAX_ROSTER} members")]
    RosterTooLarge,
    /// Two members have one thumbprint, or one identity twice.
    #[error("the roster names a member twice")]
    DuplicateMember,
    /// This node is not on the roster.
    #[error("this node is not on the roster")]
    NotAMember,
    /// More attendees than a call holds.
    #[error("more than {MAX_ATTENDEES} attendees")]
    TooManyAttendees,
    /// The system random generator failed its health check or errored.
    #[error("the system random generator is unavailable")]
    NoRandomness,
}

impl CoreError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            CoreError::RosterTooLarge => "call_roster_too_large",
            CoreError::DuplicateMember => "call_roster_duplicate",
            CoreError::NotAMember => "call_not_a_member",
            CoreError::TooManyAttendees => "call_attendees_full",
            CoreError::NoRandomness => "call_no_randomness",
        }
    }
}

/// What a call tells the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallEvent {
    /// This node's own stream is published.
    TrackPublished {
        /// The stream.
        stream: StreamId,
    },
    /// A publish was refused, by this token.
    PublishRefused {
        /// Why.
        reason: &'static str,
    },
    /// Another member's stream is bound: its chunks can be told from forgeries.
    TrackBound {
        /// The stream.
        stream: StreamId,
        /// Who publishes it.
        publisher: PeerRef,
        /// Media or a share.
        kind: StreamKind,
    },
    /// A stream ended on its publisher's signed word.
    TrackEnded {
        /// The stream.
        stream: StreamId,
        /// The publisher left the call (not only this stream).
        leave: bool,
        /// Chunks up to the signed end never all arrived.
        truncated: bool,
    },
    /// A video frame went missing, here or at somebody who receives it: the
    /// encoder should send a keyframe.
    KeyframeWanted {
        /// The own stream.
        stream: StreamId,
    },
    /// The target of all this node's app encodes, sound and pictures together: a fair
    /// share for each copy on its own line and on the lines of those who pass it on, the
    /// narrowest of them. A lower one is told at once, a higher one step by step, after
    /// there was room for it for five seconds. The least with a picture in it is 100
    /// kbit/s; where this node's line has not even had that for twelve seconds it is 50,
    /// which means the voice alone. Once there is room again it is 100 and then 150, and
    /// waits there for the camera. There is none until a line first backs up, and until
    /// then the encoder is free.
    TargetBitrate {
        /// Bits per second; `u64::MAX` once there is no limit any more.
        bps: u64,
    },
    /// The relay tree says this node's uplink is backed up (drain, stall or
    /// stale rows): its own media is held back at the source until it clears.
    /// Fires once per episode; the frames dropped are counted as
    /// `call_own_media_withheld`.
    MediaWithheld {
        /// The own stream whose frame was first held.
        stream: StreamId,
    },
    /// An own stream is kept from here on (`on`), or no longer: the host
    /// asked for it.
    Keeping {
        /// The own stream.
        stream: StreamId,
        /// Kept from here on.
        on: bool,
    },
    /// An own stream is not kept, by this token: the room forbids it, this
    /// node has nowhere to keep it, or the keeper could not go on. The stream
    /// itself goes on.
    KeepingStopped {
        /// The own stream.
        stream: StreamId,
        /// Why, as a stable token.
        reason: &'static str,
    },
    /// What the room says of keeping, as this node read it: once when the
    /// call starts, and again when a later reading differs.
    RoomKeeping {
        /// What the room says.
        keeping: RoomKeeping,
    },
    /// The uplink cleared: own media is published again.
    MediaResumed {
        /// How long it was withheld, in call-clock milliseconds.
        withheld_ms: u64,
    },
    /// Who this node has a link to now.
    Reach {
        /// The linked members.
        linked: Vec<PeerRef>,
    },
    /// An attendee's link has been gone past [`ATTENDEE_LOST_AFTER_MS`].
    AttendeeLost {
        /// Who.
        peer: PeerRef,
    },
    /// This node's own streams rolled to a new key.
    KeyRolled {
        /// The new epoch.
        epoch: u64,
    },
    /// This node has attendees to reach and a link to none of them.
    Stranded,
    /// A leg came up: the call has a link to `peer`.
    LegUp {
        /// The member.
        peer: PeerRef,
        /// The link's id.
        link: u64,
        /// The path it travels.
        path: LegPath,
        /// How long the media link took to open from its dial, if the runtime
        /// dialled it.
        opened_ms: Option<u64>,
        /// When, on the call clock.
        at_ms: u64,
        /// The call both ends are in.
        call_id: CallId,
        /// Both ends said they are in this call's group, and the peer is a leaf
        /// of it. No leg comes up otherwise.
        call_checked: bool,
    },
    /// A member of the room this node has a link to is in another call: no leg
    /// comes up, and the link is not asked for again until this node joins
    /// again, its attendees are set again, or the peer says it is in this call.
    PeerInOtherCall {
        /// The member.
        peer: PeerRef,
    },
    /// An attendee left no KeyPackage that reached this node, so nobody here can
    /// let it into the call: its app is older than calls of this kind, or has not
    /// been started since it was updated. Told once per attendee list. It is let
    /// in as any other once its package arrives and it asks.
    PeerMustUpdate {
        /// The attendee.
        peer: PeerRef,
    },
    /// The first frame of another member was opened and is there for the host.
    FirstFrame {
        /// The stream.
        stream: StreamId,
        /// Who publishes it.
        publisher: PeerRef,
    },
    /// The largest frame the call takes now. With a node up to 47.8.0 in the call it
    /// is under 1 MB and its pieces are small: a 4K picture will not come through
    /// whole. Else it is [`super::fragment::MAX_FRAME_BYTES`].
    FrameLimit {
        /// In bytes.
        most_bytes: usize,
    },
    /// A leg went down.
    LegDown {
        /// The member.
        peer: PeerRef,
        /// The link's id.
        link: u64,
        /// How long it was up, in milliseconds.
        up_for_ms: u64,
        /// Why: `link_closed`, `replaced`, `roster_dropped`, `call_ended`,
        /// `member_removed` (its removal is held), `left_group` (it is no leaf
        /// of the call group any more) or `other_call`.
        cause: &'static str,
        /// When, on the call clock.
        at_ms: u64,
        /// The call it was a leg of.
        call_id: CallId,
    },
    /// A leg's path changed (it went direct, or fell back).
    LegPathChanged {
        /// The member.
        peer: PeerRef,
        /// The path before.
        from: LegPath,
        /// The path now.
        to: LegPath,
        /// When, on the call clock.
        at_ms: u64,
    },
}

/// A command from the host.
#[derive(Debug, Clone)]
pub enum HostCmd {
    /// Publish a track: a camera, a microphone or a share.
    Publish {
        /// The codec of each layer class the stream uses.
        codecs: CodecMap,
        /// Fragment frames or not.
        framing: Framing,
        /// Media or a share.
        kind: StreamKind,
    },
    /// Stop publishing a stream.
    Unpublish {
        /// The stream.
        stream: StreamId,
    },
    /// One encoded frame of an own stream.
    Media {
        /// The stream.
        stream: StreamId,
        /// The frame.
        frame: MediaFrame,
    },
    /// Receive another member's stream (the default is to receive every bound
    /// stream), at most `cap`.
    Subscribe {
        /// The stream.
        stream: StreamId,
        /// The most of it to take.
        cap: Option<LayerPolicy>,
    },
    /// The viewer looks at this stream, or no longer does: the end it comes from
    /// sends its base layer before the base layers of the others
    /// ([`super::picture::rank`]). Nobody but that end is told.
    LookAt {
        /// The stream.
        stream: StreamId,
        /// Whether the viewer looks at it.
        on: bool,
    },
    /// Stop handing a stream to the host. It is still relayed if asked.
    Unsubscribe {
        /// The stream.
        stream: StreamId,
    },
    /// This node's own streams are sealed at this epoch of the call group from
    /// now on. An epoch that is not above the one in use changes nothing: a
    /// stream's chunk counter starts at 0 in each epoch, so an epoch is used
    /// once.
    UseEpoch(u64),
    /// Seal nothing more (`true`), or go on (`false`): a member is removed and
    /// no epoch without it stands yet.
    HoldMedia(bool),
    /// Start or stop offering to relay.
    SetRelay(bool),
    /// Keep an own stream from its next unit on, or stop keeping it at once
    /// ([`super::kept`]). Keeping is refused by name where the room forbids it
    /// or this node has nowhere to keep; the stream goes on either way.
    Keep {
        /// The own stream.
        stream: StreamId,
        /// Keep it.
        on: bool,
    },
    /// What the room says of keeping, as the node read it from the room's
    /// rows. A room that forbids it ends the keeping of every own stream.
    RoomKeeping(RoomKeeping),
    /// Leave the call: every own stream ends on a signed word.
    Leave {
        /// The app went to the background, not away.
        backgrounded: bool,
    },
}

/// Everything that can happen to a call.
pub enum CoreIn<'a> {
    /// Time passed: a tick.
    Tick,
    /// Seal the next slice of a large frame ([`CallCore::is_sealing`]).
    Seal,
    /// The host.
    Host(HostCmd),
    /// The keeper could not take what it was handed for `stream`, or could not
    /// go on: the stream is no longer kept.
    KeepLost {
        /// The own stream.
        stream: StreamId,
        /// Why, as a stable token.
        reason: &'static str,
    },
    /// A datagram arrived on `link`.
    Media {
        /// The link.
        link: LinkId,
        /// The link layer's sequence number for it.
        link_seq: u32,
        /// The datagram.
        bytes: &'a [u8],
    },
    /// A chunk of a picture arrived as a stream of `link`
    /// ([`super::picture`]).
    Unit {
        /// The link.
        link: LinkId,
        /// The chunk: `header || inner ciphertext || trailer`.
        bytes: &'a [u8],
        /// The stream marked it as the picture's last.
        last: bool,
    },
    /// A picture that came as a stream of a link was given up before it was
    /// whole.
    PictureLost {
        /// The stream it is of.
        stream: StreamId,
        /// It is of the base layer, which the pictures after it are made from.
        base: bool,
    },
    /// A control message arrived from member `from`.
    Control {
        /// The link's attributed member.
        from: MemberIx,
        /// The message (`ver || kind || body`).
        bytes: &'a [u8],
    },
    /// A link to member `m` came up.
    LinkUp {
        /// The member.
        m: MemberIx,
        /// The link.
        link: LinkId,
        /// The receiving end's hop state.
        rx: LinkRx,
        /// The path the link travels.
        path: LegPath,
        /// How long the media link took to open from its dial, if known.
        opened_ms: Option<u64>,
    },
    /// The path `link` travels changed.
    PathChanged {
        /// The link.
        link: LinkId,
        /// The path now.
        path: LegPath,
    },
    /// The call is over: every leg goes down.
    Ended,
    /// `link` to member `m` is gone: the member is down only if it was the
    /// link in use.
    LinkDown {
        /// The member.
        m: MemberIx,
        /// The link.
        link: LinkId,
        /// Why, as [`CallEvent::LegDown`] says it.
        cause: &'static str,
    },
    /// The call group changed: who may publish is asked again.
    GroupMoved,
    /// This device is in the call's group and of the others who attend nobody has had a link
    /// in the call yet (`true`), or somebody has.
    Coming(bool),
    /// The key phase of `link` changed: the new key for what it opens, and the
    /// old one kept for datagrams in flight.
    Rekey {
        /// The link.
        link: LinkId,
        /// The new hop key for the open direction.
        key: HopKey,
        /// The previous phase's open key.
        previous: Option<HopKey>,
    },
    /// The store's answer about a binding's publisher.
    Member {
        /// Whose membership.
        publisher: PeerRef,
        /// The answer.
        answer: MemberAnswer,
    },
    /// The host's roster changed.
    Roster(Roster),
    /// Who attends now.
    Attendees(Vec<PeerRef>),
    /// The smoothed round trip to `m`.
    Rtt {
        /// The member.
        m: MemberIx,
        /// Milliseconds.
        ms: f64,
    },
    /// The node budget's reading.
    Estimate {
        /// The rate in force, if any.
        rate_bps: Option<f64>,
        /// The media share.
        media_bps: Option<f64>,
        /// The uplink-stall verdict.
        stall: bool,
        /// The egress backlog.
        backlog_ms: Option<u64>,
        /// How old the estimate is.
        estimate_age_ms: u32,
    },
    /// The queue gauge of the leg to `m`.
    Leg {
        /// The member.
        m: MemberIx,
        /// Queueing delay above the floor.
        queue_ms: f64,
        /// A message is outstanding.
        busy: bool,
    },
    /// Pieces go out on `link`, and its far end, which did report, has
    /// reported nothing for [`CallCore::leg_gone_ms`]. Given once when that
    /// begins.
    LegSilent {
        /// The link.
        link: LinkId,
    },
    /// `bytes` of media went out on the leg to `to`.
    EgressSent {
        /// The member.
        to: MemberIx,
        /// Bytes on the wire.
        bytes: u64,
        /// Plaintext payload bytes of the datagram (before the hop seal).
        plain: u64,
    },
    /// `bytes` of media were refused or expired.
    EgressDropped {
        /// Bytes.
        bytes: u64,
    },
    /// `bytes` of media were confirmed delivered.
    EgressDelivered {
        /// Bytes.
        bytes: u64,
    },
}

/// What the core asks its driver to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreOut {
    /// Offer a chunk to the pacer. The hop seal is the driver's, at dequeue.
    Pace(PaceUnit),
    /// Send a control message to member `to` on its link, reliably.
    Control {
        /// The member.
        to: MemberIx,
        /// The message bytes (`ver || kind || body`), for a `Frame::Call`.
        bytes: Vec<u8>,
    },
    /// A frame for the host.
    Frame(ReceivedFrame),
    /// An event for the host.
    Event(CallEvent),
    /// Ask the store whether `publisher` is a member, then answer with
    /// [`CoreIn::Member`].
    AskMember {
        /// Whose membership.
        publisher: PeerRef,
    },
    /// A link to this member is wanted and there is none.
    NeedLink(PeerRef),
    /// Nobody offers this node a stream its viewer shows: the node is asked
    /// for a link to the stream's publisher, and again while that holds
    /// (`tree::room::LINK_AFTER_MS`). Only in a call larger than one cell: in
    /// a smaller one the node links to every member anyway.
    WantLink(PeerRef),
    /// The far end of `link` takes divided media: send it no other from now on.
    UseParts {
        /// The link.
        link: LinkId,
    },
    /// The far end of `link` reads a picture that comes as a stream.
    UsePictures {
        /// The link.
        link: LinkId,
    },
    /// Ask the far end of `link` for datagrams that did not come.
    Ask {
        /// The link.
        link: LinkId,
        /// The datagram to send.
        bytes: Vec<u8>,
    },
    /// Say to the far end of `link` what came.
    Report {
        /// The link.
        link: LinkId,
        /// The datagram to send.
        bytes: Vec<u8>,
    },
    /// The far end of `link` said what came of what was sent on it.
    Reported {
        /// The link.
        link: LinkId,
        /// What it said.
        report: super::parts::Report,
    },
    /// Send these datagrams of `link` again.
    Again {
        /// The link.
        link: LinkId,
        /// Their numbers.
        seqs: Vec<u32>,
    },
    /// A counter to bump.
    Count(&'static str),
    /// For the keeper of this node's own streams.
    Keep(Kept),
}

// ------------------------------------------------------------------ the core

struct OwnMeta {
    binding: StreamKeyBinding,
    wire: Vec<u8>,
    /// The stream's log, and whether its units go to the keeper.
    keeping: Keeping,
}

#[derive(Clone)]
struct Member {
    peer: PeerRef,
    thumbprint: [u8; 32],
    key: Arc<CompositePublicKey>,
}

/// What one handled event hands the tree's outputs.
#[derive(Default)]
struct Carry {
    verified: Option<Verified>,
    own: Option<(StreamId, SealedUnit)>,
}

struct Verified {
    stream: StreamId,
    epoch: u64,
    seq: u64,
    layer: Layer,
    bytes: Arc<[u8]>,
    class: super::types::Class,
    deadline_ms: u64,
    /// It came as a chunk of a picture's stream: whether it is the last.
    picture: Option<bool>,
}

/// One call's state.
#[allow(clippy::struct_excessive_bools)] // settings that do not depend on each other
pub struct CallCore {
    room: RoomRef,
    call_id: CallId,
    me: PeerRef,
    me_ix: MemberIx,
    signer: Arc<dyn BindingSigner + Send + Sync>,
    own_epoch: Option<u64>,
    /// Since when own media is held for a removal, if it is, and how long it
    /// was before.
    held_since: Option<u64>,
    held_ms: u64,
    /// The first frame of another member was handed to the host.
    heard: bool,
    relay: bool,
    roster_version: u64,
    members: Vec<Member>,
    index: HashMap<PeerRef, MemberIx>,
    attendees: Vec<PeerRef>,
    bindings: Bindings,
    recv: ReceiveStage,
    sender: Sender,
    tree: RoomTree,
    /// Since when own media is withheld (the tree's verdict), if it is.
    withheld_since: Option<u64>,
    /// Streams of which a chunk of the frame being sealed went to somebody.
    sent_some: HashSet<StreamId>,
    /// When it was last said of a stream that a picture of it did not come.
    said_missing: HashMap<StreamId, u64>,
    /// This node reads pictures that come as streams ([`CallStart::pictures`]).
    read_pictures: bool,
    /// The streams this node's viewer looks at.
    looking: HashSet<StreamId>,
    /// What this node last said of that to the end of a link.
    said_looks: HashMap<(LinkId, StreamId), bool>,
    /// The streams the far end of a link said its viewer looks at.
    looked: HashSet<(LinkId, StreamId)>,
    /// The share of the uplink for media, where a limit is known.
    media_bps: Option<f64>,
    /// To how many the last piece of an own picture went, and when.
    copies: usize,
    copies_ms: Option<u64>,
    /// What goes out for others and what each may be told ([`super::fair`]).
    shares: Shares,
    /// What those who pass own streams on have room for.
    told: Told,
    /// When `sent_of` was last closed.
    shared_since: u64,
    /// Bytes of media that were sent since then and what they cost on the wire, and the
    /// one over the other before.
    sent_of: (u64, u64),
    media_share: f64,
    /// The largest frame, as last told to the host.
    frame_most: Option<usize>,
    links: BTreeMap<MemberIx, LinkId>,
    link_member: HashMap<LinkId, MemberIx>,
    down_since: BTreeMap<MemberIx, u64>,
    lost_reported: HashSet<MemberIx>,
    /// Attendees whose own signed end of a stream said they left (`Left` or
    /// `Backgrounded`): they are not lost and not to be reached, until they
    /// bind a stream again.
    left_peers: HashSet<PeerRef>,
    own: BTreeMap<StreamId, OwnMeta>,
    /// The bindings this node gives by name, its own and those it holds, and
    /// when each was last seen to be current.
    names: BTreeMap<BindingName, (Arc<[u8]>, u64)>,
    /// The count of `names` at which the ones no longer current are dropped.
    names_prune_at: usize,
    /// Bindings told of by name and not held.
    lacked: BTreeMap<BindingName, Lack>,
    /// Own bindings that went whole to a few links, and when the other links
    /// are told their names.
    own_names_due: Vec<(u64, BindingName)>,
    /// What the room says of keeping.
    room_keeping: RoomKeeping,
    /// What the host was last told the room says.
    room_told: Option<RoomKeeping>,
    /// This node has a keeper for its own streams.
    keeper: bool,
    subscribed: HashSet<StreamId>,
    /// What the host asked for of a stream it takes a part of. The node takes
    /// the most that its host and its listeners need, and what is for the
    /// listeners alone is not handed to the host ([`Self::asked_for`]).
    caps: HashMap<StreamId, LayerPolicy>,
    bound_streams: BTreeMap<StreamId, MemberIx>,
    ending: Vec<(StreamId, u64)>,
    rng: StdRng,
    next_announce_ms: u64,
    stranded_since: Option<u64>,
    stranded_reported: bool,
    /// How long without a link before that is reported (ms).
    stranded_after_ms: u64,
    target: Steady,
    /// What the far ends say of the own line.
    line: Option<LineReading>,
    /// What the others are held to.
    others: Others,
    counts: BTreeMap<&'static str, u64>,
    legs: BTreeMap<MemberIx, LegRec>,
    stream_meta: BTreeMap<StreamId, StreamMeta>,
    stranded_ms: u64,
    stranded_open: Option<u64>,
}

impl CallCore {
    /// A core for the call `start` describes. In a test or `mesh-harness` build
    /// `seed` seeds the node's own randomness (join nonces, chunk signing keys,
    /// jitter) so a witness can repeat a run. In every other build that
    /// randomness (the join nonce and the chunk signing keys among it) comes from
    /// the operating system's generator through the crypto library's
    /// health-latched RNG, so a host cannot make a stream's signing key guessable
    /// with a weak seed. `seed` still seeds the room tree's tie-breaking, which
    /// holds no secret.
    ///
    /// # Errors
    /// The roster errors; [`CoreError::NoRandomness`] when the system RNG fails.
    pub fn new(start: CallStart, seed: u64) -> Result<Self, CoreError> {
        #[cfg(any(test, feature = "mesh-harness"))]
        let rng = StdRng::seed_from_u64(seed ^ 0x5eed_ca11);
        #[cfg(not(any(test, feature = "mesh-harness")))]
        let rng = {
            let mut os = [0u8; 32];
            ciris_crypto::random::fill(&mut os).map_err(|_| CoreError::NoRandomness)?;
            StdRng::from_seed(os)
        };
        let mut core = Self {
            room: start.room.clone(),
            call_id: start.call_id,
            me: start.me,
            me_ix: 0,
            signer: start.signer,
            own_epoch: start.epoch,
            held_since: None,
            held_ms: 0,
            heard: false,
            relay: start.relay,
            roster_version: 0,
            members: Vec::new(),
            index: HashMap::new(),
            attendees: Vec::new(),
            bindings: Bindings::new(start.room.clone()),
            recv: ReceiveStage::new(),
            sender: Sender::new(),
            withheld_since: None,
            sent_some: HashSet::new(),
            said_missing: HashMap::new(),
            read_pictures: start.pictures,
            looking: HashSet::new(),
            said_looks: HashMap::new(),
            looked: HashSet::new(),
            media_bps: None,
            copies: 0,
            copies_ms: None,
            shares: Shares::default(),
            told: Told::default(),
            shared_since: 0,
            sent_of: (0, 0),
            media_share: 1.0,
            frame_most: None,
            tree: RoomTree::new(
                TreeConfig {
                    relay: start.relay,
                    enforce_layers: true,
                },
                0,
                seed,
            ),
            links: BTreeMap::new(),
            link_member: HashMap::new(),
            down_since: BTreeMap::new(),
            lost_reported: HashSet::new(),
            left_peers: HashSet::new(),
            own: BTreeMap::new(),
            names: BTreeMap::new(),
            names_prune_at: 64,
            lacked: BTreeMap::new(),
            own_names_due: Vec::new(),
            room_keeping: RoomKeeping::Allowed,
            room_told: None,
            keeper: false,
            subscribed: HashSet::new(),
            caps: HashMap::new(),
            bound_streams: BTreeMap::new(),
            ending: Vec::new(),
            rng,
            next_announce_ms: BINDING_REANNOUNCE_MS,
            stranded_since: None,
            stranded_reported: false,
            stranded_after_ms: STRANDED_AFTER_MS,
            target: Steady::default(),
            line: None,
            others: Others::default(),
            counts: BTreeMap::new(),
            legs: BTreeMap::new(),
            stream_meta: BTreeMap::new(),
            stranded_ms: 0,
            stranded_open: None,
        };
        core.recv.set_emit_verified(true);
        core.install_roster(&start.roster, true)?;
        // The tree is made for the member this node is, which the roster says.
        core.tree = RoomTree::new(
            TreeConfig {
                relay: start.relay,
                enforce_layers: true,
            },
            core.me_ix,
            seed,
        );
        if start.attendees.len() > MAX_ATTENDEES {
            return Err(CoreError::TooManyAttendees);
        }
        core.attendees = start.attendees;
        let mut sink = Vec::new();
        core.push_roster_to_tree(0, &mut sink);
        Ok(core)
    }

    /// The host's handle for the call.
    pub fn call_id(&self) -> CallId {
        self.call_id
    }

    /// The room.
    pub fn room(&self) -> &RoomRef {
        &self.room
    }

    /// This node's index.
    pub fn me_ix(&self) -> MemberIx {
        self.me_ix
    }

    /// The peer at index `ix`, if there is one.
    pub fn peer_of(&self, ix: MemberIx) -> Option<PeerRef> {
        self.members.get(ix as usize).map(|m| m.peer.clone())
    }

    /// The index of `peer`, if it is on the roster.
    pub fn member_ix(&self, peer: &PeerRef) -> Option<MemberIx> {
        self.index.get(peer).copied()
    }

    /// The roster's thumbprints in index order. Always sorted bytewise.
    pub fn roster_order(&self) -> Vec<[u8; 32]> {
        self.members.iter().map(|m| m.thumbprint).collect()
    }

    /// The members this node has a link to now.
    pub fn linked(&self) -> Vec<PeerRef> {
        self.links
            .keys()
            .filter_map(|m| self.members.get(*m as usize).map(|x| x.peer.clone()))
            .collect()
    }

    /// How many times a token was counted by the core.
    pub fn count(&self, token: &str) -> u64 {
        self.counts.get(token).copied().unwrap_or(0)
            + self.recv.count(token)
            + self.sender.count(token)
    }

    /// Every counter the core and its pipelines hold, by token.
    pub fn counts_all(&self) -> BTreeMap<&'static str, u64> {
        let mut all = self.counts.clone();
        for (k, v) in self.recv.counts().iter().chain(self.sender.counts().iter()) {
            *all.entry(*k).or_insert(0) += *v;
        }
        all
    }

    /// The receive stage, for a witness.
    pub fn recv(&self) -> &ReceiveStage {
        &self.recv
    }

    /// The bound-key table, for a witness.
    pub fn bindings(&self) -> &Bindings {
        &self.bindings
    }

    /// The tree, for a witness.
    pub fn tree(&self) -> &RoomTree {
        &self.tree
    }

    /// The own streams.
    pub fn own_streams(&self) -> Vec<StreamId> {
        self.own.keys().copied().collect()
    }

    /// The bytes of the binding of own `stream`, as last announced.
    pub fn own_binding(&self, stream: StreamId) -> Option<&[u8]> {
        self.own.get(&stream).map(|m| m.wire.as_slice())
    }

    /// The next time the core wants a [`CoreIn::Tick`].
    pub fn poll_timeout(&self) -> Option<u64> {
        [
            self.tree.poll_timeout(),
            self.recv.next_deadline(),
            self.bindings.next_deadline(),
            Some(self.next_announce_ms),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn bump(&mut self, token: &'static str, out: &mut Vec<CoreOut>) {
        *self.counts.entry(token).or_insert(0) += 1;
        out.push(CoreOut::Count(token));
    }

    // ----------------------------------------------------------------- roster

    fn install_roster(&mut self, roster: &Roster, first: bool) -> Result<bool, CoreError> {
        if roster.members.len() > MAX_ROSTER {
            return Err(CoreError::RosterTooLarge);
        }
        let mut sorted: Vec<&RosterMember> = roster.members.iter().collect();
        sorted.sort_by_key(|a| a.thumbprint);
        if sorted.windows(2).any(|w| match w {
            [a, b] => a.thumbprint == b.thumbprint || a.peer == b.peer,
            _ => false,
        }) {
            return Err(CoreError::DuplicateMember);
        }
        let new_members: Vec<Member> = sorted
            .iter()
            .map(|m| Member {
                peer: m.peer.clone(),
                thumbprint: m.thumbprint,
                key: Arc::new((*m.key).clone()),
            })
            .collect();
        let new_index: HashMap<PeerRef, MemberIx> = new_members
            .iter()
            .enumerate()
            .filter_map(|(i, m)| Some((m.peer.clone(), u32::try_from(i).ok()?)))
            .collect();
        let Some(&me_ix) = new_index.get(&self.me) else {
            return Err(CoreError::NotAMember);
        };
        // The invariant every member relies on.
        assert!(
            new_members
                .windows(2)
                .all(|w| w[0].thumbprint < w[1].thumbprint),
            "the roster is indexed bytewise by thumbprint"
        );
        let shifted = !first
            && self
                .index
                .iter()
                .any(|(p, ix)| new_index.get(p).is_some_and(|n| n != ix));
        self.roster_version = roster.version;
        self.members = new_members;
        self.index = new_index;
        self.me_ix = me_ix;
        Ok(shifted)
    }

    fn push_roster_to_tree(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        let view = RosterView {
            members: self
                .members
                .iter()
                .enumerate()
                .map(|(i, m)| RosterEntry {
                    ix: u32::try_from(i).unwrap_or(u32::MAX),
                    id_hash: id_hash(&m.peer),
                })
                .collect(),
        };
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::Members(&view), &mut t);
        let att = self.attendee_ixs();
        self.tree.handle(now_ms, TreeIn::Attendees(&att), &mut t);
        self.tree
            .handle(now_ms, TreeIn::Toward(self.toward()), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
    }

    /// For each member of the call, the members this node links to by the
    /// call's cut that lie nearer to it than this node does, each with how many
    /// links from it ([`super::cut::Plan`]). Every node cuts the same list, so
    /// a stream is asked for along links that both ends hold. Empty in a call
    /// of one cell, where every pair has a link.
    fn toward(&self) -> BTreeMap<MemberIx, Vec<(u8, MemberIx)>> {
        let mut out: BTreeMap<MemberIx, Vec<(u8, MemberIx)>> = BTreeMap::new();
        let Some(me) = self
            .members
            .get(self.me_ix as usize)
            .map(|m| m.peer.clone())
        else {
            return out;
        };
        let mut all = self.attendees.clone();
        all.push(me.clone());
        let plan = super::cut::Plan::of(&all);
        if plan.members.len() <= super::cut::CELL {
            return out;
        }
        let Some(at) = plan.members.iter().position(|p| *p == me) else {
            return out;
        };
        let ix = |i: usize| plan.members.get(i).and_then(|p| self.index.get(p)).copied();
        let mine = plan.hops_from(at);
        for link in plan.links.get(at).into_iter().flatten() {
            let Some(link_ix) = ix(*link) else {
                continue;
            };
            for (member, (theirs, ours)) in plan.hops_from(*link).iter().zip(&mine).enumerate() {
                let (Some(theirs), Some(ours)) = (theirs, ours) else {
                    continue;
                };
                if theirs < ours {
                    if let Some(member_ix) = ix(member) {
                        let hops = u8::try_from(*theirs).unwrap_or(u8::MAX);
                        out.entry(member_ix).or_default().push((hops, link_ix));
                    }
                }
            }
        }
        for v in out.values_mut() {
            v.sort_unstable();
        }
        out
    }

    fn attendee_ixs(&self) -> Vec<MemberIx> {
        let mut v: Vec<MemberIx> = self
            .attendees
            .iter()
            .filter_map(|p| self.index.get(p).copied())
            .collect();
        v.push(self.me_ix);
        v.sort_unstable();
        v.dedup();
        v
    }

    fn on_roster(&mut self, now_ms: u64, roster: &Roster, out: &mut Vec<CoreOut>) {
        if roster.version < self.roster_version {
            self.bump("call_roster_stale", out);
            return;
        }
        let old_members: Vec<PeerRef> = self.members.iter().map(|m| m.peer.clone()).collect();
        let old_index = self.index.clone();
        let shifted = match self.install_roster(roster, false) {
            Ok(s) => s,
            Err(e) => {
                self.bump(e.token(), out);
                return;
            }
        };
        self.bindings.roster_changed();
        if shifted {
            self.resync(now_ms, &old_members, out);
        } else {
            // Members that left lose everything now.
            for (peer, ix) in old_index {
                if !self.index.contains_key(&peer) {
                    self.drop_member(now_ms, ix, out);
                }
            }
            self.push_roster_to_tree(now_ms, out);
        }
        self.note_carries(out);
    }

    fn drop_member(&mut self, now_ms: u64, ix: MemberIx, out: &mut Vec<CoreOut>) {
        self.bindings.drop_member(ix);
        if let Some(link) = self.links.remove(&ix) {
            self.link_member.remove(&link);
            self.recv.remove_link(link);
        }
        if let Some(leg) = self.legs.remove(&ix) {
            self.forget_looks(leg.link);
            self.leg_down(now_ms, ix, &leg, "roster_dropped", out);
        }
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerDown(ix), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.bound_streams.retain(|_, p| *p != ix);
        self.recv.forget_member(ix);
        self.bump("call_member_dropped", out);
    }

    /// A continuing member's index moved: every table keyed by index follows
    /// its members, the tree's too; bindings are replayed against the new
    /// roster.
    fn resync(&mut self, now_ms: u64, old_members: &[PeerRef], out: &mut Vec<CoreOut>) {
        self.bump("call_roster_resync", out);
        let map: HashMap<MemberIx, MemberIx> = old_members
            .iter()
            .enumerate()
            .filter_map(|(i, p)| Some((u32::try_from(i).ok()?, *self.index.get(p)?)))
            .collect();
        // Links follow their members; a member that left loses its link.
        let old_links: Vec<(MemberIx, LinkId)> = self.links.iter().map(|(m, l)| (*m, *l)).collect();
        self.links.clear();
        self.link_member.clear();
        for (m, l) in old_links {
            if let Some(n) = map.get(&m) {
                self.links.insert(*n, l);
                self.link_member.insert(l, *n);
            }
        }
        // Legs follow their members too; a leg whose member left goes down.
        for (m, leg) in std::mem::take(&mut self.legs) {
            match map.get(&m) {
                Some(n) => {
                    self.legs.insert(*n, leg);
                }
                None => {
                    // The old index named the peer: it is no longer on the roster.
                    if let Some(peer) = old_members.get(m as usize) {
                        out.push(CoreOut::Event(CallEvent::LegDown {
                            peer: peer.clone(),
                            link: leg.link.0,
                            up_for_ms: now_ms.saturating_sub(leg.up_at_ms),
                            cause: "roster_dropped",
                            at_ms: now_ms,
                            call_id: self.call_id,
                        }));
                    }
                }
            }
        }
        let to = |m: &MemberIx| map.get(m).copied();
        self.down_since = std::mem::take(&mut self.down_since)
            .into_iter()
            .filter_map(|(m, at)| Some((to(&m)?, at)))
            .collect();
        self.lost_reported = self.lost_reported.iter().filter_map(to).collect();
        self.recv.remap_members(&map);
        self.refresh_peer_names();
        for l in self.lacked.values_mut() {
            l.holders = l.holders.iter().filter_map(to).collect();
            l.at = 0;
        }
        // Bindings are replayed against the roster: the keys are on it.
        let wires = self.bindings.all_wires();
        self.bindings = Bindings::new(self.room.clone());
        self.bound_streams.clear();
        for w in wires {
            if let Ok(Accepted::NeedMember { publisher }) = self.bindings.accept(now_ms, 0, &w) {
                let answer = self.roster_answer(&publisher);
                let _ = self.bindings.on_member(&publisher, &answer);
            }
        }
        // The tree carries on: whom this node sends to and whom it hears stay
        // as they were (#1235). Made anew, it forgot the subscriptions the
        // others held here, and they heard nothing from then on.
        self.tree.renumber(&map);
        let to = |m: MemberIx| map.get(&m).copied();
        self.shares.renumber(&to);
        self.told.renumber(&to);
        self.others.renumber(&to);
        self.push_roster_to_tree(now_ms, out);
        let mut t = Vec::new();
        for (stream, publisher) in self.bindings.stream_publishers() {
            self.bound_streams.insert(stream, publisher);
            self.tree
                .handle(now_ms, TreeIn::Bound { stream, publisher }, &mut t);
        }
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.refresh_routes();
        // What this node vouches for goes out again.
        self.prune_names(now_ms);
        self.own_bindings_again(now_ms, out);
        self.emit_reach(out);
    }

    /// The store's answer for `publisher`, read off the roster the host gave.
    fn roster_answer(&self, publisher: &PeerRef) -> MemberAnswer {
        match self.index.get(publisher) {
            Some(ix) => MemberAnswer::Member {
                ix: *ix,
                key: Box::new((*self.members[*ix as usize].key).clone()),
                roster_version: self.roster_version,
            },
            None => MemberAnswer::NotMember,
        }
    }

    fn refresh_peer_names(&mut self) {
        for (i, m) in self.members.iter().enumerate() {
            if let Ok(ix) = u32::try_from(i) {
                self.recv.set_peer(ix, m.peer.clone());
            }
        }
    }

    // ------------------------------------------------------------------ links

    #[allow(clippy::too_many_arguments)] // one link's facts, in one place
    fn on_link_up(
        &mut self,
        now_ms: u64,
        m: MemberIx,
        link: LinkId,
        rx: LinkRx,
        path: LegPath,
        opened_ms: Option<u64>,
        out: &mut Vec<CoreOut>,
    ) {
        if m == self.me_ix || (m as usize) >= self.members.len() {
            self.bump("call_link_unknown_member", out);
            return;
        }
        self.recv.set_peer(m, self.members[m as usize].peer.clone());
        self.refresh_peer_names();
        if !self.recv.add_link(link, rx) {
            self.bump("call_links_full", out);
            return;
        }
        // A leg this link replaces goes down first.
        if let Some(old) = self.legs.remove(&m) {
            self.forget_looks(old.link);
            self.leg_down(now_ms, m, &old, "replaced", out);
        }
        self.links.insert(m, link);
        self.link_member.insert(link, m);
        self.legs.insert(
            m,
            LegRec {
                link,
                path,
                up_at_ms: now_ms,
                opened_ms,
                rtt_ms: None,
                queue_ms: None,
                carries: None,
                said: None,
                pictures: false,
                names: false,
                vouched: false,
                gave: (0, 0),
                tx_total: 0,
                tx: Meter::starting(0, now_ms),
                rx: Meter::starting(0, now_ms),
            },
        );
        out.push(CoreOut::Event(CallEvent::LegUp {
            peer: self.members[m as usize].peer.clone(),
            link: link.0,
            path,
            opened_ms,
            at_ms: now_ms,
            call_id: self.call_id,
            // The wire brings a link up only once both ends named one group.
            call_checked: true,
        }));
        self.down_since.remove(&m);
        self.lost_reported.remove(&m);
        self.close_stranded(now_ms);
        self.stranded_since = None;
        self.stranded_reported = false;
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerUp(m), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.note_carries(out);
        // Everything this node can vouch for goes to the new peer: its own
        // bindings, and the ones it holds. In a call larger than one cell they
        // go once the peer has said what it takes: by name, if it lists
        // bindings by name ([`Self::on_carries`], [`Self::vouch_late`]).
        if !self.large() {
            if let Some(leg) = self.legs.get_mut(&m) {
                leg.vouched = true;
            }
            self.vouch_all(now_ms, m, out);
        }
        self.emit_reach(out);
    }

    fn on_link_down(
        &mut self,
        now_ms: u64,
        m: MemberIx,
        gone: LinkId,
        cause: &'static str,
        out: &mut Vec<CoreOut>,
    ) {
        if self.links.get(&m) != Some(&gone) {
            // Not the link in use: forget it, the member stays up.
            self.link_member.remove(&gone);
            self.recv.remove_link(gone);
            return;
        }
        if let Some(link) = self.links.remove(&m) {
            self.link_member.remove(&link);
            self.recv.remove_link(link);
        }
        if let Some(leg) = self.legs.remove(&m) {
            self.forget_looks(leg.link);
            self.leg_down(now_ms, m, &leg, cause, out);
        }
        self.down_since.entry(m).or_insert(now_ms);
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerDown(m), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.note_carries(out);
        self.emit_reach(out);
    }

    fn leg_down(
        &self,
        now_ms: u64,
        m: MemberIx,
        leg: &LegRec,
        cause: &'static str,
        out: &mut Vec<CoreOut>,
    ) {
        if let Some(mem) = self.members.get(m as usize) {
            out.push(CoreOut::Event(CallEvent::LegDown {
                peer: mem.peer.clone(),
                link: leg.link.0,
                up_for_ms: now_ms.saturating_sub(leg.up_at_ms),
                cause,
                at_ms: now_ms,
                call_id: self.call_id,
            }));
        }
    }

    fn on_path_changed(
        &mut self,
        now_ms: u64,
        link: LinkId,
        path: LegPath,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(m) = self.link_member.get(&link).copied() else {
            return;
        };
        let Some(leg) = self.legs.get_mut(&m).filter(|l| l.link == link) else {
            return;
        };
        if leg.path == path {
            return;
        }
        let from = std::mem::replace(&mut leg.path, path);
        if let Some(mem) = self.members.get(m as usize) {
            out.push(CoreOut::Event(CallEvent::LegPathChanged {
                peer: mem.peer.clone(),
                from,
                to: path,
                at_ms: now_ms,
            }));
        }
    }

    /// The call is over: every leg goes down, and a stranded spell is closed.
    fn on_ended(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        for (m, leg) in std::mem::take(&mut self.legs) {
            self.leg_down(now_ms, m, &leg, "call_ended", out);
        }
        self.close_stranded(now_ms);
    }

    fn close_stranded(&mut self, now_ms: u64) {
        if let Some(since) = self.stranded_open.take() {
            self.stranded_ms += now_ms.saturating_sub(since);
        }
    }

    /// Roll the byte meters over the window just ended, forget streams that
    /// ended long ago. Called once a window ([`STATS_ROLL_MS`]), never per chunk.
    pub fn roll_stats(&mut self, now_ms: u64) {
        for leg in self.legs.values_mut() {
            let rx_total = self.recv.link(leg.link).map_or(0, |r| r.stats().bytes);
            leg.rx.roll(rx_total, now_ms);
            leg.tx.roll(leg.tx_total, now_ms);
        }
        self.recv.prune_streams(now_ms, STREAM_STATS_KEEP_MS);
        self.sender.prune_stats(now_ms, STREAM_STATS_KEEP_MS);
        let live: HashSet<StreamId> = self
            .recv
            .stream_stats()
            .map(|(s, _)| s)
            .chain(self.sender.stream_stats().map(|(s, _)| s))
            .collect();
        self.stream_meta.retain(|s, _| live.contains(s));
    }

    /// One row per live leg.
    #[allow(clippy::cast_possible_truncation)] // a window in ms always fits u32
    pub fn leg_stats(&self, now_ms: u64) -> Vec<LegStats> {
        let streams: Vec<(StreamId, &super::recv::RxStreamStat)> =
            self.recv.stream_stats().collect();
        self.legs
            .iter()
            .filter_map(|(m, leg)| {
                let member = self.members.get(*m as usize)?.peer.clone();
                let rx = self.recv.link(leg.link).map(LinkRx::stats);
                let (mut frames_lost, mut chunks_skipped) = (0u64, 0u64);
                for (s, st) in &streams {
                    if st.link == leg.link {
                        frames_lost += st.frames_incomplete;
                        chunks_skipped += self.recv.stream_reorder(*s).skipped;
                    }
                }
                Some(LegStats {
                    member,
                    link: leg.link.0,
                    stream: rx.and_then(|r| r.stream),
                    path: leg.path,
                    up_for_ms: now_ms.saturating_sub(leg.up_at_ms),
                    opened_ms: leg.opened_ms,
                    rtt_ms: leg.rtt_ms,
                    queue_ms: leg.queue_ms,
                    send_bps: leg.tx.bps,
                    recv_bps: leg.rx.bps,
                    datagrams_lost: rx.map_or(0, |r| r.lost),
                    datagrams_replayed: rx.map_or(0, |r| r.replayed),
                    frames_lost,
                    chunks_skipped,
                    jitter_ms: rx.and_then(|r| r.jitter_ms),
                    reorder_window: rx
                        .map_or(0, |r| r.reorder_window_ms.min(u64::from(u32::MAX)) as u32),
                    codec: rx.and_then(|r| r.codec),
                    paused_ms: 0,
                    media_congested: 0,
                    media_in_shed: 0,
                })
            })
            .collect()
    }

    /// One row per stream this call sent or heard, an ended stream for
    /// [`STREAM_STATS_KEEP_MS`] after it ended.
    pub fn stream_stats(&self) -> Vec<StreamStats> {
        let mut rows = Vec::new();
        for (stream, st) in self.sender.stream_stats() {
            let Some(meta) = self.stream_meta.get(&stream) else {
                continue;
            };
            let codec_class = st.codec.unwrap_or(CodecClass::Opaque);
            rows.push(StreamStats {
                stream,
                own: true,
                publisher: meta.publisher.clone(),
                kind: meta.kind,
                codec_class,
                codec_id: st.codec.map(CodecClass::byte),
                epoch: st.epoch,
                chunks: st.chunks,
                bytes: st.bytes,
                frames: st.frames,
                fps_x100: st.fps_x100(),
                keyframes_wanted: st.keyframes_wanted,
                skipped: st.skipped,
                late: 0,
                duplicates: 0,
                frames_incomplete: 0,
                top_layer: st.top_layer,
                truncated: false,
                since_ms: st.since_ms,
                ended_at_ms: st.ended_at_ms,
            });
        }
        for (stream, st) in self.recv.stream_stats() {
            let Some(meta) = self.stream_meta.get(&stream) else {
                continue;
            };
            let r = self.recv.stream_reorder(stream);
            rows.push(StreamStats {
                stream,
                own: false,
                publisher: meta.publisher.clone(),
                kind: meta.kind,
                codec_class: st.codec,
                codec_id: Some(st.codec.byte()),
                epoch: st.epoch,
                chunks: st.chunks,
                bytes: st.bytes,
                frames: st.frames,
                fps_x100: st.fps_x100(),
                keyframes_wanted: 0,
                skipped: r.skipped,
                late: r.late,
                duplicates: r.duplicates,
                frames_incomplete: st.frames_incomplete,
                top_layer: st.top_layer,
                truncated: st.truncated,
                since_ms: st.since_ms,
                ended_at_ms: st.ended_at_ms,
            });
        }
        rows
    }

    /// Time stranded so far, an open spell included once it was reported.
    pub fn stranded_ms(&self, now_ms: u64) -> u64 {
        self.stranded_ms
            + self
                .stranded_open
                .map_or(0, |since| now_ms.saturating_sub(since))
    }

    /// The last encoder target the budget gave.
    pub fn last_target_bps(&self) -> Option<u64> {
        self.target.told()
    }

    /// The epoch this node's own streams are sealed at now.
    pub fn last_epoch(&self) -> u64 {
        self.own_epoch.unwrap_or(0)
    }

    /// How long own media was held for a removal so far.
    pub fn held_ms(&self, now_ms: u64) -> u64 {
        self.held_ms + self.held_since.map_or(0, |at| now_ms.saturating_sub(at))
    }

    fn emit_reach(&self, out: &mut Vec<CoreOut>) {
        out.push(CoreOut::Event(CallEvent::Reach {
            linked: self.linked(),
        }));
    }

    fn send_bytes(&mut self, to: MemberIx, bytes: Vec<u8>, out: &mut Vec<CoreOut>) {
        if !bytes.is_empty() && self.links.contains_key(&to) {
            out.push(CoreOut::Control { to, bytes });
        }
    }

    // ------------------------------------------------------------------- tree

    fn exec_tree(
        &mut self,
        now_ms: u64,
        outs: Vec<TreeOut>,
        carry: &mut Carry,
        out: &mut Vec<CoreOut>,
    ) {
        let mut refresh = false;
        for o in outs {
            match o {
                TreeOut::Send { to, frame } => {
                    let mut bytes = Vec::new();
                    if encode(&frame.as_frame(), &mut bytes).is_ok() {
                        if self.links.contains_key(&to) {
                            out.push(CoreOut::Control { to, bytes });
                        } else {
                            self.bump("call_no_link", out);
                            if let Some(m) = self.members.get(to as usize) {
                                out.push(CoreOut::NeedLink(m.peer.clone()));
                            }
                        }
                    }
                }
                TreeOut::Want { to, stream, hops } => {
                    if self.links.contains_key(&to) {
                        out.push(CoreOut::Control {
                            to,
                            bytes: Wants { stream, hops }.encode(),
                        });
                    }
                }
                TreeOut::Forward {
                    stream,
                    epoch,
                    seq,
                    to,
                    ..
                } => {
                    let Some(v) = carry
                        .verified
                        .as_ref()
                        .filter(|v| v.stream == stream && v.epoch == epoch && v.seq == seq)
                    else {
                        continue;
                    };
                    let (bytes, class, deadline_ms) =
                        (Arc::clone(&v.bytes), v.class, v.deadline_ms);
                    // It goes on as it came: a chunk of a stream as one, a
                    // datagram as a datagram.
                    let of = v.picture.map(|last| (stream, v.layer, last));
                    let bits = 8 * wire_bytes(bytes.len()) as u64;
                    if class == super::types::Class::Video {
                        self.shares.picture(stream, bits, to.len());
                    } else {
                        self.shares.sound(bits * to.len() as u64);
                    }
                    for m in to {
                        self.pace_to(m, &bytes, class, deadline_ms, of, out);
                    }
                }
                TreeOut::OwnTargets { stream, to } => {
                    let Some((s, u)) = carry.own.as_ref().filter(|(s, _)| *s == stream) else {
                        continue;
                    };
                    let _ = s;
                    let (bytes, class, deadline_ms) =
                        (Arc::clone(&u.bytes), u.class, u.deadline_ms);
                    let of = Some((stream, u.layer, u.last));
                    let made = 8 * bytes.len().saturating_sub(CHUNK_OVERHEAD) as u64;
                    if class == super::types::Class::Video {
                        self.copies = to.len();
                        self.copies_ms = Some(now_ms);
                        self.shares.own_picture(made);
                    } else {
                        let bits = 8 * wire_bytes(bytes.len()) as u64;
                        self.shares.sound(bits * to.len() as u64);
                        self.shares.own_sound(made);
                    }
                    for m in to {
                        self.pace_to(m, &bytes, class, deadline_ms, of, out);
                    }
                }
                TreeOut::WantLink { to } => {
                    if !self.links.contains_key(&to) {
                        if let Some(m) = self.members.get(to as usize) {
                            out.push(CoreOut::WantLink(m.peer.clone()));
                        }
                    }
                }
                TreeOut::Subscribed { .. } => refresh = true,
                TreeOut::FailoverGap { .. } => self.bump("call_failover", out),
                TreeOut::Event(_) => {}
                TreeOut::Count(t) => out.push(CoreOut::Count(t)),
            }
        }
        let _ = now_ms;
        if refresh {
            self.refresh_routes();
            self.note_looks(out);
        }
    }

    /// `of`: the stream and layer of the picture the chunk is of and whether
    /// it is its last, where it may go as a stream ([`super::picture`]).
    fn pace_to(
        &mut self,
        m: MemberIx,
        bytes: &Arc<[u8]>,
        class: super::types::Class,
        deadline_ms: u64,
        of: Option<(StreamId, Layer, bool)>,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(link) = self.links.get(&m).copied() else {
            self.bump("call_no_link", out);
            if let Some(mem) = self.members.get(m as usize) {
                out.push(CoreOut::NeedLink(mem.peer.clone()));
            }
            return;
        };
        // Only a picture, and only to an end that said it reads them so.
        let streams = class == super::types::Class::Video
            && self.legs.get(&m).is_some_and(|leg| leg.pictures);
        let picture = of
            .filter(|_| streams)
            .map(|(stream, layer, last)| PictureMark {
                last,
                rank: rank(layer, self.looked.contains(&(link, stream))),
            });
        out.push(CoreOut::Pace(PaceUnit {
            class,
            link,
            bytes: Arc::clone(bytes),
            wire_bytes: wire_bytes(bytes.len()),
            deadline_ms: Some(deadline_ms),
            lane: Lane::Datagram,
            picture,
        }));
    }

    /// A link is gone: so is what was said on it of who looks at what.
    fn forget_looks(&mut self, link: LinkId) {
        self.said_looks.retain(|(l, _), _| *l != link);
        self.looked.retain(|(l, _)| *l != link);
    }

    /// Say to whom each stream comes from whether this node's viewer looks at
    /// it, where that changed and that end reads pictures as streams: it is the
    /// one that ranks them. Nobody else is told.
    fn note_looks(&mut self, out: &mut Vec<CoreOut>) {
        let mut want: Vec<(MemberIx, LinkId, StreamId, bool)> = Vec::new();
        // The end the stream comes from now, and no other: the parent the
        // tree chose, or its publisher where that is linked and no parent
        // is. A standby is told when it takes over.
        for p in self.tree.parents() {
            let direct = || self.bound_streams.get(&p.stream).copied();
            let Some(m) = p.primary.or_else(direct) else {
                continue;
            };
            let Some(leg) = self.legs.get(&m).filter(|leg| leg.pictures) else {
                continue;
            };
            want.push((m, leg.link, p.stream, self.looking.contains(&p.stream)));
        }
        for (to, link, stream, on) in want {
            let said = self
                .said_looks
                .get(&(link, stream))
                .copied()
                .unwrap_or(false);
            if said == on {
                continue;
            }
            if on && self.said_looks.len() >= MAX_LOOKS {
                self.bump("call_looks_full", out);
                continue;
            }
            self.said_looks.insert((link, stream), on);
            let bytes = LooksAt { stream, on }.encode();
            out.push(CoreOut::Control { to, bytes });
        }
    }

    /// The far end of `from`'s link says whether its viewer looks at a stream.
    fn on_looks_at(&mut self, from: MemberIx, l: LooksAt, out: &mut Vec<CoreOut>) {
        let Some(link) = self.links.get(&from).copied() else {
            self.bump("call_no_link", out);
            return;
        };
        if !l.on {
            self.looked.remove(&(link, l.stream));
        } else if self.looked.len() < MAX_LOOKS {
            self.looked.insert((link, l.stream));
        } else {
            self.bump("call_looks_full", out);
        }
    }

    /// The streams' routes follow the tree's parents and the subscriptions.
    fn refresh_routes(&mut self) {
        let parents = self.tree.parents();
        for (stream, _) in self.bound_streams.clone() {
            let mine: Vec<MemberIx> = parents
                .iter()
                .filter(|p| p.stream == stream)
                .flat_map(|p| [p.primary, p.standby])
                .flatten()
                .collect();
            self.recv.set_route(
                stream,
                Route {
                    parents: mine,
                    deliver: self.subscribed.contains(&stream),
                    children: Vec::new(),
                },
            );
        }
    }

    // ----------------------------------------------------------------- handle

    /// Fold one event at `now_ms`. `keys` is the call group's, read
    /// synchronously.
    #[allow(clippy::too_many_lines)] // one arm per input, in one place
    pub fn handle(
        &mut self,
        now_ms: u64,
        input: CoreIn<'_>,
        keys: &dyn CallKeys,
        out: &mut Vec<CoreOut>,
    ) {
        match input {
            CoreIn::Tick => self.on_tick(now_ms, out),
            CoreIn::Seal => {
                if let Some(stream) = self.sender.next_waiting() {
                    self.seal_slice(now_ms, stream, out);
                }
            }
            CoreIn::Host(cmd) => self.on_host(now_ms, cmd, keys, out),
            CoreIn::KeepLost { stream, reason } => self.keep_lost(stream, reason, out),
            CoreIn::Media {
                link,
                link_seq,
                bytes,
            } => self.on_media(now_ms, link, link_seq, bytes, keys, out),
            CoreIn::Unit { link, bytes, last } => {
                self.on_unit(now_ms, link, bytes, last, keys, out);
            }
            // The pictures after one of the base are made from it: only a
            // keyframe helps, and the reorder window would say so later.
            CoreIn::PictureLost { stream, base } => {
                self.bump("call_picture_lost", out);
                if base {
                    self.picture_missing(now_ms, stream, out);
                }
            }
            CoreIn::Control { from, bytes } => self.on_control(now_ms, from, bytes, out),
            CoreIn::LinkUp {
                m,
                link,
                rx,
                path,
                opened_ms,
            } => self.on_link_up(now_ms, m, link, rx, path, opened_ms, out),
            CoreIn::PathChanged { link, path } => self.on_path_changed(now_ms, link, path, out),
            CoreIn::Ended => self.on_ended(now_ms, out),
            CoreIn::LinkDown { m, link, cause } => self.on_link_down(now_ms, m, link, cause, out),
            CoreIn::GroupMoved => {
                for publisher in self.bindings.ask_again() {
                    out.push(CoreOut::AskMember { publisher });
                }
            }
            CoreIn::Coming(coming) => {
                let after = if coming {
                    STRANDED_AFTER_COMING_MS
                } else {
                    STRANDED_AFTER_MS
                };
                // From the first who was there on it is the usual time.
                if after < std::mem::replace(&mut self.stranded_after_ms, after) {
                    self.stranded_since = None;
                }
            }
            CoreIn::Rekey {
                link,
                key,
                previous,
            } => self.recv.rekey_link(link, key, previous),
            CoreIn::Member { publisher, answer } => {
                let results = self.bindings.on_member(&publisher, &answer);
                let came_on = self.bindings.take_finished_from();
                for r in results {
                    self.after_binding(now_ms, None, r.map(Some), out);
                }
                // The member each had come from is a way toward its publisher.
                for (stream, link) in came_on {
                    let Ok(from) = MemberIx::try_from(link) else {
                        continue;
                    };
                    if from != self.me_ix && self.links.contains_key(&from) {
                        self.feed_tree(now_ms, TreeIn::Via { stream, from }, out);
                    }
                }
            }
            CoreIn::Roster(r) => self.on_roster(now_ms, &r, out),
            CoreIn::Attendees(a) => {
                if a.len() > MAX_ATTENDEES {
                    self.bump(CoreError::TooManyAttendees.token(), out);
                    return;
                }
                self.attendees = a;
                let att = self.attendee_ixs();
                let mut t = Vec::new();
                self.tree.handle(now_ms, TreeIn::Attendees(&att), &mut t);
                self.tree
                    .handle(now_ms, TreeIn::Toward(self.toward()), &mut t);
                self.exec_tree(now_ms, t, &mut Carry::default(), out);
            }
            CoreIn::Rtt { m, ms } => {
                if let Some(leg) = self.legs.get_mut(&m) {
                    leg.rtt_ms = Some(ms);
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped
                    self.recv.set_rtt(leg.link, ms.clamp(0.0, 60_000.0) as u64);
                }
                self.feed_tree(now_ms, TreeIn::Rtt { m, ms }, out);
            }
            CoreIn::Estimate {
                rate_bps,
                media_bps,
                stall,
                backlog_ms,
                estimate_age_ms,
            } => {
                self.feed_tree(
                    now_ms,
                    TreeIn::Estimate {
                        rate_bps,
                        media_bps,
                        stall,
                        backlog_ms,
                        estimate_age_ms,
                    },
                    out,
                );
                self.media_bps = media_bps;
                self.target_bitrate(now_ms, out);
            }
            CoreIn::Leg { m, queue_ms, busy } => {
                if let Some(leg) = self.legs.get_mut(&m) {
                    leg.queue_ms = Some(queue_ms);
                }
                self.feed_tree(now_ms, TreeIn::Leg { m, queue_ms, busy }, out);
            }
            CoreIn::LegSilent { link } => {
                // The link in use says it of its member; one that was replaced
                // says nothing of anybody.
                let m = self.link_member.get(&link).copied();
                if let Some(m) = m.filter(|m| self.links.get(m) == Some(&link)) {
                    self.feed_tree(now_ms, TreeIn::Silent(m), out);
                }
            }
            CoreIn::EgressSent { to, bytes, plain } => {
                let around = (CHUNK_OVERHEAD - TAG_LEN) as u64;
                self.sent_of.0 += plain.saturating_sub(around);
                self.sent_of.1 += bytes;
                if let Some(leg) = self.legs.get_mut(&to) {
                    leg.tx_total = leg.tx_total.saturating_add(plain);
                }
                self.feed_tree(now_ms, TreeIn::EgressSent { to, bytes }, out);
            }
            CoreIn::EgressDropped { bytes } => {
                // The tree takes a drop for an uplink that has promised too much, and
                // throws listeners out, who lose the speaker's sound with the picture
                // (CIRISEdge#1256). Where this node's own picture is what is too much,
                // its encoder is told and makes it smaller. Only what is passed on for
                // others can't be made smaller here.
                let own_gives = self
                    .media_bps
                    .is_some_and(|m| self.shares.passed_bps() < m * OWN_GIVES);
                if own_gives {
                    self.bump("call_drop_own_gives", out);
                } else {
                    self.feed_tree(now_ms, TreeIn::EgressDropped { bytes }, out);
                }
            }
            CoreIn::EgressDelivered { bytes } => {
                self.feed_tree(now_ms, TreeIn::EgressDelivered { bytes }, out);
            }
        }
    }

    fn feed_tree(&mut self, now_ms: u64, ev: TreeIn<'_>, out: &mut Vec<CoreOut>) {
        let mut t = Vec::new();
        self.tree.handle(now_ms, ev, &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
    }

    /// The rate each copy of a picture may have where the line leaves media `media_bps`:
    /// an own one, which is told so before the first goes out, and one passed on.
    #[allow(clippy::cast_precision_loss)] // bytes of a second or two
    fn fair_share(&mut self, now_ms: u64) -> Option<(f64, f64)> {
        self.shares.roll(now_ms);
        let m = self.media_bps.filter(|m| m.is_finite() && *m >= 0.0)?;
        if now_ms.saturating_sub(self.shared_since) >= PASSED_OVER_MS {
            self.shared_since = now_ms;
            let (media, wire) = std::mem::take(&mut self.sent_of);
            let share = media as f64 / wire.max(1) as f64;
            if share >= MEDIA_SHARE_LEAST {
                self.media_share = share.min(1.0);
            }
        }
        let own = self
            .copies_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < PASSED_OVER_MS);
        let copies = if own { self.copies } else { 0 };
        // A camera that is off would come back to all who hear this node.
        let back = || {
            let of = self.tree.own_children();
            of.iter().filter(|(_, r)| *r == Role::Primary).count()
        };
        let mine = if own { copies } else { back() };
        let of = |own| self.shares.fair_bps(m, own);
        Some((of(mine.max(1)), of(copies)))
    }

    /// Tell the encoder, and those whose pictures are passed on here, what fits. Of its
    /// share a picture is what is left beside all that carries it: seals, signatures and
    /// each datagram's framing are an eighth, and an encoder that is told the whole is that
    /// much over the line for good.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn target_bitrate(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        let fair = self.fair_share(now_ms);
        let passed = fair.map(|(_, f)| f);
        for Say { stream, bps } in self.shares.to_say(now_ms, passed, self.media_share) {
            let parents = self.tree.parents();
            let from = parents.iter().find(|p| p.stream == stream);
            let Some(to) = from.and_then(|p| p.primary) else {
                continue;
            };
            if self.legs.get(&to).is_some_and(|l| l.carries.is_some()) {
                self.bump("call_picture_room_said", out);
                let bytes = PictureRoom { stream, bps }.encode();
                out.push(CoreOut::Control { to, bytes });
            }
        }
        let own = fair.map(|(f, _)| (f * self.media_share) as u64);
        let picture = own.into_iter().chain(self.told.least(now_ms)).min();
        // Sound and picture together, as the event has it. That no picture fits at all is
        // for the own line alone to say: who passes it on says 50 kbit/s at the least, and
        // so with the sound no less than the least target. One member can't switch
        // another's camera off for everybody.
        let sound = self.shares.own_sound_bps() as u64;
        let room = picture.map(|p| p.saturating_add(sound));
        let short = own.is_some_and(|p| p.saturating_add(sound) < LEAST_TARGET_BPS);
        let room = room.map(|r| if short { r } else { r.max(LEAST_TARGET_BPS) });
        // Nobody grows on a line without room.
        let may_rise = self.line.is_none_or(|l| l.has_room());
        let told = self.target.told().filter(|_| !may_rise);
        if let Some(mean) = told.and_then(|t| self.others.gives_way(now_ms, t)) {
            self.bump("call_picture_gave_way", out);
            let bps = mean.max(LEAST_TARGET_BPS);
            if let Some(bps) = self.target.give_way(now_ms, bps) {
                out.push(CoreOut::Event(CallEvent::TargetBitrate { bps }));
            }
        }
        let picture = self.shares.own_picture_bps() as u64;
        let (made, on) = (sound.saturating_add(picture), picture > 0);
        if let Some(bps) = self.target.next(now_ms, room, made, on, may_rise) {
            out.push(CoreOut::Event(CallEvent::TargetBitrate { bps }));
        }
        self.say_what_holds(now_ms, out);
    }

    /// Tell all this node has a link to what its picture is held to, where one of the links
    /// runs through a third one's node ([`Others`]): the message that asks a publisher for
    /// less, about a stream of one's own.
    fn say_what_holds(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        let told = self.target.told().filter(|_| self.target.holds(now_ms));
        let (Some(bps), Some(&stream)) = (told, self.own.keys().next()) else {
            return;
        };
        let through = |l: &LegRec| matches!(l.path, LegPath::Forwarded { .. });
        if !self.legs.values().any(through) || !self.others.says(now_ms) {
            return;
        }
        let bytes = PictureRoom { stream, bps }.encode();
        let to: Vec<MemberIx> = self
            .legs
            .iter()
            .filter(|(_, l)| l.carries.is_some())
            .map(|(m, _)| *m)
            .collect();
        for to in to {
            self.bump("call_picture_held_said", out);
            let bytes = bytes.clone();
            out.push(CoreOut::Control { to, bytes });
        }
    }

    /// Whether `to` takes `stream` from here in reserve only, and has it from another.
    #[must_use]
    pub fn in_reserve(&self, stream: StreamId, to: MemberIx) -> bool {
        let of = if self.own.contains_key(&stream) {
            self.tree.own_children_of(stream)
        } else {
            self.tree.relay_children(stream)
        };
        of.contains(&(to, Role::Standby))
    }

    /// One who takes `p.stream` from here has no room for a larger picture.
    fn on_picture_room(
        &mut self,
        now_ms: u64,
        from: MemberIx,
        p: PictureRoom,
        out: &mut Vec<CoreOut>,
    ) {
        let child = |of: Vec<(MemberIx, Role)>| of.iter().any(|(m, _)| *m == from);
        if self.own.contains_key(&p.stream) && child(self.tree.own_children()) {
            self.bump("call_picture_room_heard", out);
            self.told.heard(now_ms, p.stream, from, p.bps);
            self.target_bitrate(now_ms, out);
        } else if child(self.tree.relay_children(p.stream)) {
            self.shares.heard(now_ms, p.stream, from, p.bps);
        } else if self.bound_streams.get(&p.stream) == Some(&from) {
            self.bump("call_picture_held_heard", out);
            self.others.heard(now_ms, from, p.bps);
        } else {
            self.bump("call_picture_room_not_taken", out);
        }
    }

    fn on_tick(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        if self.tree.poll_timeout().is_some_and(|t| now_ms >= t) {
            // Nobody grows on a line without room: not the picture, and not
            // the number of its copies. For those a queue that is on the
            // line now counts too: it is a second before it has stood, and
            // the copies were four by then.
            if self.line.is_some_and(|l| !l.is_clear()) {
                self.feed_tree(now_ms, TreeIn::NoRoom, out);
            }
            self.feed_tree(now_ms, TreeIn::Tick, out);
        }
        if self.withheld_since.is_some() && !self.tree.withholds_own_publishing() {
            self.note_resumed(now_ms, out);
        }
        let mut r = Vec::new();
        self.recv.tick(now_ms, &mut r);
        for o in r {
            match o {
                RecvOut::Deliver(f) if !self.asked_for(&f) => {
                    self.bump("call_frame_not_asked", out);
                }
                RecvOut::Deliver(f) => out.push(CoreOut::Frame(f)),
                RecvOut::Ask { link, bytes } => out.push(CoreOut::Ask { link, bytes }),
                RecvOut::Report { link, bytes } => out.push(CoreOut::Report { link, bytes }),
                RecvOut::PictureMissing { stream } => self.picture_missing(now_ms, stream, out),
                _ => {}
            }
        }
        for _ in self.bindings.expire(now_ms) {
            self.bump("av_binding_hold_expired", out);
        }
        if now_ms >= self.next_announce_ms {
            self.next_announce_ms = now_ms + BINDING_REANNOUNCE_MS;
            self.own_bindings_again(now_ms, out);
        }
        self.vouch_late(now_ms, out);
        self.own_names_tick(now_ms, out);
        self.lacked_tick(now_ms, out);
        // Signed ends whose reorder window has passed: the truncation verdict.
        let due: Vec<StreamId> = self
            .ending
            .iter()
            .filter(|(_, at)| now_ms >= *at)
            .map(|(s, _)| *s)
            .collect();
        self.ending.retain(|(_, at)| now_ms < *at);
        for s in due {
            let truncated = self.bindings.settle_end(s);
            self.recv.note_end(s, now_ms, truncated);
            self.recv.remove_route(s);
            self.bound_streams.remove(&s);
            self.subscribed.remove(&s);
            self.caps.remove(&s);
            if truncated {
                self.bump("av_stream_truncated", out);
            }
        }
        // Attendees whose link has been gone too long.
        let lost: Vec<MemberIx> = self
            .down_since
            .iter()
            .filter(|(m, at)| {
                now_ms.saturating_sub(**at) >= ATTENDEE_LOST_AFTER_MS
                    && !self.lost_reported.contains(*m)
            })
            .map(|(m, _)| *m)
            .collect();
        for m in lost {
            self.lost_reported.insert(m);
            if let Some(mem) = self.members.get(m as usize) {
                let peer = mem.peer.clone();
                // A signed leave is a leave, not a loss (FSD/AV_CALL_API.md
                // section 12): `Lost` is for no leg and no signed end.
                if self.attendees.contains(&peer) && !self.left_peers.contains(&peer) {
                    out.push(CoreOut::Event(CallEvent::AttendeeLost { peer }));
                }
            }
        }
        // Stranded: attendees to reach, a link to none.
        let others = self
            .attendees
            .iter()
            .filter(|p| **p != self.me && !self.left_peers.contains(*p))
            .count();
        if others > 0 && self.links.is_empty() {
            let since = *self.stranded_since.get_or_insert(now_ms);
            if !self.stranded_reported && now_ms.saturating_sub(since) >= self.stranded_after_ms {
                self.stranded_reported = true;
                self.stranded_open = Some(since);
                out.push(CoreOut::Event(CallEvent::Stranded));
            }
        } else {
            self.close_stranded(now_ms);
            self.stranded_since = None;
        }
    }

    // ------------------------------------------------------------------ media

    fn on_media(
        &mut self,
        now_ms: u64,
        link: LinkId,
        link_seq: u32,
        bytes: &[u8],
        keys: &dyn CallKeys,
        out: &mut Vec<CoreOut>,
    ) {
        let mut routs = Vec::new();
        {
            let mut ctx = Ctx {
                bindings: &mut self.bindings,
                keys,
            };
            self.recv
                .on_datagram(now_ms, link, link_seq, bytes, &mut ctx, &mut routs);
        }
        self.after_recv(now_ms, routs, out);
    }

    /// A chunk of a picture that came as a stream of `link`.
    fn on_unit(
        &mut self,
        now_ms: u64,
        link: LinkId,
        bytes: &[u8],
        last: bool,
        keys: &dyn CallKeys,
        out: &mut Vec<CoreOut>,
    ) {
        if !self.read_pictures {
            self.bump("call_picture_not_read", out);
            return;
        }
        let mut routs = Vec::new();
        {
            let mut ctx = Ctx {
                bindings: &mut self.bindings,
                keys,
            };
            self.recv
                .on_unit(now_ms, link, bytes, last, &mut ctx, &mut routs);
        }
        self.after_recv(now_ms, routs, out);
    }

    /// Whether the host asked for a frame of this layer. A node that passes a
    /// stream on takes what its listeners need of it, which may be more than
    /// its own host shows: the picture where the host asked for the sound
    /// alone, the whole where it asked for the small one.
    fn asked_for(&self, f: &ReceivedFrame) -> bool {
        let cap = self.caps.get(&f.stream);
        cap.is_none_or(|cap| cap.admits_chunk(f.codec, f.layer))
    }

    /// What the receive stage made of a datagram, or of a chunk of a stream.
    fn after_recv(&mut self, now_ms: u64, routs: Vec<RecvOut>, out: &mut Vec<CoreOut>) {
        for o in routs {
            match o {
                RecvOut::Deliver(f) => {
                    if !self.asked_for(&f) {
                        self.bump("call_frame_not_asked", out);
                        continue;
                    }
                    if !std::mem::replace(&mut self.heard, true) {
                        out.push(CoreOut::Event(CallEvent::FirstFrame {
                            stream: f.stream,
                            publisher: f.publisher.clone(),
                        }));
                    }
                    out.push(CoreOut::Frame(f));
                }
                RecvOut::Forward { .. } => {}
                RecvOut::Ask { link, bytes } => out.push(CoreOut::Ask { link, bytes }),
                RecvOut::Asked { link, seqs } => out.push(CoreOut::Again { link, seqs }),
                RecvOut::Report { link, bytes } => out.push(CoreOut::Report { link, bytes }),
                RecvOut::Reported { link, report } => {
                    out.push(CoreOut::Reported { link, report });
                }
                RecvOut::PictureMissing { stream } => self.picture_missing(now_ms, stream, out),
                RecvOut::Verified {
                    from,
                    stream,
                    epoch,
                    seq,
                    codec,
                    layer,
                    source_ms,
                    bytes,
                    class,
                    deadline_ms,
                    hop_lost,
                    picture,
                } => {
                    let mut carry = Carry {
                        verified: Some(Verified {
                            stream,
                            epoch,
                            seq,
                            layer,
                            bytes: Arc::clone(&bytes),
                            class,
                            deadline_ms,
                            picture,
                        }),
                        own: None,
                    };
                    let mut t = Vec::new();
                    self.tree.handle(
                        now_ms,
                        TreeIn::Delivered {
                            stream,
                            from,
                            epoch,
                            seq,
                            bytes: u64::try_from(wire_bytes(bytes.len())).unwrap_or(u64::MAX),
                            source_ms,
                            codec_id: codec.byte(),
                            layer,
                            hop_lost,
                        },
                        &mut t,
                    );
                    self.exec_tree(now_ms, t, &mut carry, out);
                }
            }
        }
    }

    // ---------------------------------------------------------------- control

    /// What this node says to each of its links ([`Carries`]), where it changed,
    /// and to the host, where the largest frame did.
    fn note_carries(&mut self, out: &mut Vec<CoreOut>) {
        let takes = |leg: &LegRec| leg.carries.map_or(BASE_FRAME_BUDGET, |c| c.0);
        let all: Vec<(MemberIx, usize)> = self.legs.iter().map(|(m, l)| (*m, takes(l))).collect();
        for (m, leg) in &mut self.legs {
            let others = all.iter().filter(|(o, _)| o != m).map(|(_, t)| *t);
            let others = others.min().unwrap_or(LARGE_FRAME_BUDGET);
            if leg.said != Some(others) {
                leg.said = Some(others);
                let size = |n| u32::try_from(n).unwrap_or(u32::MAX);
                let bytes = Carries {
                    most: size(LARGE_FRAME_BUDGET),
                    others: size(others),
                    pictures: self.read_pictures,
                    // What this node asks a parent for is always the most that it
                    // and its listeners need (`AlmState::upstream_ask`).
                    whole_asks: true,
                }
                .encode();
                out.push(CoreOut::Control { to: *m, bytes });
            }
        }
        let most_bytes = max_frame_len(self.chunk_most());
        if !self.legs.is_empty() && self.frame_most != Some(most_bytes) {
            self.frame_most = Some(most_bytes);
            out.push(CoreOut::Event(CallEvent::FrameLimit { most_bytes }));
        }
    }

    /// The most media bytes of a chunk that all in the call take.
    fn chunk_most(&self) -> usize {
        self.legs
            .values()
            .map(|l| {
                l.carries
                    .map_or(BASE_FRAME_BUDGET, |(own, others)| own.min(others))
            })
            .min()
            .unwrap_or(BASE_FRAME_BUDGET)
            .clamp(BASE_FRAME_BUDGET, LARGE_FRAME_BUDGET)
    }

    /// The media bytes of the next chunks. On a line with a limit a chunk takes no
    /// longer than [`CHUNK_MS`], for sound waits behind the one that is going.
    fn chunk_budget(&self) -> usize {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped
        let by_rate = self.media_bps.map_or(LARGE_FRAME_BUDGET, |bps| {
            (bps * CHUNK_MS / 8_000.0).clamp(0.0, 1e9) as usize
        });
        self.chunk_most().min(by_rate).max(BASE_FRAME_BUDGET)
    }

    /// Say to the publisher of `stream` that a picture of it did not come, or to
    /// the member it comes from where there is no link to the publisher; at most
    /// once in [`PICTURE_MISSING_EVERY_MS`].
    fn picture_missing(&mut self, now_ms: u64, stream: StreamId, out: &mut Vec<CoreOut>) {
        let lately = self.said_missing.get(&stream);
        if lately.is_some_and(|at| now_ms.saturating_sub(*at) < PICTURE_MISSING_EVERY_MS) {
            return;
        }
        let publisher = self.bound_streams.get(&stream).copied();
        let parent = || {
            let p = self.tree.parents().into_iter().find(|p| p.stream == stream);
            p.and_then(|p| p.primary)
        };
        let knows = |m: &MemberIx| self.legs.get(m).is_some_and(|l| l.carries.is_some());
        let Some(to) = publisher.filter(knows).or_else(|| parent().filter(knows)) else {
            return;
        };
        self.said_missing
            .retain(|_, at| now_ms.saturating_sub(*at) < PICTURE_MISSING_EVERY_MS);
        self.said_missing.insert(stream, now_ms);
        self.bump("call_picture_missing_said", out);
        let bytes = PictureMissing { stream }.encode();
        out.push(CoreOut::Control { to, bytes });
    }

    fn on_carries(&mut self, now_ms: u64, from: MemberIx, c: Carries, out: &mut Vec<CoreOut>) {
        let Some(leg) = self.legs.get_mut(&from) else {
            self.bump("call_no_link", out);
            return;
        };
        let size = |n| usize::try_from(n).unwrap_or(usize::MAX);
        if leg.carries.is_none() {
            // It may have come up only now, and not have heard what was said
            // before.
            leg.said = None;
        }
        leg.carries = Some((size(c.most), size(c.others)));
        out.push(CoreOut::UseParts { link: leg.link });
        // Said once, it holds for the link: an end that reads streams does not
        // stop, and one that takes the word back would get half a picture.
        if c.pictures && !leg.pictures {
            leg.pictures = true;
            out.push(CoreOut::UsePictures { link: leg.link });
        }
        self.note_carries(out);
        self.note_looks(out);
        // Said once, it holds while the links to it stand: the tree forgets it
        // with them.
        if c.whole_asks {
            self.feed_tree(now_ms, TreeIn::AsksWhole(from), out);
        }
        // An end that says so lists bindings by name too. What this node
        // holds goes to a new link now that its end has said what it takes.
        let first = self.legs.get_mut(&from).is_some_and(|leg| {
            leg.names |= c.whole_asks;
            !std::mem::replace(&mut leg.vouched, true)
        });
        if first {
            self.vouch_all(now_ms, from, out);
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per message, in one place
    fn on_control(&mut self, now_ms: u64, from: MemberIx, bytes: &[u8], out: &mut Vec<CoreOut>) {
        if let Some(p) = PictureMissing::decode(bytes) {
            match p {
                // The encoder is told with the next picture that goes out, and no
                // more often than for one lost here.
                Ok(p) if self.own.contains_key(&p.stream) => {
                    self.bump("call_picture_missing_heard", out);
                    self.owe_keyframe(now_ms, p.stream, true, false, out);
                }
                // Somebody without a link to the publisher asks its source.
                Ok(p) => self.picture_missing(now_ms, p.stream, out),
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        if let Some(p) = PictureRoom::decode(bytes) {
            match p {
                Ok(p) => self.on_picture_room(now_ms, from, p, out),
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        if let Some(l) = LooksAt::decode(bytes) {
            match l {
                Ok(l) => self.on_looks_at(from, l, out),
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        if let Some(c) = Carries::decode(bytes) {
            match c {
                Ok(c) => self.on_carries(now_ms, from, c, out),
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        if let Some(m) = BindingNames::decode(bytes) {
            match m {
                Ok(m) => self.on_binding_names(now_ms, from, m, out),
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        if let Some(w) = Wants::decode(bytes) {
            match w {
                Ok(w) => {
                    self.feed_tree(
                        now_ms,
                        TreeIn::Wants {
                            from,
                            stream: w.stream,
                            hops: w.hops,
                        },
                        out,
                    );
                }
                Err(e) => self.bump(e.token(), out),
            }
            return;
        }
        let frame = match decode(bytes) {
            Ok(f) => f,
            Err(e) => {
                self.bump(e.token(), out);
                return;
            }
        };
        match frame {
            CallFrame::Binding(b) => {
                let r = self.bindings.accept(now_ms, u64::from(from), b);
                match r {
                    Ok(Accepted::NeedMember { publisher }) => {
                        self.binding_waits(now_ms, b, from);
                        out.push(CoreOut::AskMember { publisher });
                    }
                    other => {
                        match &other {
                            Ok(Accepted::Held) => self.binding_waits(now_ms, b, from),
                            // Refused: it is not asked for again until named again.
                            Err(_) => {
                                self.lacked.remove(&binding_name(b));
                            }
                            Ok(_) => {}
                        }
                        self.after_binding(now_ms, Some((from, b)), other_to_result(other), out);
                    }
                }
            }
            CallFrame::Stamp(b) => {
                let stamp = BacklogStamp::from_bytes(b);
                match self.bindings.check_stamp(&stamp) {
                    Ok(_) => {
                        let mut t = Vec::new();
                        self.tree.handle(
                            now_ms,
                            TreeIn::Frame {
                                from,
                                frame: CallFrame::Stamp(b),
                            },
                            &mut t,
                        );
                        self.exec_tree(now_ms, t, &mut Carry::default(), out);
                    }
                    Err(e) => self.bump(e.token(), out),
                }
            }
            other => {
                let mut t = Vec::new();
                self.tree
                    .handle(now_ms, TreeIn::Frame { from, frame: other }, &mut t);
                self.exec_tree(now_ms, t, &mut Carry::default(), out);
                self.refresh_routes();
            }
        }
    }

    /// A member can start a call on a link this call has held all along: it left
    /// and came back (`returned`), or it joined after this node did. No link
    /// comes up here to say so, and what this node sent it before is gone. Its
    /// first word is the sign, so it is told again what a link coming up tells
    /// it: this node's own bindings, and after a leave the ones it holds too.
    fn vouch_again(&mut self, now_ms: u64, to: MemberIx, returned: bool, out: &mut Vec<CoreOut>) {
        let mut again: Vec<Arc<[u8]>> = self.own_wires();
        if returned {
            again.extend(self.bindings.bindings_except(to));
        }
        self.vouch(now_ms, to, &again, out);
    }

    // ------------------------------------------------------ bindings by name

    /// Whether this call is larger than one cell ([`super::cut::CELL`]): its
    /// members link to a part of the others, and a binding is said by name.
    ///
    /// A binding is some 3,500 bytes. Said whole to every link by everybody who
    /// holds it, a member of a call of 50 sends 3 MB of bindings as the call
    /// starts, and a publisher with thirty links sends each of its own thirty
    /// times every ten seconds. A call of one cell goes on as it did: a node up
    /// to 47.11.2 may be in it, and knows no names.
    fn large(&self) -> bool {
        self.members.len() > super::cut::CELL
    }

    /// How a binding is said to `m`.
    fn says_to(&self, m: MemberIx) -> Says {
        if !self.large() {
            return Says::Whole;
        }
        match self.legs.get(&m) {
            Some(leg) if leg.names => Says::Names,
            Some(leg) if !leg.vouched => Says::Later,
            _ => Says::Whole,
        }
    }

    /// This node's own current bindings.
    fn own_wires(&self) -> Vec<Arc<[u8]>> {
        self.own
            .values()
            .map(|o| Arc::from(o.wire.as_slice()))
            .collect()
    }

    /// The name of the binding `wire`, which this node holds or made. From now
    /// on it gives the binding to whoever asks by that name. `shared` is the
    /// same bytes where they are held already.
    fn name_of(&mut self, now_ms: u64, wire: &[u8], shared: Option<&Arc<[u8]>>) -> BindingName {
        let name = binding_name(wire);
        if let Some((_, at)) = self.names.get_mut(&name) {
            *at = now_ms;
            return name;
        }
        let held = shared.cloned().unwrap_or_else(|| Arc::from(wire));
        self.names.insert(name, (held, now_ms));
        self.lacked.remove(&name);
        if self.names.len() > self.names_prune_at {
            self.prune_names(now_ms);
        }
        name
    }

    /// Forget the names of bindings that are held no longer and were replaced
    /// more than [`NAME_KEPT_MS`] ago.
    fn prune_names(&mut self, now_ms: u64) {
        let mut current: HashSet<BindingName> = self
            .bindings
            .all_wires()
            .iter()
            .map(|w| binding_name(w))
            .collect();
        current.extend(self.own.values().map(|o| binding_name(&o.wire)));
        self.names.retain(|name, (_, at)| {
            if current.contains(name) {
                *at = now_ms;
                true
            } else {
                now_ms.saturating_sub(*at) <= NAME_KEPT_MS
            }
        });
        self.names_prune_at = 2 * self.names.len() + 64;
    }

    /// Say the bindings `wires` to `to`: whole, or by name where that end lists
    /// bindings by name. A link too new to tell is told nothing here: it gets
    /// everything at once ([`Self::vouch_all`]).
    fn vouch(&mut self, now_ms: u64, to: MemberIx, wires: &[Arc<[u8]>], out: &mut Vec<CoreOut>) {
        match self.says_to(to) {
            Says::Later => {}
            Says::Whole => {
                for w in wires {
                    self.send_bytes(to, binding_msg(w), out);
                }
            }
            Says::Names => {
                let names: Vec<BindingName> = wires
                    .iter()
                    .map(|w| self.name_of(now_ms, w, Some(w)))
                    .collect();
                for msg in BindingNames::messages(false, &names) {
                    self.send_bytes(to, msg, out);
                }
            }
        }
    }

    /// Everything this node can vouch for, to the end of a new link: its own
    /// bindings, and the ones it holds.
    fn vouch_all(&mut self, now_ms: u64, to: MemberIx, out: &mut Vec<CoreOut>) {
        let mut wires = self.own_wires();
        wires.extend(self.bindings.bindings_except(to));
        self.vouch(now_ms, to, &wires, out);
    }

    /// A link whose end said nothing of what it takes for
    /// [`VOUCH_WHOLE_AFTER_MS`] is of a build that says nothing: it is sent
    /// every binding whole.
    fn vouch_late(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        let late: Vec<MemberIx> = self
            .legs
            .iter()
            .filter(|(_, l)| {
                !l.vouched && now_ms.saturating_sub(l.up_at_ms) >= VOUCH_WHOLE_AFTER_MS
            })
            .map(|(m, _)| *m)
            .collect();
        for m in late {
            if let Some(leg) = self.legs.get_mut(&m) {
                leg.vouched = true;
            }
            self.vouch_all(now_ms, m, out);
        }
    }

    /// This node's own bindings go to every link again: every
    /// [`BINDING_REANNOUNCE_MS`], and after a change of the roster.
    fn own_bindings_again(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        let own = self.own_wires();
        let to: Vec<MemberIx> = self.links.keys().copied().collect();
        for w in &own {
            for m in &to {
                if self.says_to(*m) == Says::Whole {
                    self.send_bytes(*m, binding_msg(w), out);
                }
            }
        }
        for m in to {
            if self.says_to(m) == Says::Names {
                self.vouch(now_ms, m, &own, out);
            }
        }
    }

    /// A binding of this node's own goes out: a new one, one of a new epoch, or
    /// a signed end. Where bindings go by name it goes whole to
    /// [`OWN_BINDING_WHOLE`] links, and the others are told its name
    /// [`OWN_NAMES_AFTER_MS`] later, when most have it from a neighbour.
    fn own_binding_out(&mut self, now_ms: u64, wire: &[u8], out: &mut Vec<CoreOut>) {
        let name = self.name_of(now_ms, wire, None);
        let msg = binding_msg(wire);
        let to: Vec<MemberIx> = self.links.keys().copied().collect();
        let mut whole = 0usize;
        let mut named = false;
        for m in to {
            match self.says_to(m) {
                Says::Whole => self.send_bytes(m, msg.clone(), out),
                Says::Names if whole < OWN_BINDING_WHOLE => {
                    whole += 1;
                    self.send_bytes(m, msg.clone(), out);
                }
                Says::Names => named = true,
                Says::Later => {}
            }
        }
        if named {
            if self.own_names_due.len() >= MAX_ENDING {
                self.own_names_due.remove(0);
            }
            self.own_names_due.push((now_ms + OWN_NAMES_AFTER_MS, name));
        }
    }

    /// The links that take names are told the names of the own bindings that
    /// went whole to a few of them.
    fn own_names_tick(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        if self
            .own_names_due
            .first()
            .is_none_or(|(due, _)| *due > now_ms)
        {
            return;
        }
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.own_names_due)
            .into_iter()
            .partition(|(at, _)| *at <= now_ms);
        self.own_names_due = later;
        let names: Vec<BindingName> = due.into_iter().map(|(_, n)| n).collect();
        let to: Vec<MemberIx> = self.links.keys().copied().collect();
        for m in to {
            if self.says_to(m) == Says::Names {
                for msg in BindingNames::messages(false, &names) {
                    self.send_bytes(m, msg, out);
                }
            }
        }
    }

    /// A binding came from `from` and waits for the store's answer. If the
    /// wait runs out the binding is dropped, and where bindings go by name
    /// nobody says it again unasked: it is asked for again then.
    fn binding_waits(&mut self, now_ms: u64, wire: &[u8], from: MemberIx) {
        if self.says_to(from) != Says::Names {
            return;
        }
        let name = binding_name(wire);
        if let Some(l) = self.lacked.get_mut(&name) {
            l.asked_ms = now_ms;
            l.wait_ms = super::auth::BINDING_HOLD_MS;
        } else if self.lacked.len() < MAX_LACKED {
            self.lacked.insert(
                name,
                Lack {
                    holders: vec![from],
                    at: 0,
                    asked_ms: now_ms,
                    wait_ms: super::auth::BINDING_HOLD_MS,
                    tries: 1,
                },
            );
        }
    }

    /// The far end of `from`'s link lists bindings by name: those it asks for,
    /// or those it holds.
    fn on_binding_names(
        &mut self,
        now_ms: u64,
        from: MemberIx,
        m: BindingNames,
        out: &mut Vec<CoreOut>,
    ) {
        if !self.links.contains_key(&from) {
            self.bump("call_no_link", out);
            return;
        }
        if m.ask {
            // No more in ten seconds than a new link may lack: every binding
            // held, once.
            let most = u32::try_from(self.names.len() + 16).unwrap_or(u32::MAX);
            for name in &m.names {
                let Some(wire) = self.names.get(name).map(|(w, _)| Arc::clone(w)) else {
                    self.bump("call_binding_name_unknown", out);
                    continue;
                };
                let Some(leg) = self.legs.get_mut(&from) else {
                    return;
                };
                if now_ms.saturating_sub(leg.gave.0) >= BINDING_REANNOUNCE_MS {
                    leg.gave = (now_ms, 0);
                }
                if leg.gave.1 >= most {
                    self.bump("call_binding_needs_over", out);
                    return;
                }
                leg.gave.1 += 1;
                self.send_bytes(from, binding_msg(&wire), out);
            }
            return;
        }
        let mut ask: Vec<BindingName> = Vec::new();
        for name in m.names {
            if self.names.contains_key(&name) {
                continue;
            }
            if let Some(l) = self.lacked.get_mut(&name) {
                if !l.holders.contains(&from) && l.holders.len() < LACK_HOLDERS {
                    l.holders.push(from);
                }
                continue;
            }
            if self.lacked.len() >= MAX_LACKED {
                self.bump("call_binding_names_full", out);
                continue;
            }
            self.lacked.insert(
                name,
                Lack {
                    holders: vec![from],
                    at: 0,
                    asked_ms: now_ms,
                    wait_ms: NEEDS_AGAIN_MS,
                    tries: 1,
                },
            );
            ask.push(name);
        }
        for msg in BindingNames::messages(true, &ask) {
            self.send_bytes(from, msg, out);
        }
    }

    /// Ask again for the bindings that did not come, each of the next member
    /// that said it holds it.
    fn lacked_tick(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        if self.lacked.is_empty() {
            return;
        }
        let gives: HashSet<MemberIx> = self
            .links
            .keys()
            .copied()
            .filter(|m| self.says_to(*m) == Says::Names)
            .collect();
        let mut ask: BTreeMap<MemberIx, Vec<BindingName>> = BTreeMap::new();
        let mut gone = 0usize;
        self.lacked.retain(|name, l| {
            if now_ms.saturating_sub(l.asked_ms) < l.wait_ms {
                return true;
            }
            l.holders.retain(|m| gives.contains(m));
            if l.holders.is_empty() || l.tries >= NEEDS_TRIES {
                gone += 1;
                return false;
            }
            l.at = (l.at + 1) % l.holders.len();
            l.tries += 1;
            l.asked_ms = now_ms;
            l.wait_ms = NEEDS_AGAIN_MS;
            ask.entry(l.holders[l.at]).or_default().push(*name);
            true
        });
        for _ in 0..gone {
            self.bump("call_binding_not_given", out);
        }
        for (to, names) in ask {
            for msg in BindingNames::messages(true, &names) {
                self.send_bytes(to, msg, out);
            }
        }
    }

    /// A binding was accepted, or refused: tell the tree and the host, and pass
    /// a new one on.
    #[allow(clippy::too_many_lines)] // what follows one binding, in its order
    fn after_binding(
        &mut self,
        now_ms: u64,
        arrived: Option<(MemberIx, &[u8])>,
        r: Result<Option<super::auth::Bound>, AuthError>,
        out: &mut Vec<CoreOut>,
    ) {
        let bound = match r {
            Ok(Some(b)) => b,
            Ok(None) => return,
            Err(e) => {
                self.bump(e.token(), out);
                return;
            }
        };
        let known = self.bound_streams.contains_key(&bound.stream);
        let publisher_peer = self
            .members
            .get(bound.publisher as usize)
            .map(|m| m.peer.clone());
        if bound.publisher == self.me_ix {
            return;
        }
        // The binding as it is passed on: the bytes that came, or the ones
        // held. From now on it is given by name, and those who named it to
        // this node are ways toward its publisher.
        let held = self.bindings.wire_of(bound.stream, bound.epoch);
        let wire: Option<Arc<[u8]>> = match (arrived, held) {
            (Some((_, b)), Some(h)) if &*h == b => Some(h),
            (Some((_, b)), _) => Some(Arc::from(b)),
            (None, h) => h,
        };
        let mut fresh = false;
        let named: Option<(BindingName, Vec<MemberIx>)> = wire.as_ref().map(|w| {
            let name = binding_name(w);
            let holders = self
                .lacked
                .remove(&name)
                .map_or_else(Vec::new, |l| l.holders);
            // One this node did not hold: of a stream it knows too, under a
            // new key.
            fresh = !self.names.contains_key(&name);
            self.name_of(now_ms, w, Some(w));
            (name, holders)
        });
        let mut returned = false;
        if let Some(p) = &publisher_peer {
            match &bound.end {
                Some(end) if end.how.is_leave() => {
                    self.left_peers.insert(p.clone());
                }
                Some(_) => {}
                None => {
                    returned = self.left_peers.remove(p);
                }
            }
        }
        let first = !self.bound_streams.values().any(|p| *p == bound.publisher);
        self.bound_streams.insert(bound.stream, bound.publisher);
        if bound.end.is_none() && (returned || first) {
            self.vouch_again(now_ms, bound.publisher, returned, out);
        }
        let mut t = Vec::new();
        self.tree.handle(
            now_ms,
            TreeIn::Bound {
                stream: bound.stream,
                publisher: bound.publisher,
            },
            &mut t,
        );
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        // The member it came from is a way toward its publisher, and so is
        // each that said it holds it.
        let came = arrived.map(|(from, _)| from);
        let said = named
            .iter()
            .flat_map(|(_, holders)| holders.iter().copied());
        let ways: Vec<MemberIx> = came
            .into_iter()
            .chain(said.filter(|m| Some(*m) != came))
            .collect();
        for from in ways {
            if self.links.contains_key(&from) {
                self.feed_tree(
                    now_ms,
                    TreeIn::Via {
                        stream: bound.stream,
                        from,
                    },
                    out,
                );
            }
        }
        if !known {
            self.subscribed.insert(bound.stream);
            if let Some(publisher) = publisher_peer {
                if self.stream_meta.len() < super::recv::MAX_STREAM_COUNTS * 2 {
                    self.stream_meta.insert(
                        bound.stream,
                        StreamMeta {
                            publisher: publisher.clone(),
                            kind: bound.kind,
                        },
                    );
                }
                out.push(CoreOut::Event(CallEvent::TrackBound {
                    stream: bound.stream,
                    publisher,
                    kind: bound.kind,
                }));
            }
        }
        self.refresh_routes();
        if let Some(end) = bound.end {
            // Nobody is asked to take a stream that is over.
            self.feed_tree(
                now_ms,
                TreeIn::Ended {
                    stream: bound.stream,
                },
                out,
            );
            self.recv.note_end(bound.stream, now_ms, false);
            out.push(CoreOut::Event(CallEvent::TrackEnded {
                stream: bound.stream,
                leave: end.how.is_leave(),
                truncated: false,
            }));
            if self.ending.len() < MAX_ENDING {
                self.ending
                    .push((bound.stream, now_ms + END_VERDICT_AFTER_MS));
            }
        }
        // Pass a binding on to everyone but where it came from and its owner:
        // whole, or by its name to an end that lists bindings by name and has
        // not said that it holds this one. In a call of one cell only a
        // stream's first binding and its end are passed on: every member has
        // a link to the publisher, which says each new one itself. In a larger
        // call most have none, and without the binding of a new key they could
        // open nothing after the key changed.
        if !known || bound.end.is_some() || (fresh && self.large()) {
            if let (Some(w), Some((name, holders))) = (wire, named) {
                let from = arrived.map(|(f, _)| f);
                let to: Vec<MemberIx> = self
                    .links
                    .keys()
                    .copied()
                    .filter(|m| Some(*m) != from && *m != bound.publisher)
                    .collect();
                for m in to {
                    let bytes = match self.says_to(m) {
                        Says::Whole => binding_msg(&w),
                        Says::Names if !holders.contains(&m) => BindingNames {
                            ask: false,
                            names: vec![name],
                        }
                        .encode(),
                        Says::Names | Says::Later => continue,
                    };
                    out.push(CoreOut::Control { to: m, bytes });
                }
            }
        }
    }

    // ------------------------------------------------------------------- host

    fn on_host(&mut self, now_ms: u64, cmd: HostCmd, keys: &dyn CallKeys, out: &mut Vec<CoreOut>) {
        match cmd {
            HostCmd::Publish {
                codecs,
                framing,
                kind,
            } => self.publish(now_ms, codecs, framing, kind, keys, out),
            HostCmd::Unpublish { stream } => self.end_stream(now_ms, stream, SignedEnd::Ended, out),
            HostCmd::Media { stream, frame } => self.push_media(now_ms, stream, frame, out),
            HostCmd::Subscribe { stream, cap } => {
                self.subscribed.insert(stream);
                match cap {
                    Some(cap) => self.caps.insert(stream, cap),
                    None => self.caps.remove(&stream),
                };
                self.refresh_routes();
                self.feed_tree(now_ms, TreeIn::Shown { stream, on: true }, out);
                self.feed_tree(now_ms, TreeIn::Layers { stream, cap }, out);
            }
            HostCmd::LookAt { stream, on } => {
                if !on {
                    self.looking.remove(&stream);
                } else if self.looking.len() < MAX_LOOKS {
                    self.looking.insert(stream);
                } else {
                    self.bump("call_looks_full", out);
                }
                self.note_looks(out);
            }
            HostCmd::Unsubscribe { stream } => {
                self.subscribed.remove(&stream);
                self.caps.remove(&stream);
                self.refresh_routes();
                // The parents are told, and stop sending it, unless somebody
                // takes the stream from this node.
                self.feed_tree(now_ms, TreeIn::Shown { stream, on: false }, out);
            }
            HostCmd::UseEpoch(epoch) => self.use_epoch(now_ms, epoch, keys, out),
            HostCmd::HoldMedia(on) => {
                if on {
                    self.held_since.get_or_insert(now_ms);
                    // Half a frame may be sealed: no more of it at this key.
                    for stream in self.own.keys().copied().collect::<Vec<_>>() {
                        if self.sender.drop_waiting(stream) {
                            self.owe_keyframe(now_ms, stream, true, false, out);
                        }
                    }
                } else if let Some(at) = self.held_since.take() {
                    self.held_ms += now_ms.saturating_sub(at);
                }
            }
            HostCmd::SetRelay(on) => {
                self.relay = on;
                self.feed_tree(now_ms, TreeIn::Relay(on), out);
            }
            HostCmd::Keep { stream, on: true } => self.keep_on(now_ms, stream, out),
            HostCmd::Keep { stream, on: false } => self.keep_off(now_ms, stream, out),
            HostCmd::RoomKeeping(room) => {
                self.room_keeping = room;
                if self.room_told.replace(room) != Some(room) {
                    out.push(CoreOut::Event(CallEvent::RoomKeeping { keeping: room }));
                }
                if let Some(reason) = room.refusal() {
                    for stream in self.own.keys().copied().collect::<Vec<_>>() {
                        self.keep_lost(stream, reason, out);
                    }
                }
            }
            HostCmd::Leave { backgrounded } => {
                let how = if backgrounded {
                    SignedEnd::Backgrounded
                } else {
                    SignedEnd::Left
                };
                for s in self.own.keys().copied().collect::<Vec<_>>() {
                    self.end_stream(now_ms, s, how, out);
                }
            }
        }
    }

    fn publish(
        &mut self,
        now_ms: u64,
        codecs: CodecMap,
        framing: Framing,
        kind: StreamKind,
        keys: &dyn CallKeys,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(epoch) = self.own_epoch else {
            self.bump("call_key_not_held", out);
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "call_key_not_held",
            }));
            return;
        };
        // The join nonce is drawn here, from the operating system's randomness
        // in production, never handed in: a host restart cannot reuse a stream.
        let mut nonce = [0u8; 32];
        self.rng.fill_bytes(&mut nonce);
        let Ok(stream) = stream_id(&self.room, &self.me.0, &nonce) else {
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "av_binding_malformed",
            }));
            return;
        };
        let Some(dek) = keys.stream_dek(epoch, &stream) else {
            self.bump("call_key_not_held", out);
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "call_key_not_held",
            }));
            return;
        };
        let Ok(signer) = ChunkSigner::generate(&mut self.rng, stream, epoch) else {
            return;
        };
        let binding = StreamKeyBinding {
            room: self.room.clone(),
            publisher: self.me.clone(),
            join_nonce: nonce,
            stream,
            epoch,
            chunk_key: signer.public(),
            codecs: Some(codecs),
            replaces: None,
            end: None,
            kind,
            framing,
            profile: Profile::BestEffort,
        };
        let wire = match binding.sign(self.signer.as_ref()) {
            Ok(w) => w,
            Err(e) => {
                out.push(CoreOut::Event(CallEvent::PublishRefused {
                    reason: e.token(),
                }));
                return;
            }
        };
        if self
            .sender
            .add_stream(OwnStream::new(stream, epoch, signer, dek, framing))
            .is_err()
        {
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "call_streams_full",
            }));
            return;
        }
        self.sender.start_stats(stream, epoch, now_ms);
        self.stream_meta.insert(
            stream,
            StreamMeta {
                publisher: self.me.clone(),
                kind,
            },
        );
        self.own.insert(
            stream,
            OwnMeta {
                binding,
                wire: wire.clone(),
                keeping: Keeping {
                    logged: self.keeper,
                    ..Keeping::default()
                },
            },
        );
        self.feed_tree(now_ms, TreeIn::OwnStream { stream }, out);
        self.own_binding_out(now_ms, &wire, out);
        out.push(CoreOut::Event(CallEvent::TrackPublished { stream }));
    }

    fn end_stream(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        how: SignedEnd,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(mut meta) = self.own.remove(&stream) else {
            return;
        };
        if meta.keeping.on {
            // The head that seals the kept stream; a stream that sealed no
            // unit has none.
            let at = meta.keeping.log.size();
            out.push(CoreOut::Keep(
                meta.keeping
                    .head(stream, now_ms, true)
                    .unwrap_or(Kept::Off { stream, at }),
            ));
        }
        let last = self.sender.stream(stream).map_or(FINAL_SEQ_NONE, |s| {
            s.next_seq().checked_sub(1).unwrap_or(FINAL_SEQ_NONE)
        });
        let mut ended = meta.binding;
        ended.end = Some(EndStatement {
            how,
            final_seq: last,
        });
        if let Ok(wire) = ended.sign(self.signer.as_ref()) {
            self.own_binding_out(now_ms, &wire, out);
        }
        self.sender.note_ended(stream, now_ms);
        self.sender.remove_stream(stream);
        self.feed_tree(now_ms, TreeIn::OwnEnd { stream }, out);
    }

    fn use_epoch(&mut self, now_ms: u64, epoch: u64, keys: &dyn CallKeys, out: &mut Vec<CoreOut>) {
        if self.own_epoch.is_some_and(|now| epoch <= now) {
            return;
        }
        let first = self.own_epoch.replace(epoch).is_none();
        let streams: Vec<StreamId> = self.own.keys().copied().collect();
        for stream in streams {
            let Some(dek) = keys.stream_dek(epoch, &stream) else {
                self.bump("call_key_not_held", out);
                continue;
            };
            let Ok(signer) = ChunkSigner::generate(&mut self.rng, stream, epoch) else {
                continue;
            };
            // A frame is of one epoch: what waits goes out under the old key.
            while self.sender.has_waiting(stream) {
                self.seal_slice(now_ms, stream, out);
            }
            let Some(meta) = self.own.get_mut(&stream) else {
                continue;
            };
            meta.binding.epoch = epoch;
            meta.binding.chunk_key = signer.public();
            let Ok(wire) = meta.binding.sign(self.signer.as_ref()) else {
                continue;
            };
            meta.wire.clone_from(&wire);
            if self.sender.roll(stream, epoch, signer, dek).is_err() {
                continue;
            }
            // No unit marks the end of an epoch: the head signed here names
            // the epoch that ended, and its size is where the new one begins.
            // An epoch that sealed no unit since the last head takes none.
            let first = meta.keeping.log.size();
            meta.keeping.epoch_first = first;
            if meta.keeping.on {
                out.extend(meta.keeping.head(stream, now_ms, false).map(CoreOut::Keep));
                out.push(CoreOut::Keep(Kept::Epoch {
                    stream,
                    epoch,
                    first,
                    binding: wire.clone(),
                }));
            }
            // The new binding goes out before the first chunk of the new epoch.
            self.own_binding_out(now_ms, &wire, out);
        }
        if !first {
            out.push(CoreOut::Event(CallEvent::KeyRolled { epoch }));
        }
    }

    /// A unit of an own stream is sealed: it is the next leaf of the stream's
    /// log, sent or not, and a kept stream's keeper gets the unit as it goes
    /// out.
    fn note_sealed(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        u: &SealedUnit,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(meta) = self.own.get_mut(&stream) else {
            return;
        };
        let k = &mut meta.keeping;
        if !k.logged {
            return;
        }
        let at = k.log.size();
        k.log.push(&kept::leaf(&u.bytes));
        k.last_epoch = u.epoch;
        if !k.on {
            return;
        }
        out.push(CoreOut::Keep(Kept::Unit {
            stream,
            epoch: u.epoch,
            seq: u.seq,
            at,
            bytes: Arc::clone(&u.bytes),
        }));
        if k.head_due(now_ms) {
            out.extend(k.head(stream, now_ms, false).map(CoreOut::Keep));
        }
    }

    /// Keep `stream` from its next unit on.
    fn keep_on(&mut self, now_ms: u64, stream: StreamId, out: &mut Vec<CoreOut>) {
        // The room's word first; then whether there is anywhere to keep, and
        // was when the stream began.
        let logged = self.own.get(&stream).is_some_and(|m| m.keeping.logged);
        let refused = match self.room_keeping {
            RoomKeeping::Forbidden => Some(kept::KEEPING_FORBIDDEN),
            _ if !self.keeper || !logged => Some(kept::KEEPING_NO_STORE),
            room => room.refusal(),
        };
        let Some(meta) = self.own.get_mut(&stream) else {
            return;
        };
        if let Some(reason) = refused {
            self.bump(reason, out);
            out.push(CoreOut::Event(CallEvent::KeepingStopped { stream, reason }));
            return;
        }
        let k = &mut meta.keeping;
        if k.on {
            return;
        }
        k.on = true;
        k.head_at = k.log.size();
        k.head_ms = now_ms;
        out.push(CoreOut::Keep(Kept::Span {
            stream,
            from: k.log.size(),
            peaks: k.log.peaks().to_vec(),
        }));
        // The epoch the stream is in: its key is kept for the store, and the
        // units of it from here on.
        out.push(CoreOut::Keep(Kept::Epoch {
            stream,
            epoch: meta.binding.epoch,
            first: k.epoch_first,
            binding: meta.wire.clone(),
        }));
        out.push(CoreOut::Event(CallEvent::Keeping { stream, on: true }));
    }

    /// Stop keeping `stream` at once: a head over what was kept, and no unit
    /// after it. Keys are kept for the store per epoch, so no later epoch's is.
    fn keep_off(&mut self, now_ms: u64, stream: StreamId, out: &mut Vec<CoreOut>) {
        let Some(meta) = self.own.get_mut(&stream) else {
            return;
        };
        let k = &mut meta.keeping;
        if !k.on {
            return;
        }
        k.on = false;
        out.extend(k.head(stream, now_ms, false).map(CoreOut::Keep));
        out.push(CoreOut::Keep(Kept::Off {
            stream,
            at: k.log.size(),
        }));
        out.push(CoreOut::Event(CallEvent::Keeping { stream, on: false }));
    }

    /// The keeper cannot go on with `stream`, or the room forbids keeping:
    /// nothing more of it is handed over, and the host is told.
    fn keep_lost(&mut self, stream: StreamId, reason: &'static str, out: &mut Vec<CoreOut>) {
        let Some(meta) = self.own.get_mut(&stream) else {
            return;
        };
        if !meta.keeping.on {
            return;
        }
        meta.keeping.on = false;
        self.bump(reason, out);
        out.push(CoreOut::Event(CallEvent::KeepingStopped { stream, reason }));
    }

    /// This node has a keeper for its own streams, or has none. Said before
    /// a stream is published: a stream that began with no keeper is in no
    /// log, and is not kept later.
    pub fn set_keeper(&mut self, has: bool) {
        self.keeper = has;
    }

    /// A frame of `stream` was sent, or was not: whether the encoder owes a
    /// keyframe for it.
    fn owe_keyframe(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        video: bool,
        sent: bool,
        out: &mut Vec<CoreOut>,
    ) {
        if self.sender.keyframe_wanted(stream, video, sent, now_ms) {
            self.sender.note_keyframe(stream);
            out.push(CoreOut::Event(CallEvent::KeyframeWanted { stream }));
        }
    }

    /// How long the far end of a leg that pieces go out on says nothing
    /// before it is told as silent ([`CoreIn::LegSilent`]): as long as a
    /// viewer waits before it calls a parent down.
    #[must_use]
    pub fn leg_gone_ms(&self) -> u64 {
        self.tree.down_silence_ms()
    }

    /// What the far ends say of the own line; `None`: nothing.
    pub fn on_line(&mut self, now_ms: u64, line: Option<&LineReading>) {
        self.line = line.copied();
        if let Some(line) = line {
            self.target.line(now_ms, line);
        }
    }

    /// The camera is as small as it is because it was told to be.
    pub fn is_limited(&self, now_ms: u64) -> bool {
        self.target.holds(now_ms)
    }

    /// Whether a frame waits to be sealed: the driver gives [`CoreIn::Seal`]
    /// between other inputs until none does.
    pub fn is_sealing(&self) -> bool {
        self.sender.is_waiting()
    }

    /// Own media flows again: close the withheld episode, once.
    fn note_resumed(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        if let Some(since) = self.withheld_since.take() {
            out.push(CoreOut::Event(CallEvent::MediaResumed {
                withheld_ms: now_ms.saturating_sub(since),
            }));
        }
    }

    fn push_media(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        frame: MediaFrame,
        out: &mut Vec<CoreOut>,
    ) {
        let video = class_of(frame.codec) == super::types::Class::Video;
        if self.held_since.is_some() {
            // Every epoch this node could seal at has a removed member in it.
            self.bump("call_own_media_held_for_removal", out);
            self.owe_keyframe(now_ms, stream, video, false, out);
            return;
        }
        if self.tree.withholds_own_publishing() {
            // The uplink is backed up: publishing deepens the backlog the
            // drain exists to clear. Dropped at the source, counted, and a
            // video frame owes a keyframe once it clears.
            if self.withheld_since.is_none() {
                self.withheld_since = Some(now_ms);
                out.push(CoreOut::Event(CallEvent::MediaWithheld { stream }));
            }
            self.bump("call_own_media_withheld", out);
            self.owe_keyframe(now_ms, stream, video, false, out);
            return;
        }
        self.note_resumed(now_ms, out);
        match self
            .sender
            .begin(now_ms, stream, frame, false, self.chunk_budget())
        {
            Ok(true) => self.seal_slice(now_ms, stream, out),
            // Dropped late at the source: a video frame owes a keyframe.
            Ok(false) => self.owe_keyframe(now_ms, stream, video, false, out),
            Err(e) => {
                self.bump(e.token(), out);
                self.owe_keyframe(now_ms, stream, video, false, out);
            }
        }
    }

    /// Seal the next chunks of the first frame that waits of `stream`, and send
    /// them.
    fn seal_slice(&mut self, now_ms: u64, stream: StreamId, out: &mut Vec<CoreOut>) {
        let slice = match self.sender.seal_some(now_ms, stream, SLICE_BYTES) {
            Ok(Some(slice)) => slice,
            Ok(None) => return,
            Err(e) => {
                self.sent_some.remove(&stream);
                self.bump(e.token(), out);
                return;
            }
        };
        let mut sent = self.sent_some.remove(&stream);
        for u in slice.units {
            self.note_sealed(now_ms, stream, &u, out);
            let mut t = Vec::new();
            self.tree.handle(
                now_ms,
                TreeIn::OwnChunk {
                    stream,
                    bytes: u64::try_from(wire_bytes(u.bytes.len())).unwrap_or(u64::MAX),
                    codec_id: u.codec.byte(),
                    layer: u.layer,
                },
                &mut t,
            );
            sent |= t
                .iter()
                .any(|o| matches!(o, TreeOut::OwnTargets { to, .. } if !to.is_empty()));
            let mut carry = Carry {
                verified: None,
                own: Some((stream, u)),
            };
            self.exec_tree(now_ms, t, &mut carry, out);
        }
        match slice.end {
            SliceEnd::More if sent => {
                self.sent_some.insert(stream);
            }
            SliceEnd::More => {}
            SliceEnd::Whole => self.owe_keyframe(now_ms, stream, slice.video, sent, out),
            SliceEnd::Late => self.owe_keyframe(now_ms, stream, slice.video, false, out),
        }
    }
}

/// A binding as a control message: `ver || kind || binding`.
fn binding_msg(binding: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(binding.len() + 2);
    if encode(&CallFrame::Binding(binding), &mut out).is_err() {
        out.clear();
    }
    out
}

fn other_to_result(
    a: Result<Accepted, AuthError>,
) -> Result<Option<super::auth::Bound>, AuthError> {
    match a {
        Ok(Accepted::Installed(b) | Accepted::Known(b)) => Ok(Some(b)),
        Ok(Accepted::Held | Accepted::NeedMember { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The first 16 bytes of `SHA-256` of the member's identity reference: how an
/// OFFER names an ancestor.
fn id_hash(peer: &PeerRef) -> [u8; 16] {
    let d = Sha256::digest(peer.0.as_bytes());
    let mut h = [0u8; 16];
    h.copy_from_slice(d.get(..16).unwrap_or(&[0u8; 16]));
    h
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
