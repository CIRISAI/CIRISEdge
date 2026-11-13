//! The host call API — CIRISEdge#805 items 5–6 (`FSD/AV_CALL_API.md`).
//!
//! **A call is a room's set of live streams.** [`Call::join`] (and its
//! host-facing twin `Edge::join_call`) starts THIS node's stream in a room's
//! call; the other members' streams arrive on [`Call::frames`]. There is no
//! call row and no ring for an in-room call: joining is membership (§7).
//!
//! # Keys (§3.2, §5)
//!
//! The call's MLS group IS the room's ([`CohortGroup`]). Each stream's epoch
//! DEK is `stream_epoch_dek(room, stream, epoch)`; the call's epoch is the
//! room's, and every Add and every Remove the room commits rolls every live
//! stream: a new DEK and `chunk_seq` back to 0 (#846). The publisher
//! underneath is item 2's [`KeptAvPublisher`] in its ROOM-keyed form, so
//! every epoch move passes through the keep layer.
//!
//! # Transport
//!
//! Every hop rides a SEALED link (CC 5.3.3.5 E1, [`crate::transport::link_seal`]):
//! the link layer runs the transit KEX as every link's first frame, and the
//! hop's outer seal uses that link's keys; the call holds no key of its own
//! for the hop. Each publisher DIALS every other member's call
//! address and sends its stream on the link it dialled (it is the KEX
//! initiator there); every member ACCEPTS the links others dial to it (the
//! responder, after the claim check) and reads their streams. The first frame
//! after the handshake on a publisher's link is a [`STREAM_HELLO_MAGIC`] frame
//! naming its stream, so a receiver attributes each stream to the member that
//! publishes it and tells a stream's own copy from a relayed one.
//!
//! # The ALM mesh (stage 2)
//!
//! A call runs the closed-loop ALM controller ([`crate::transport::realtime_av_alm::controller`]):
//! every member SUBSCRIBES to every other member's stream through a parent it
//! chose (C4: the publisher itself, or a member relay that forwards the
//! stream), and every forwarder ADMITS before it sends (C2). The control
//! frames (C3 `CALM`: caps, subscribe, unsubscribe, admit, refuse, shed,
//! offer) ride the A/V links themselves, capability-gated per peer: a peer
//! that never said `CAPS` is served as before (the full stream, and the
//! legacy first-hand relay). With [`CallOptions::relay`] this node OFFERS to
//! forward the streams it receives; it then sends a stream only to the
//! members it admitted for it, which replaces the old flood. When a member
//! cannot reach another directly (hard NAT, a failed punch, no direct path),
//! the publisher simply never offers there, and the roster members that hear
//! it are the candidates: roster relays before any canonical, organically.
//!
//! Media rides timed Channel frames to peers whose leviculum takes them
//! (leviculum#94: never retransmitted or delivered stale); the inbound queue
//! drops media older than [`MEDIA_STALE_BUDGET`] by age, and a leg that stays
//! congested is shed to the base layer until it runs clean (C5).
//!
//! # Source authentication
//!
//! Every member can derive every stream's DEK, so the inner seal alone cannot
//! say WHO sealed a chunk. Each chunk therefore carries its publisher's
//! signature under a per-epoch chunk key, and the key is bound to the stream
//! by the publisher's hybrid federation signature
//! ([`crate::transport::av_chunk_auth`]). A receiver, and a relay before it
//! forwards, drops any chunk that does not verify under its stream's bound
//! key; a relay forwards only chunks whose verified publisher is the peer it
//! heard them from. The publisher sends its binding on every leg after the
//! stream hello, at every roll and every
//! [`crate::transport::av_chunk_auth::BINDING_REANNOUNCE`]; a relay forwards
//! the bindings it verifies.
//!
//! # Frames (§4)
//!
//! [`Call::frames`] dedupes the two legs on `(stream, epoch, chunk_seq)` and
//! releases each stream in `(epoch, chunk_seq)` order through a bounded
//! reorder window ([`ReorderWindow`]) sized against the measured gap between
//! a chunk's first and second copies, clamped to
//! [`REORDER_WINDOW_MIN`]..=[`REORDER_WINDOW_MAX`]. The window never waits
//! out loss: a chunk still missing at its deadline is skipped and counted.
//!
//! # Not in this release (say so, don't half-build)
//!
//! - `ring` / ad-hoc ephemeral communities (item 6's ring path, §7);
//! - item 3, the author ADOPTING its ciphertext for storage and reconnect;
//! - kept streams (A5), `StreamEpochRotationRequired` handling (A6) and
//!   `RecordingRootMismatch`: they wait on CIRISPersist#1067/#1068/#1069.
//!   [`CallOptions::keep`] = `Kept` is refused at once as
//!   [`CallEvent::KeepRefused`] (`keep_deferred_cirispersist_1067`) and the
//!   call goes on live and unkept (A12's shape);
//! - in-band live STHs (A9's live half): they need a wire frame type beside
//!   the chunks that a receiver can tell apart from a chunk mid-stream, which
//!   this cut does not define;
//! - the epoch's terminator (`seal_av_terminator`, #846 part 2): it does not
//!   exist on this base. A leaver's signed end rides the v2 stream key
//!   binding instead (`end`, v45; [`Call::leave_with`]).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use tokio::sync::{broadcast, mpsc, Mutex};

use crate::cohort_scope::CohortScope;
use crate::mls::CohortGroup;
use crate::scope_lifecycle::{ScopeGroupSnapshot, ScopeLifecycle};
use crate::transport::av_call_key::{stream_epoch_dek, CallId};
use crate::transport::av_chunk_auth::{
    collides_with_binding_part, AvAuthRefusal, BindingAssembler, BindingOutcome, ChunkAuth,
    ChunkSigner, Part, StreamKeyBinding, StreamKeyVerifier, BINDING_REANNOUNCE, CHUNK_TRAILER_LEN,
};
use crate::transport::av_keep::{
    AvKeep, AvKeepTarget, KeepOutcome, KeptAvPublisher, StreamDekRegistrar,
};
use crate::transport::av_sink::AvArrival;
use crate::transport::realtime_av::{
    open_av_inner, ChunkLayer, ChunkSeq, Epoch, EpochDek, ReceiverLayerPolicy, SealedAvChunk,
    StreamId, AV_CHUNK_WIRE_OVERHEAD,
};
use crate::transport::realtime_av_alm::controller::wire::{
    collides_with_control_frame, decode as decode_c3, is_control_frame, is_periodic, WireFrame,
};
use crate::transport::realtime_av_dispatcher::{
    open_hop_outer, AvDispatcherError, AvLinkReceiver as _, AvLinkSender as _, AvSubscriberLink,
    HopGap, LegSend, LinkIdGuard,
};
use crate::transport::reticulum::ReticulumTransport;

#[path = "av_call/alm.rs"]
mod alm;
#[path = "av_call/audio_marker.rs"]
pub mod audio_marker;
#[path = "av_call/frame.rs"]
pub mod frame;
#[path = "av_call/nack.rs"]
pub mod nack;
#[path = "av_call/recovery.rs"]
pub mod recovery;
#[path = "av_call/recv.rs"]
pub mod recv;
pub use alm::{AlmCounts, AlmParents, KeyframeAsk, SecondPaths};

/// ALM C5 — media older than this in the inbound queue is dropped by age
/// (oldest first) before it is opened: twice [`REORDER_WINDOW_MAX`], past
/// which the reorder window would skip it anyway.
pub const MEDIA_STALE_BUDGET: Duration = Duration::from_millis(800);
/// ALM C5 — consecutive congested sends before a leg is shed to the base
/// layer.
const LEG_SHED_AFTER: u32 = 3;
/// ALM C5 — consecutive clean sends before a shed leg is restored.
const LEG_RESTORE_AFTER: u32 = 50;
/// ALM C3 — how long a must-arrive frame is retried against a congested link.
const C3_RESEND_BUDGET: Duration = Duration::from_secs(2);
/// ALM C3 — the pause between those retries.
const C3_RESEND_PAUSE: Duration = Duration::from_millis(25);

/// The tag of the frame a publisher sends first on its own link, after the
/// transit KEX: `"CHLO" ‖ version ‖ stream_id[32]`.
pub const STREAM_HELLO_MAGIC: [u8; 4] = *b"CHLO";
const STREAM_HELLO_VERSION: u8 = 1;
const STREAM_HELLO_LEN: usize = 4 + 1 + 32;

/// The reorder window's floor.
pub const REORDER_WINDOW_MIN: Duration = Duration::from_millis(40);
/// The reorder window's ceiling.
pub const REORDER_WINDOW_MAX: Duration = Duration::from_millis(400);
/// The relay-versus-direct gap the window assumes before it has measured one.
const REORDER_GAP_PRIOR: Duration = Duration::from_millis(50);

/// How often a live call checks its room's epoch and its legs.
const WATCH_TICK: Duration = Duration::from_millis(250);
/// A failed dial to a member is retried after this, doubling to
/// [`DIAL_BACKOFF_MAX`].
const DIAL_BACKOFF_MIN: Duration = Duration::from_secs(1);
const DIAL_BACKOFF_MAX: Duration = Duration::from_secs(8);
/// How long a publisher's link may take to name its stream.
const HELLO_BUDGET: Duration = Duration::from_secs(10);

// ─── public types ───────────────────────────────────────────────────

/// How this node takes part in a call (§4).
#[derive(Debug, Clone, Copy)]
pub struct CallOptions {
    /// Item 2's keep for THIS node's stream (C1). `Kept` is refused today
    /// (CIRISPersist#1067) as [`CallEvent::KeepRefused`]; the call goes on
    /// live and unkept.
    pub keep: AvKeep,
    /// This node forwards the streams it hears first-hand to the other
    /// members. v45.1: the deprecated spelling of
    /// `parent: ParentEligibility::Eligible` (kept for one release); `true`
    /// here makes this node eligible whatever `parent` says.
    pub relay: bool,
    /// v45.1 — whether this node may be a media parent for others (Eric's
    /// per-node host lever; call-path-design's 45.1-parent-eligibility.md).
    /// Change it mid-call with [`Call::set_parent_eligible`].
    pub parent: ParentEligibility,
    /// The layer cap every member's leg starts at.
    pub default_policy: ReceiverLayerPolicy,
    /// The codecs this node's stream carries, one per layer class, for its v2
    /// stream key binding (CC 5.3.3.2.1: the binding names them, fixed for
    /// the stream's life; `{0x04: h264, 0xFF: opus}` for a phone's audio and
    /// video). A chunk of a class the map does not name is refused by every
    /// receiver. `None`: v1 bindings only, which name no codec.
    pub codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
}

impl Default for CallOptions {
    fn default() -> Self {
        Self {
            keep: AvKeep::Unkept,
            relay: false,
            parent: ParentEligibility::NotEligible,
            default_policy: ReceiverLayerPolicy::UNCAPPED,
            codecs: None,
        }
    }
}

/// v45.1 — whether a node may be a media parent (forward others' streams)
/// in a call: the host's lever (`docs/design/45.1-call-recovery.md` §h,
/// call-path-design's 45.1-parent-eligibility.md §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParentEligibility {
    /// It may forward.
    Eligible,
    /// It never forwards.
    NotEligible,
    /// Eric's ruling: used only while the room has no ordinary parent, and
    /// drained once one appears. 45.1 seam: at join it forwards as
    /// `Eligible` does; the ranking that holds it back follows
    /// call-path-design's note.
    LastResort,
}

impl ParentEligibility {
    /// The stable token: `eligible`, `not_eligible`, `last_resort`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::NotEligible => "not_eligible",
            Self::LastResort => "last_resort",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Eligible => 0,
            Self::NotEligible => 1,
            Self::LastResort => 2,
        }
    }

    const fn from_code(c: u8) -> Self {
        match c {
            0 => Self::Eligible,
            2 => Self::LastResort,
            _ => Self::NotEligible,
        }
    }

    /// Whether this value forwards at all.
    #[must_use]
    pub const fn forwards(self) -> bool {
        !matches!(self, Self::NotEligible)
    }
}

/// One frame to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The codec discriminator (`realtime_av::CODEC_*`).
    pub codec_id: u8,
    /// The SVC layer.
    pub layer: ChunkLayer,
    /// The frame's plaintext.
    pub bytes: Vec<u8>,
}

/// v45.1 (`45.1-frame-auth.md` §9.1) — one stream's source-auth mode, the
/// gauge a server reads to see a room stuck per chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAuthMode {
    /// The stream.
    pub stream: StreamId,
    /// Its current epoch here.
    pub epoch: u64,
    /// Its mode.
    pub mode: AuthMode,
    /// Call-relative ms when this mode began (0 at a receiver, which does
    /// not see when it began).
    pub since_ms: u64,
}

/// v45.1 §9.1 — per chunk (v1/v2 bindings) or manifest (a v3 binding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// v1/v2 bindings only. At the publisher: members whose `CAPS` it has
    /// not heard, and members heard without bit 10. At a receiver both
    /// read `u16::MAX`.
    PerChunk {
        /// Members not heard yet.
        waiting_caps: u16,
        /// Members heard without bit 10.
        without_bit_10: u16,
    },
    /// A v3 binding. `upgraded_at`: the upgrade's first chunk, `None` when
    /// the epoch began in manifest mode.
    Manifest {
        /// The epoch's framing.
        framing: u8,
        /// The in-epoch upgrade's `first_seq`.
        upgraded_at: Option<u64>,
    },
}

/// v45.1 — how [`Call::publish_with`] publishes one frame. Default: as
/// [`Call::publish`] does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishOptions {
    /// The frame is a switch point on its (codec, layer): a decoder that
    /// lost that layer can start again here (a keyframe on the base layer,
    /// a temporal or spatial switch frame above it). Edge reads it only to
    /// drop keyframe requests this frame already answers
    /// (`docs/design/45.1-call-recovery.md` §c); nothing of it goes on the
    /// wire.
    pub switch_point: bool,
    /// v45.1 (`45.1-audio-wire.md` §4.3) — on an audio frame, the client's
    /// marks: [`audio_marker::SILENCE_FOLLOWS`] and/or
    /// [`audio_marker::COMFORT`] (any other bit is refused). Carried only
    /// under framing 2; edge never infers them from the bytes.
    pub audio_mark: u8,
}

impl PublishOptions {
    /// Options marking the frame a switch point.
    #[must_use]
    pub const fn switch_point() -> Self {
        Self {
            switch_point: true,
            audio_mark: 0,
        }
    }

    /// Options carrying the client's audio marks.
    #[must_use]
    pub const fn audio_mark(flags: u8) -> Self {
        Self {
            switch_point: false,
            audio_mark: flags,
        }
    }
}

impl Frame {
    /// A codec-opaque base-layer frame.
    #[must_use]
    pub fn opaque(bytes: Vec<u8>) -> Self {
        Self {
            codec_id: crate::transport::realtime_av::CODEC_OPAQUE,
            layer: ChunkLayer::BASE,
            bytes,
        }
    }
}

/// One frame another member published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFrame {
    /// The member whose stream it is (the stream's own link names it); for a
    /// stream heard only through a relay before its own link named it, the
    /// relay it came through.
    pub publisher: String,
    /// The stream.
    pub stream: StreamId,
    /// The room epoch it was sealed in.
    pub epoch: Epoch,
    /// Its epoch-local sequence number.
    pub chunk_seq: ChunkSeq,
    /// Its codec.
    pub codec_id: u8,
    /// Its layer.
    pub layer: ChunkLayer,
    /// The plaintext (a framed stream's video: the whole reassembled frame,
    /// the fragment markers removed).
    pub bytes: Vec<u8>,
    /// v45 (Eric 2026-11-10) — on a framed stream, the frame's per-class
    /// counter from its marker (`frame_seq`, from 0 per (stream, codec
    /// class)): a gap is a lost frame of that class. `None` for audio and
    /// for an unframed stream.
    pub frame_seq: Option<u32>,
    /// v45 — the publisher's source timestamp (UNIX ms) its chunk trailer
    /// signs, verified with it: the lip-sync clock. A reassembled frame
    /// carries its first fragment's, as it carries its first fragment's
    /// `chunk_seq`.
    pub source_ts_ms: u64,
    /// v45.1 (`45.1-audio-wire.md` §4.4) — on an audio chunk under framing
    /// 2, its marker's flags ([`audio_marker::SILENCE_FOLLOWS`],
    /// [`audio_marker::COMFORT`], [`audio_marker::NO_PAYLOAD`]); its
    /// `audio_seq` is `frame_seq`. `None` outside framing 2.
    pub audio_mark: Option<u8>,
}

/// What one publish did on one member's leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegOutcome {
    /// The link's Channel took the frame.
    Delivered,
    /// Backpressure: dropped for this leg, never queued (#591).
    Congested,
    /// Larger than this leg's Channel (#720).
    TooLarge,
    /// The member's layer policy is below the frame's layer.
    FilteredByPolicy,
    /// The leg's link was gone; it is re-dialled.
    Gone,
    /// Any other send failure.
    Failed(String),
    /// R13 — owed to the leg: queued behind a binding it is still owed, or
    /// retried from the owed drain after a congested refusal while it
    /// settled. Not a loss.
    Queued,
}

/// What [`Call::publish`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishReport {
    /// The epoch the frame was sealed in.
    pub epoch: Epoch,
    /// Its sequence number.
    pub chunk_seq: ChunkSeq,
    /// One outcome per member leg (for a fragmented frame, the leg's first
    /// failure, or `Delivered` when every fragment went).
    pub legs: Vec<(String, LegOutcome)>,
    /// v45 — how many chunks the frame took (1 unless a framed stream
    /// split it; `chunk_seq` is the first).
    pub fragments: u16,
}

impl PublishReport {
    /// Legs that delivered.
    #[must_use]
    pub fn delivered(&self) -> usize {
        self.legs
            .iter()
            .filter(|(_, o)| *o == LegOutcome::Delivered)
            .count()
    }

    /// Legs that were congested.
    #[must_use]
    pub fn congested(&self) -> usize {
        self.legs
            .iter()
            .filter(|(_, o)| *o == LegOutcome::Congested)
            .count()
    }
}

/// Why a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndCause {
    /// This node left ([`Call::leave`]).
    HungUp,
    /// This node is no longer a member of the room.
    Revoked,
    /// An ad-hoc call's community expired (not in this release).
    Expired,
}

/// Where a call stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallState {
    /// Publishing and receiving.
    Live,
    /// The room's epoch moved and the call's addresses did not: live links
    /// carry on, new dials cannot reach this node at the new epoch.
    Degraded {
        /// The epoch the addresses failed at.
        epoch: u64,
        /// Why.
        reason: String,
    },
    /// Ended.
    Ended(EndCause),
}

/// A typed call event (§5, §8).
///
/// v45.1 — `Serialize` as one JSON object tagged `"type"` with the variant's
/// snake_case name and its fields by name (`docs/design/45.1-call-recovery.md`
/// §h B): a stream is its `av-` + hex string, a layer `[s, t, q]`, a state or
/// cause its token. These names are a host's socket surface;
/// `call_event_json_is_pinned` holds every variant's shape.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CallEvent {
    /// The keep layer refused keeping this node's stream; the call stays live
    /// and unkept from `epoch`.
    KeepRefused {
        /// The epoch keeping stopped at.
        epoch: u64,
        /// The refusal's kind token.
        reason: &'static str,
    },
    /// The room's epoch moved: every live stream rolled.
    EpochRolled {
        /// The epoch before.
        from: u64,
        /// The epoch now.
        to: u64,
    },
    /// A member joined the room (and so the call's reach).
    MemberJoined {
        /// Its key id.
        key_id: String,
    },
    /// A member left the room.
    MemberLeft {
        /// Its key id.
        key_id: String,
    },
    /// The call's addresses could not follow the room's epoch.
    Stranded {
        /// The epoch.
        epoch: u64,
        /// Why.
        reason: String,
    },
    /// A key attended the call (its row arrived).
    AttendeeJoined {
        /// Its key id.
        key_id: String,
    },
    /// This attendee's call row was refused. Fired once; the call stays live
    /// and edge never fakes a row.
    RecordRefused {
        /// The refusal.
        reason: String,
    },
    /// `FSD/CIRIS_MESH.md` §6.5 — this node hears `publisher` only on the
    /// canonical tier, audio only (the canonical never relays video).
    VideoUnavailable {
        /// Whose video is paused here.
        publisher: String,
        /// `relay_canonical_audio_only`.
        reason: &'static str,
    },
    /// A member path serves `publisher`'s full stream again.
    VideoRestored {
        /// Whose video resumed.
        publisher: String,
    },
    /// `FSD/CIRIS_MESH.md` §7 — this node's service tier changed: at 1 it
    /// stops carrying others' video and takes no new relay work; at 2 it
    /// sheds relayed audio and this node's own call is audio only.
    LoadTier {
        /// `0`, `1` or `2`.
        tier: u8,
    },
    /// v45 — an attendee's stream left the call: once per (attendee,
    /// stream). `Left` and `Backgrounded` come only from the attendee's own
    /// signed end of its stream; `Removed` from the room's MLS group dropping
    /// its key; `Lost` from every leg to it gone and its stream silent past
    /// [`ATTENDEE_LOST_AFTER`] with no signed end seen. A replacement
    /// ([`CallEvent::StreamReplaced`]) is not a leave.
    AttendeeLeft {
        /// The attendee.
        key_id: String,
        /// Its stream that ended.
        #[serde(serialize_with = "ser_stream")]
        stream: StreamId,
        /// Why.
        cause: LeaveCause,
        /// Its signed end named a `final_seq` this node never received up
        /// to: the tail was dropped on the way (counted
        /// `av_call_stream_truncated`).
        truncated: bool,
    },
    /// v45 — `publisher`'s stream's first verified binding installed: its
    /// keys are in hand and its `kind` (CC reading, rc18: 0 media, 1 share;
    /// an unknown value renders as media) says how to lay it out. Not
    /// presence: an attendee is one whose chunks arrive. A replacement's new
    /// stream is [`CallEvent::StreamReplaced`] instead.
    StreamAdded {
        /// The publisher.
        publisher: String,
        /// The stream.
        #[serde(serialize_with = "ser_stream")]
        stream: StreamId,
        /// Its signed kind (`0` for a v1 binding).
        kind: u8,
    },
    /// v45 — one of `publisher`'s streams ended, signed, while it attends
    /// with another, or with `end = 3` ("this stream ended", a share stopped
    /// with `Call::end_stream`) on any of its streams: the stream's tile
    /// goes, the attendee stays. A leave (`end` 1 or 2) on its last stream
    /// is [`CallEvent::AttendeeLeft`] instead.
    StreamEnded {
        /// The publisher.
        publisher: String,
        /// Its stream that ended.
        #[serde(serialize_with = "ser_stream")]
        stream: StreamId,
        /// Why, as its signed end says.
        cause: LeaveCause,
        /// As [`CallEvent::AttendeeLeft`]'s.
        truncated: bool,
    },
    /// v45 — `publisher` replaced its stream in place (`Call::replace_stream`
    /// there): `new` carries on what `old` was, with no leave. Only from the
    /// publisher's signed `replaces` on `new`'s binding.
    StreamReplaced {
        /// The publisher.
        publisher: String,
        /// Its stream that ended.
        #[serde(serialize_with = "ser_stream")]
        old: StreamId,
        /// The stream in its place.
        #[serde(serialize_with = "ser_stream")]
        new: StreamId,
    },
    /// v45.1 — a receiver of this node's own `stream` lost its picture on
    /// `(codec_id, layer)` and asked for a switch point there (a keyframe on
    /// the base layer): the app's encoder should make one, and publish it
    /// with [`PublishOptions::switch_point`]. Coalesced across every
    /// receiver and relay: at most one per (stream, codec, layer) per
    /// [`recovery::KEYFRAME_REQUEST_MIN_INTERVAL_MS`].
    KeyframeRequested {
        /// This node's stream (the camera or a share).
        #[serde(serialize_with = "ser_stream")]
        stream: StreamId,
        /// The codec class.
        codec_id: u8,
        /// The layer.
        layer: ChunkLayer,
        /// W28 — every ask behind this one came from a receiver that never
        /// had a switch point here (a joiner, a new subtree): a start, not
        /// loss repair. The encoder answers it the same way.
        cold: bool,
    },
    /// v45.1 — this node's connection to `member` changed
    /// ([`Call::leg_states`]).
    LegState {
        /// The member.
        member: String,
        /// Where it stands now.
        state: LegState,
    },
    /// v45.1 — the largest frame plaintext one chunk of this node's own
    /// stream carries now ([`Call::chunk_plaintext_budget`]) changed: the
    /// encoder's size hint (`publish` sizes to the live budget whatever the
    /// host does). Raised only once a new value held for
    /// [`BUDGET_SETTLE_TICKS`] watch ticks, so a leg flapping inside that
    /// raises nothing (§h C). `None`: no leg.
    BudgetChanged {
        /// The budget in bytes, or `None` with no leg up.
        frame_budget_bytes: Option<u32>,
    },
}

/// A stream id in a call event: its one spelling ([`StreamId`]'s Display).
fn ser_stream<S: serde::Serializer>(stream: &StreamId, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(stream)
}

/// v45.1 — watch ticks (250 ms each) a new frame budget must hold before
/// [`CallEvent::BudgetChanged`] is raised (§h C): 1 s.
pub const BUDGET_SETTLE_TICKS: u32 = 4;

/// v45.1 — this node's connection to one member, for a call UI
/// (`docs/design/45.1-call-recovery.md` §d). Read on every watch tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegState {
    /// In the call, not yet reached: no link either way and none of its
    /// media heard.
    Connecting,
    /// A link either way is up (this node's leg to it, or its link to this
    /// node), or its media arrived on some path within the selector's
    /// suspect silence (a member heard only through a relay).
    Up,
    /// Was up; now no link either way and its media silent past the
    /// suspect silence.
    Lost,
}

/// v45.1 — as its token.
impl serde::Serialize for LegState {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.token())
    }
}

impl LegState {
    /// The stable token: `connecting`, `up`, `lost`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Up => "up",
            Self::Lost => "lost",
        }
    }
}

/// Why an attendee left ([`CallEvent::AttendeeLeft`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaveCause {
    /// It said so, signed: it left the call.
    Left,
    /// It said so, signed: its app went to the background.
    Backgrounded,
    /// Its key left the room's MLS group.
    Removed,
    /// Every leg to it went away and its stream went silent past
    /// [`ATTENDEE_LOST_AFTER`], with no signed end.
    Lost,
    /// v45 — its signed `end = 3`: this stream ended and nothing more (a
    /// share stopped). Only ever on [`CallEvent::StreamEnded`].
    Ended,
}

/// v45.1 — as its token.
impl serde::Serialize for LeaveCause {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.token())
    }
}

impl LeaveCause {
    /// The stable token: `left`, `backgrounded`, `removed`, `lost`, `ended`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Backgrounded => "backgrounded",
            Self::Removed => "removed",
            Self::Lost => "lost",
            Self::Ended => "ended",
        }
    }
}

impl From<crate::transport::av_chunk_auth::SignedEnd> for LeaveCause {
    fn from(e: crate::transport::av_chunk_auth::SignedEnd) -> Self {
        match e {
            crate::transport::av_chunk_auth::SignedEnd::Left => Self::Left,
            crate::transport::av_chunk_auth::SignedEnd::Backgrounded => Self::Backgrounded,
            crate::transport::av_chunk_auth::SignedEnd::Ended => Self::Ended,
        }
    }
}

/// How long an attendee with no leg and a silent stream waits before it is
/// `Lost`: the depth-0 parent `Down` bound (`down_silence_ms`, 5 s).
pub const ATTENDEE_LOST_AFTER: Duration = Duration::from_secs(5);

/// The safety net on a replacement's make-before-break: the switch waits for
/// every leg's Channel to prove the new stream's binding delivered (that
/// message itself, by its sequence, with media still in flight behind it;
/// a datagram leg's Channel included), and goes at
/// this ceiling only for a leg that never does (counted
/// `replace_switch_unconfirmed`).
pub const REPLACE_SWITCH_CEILING: Duration = Duration::from_secs(3);

/// The safety net on a leave: each leg closes once its Channel proved the
/// signed end delivered, and at this ceiling only when it never does (counted
/// `end_flush_unconfirmed`).
pub const END_FLUSH_CEILING: Duration = Duration::from_secs(2);

/// How often a delivery wait reads the legs' Channel stats.
const DELIVERY_POLL: Duration = Duration::from_millis(10);

/// The call's view of who attends with which stream (v45).
#[derive(Debug, Default)]
struct Attendance {
    /// Each attendee's live streams, oldest first, from its verified
    /// bindings (v45: a camera and its shares).
    streams: HashMap<String, Vec<StreamId>>,
    /// Attendees this node verified a chunk of on a stream that has since
    /// ended: presence carried to the attendee's last stream's end.
    heard: std::collections::HashSet<String>,
    /// v45 — an attendee whose every stream ended with `end = 3` (still
    /// attending, by reachability): the last of them, for its eventual
    /// `AttendeeLeft`.
    last_ended: HashMap<String, StreamId>,
    /// `(attendee, stream)` pairs that have ended (left or replaced): each
    /// fires once.
    ended: std::collections::HashSet<(String, StreamId)>,
    /// Since when no leg to the attendee has been up.
    unlinked_since: HashMap<String, Instant>,
    /// Signed ends verified but not yet settled, with when each landed: the
    /// truncation verdict waits [`END_VERDICT_AFTER`] for tail chunks still
    /// in flight.
    ending: Vec<(StreamKeyBinding, Instant)>,
}

/// v45 — how long after a signed end lands its truncation verdict waits:
/// the longest reorder window, so a tail chunk up to `final_seq` that the
/// window would still have played is not reported missing.
pub const END_VERDICT_AFTER: Duration = REORDER_WINDOW_MAX;

impl Attendance {
    /// One installed (so verified) binding's word on attendance, from its
    /// signed fields only:
    /// - a signed `end`: the attendee left, for that cause;
    /// - a signed `replaces` of a stream the same publisher's verified
    ///   binding named (`old_publisher`): the old stream replaced in place,
    ///   with no leave;
    /// - anything else: one of the attendee's live streams (a second
    ///   concurrent stream without `replaces`, a share, ends nothing).
    ///
    /// This node's own bindings (`own`) say nothing here.
    /// `present`: this node verified a chunk of `b.stream` (a binding alone is
    /// no presence); `truncated`: its signed end's tail never fully arrived.
    fn on_bound(
        &mut self,
        own: &str,
        b: &StreamKeyBinding,
        old_publisher: Option<&str>,
        present: bool,
        truncated: bool,
    ) -> Vec<CallEvent> {
        if b.publisher == own {
            return Vec::new();
        }
        if let Some(end) = b.end {
            return self
                .left(&b.publisher, b.stream, end.into(), present, truncated)
                .into_iter()
                .collect();
        }
        if let Some(old) = b.replaces.filter(|old| *old != b.stream) {
            if old_publisher == Some(b.publisher.as_str()) {
                let live = self.streams.entry(b.publisher.clone()).or_default();
                match live.iter().position(|s| *s == old) {
                    Some(i) => live[i] = b.stream,
                    None if !live.contains(&b.stream) => live.push(b.stream),
                    None => {}
                }
                if self.ended.insert((b.publisher.clone(), old)) {
                    return vec![CallEvent::StreamReplaced {
                        publisher: b.publisher.clone(),
                        old,
                        new: b.stream,
                    }];
                }
                return Vec::new();
            }
        }
        if !self.ended.contains(&(b.publisher.clone(), b.stream)) {
            let live = self.streams.entry(b.publisher.clone()).or_default();
            if !live.contains(&b.stream) {
                live.push(b.stream);
                self.last_ended.remove(&b.publisher);
                return vec![CallEvent::StreamAdded {
                    publisher: b.publisher.clone(),
                    stream: b.stream,
                    kind: b.kind,
                }];
            }
        }
        Vec::new()
    }

    /// Hold `b`'s signed end until its verdict is due ([`Self::due_ends`]).
    fn defer_end(&mut self, b: &StreamKeyBinding, now: Instant) {
        self.ending.push((b.clone(), now));
    }

    /// The held ends whose verdict is due at `now`, oldest first.
    fn due_ends(&mut self, now: Instant) -> Vec<StreamKeyBinding> {
        let (due, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.ending)
            .into_iter()
            .partition(|(_, at)| now.duration_since(*at) >= END_VERDICT_AFTER);
        self.ending = wait;
        due.into_iter().map(|(b, _)| b).collect()
    }

    /// `key_id`'s `stream` ended for `cause` (its signed end): the event the
    /// first time only. While the attendee has another live stream (a share
    /// beside the camera, or the camera beside a share) it is
    /// [`CallEvent::StreamEnded`], for a stream this node heard; its last
    /// stream's end is [`CallEvent::AttendeeLeft`], for an attendee this node
    /// heard on any of its streams (`present`: this stream's chunks
    /// arrived): an attendee is one whose chunks arrived, never one a
    /// binding alone names. A stream never heard is still marked ended, so it
    /// never fires later.
    fn left(
        &mut self,
        key_id: &str,
        stream: StreamId,
        cause: LeaveCause,
        present: bool,
        truncated: bool,
    ) -> Option<CallEvent> {
        let first = self.ended.insert((key_id.to_owned(), stream));
        let mut last = true;
        if let Some(live) = self.streams.get_mut(key_id) {
            live.retain(|s| *s != stream);
            last = live.is_empty();
        }
        if !first {
            return None;
        }
        if present {
            self.heard.insert(key_id.to_owned());
        }
        // CC (rc18 reading): 1 and 2 are a leave only on the member's last
        // stream; `end = 3` is the stream's end and never a leave, even on
        // the last one: presence is reachability, never "no streams", so the
        // member stays (with no live stream) until it leaves, is lost or is
        // removed.
        if last && cause != LeaveCause::Ended {
            self.streams.remove(key_id);
            self.unlinked_since.remove(key_id);
            self.last_ended.remove(key_id);
            return self.heard.remove(key_id).then(|| CallEvent::AttendeeLeft {
                key_id: key_id.to_owned(),
                stream,
                cause,
                truncated,
            });
        }
        if last {
            self.last_ended.insert(key_id.to_owned(), stream);
        }
        present.then(|| CallEvent::StreamEnded {
            publisher: key_id.to_owned(),
            stream,
            cause,
            truncated,
        })
    }

    /// v45 — every live stream of `key_id` ended at once, for `cause`
    /// (`Lost`, `Removed`: no signed end): one [`CallEvent::AttendeeLeft`],
    /// naming its oldest stream (the camera, as a rule), if this node heard
    /// it on any (`present` per stream) and something was still live.
    fn leave_all(
        &mut self,
        key_id: &str,
        cause: LeaveCause,
        present: impl Fn(StreamId) -> bool,
    ) -> Option<CallEvent> {
        let live = self.streams.remove(key_id)?;
        self.unlinked_since.remove(key_id);
        let last_ended = self.last_ended.remove(key_id);
        let mut oldest = None;
        for s in live {
            if self.ended.insert((key_id.to_owned(), s)) {
                if present(s) {
                    self.heard.insert(key_id.to_owned());
                }
                oldest.get_or_insert(s);
            }
        }
        // A member whose streams all ended (`end = 3`) still attends: its
        // loss or removal names the last of them.
        let stream = oldest.or(last_ended)?;
        self.heard.remove(key_id).then(|| CallEvent::AttendeeLeft {
            key_id: key_id.to_owned(),
            stream,
            cause,
            truncated: false,
        })
    }
}

/// A replacement minted and bound, waiting for its bindings' delivery.
struct PendingReplace {
    own_key: OwnChunkKey,
    dek: crate::transport::realtime_av::EpochDek,
    /// Every leg proved the bindings delivered (or the ceiling passed).
    ready: Arc<AtomicBool>,
}

/// Why a call verb was refused (§8).
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// This node is not a member of the room's MLS group.
    #[error("{key_id} is not a member of room {room}'s MLS group")]
    NotARoomMember {
        /// The key that tried.
        key_id: String,
        /// The room.
        room: String,
    },
    /// The room's group holds this key but persist holds no ACTIVE membership
    /// for it: no consented (#955) membership stands behind it.
    #[error("{key_id} holds no active, consented membership of room {room} (#955)")]
    ConsentMissing {
        /// The key.
        key_id: String,
        /// The room.
        room: String,
    },
    /// The room's MLS state cannot be opened.
    #[error("room {room}'s MLS group is unavailable: {detail}")]
    RoomGroupUnavailable {
        /// The room.
        room: String,
        /// Why.
        detail: String,
    },
    /// A frame over the budget, refused BEFORE the seal: no `chunk_seq` and
    /// no nonce were consumed.
    #[error("frame of {bytes} B is over the call's budget of {budget} B")]
    FrameTooLarge {
        /// The frame's size.
        bytes: usize,
        /// [`Call::chunk_plaintext_budget`].
        budget: usize,
    },
    /// No member leg reports a Channel limit yet.
    #[error("no member leg is up yet: the call has no frame budget")]
    NoBudget,
    /// The call's addresses could not follow the room's epoch.
    #[error("the call is stranded at room epoch {epoch}: {reason}")]
    Stranded {
        /// The epoch.
        epoch: u64,
        /// Why.
        reason: String,
    },
    /// The call ended.
    #[error("the call ended ({0:?})")]
    CallEnded(EndCause),
    /// The attendee's call row would not name the actor as its attester and
    /// ONLY subject (item 6: one row per attendee, attester = subject). The
    /// join is refused before anything starts; no row is written.
    #[error(
        "the call row is not the actor's own: actor {actor}, attester {attester}, subjects \
         {subjects:?} (CIRISEdge#805 item 6)"
    )]
    ActorIsNotTheSubject {
        /// The key the call attends as.
        actor: String,
        /// The row's attester.
        attester: String,
        /// The row's subjects.
        subjects: Vec<String>,
    },
    /// The transport, the addressing plane or the media runtime refused.
    #[error("call plumbing: {0}")]
    Plumbing(String),
    /// CC 5.4.3 rc16 — this node is in anonymous mode (its Anonymous Tier is
    /// active): a peer in anonymous mode is confined to the row plane, so it
    /// starts and joins no call and no stream. Refused before anything starts.
    #[error("this node is in anonymous mode: no call and no stream (onion_anonymous_no_media)")]
    AnonymousMode,
    /// v45 — the stream named is not one this node publishes in the call
    /// (never added, or already ended).
    #[error("stream {0} is not one this node publishes in the call")]
    UnknownStream(String),
    /// v45 — one more own stream would pass the room's per-publisher bound
    /// ([`MAX_OWN_STREAMS`]): end one first.
    #[error("this node already publishes {0} streams in the call, the most it may")]
    TooManyStreams(usize),
    /// v45 — the frame's run of chunks would pass the epoch's 2³²
    /// `chunk_seq` ceiling: refused before any seal; the epoch rolls first.
    #[error("{fragments} chunks from chunk_seq {next} pass the epoch's 2^32 ceiling; the epoch must roll first")]
    ChunkSeqExhausted {
        /// The epoch's next `chunk_seq`.
        next: u64,
        /// The chunks the frame needs.
        fragments: usize,
    },
}

/// v45 — the most streams one node publishes in a call at once: the camera
/// and up to two shares. A receiver holds a publisher's four newest bound
/// streams ([`crate::transport::av_chunk_auth`]); one place is kept for a
/// replacement's overlap (the old stream stays bound until its tail plays).
pub const MAX_OWN_STREAMS: usize = 3;

/// v45 — one of this node's other own streams (`Call::add_stream`): its own
/// sealing session (stream id, epoch DEK, chunk counter, kept like the
/// primary) and chunk key with its bindings. Its chunks ride the primary
/// publisher's legs, so it has no legs of its own.
struct ShareStream {
    publisher: Publisher,
    key: OwnChunkKey,
}

/// Item 6 — a call row is its attendee's own: `actor` is its attester and its
/// ONLY subject. Anything else is [`CallError::ActorIsNotTheSubject`].
///
/// # Errors
/// [`CallError::ActorIsNotTheSubject`].
pub fn ensure_actor_is_subject(
    actor: &str,
    row: &ciris_persist::federation::Attestation,
) -> Result<(), CallError> {
    if row.attesting_key_id == actor
        && row.subject_key_ids.len() == 1
        && row.subject_key_ids[0] == actor
    {
        return Ok(());
    }
    Err(CallError::ActorIsNotTheSubject {
        actor: actor.to_owned(),
        attester: row.attesting_key_id.clone(),
        subjects: row.subject_key_ids.clone(),
    })
}

/// What a call did, returned by [`Call::leave`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSummary {
    /// The call.
    pub id: CallId,
    /// This node's stream.
    pub stream: StreamId,
    /// The room epochs this stream published in.
    pub epochs: Vec<u64>,
    /// Frames this node published.
    pub frames_published: u64,
    /// Frames delivered on `frames()`.
    pub frames_received: u64,
    /// Chunks the reorder window skipped past their deadline.
    pub frames_skipped: u64,
    /// Duplicate copies dropped (the two-leg overlap).
    pub duplicates: u64,
}

/// Whether a key is an active member of a room, by persist's roster.
#[async_trait::async_trait]
pub trait RoomRoster: Send + Sync {
    /// Is `key_id` on `room`'s ACTIVE roster?
    ///
    /// # Errors
    /// The roster could not be read.
    async fn is_active_member(&self, room: &str, key_id: &str) -> Result<bool, String>;
}

#[async_trait::async_trait]
impl<F: ciris_persist::federation::FederationDirectory + ?Sized> RoomRoster for F {
    async fn is_active_member(&self, room: &str, key_id: &str) -> Result<bool, String> {
        ciris_persist::federation::is_active_community_member(self, room, key_id)
            .await
            .map_err(|e| e.to_string())
    }
}

/// **Who a room's leaves call through** (44.1): the owner binding between a
/// node and the person it serves, as persist resolves it. A room's MLS leaves
/// may be nodes (each node is its own leaf) or persons (the server mints room
/// key material as the owner, so no node is a leaf). A call is carried by
/// nodes, so each person leaf is expanded to the nodes it is the single live
/// owner of. Persist builds `nodes_owned_by` from `owner_of`
/// (`n ∈ nodes_owned_by(P) ⟺ owner_of(n) == P`, an ambiguous owner is
/// skipped), so a node is a call member only through a verified binding,
/// never through a claim on the wire.
#[async_trait::async_trait]
pub trait CallOwners: Send + Sync {
    /// The single live owner of `node`, if any (an ambiguous or unreadable
    /// owner is `None`: fail closed).
    async fn owner_of(&self, node: &str) -> Option<String>;

    /// Every node `person` is the single live owner of.
    ///
    /// # Errors
    /// The directory could not be read.
    async fn nodes_owned_by(&self, person: &str) -> Result<Vec<String>, String>;
}

#[async_trait::async_trait]
impl<F: ciris_persist::federation::FederationDirectory + ?Sized> CallOwners for F {
    async fn owner_of(&self, node: &str) -> Option<String> {
        ciris_persist::federation::admission::owner_of(self, node)
            .await
            .ok()
            .flatten()
    }

    async fn nodes_owned_by(&self, person: &str) -> Result<Vec<String>, String> {
        ciris_persist::federation::admission::nodes_owned_by(self, person)
            .await
            .map_err(|e| e.to_string())
    }
}

/// **The call's members**: the room's leaves, each person leaf replaced by
/// the nodes it owns (in leaf order, deduplicated). A leaf that owns no node
/// is a node (or a person with no bound node yet) and stands as itself. Every
/// membership check of the call reads this set: the join, the inbound link,
/// a stream key binding's publisher, the ALM roster, the roll's departures.
async fn call_members(
    leaves: &[String],
    owners: &dyn CallOwners,
) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        let nodes = owners
            .nodes_owned_by(leaf)
            .await
            .map_err(|e| format!("the nodes of {leaf}: {e}"))?;
        if nodes.is_empty() {
            if !out.iter().any(|(m, _)| m == leaf) {
                out.push((leaf.clone(), leaf.clone()));
            }
            continue;
        }
        for n in nodes {
            if !out.iter().any(|(m, _)| *m == n) {
                out.push((n, leaf.clone()));
            }
        }
    }
    Ok(out)
}

/// The member keys of [`call_members`]' pairs, in its order.
fn member_ids(people: &[(String, String)]) -> Vec<String> {
    people.iter().map(|(m, _)| m.clone()).collect()
}

// ─── the call row (item 6: a call is an attestation of its attendees) ──

/// Who attended a call, as its rows say (`chat::CALL_DIMENSION`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallAttendance {
    /// Every key that attended: the UNION of the subjects of every row of the
    /// call, sorted and deduped. A leaver stays: its row stands.
    pub attendees: Vec<String>,
    /// The earliest `asserted_at` among the call's rows (derived, never a
    /// field anyone rewrites).
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    /// How many rows the set was read from.
    pub rows: usize,
}

/// The call-row door: write this attendee's row, read the call's rows.
#[async_trait::async_trait]
pub trait CallRecord: Send + Sync {
    /// The key this node attends as: the row's attester and only subject.
    fn attendee(&self) -> &str;

    /// Write and share this attendee's row for `call` in `room`.
    ///
    /// # Errors
    /// The row was refused (by persist, or by the share).
    async fn record_join(
        &self,
        room: &str,
        call: CallId,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), String>;

    /// The call's attendance, read from its rows.
    ///
    /// # Errors
    /// The read failed.
    async fn attendance(&self, room: &str, call: CallId) -> Result<CallAttendance, String>;
}

/// The call-row door over persist: the attendee's row is authored `self` by
/// `actor` and shared to the room (two rows, like any chat row), so it
/// reaches exactly the room's members. The read is by the CALL: the room's
/// `community`-placed `chat:call:v1` rows (persist's `(cohort_scope,
/// cohort_target)` index), then this call's, folding withdrawals. Never by
/// current membership, so an attendee who left the room stays a subject.
pub struct PersistCallRecord {
    /// The node's directory.
    pub directory: Arc<dyn ciris_persist::federation::FederationDirectory>,
    /// The attendee: the attester of its row (the human's signer, or the
    /// node's when the node attends as itself).
    pub actor: Arc<crate::identity::LocalSigner>,
    /// This node: custody for the crossing.
    pub node: Arc<crate::identity::LocalSigner>,
}

/// The `call_id` member's spelling of a call: lowercase hex.
#[must_use]
pub fn call_id_hex(call: CallId) -> String {
    hex::encode(call.0)
}

#[async_trait::async_trait]
impl CallRecord for PersistCallRecord {
    fn attendee(&self) -> &str {
        &self.actor.key_id
    }

    async fn record_join(
        &self,
        room: &str,
        call: CallId,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), String> {
        use crate::replication::attestation_bind::{share, CrossingBasis, Signers, With};
        let row =
            crate::chat::call_attestation_in(&self.actor, room, &call_id_hex(call), at).await?;
        ensure_actor_is_subject(&self.actor.key_id, &row).map_err(|e| e.to_string())?;
        self.directory
            .put_attestation(ciris_persist::federation::SignedAttestation {
                attestation: row.clone(),
            })
            .await
            .map_err(|e| format!("put call row: {e}"))?;
        share(
            self.directory.as_ref(),
            &row,
            With::Community {
                community_key_id: room.to_owned(),
            },
            CrossingBasis::ProducerAuthority,
            Signers {
                node: &self.node,
                actor: Some(&self.actor),
            },
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("share call row: {e}"))
    }

    async fn attendance(&self, room: &str, call: CallId) -> Result<CallAttendance, String> {
        use ciris_persist::federation::attestation_query::{AttestationQuery, FOLD_PAGE};
        use ciris_persist::federation::types::{attestation_type as ty, cohort_scope};
        // By the CALL, never by who is in the room now: the room's
        // federation-tier rows placed at `community` for this room under
        // `chat:call:v1` (persist's `(cohort_scope, cohort_target)` index),
        // then this call's. An attendee who later LEFT THE ROOM is still read.
        let rows = self
            .directory
            .list_targeted_by_dimension_prefix(
                &[cohort_scope::COMMUNITY],
                room,
                crate::chat::CALL_DIMENSION,
            )
            .await
            .map_err(|e| format!("call rows of {room}: {e}"))?;
        let call_hex = call_id_hex(call);
        let mut of_call: Vec<ciris_persist::federation::Attestation> = rows
            .into_iter()
            .filter(|r| crate::chat::call_id_of(r) == Some(call_hex.as_str()))
            .collect();
        // An attendee may withdraw its OWN row (CC 1c): fold each attester's
        // withdrawals, bounded to the call's own attesters.
        let attesters: std::collections::BTreeSet<String> =
            of_call.iter().map(|r| r.attesting_key_id.clone()).collect();
        let mut withdrawn = std::collections::BTreeSet::new();
        for who in &attesters {
            let mut pages = AttestationQuery::by(who, FOLD_PAGE)
                .types(&[ty::WITHDRAWS, ty::RECANTS])
                .pages();
            while let Some(page) = crate::read_caller::scoped(
                crate::read_caller::Site::AvCall,
                pages.next(self.directory.as_ref()),
            )
            .await
            .map_err(|e| format!("withdrawals by {who}: {e}"))?
            {
                withdrawn.extend(page.into_iter().filter_map(|a| {
                    a.attestation_envelope
                        .get(ciris_persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                }));
            }
        }
        of_call.retain(|r| !withdrawn.contains(&r.attestation_id));
        Ok(attendance_of(&of_call, &call_hex))
    }
}

/// **The attendee set is the UNION** of the subjects of every row of the
/// call: union commutes, so concurrent joins never fork it, and a leaver's
/// row keeps it in.
#[must_use]
pub fn attendance_of(
    rows: &[ciris_persist::federation::Attestation],
    call_hex: &str,
) -> CallAttendance {
    let of_call: Vec<&ciris_persist::federation::Attestation> = rows
        .iter()
        .filter(|r| crate::chat::call_id_of(r) == Some(call_hex))
        .collect();
    let mut attendees: Vec<String> = of_call
        .iter()
        .flat_map(|r| {
            if r.subject_key_ids.is_empty() {
                vec![r.attesting_key_id.clone()]
            } else {
                r.subject_key_ids.clone()
            }
        })
        .collect();
    attendees.sort();
    attendees.dedup();
    CallAttendance {
        attendees,
        started_at: of_call.iter().map(|r| r.asserted_at).min(),
        rows: of_call.len(),
    }
}

/// Everything a call runs on.
pub struct CallDeps {
    /// The room's MLS group (its current epoch keys the call).
    pub room_group: CohortGroup,
    /// persist's roster.
    pub roster: Arc<dyn RoomRoster>,
    /// The owner bindings that carry a person leaf's call on its nodes
    /// (persist's directory).
    pub owners: Arc<dyn CallOwners>,
    /// The Reticulum transport.
    pub transport: Arc<ReticulumTransport>,
    /// The addressing lifecycle the transport listens through.
    pub lifecycle: Arc<ScopeLifecycle>,
    /// The keep door (never reached while kept streams are deferred).
    pub registrar: Arc<dyn StreamDekRegistrar>,
    /// The node's event bus, for the keep layer's refusal event.
    pub events: Option<Arc<crate::events::EventBus>>,
    /// The node's metrics.
    pub metrics: Option<crate::observability::EdgeMetrics>,
    /// The call-row door (item 6). `None`: this node writes no call row and
    /// knows only the attendees it hears.
    pub record: Option<Arc<dyn CallRecord>>,
    /// This node's federation signer: it binds the stream's chunk keys. Its
    /// key id must be the node's (the stream's publisher).
    pub signer: Arc<crate::identity::LocalSigner>,
    /// Verifies the other publishers' bindings (persist's directory).
    pub verifier: Arc<dyn StreamKeyVerifier>,
    /// The node's service ladder (`FSD/CIRIS_MESH.md` §7): the call reads
    /// its tier every watch tick and reports its own load signals. `None`:
    /// tier 0 always.
    pub load: Option<Arc<crate::load_ladder::SharedLadder>>,
}

// ─── identifiers ────────────────────────────────────────────────────

/// `SHA-256("ciris-edge:call:v1" ‖ utf8(community_key_id))` (§3.1).
#[must_use]
pub fn call_id_for_room(community_key_id: &str) -> CallId {
    let mut h = Sha256::new();
    h.update(b"ciris-edge:call:v1");
    h.update(community_key_id.as_bytes());
    CallId(h.finalize().into())
}

/// `SHA-256("ciris-edge:call-stream:v2" ‖ room ‖ publisher ‖ join_nonce)`
/// (§3.1): a fresh `join_nonce` per join, so a call never reuses a stream.
#[must_use]
pub fn call_stream_id(community_key_id: &str, publisher: &str, join_nonce: &[u8; 32]) -> StreamId {
    let mut h = Sha256::new();
    h.update(b"ciris-edge:call-stream:v2");
    h.update(community_key_id.as_bytes());
    h.update(publisher.as_bytes());
    h.update(join_nonce);
    StreamId(h.finalize().into())
}

/// The call's addressing group: the room's call, in the A/V namespace, so
/// its links are on the A/V plane and its addresses never collide with the
/// room's own.
#[must_use]
pub fn call_group_id(call: CallId) -> String {
    crate::av_addressing::stream_group_id(StreamId(call.0))
}

fn encode_hello(stream: StreamId) -> Vec<u8> {
    let mut out = Vec::with_capacity(STREAM_HELLO_LEN);
    out.extend_from_slice(&STREAM_HELLO_MAGIC);
    out.push(STREAM_HELLO_VERSION);
    out.extend_from_slice(&stream.0);
    out
}

fn decode_hello(bytes: &[u8]) -> Option<StreamId> {
    if bytes.len() != STREAM_HELLO_LEN
        || bytes[..4] != STREAM_HELLO_MAGIC
        || bytes[4] != STREAM_HELLO_VERSION
    {
        return None;
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes[5..]);
    Some(StreamId(id))
}

// ─── the reorder window ─────────────────────────────────────────────

/// What the reorder window counted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReorderCounts {
    /// Frames released in order.
    pub released: u64,
    /// Chunks skipped: still missing at their deadline.
    pub skipped: u64,
    /// Second copies dropped.
    pub duplicates: u64,
    /// Copies that arrived after their slot was released or skipped.
    pub late: u64,
    /// v45 — frames of a framed stream dropped whole (a fragment the window
    /// gave up on, a marker refused, a framing that never became known):
    /// never handed out partial or unframed.
    pub frames_dropped: u64,
    /// v45 — frames being reassembled now (at most one per stream).
    pub frames_open: u64,
    /// v45.1 — chunks passed at once, not waited for: every leg that
    /// delivered the stream within the window proved, by an unbroken hop
    /// counter on its own sealed link, that it never sent them (a layer it
    /// filters, a shed, a standby). Not loss; never counted in `skipped`.
    pub declined: u64,
    /// v45.1 §e.1 — chunk slots this node NACKed and held as recovering
    /// that were still missing when the hold ran out: skipped (and counted
    /// in `skipped` too).
    pub nack_gave_up: u64,
    /// v45.1 §e.1 — audio chunks released ahead of a video gap held as
    /// recovering (audio is never resent, so voice never waits on a video
    /// repair).
    pub audio_ahead: u64,
}

/// One stream's window.
struct StreamWindow {
    next: Option<(u64, u64)>,
    /// Nothing released yet: a gap before the first release is the prefix
    /// this node joined after (or the first chunk still on its slower leg),
    /// waited for like any gap but not counted as a skip.
    started: bool,
    buf: BTreeMap<(u64, u64), (Instant, ReceivedFrame)>,
    /// When each recently released key was first seen (for the gap).
    released_at: VecDeque<((u64, u64), Instant)>,
    gap_ewma: Duration,
    /// v45.1 — per leg (link id) delivering this stream: when it last
    /// delivered, and the newest key through which it has accounted for
    /// every chunk (delivered it, or proved it never sent it).
    legs: HashMap<[u8; 16], LegMark>,
    /// v45.1 §e.1 — a gap this node NACKed on a leg carrying this stream:
    /// how long its head is held, and until when the hold applies.
    recover: Option<(Duration, Instant)>,
    /// v45.1 §e.1 — audio keys released ahead of a held gap (at most the
    /// buffered window); the newest of them, behind which a late audio copy
    /// is `late`.
    ahead: std::collections::BTreeSet<(u64, u64)>,
}

/// v45.1 — a leg (its link id) and its proof for one chunk (see
/// [`ReorderWindow::push_on`]).
type LegProof = ([u8; 16], Option<(u64, u64)>);

/// v45.1 — one leg's account of a stream (see [`ReorderWindow::push_on`]).
#[derive(Debug, Clone, Copy)]
struct LegMark {
    last_at: Instant,
    last_key: (u64, u64),
    covered: Option<(u64, u64)>,
}

impl LegMark {
    /// Whether this leg still votes on a gap ending at `head` at `now`.
    fn votes(&self, head: (u64, u64), now: Instant) -> bool {
        now.saturating_duration_since(self.last_at) < LEG_ACCOUNT_HORIZON
            || (self.last_key.0 == head.0
                && head.1.saturating_sub(self.last_key.1) <= LEG_VOTE_SPAN)
    }
}

/// v45.1 — legs a stream's window remembers at most; past it, the one heard
/// longest ago goes.
const MAX_LEGS_PER_STREAM: usize = 8;

/// v45.1 — a leg keeps its vote on a gap (it must account for it before the
/// window passes it unwaited) until it has been silent this long AND the
/// stream has moved [`LEG_VOTE_SPAN`] chunks past what it last delivered.
/// Either alone is wrong: a publisher that pauses (a re-announce, a mute)
/// ages every leg in wall time while the slow path is still one chunk
/// behind (the A8 witness), and a keyframe burst puts a lagging relay leg
/// a hundred chunks behind within 60 ms. A lagging path is exactly the one
/// that fills gaps; only a leg that is both long silent and far behind has
/// stopped. Until then the gap waits its deadline as before 45.1.
pub const LEG_ACCOUNT_HORIZON: Duration = Duration::from_secs(1);

/// v45.1 — see [`LEG_ACCOUNT_HORIZON`].
pub const LEG_VOTE_SPAN: u64 = 64;

impl StreamWindow {
    fn new() -> Self {
        Self {
            next: None,
            started: false,
            buf: BTreeMap::new(),
            released_at: VecDeque::new(),
            gap_ewma: REORDER_GAP_PRIOR,
            legs: HashMap::new(),
            recover: None,
            ahead: std::collections::BTreeSet::new(),
        }
    }

    /// v45.1 §e.1 — slots in `from..to` already passed ahead (not missing).
    fn ahead_in(&self, from: (u64, u64), to: (u64, u64)) -> u64 {
        u64::try_from(self.ahead.range(from..to).count()).unwrap_or(u64::MAX)
    }

    /// v45.1 §e.1 — when a gap whose head was first seen at `first_seen`
    /// is given up: a window after it, or later while a recovering hold
    /// applies (never past the hold's end); and whether the hold set it.
    fn due(&self, first_seen: Instant) -> (Instant, bool) {
        let plain = first_seen + self.window();
        match self.recover {
            Some((hold, until)) => {
                let kept = (first_seen + hold).min(until);
                if kept > plain {
                    (kept, true)
                } else {
                    (plain, false)
                }
            }
            None => (plain, false),
        }
    }

    /// v45.1 — leg `leg` delivered `key` at `now`; `clean_since`: the key of
    /// the previous chunk of this stream it delivered, when nothing its
    /// link carried was lost in between (the receive pump's proof). The
    /// leg's account extends to `key` only when that proof joins what it
    /// (or the window, by releasing or skipping) already accounted for.
    fn mark_leg(
        &mut self,
        leg: [u8; 16],
        key: (u64, u64),
        clean_since: Option<(u64, u64)>,
        now: Instant,
    ) {
        if !self.legs.contains_key(&leg) && self.legs.len() >= MAX_LEGS_PER_STREAM {
            if let Some(oldest) = self
                .legs
                .iter()
                .min_by_key(|(_, m)| m.last_at)
                .map(|(l, _)| *l)
            {
                self.legs.remove(&oldest);
            }
        }
        let resolved = self.next.map(|(e, n)| (e, n.saturating_sub(1)));
        let m = self.legs.entry(leg).or_insert(LegMark {
            last_at: now,
            last_key: key,
            covered: None,
        });
        m.last_at = now;
        if m.last_key < key {
            m.last_key = key;
        }
        // R13 — a roll: the new epoch's first chunk continues cleanly from
        // the previous epoch's last chunk on this leg (the link's counter is
        // per link, not per epoch).
        let joined = clean_since.is_some_and(|prev| {
            (prev.0 == key.0 || (prev.0 < key.0 && key.1 == 0))
                && prev < key
                && (m.covered.is_some_and(|c| c >= prev) || resolved.is_some_and(|r| r >= prev))
        });
        if joined && m.covered.is_none_or(|c| c < key) {
            m.covered = Some(key);
        }
    }

    /// v45.1 — whether every chunk in `next..head` (one epoch) is proved
    /// never sent by every leg that still votes ([`LEG_ACCOUNT_HORIZON`]).
    fn gap_declined(&self, next: (u64, u64), head: (u64, u64), now: Instant) -> bool {
        // R13 — across a roll: the rest of the old epoch was never sent on a
        // leg whose account joined the new epoch's first chunk cleanly to
        // what was already released.
        let need = if head.0 > next.0 && head.1 == 0 {
            head
        } else if next.0 != head.0 || head.1 == 0 {
            return false;
        } else {
            (head.0, head.1 - 1)
        };
        let mut active = self.legs.values().filter(|m| m.votes(head, now)).peekable();
        active.peek().is_some() && active.all(|m| m.covered.is_some_and(|c| c >= need))
    }

    fn window(&self) -> Duration {
        (self.gap_ewma * 2).clamp(REORDER_WINDOW_MIN, REORDER_WINDOW_MAX)
    }

    fn observe_gap(&mut self, gap: Duration) {
        // Fast attack, slow decay, as a jitter buffer: a slower second leg
        // must widen the window before its next copies come due, or they
        // arrive past their deadline while a symmetric average catches up.
        self.gap_ewma = if gap > self.gap_ewma {
            (self.gap_ewma + gap * 3) / 4
        } else {
            (self.gap_ewma * 3 + gap) / 4
        };
    }
}

/// **The per-stream reorder window over the two-leg dedupe** (§4, A8).
///
/// Each stream releases in `(epoch, chunk_seq)` order. A copy of a chunk
/// already buffered or released is a duplicate (the two-leg overlap) and
/// feeds the measured gap between a chunk's copies; the window is twice that
/// gap, clamped to [`REORDER_WINDOW_MIN`]..=[`REORDER_WINDOW_MAX`]. When the
/// next chunk is missing, the window waits for it until the earliest
/// buffered chunk is a window old, then skips it and counts the skip: it
/// never waits out loss. Memory is bounded by what arrives inside one window.
pub struct ReorderWindow {
    streams: HashMap<StreamId, StreamWindow>,
    counts: ReorderCounts,
}

impl Default for ReorderWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReorderWindow {
    /// An empty window.
    #[must_use]
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            counts: ReorderCounts::default(),
        }
    }

    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> ReorderCounts {
        self.counts
    }

    /// `stream`'s current window.
    #[must_use]
    pub fn window_for(&self, stream: StreamId) -> Duration {
        self.streams
            .get(&stream)
            .map_or(REORDER_GAP_PRIOR * 2, StreamWindow::window)
    }

    /// Take one opened frame that arrived at `now`; returns the frames now
    /// releasable, in order. No leg's account: a gap is waited for.
    pub fn push(&mut self, frame: ReceivedFrame, now: Instant) -> Vec<ReceivedFrame> {
        self.push_inner(frame, now, None)
    }

    /// v45.1 — [`Self::push`], from leg `leg` (its link id), with that leg's
    /// proof `clean_since`: the key of the previous chunk of this stream it
    /// delivered, when the link's hop counter ran unbroken since (nothing it
    /// sent on the link was lost or refused here in between), else `None`.
    /// The hop counter is the nonce of the leg's own sealed link: only the
    /// leg's sender can make one that opens, so the proof says what THAT
    /// sender did. A gap every leg that still votes on it
    /// ([`LEG_ACCOUNT_HORIZON`]) proved it never sent is passed at once and counted
    /// `declined`; one any such leg cannot account for is waited for as
    /// before. A lying sender can thus stop the wait only for chunks it
    /// alone would have carried.
    pub fn push_on(
        &mut self,
        frame: ReceivedFrame,
        now: Instant,
        leg: [u8; 16],
        clean_since: Option<(u64, u64)>,
    ) -> Vec<ReceivedFrame> {
        self.push_inner(frame, now, Some((leg, clean_since)))
    }

    /// v45.1 (frame-auth §6.1) — the slot `key` of `stream` carries nothing
    /// to hand out (a verified continuation): passed like a released one.
    pub fn pass(&mut self, stream: StreamId, key: (u64, u64), now: Instant) -> Vec<ReceivedFrame> {
        let w = self.streams.entry(stream).or_insert_with(StreamWindow::new);
        let next = *w.next.get_or_insert((key.0, 0));
        if key >= next {
            w.ahead.insert(key);
        }
        self.drain(stream, now)
    }

    /// v45.1 §e.1 — this node NACKed a gap on a leg carrying `stream`: hold
    /// the stream's next gap up to `hold` (never past
    /// [`REORDER_WINDOW_MAX`]) instead of the window alone, and release the
    /// audio buffered behind it at once. The hold lapses `hold` past the
    /// window after `now`, repaired or not.
    pub fn recovering(&mut self, stream: StreamId, hold: Duration, now: Instant) {
        let w = self.streams.entry(stream).or_insert_with(StreamWindow::new);
        let hold = hold.min(REORDER_WINDOW_MAX);
        w.recover = Some((hold, now + hold + w.window()));
    }

    fn push_inner(
        &mut self,
        frame: ReceivedFrame,
        now: Instant,
        leg: Option<LegProof>,
    ) -> Vec<ReceivedFrame> {
        let key = (frame.epoch.0, frame.chunk_seq.0);
        let stream = frame.stream;
        let w = self.streams.entry(stream).or_insert_with(StreamWindow::new);
        if let Some((leg, clean_since)) = leg {
            w.mark_leg(leg, key, clean_since, now);
        }
        // A stream starts at chunk 0 of the epoch it is first heard in:
        // chunk_seq is epoch-local (#846), so a first copy at `k > 0` waits a
        // window for 0..k (still on a slower leg), then skips past them.
        let next = *w.next.get_or_insert((key.0, 0));
        // v45.1 §e.1 — a copy of audio already released ahead of a held gap
        // is a duplicate; audio arriving behind it is late.
        if w.ahead.contains(&key) {
            self.counts.duplicates += 1;
            return self.drain(stream, now);
        }
        if key > next
            && frame.codec_id == crate::transport::realtime_av::CODEC_OPAQUE
            && w.ahead.last().is_some_and(|a| key < *a)
        {
            // Its slot is passed like the audio ahead of it.
            w.ahead.insert(key);
            self.counts.late += 1;
            return self.drain(stream, now);
        }
        if key < next {
            match w.released_at.iter().find(|(k, _)| *k == key) {
                Some((_, first)) => {
                    let gap = now.saturating_duration_since(*first);
                    w.observe_gap(gap);
                    self.counts.duplicates += 1;
                }
                None => self.counts.late += 1,
            }
            // A copy's leg account may close a gap still held.
            return self.drain(stream, now);
        }
        if let Some((first, _)) = w.buf.get(&key) {
            let gap = now.saturating_duration_since(*first);
            w.observe_gap(gap);
            self.counts.duplicates += 1;
            return self.drain(stream, now);
        }
        w.buf.insert(key, (now, frame));
        self.drain(stream, now)
    }

    /// Release what is in order for `stream`, and skip a missing chunk whose
    /// deadline passed.
    fn drain(&mut self, stream: StreamId, now: Instant) -> Vec<ReceivedFrame> {
        let mut out = Vec::new();
        let Some(w) = self.streams.get_mut(&stream) else {
            return out;
        };
        while let Some(next) = w.next {
            // v45.1 §e.1 — a slot already released ahead (audio) is passed.
            if w.ahead.remove(&next) {
                w.next = Some((next.0, next.1 + 1));
                continue;
            }
            let Some((&head, &(first_seen, _))) = w.buf.iter().next() else {
                break;
            };
            if head != next {
                // v45.1 — never sent on any leg that carries the stream:
                // nothing to wait for.
                if w.started && w.gap_declined(next, head, now) {
                    if head.0 == next.0 {
                        self.counts.declined += head.1 - next.1 - w.ahead_in(next, head);
                    }
                    w.ahead.retain(|k| *k >= head);
                    w.next = Some(head);
                    continue;
                }
                // The next chunk is missing: wait for it, up to the window
                // (or the recovering hold).
                let (due, holding) = w.due(first_seen);
                if now < due {
                    // Audio is never resent: voice does not wait on a video
                    // repair. Nor on a new stream's prefix (lead's R3: a
                    // joiner hears audio within a packet of being admitted):
                    // the window still waits for the prefix's video, and a
                    // prefix audio copy that comes after is late.
                    if holding || !w.started {
                        let audio: Vec<(u64, u64)> = w
                            .buf
                            .iter()
                            .filter(|(_, (_, f))| {
                                f.codec_id == crate::transport::realtime_av::CODEC_OPAQUE
                            })
                            .map(|(k, _)| *k)
                            .collect();
                        for k in audio {
                            if let Some((seen, f)) = w.buf.remove(&k) {
                                w.released_at.push_back((k, seen));
                                w.ahead.insert(k);
                                self.counts.released += 1;
                                self.counts.audio_ahead += 1;
                                out.push(f);
                            }
                        }
                    }
                    break;
                }
                let skipped = if head.0 == next.0 {
                    head.1
                        .saturating_sub(next.1)
                        .saturating_sub(w.ahead_in(next, head))
                } else {
                    1
                };
                if w.started {
                    self.counts.skipped += skipped;
                    if holding {
                        self.counts.nack_gave_up += skipped;
                    }
                }
                w.ahead.retain(|k| *k >= head);
                w.next = Some(head);
                continue;
            }
            if let Some((seen, frame)) = w.buf.remove(&head) {
                w.started = true;
                w.released_at.push_back((head, seen));
                if w.released_at.len() > 512 {
                    w.released_at.pop_front();
                }
                self.counts.released += 1;
                out.push(frame);
            }
            w.next = Some((head.0, head.1 + 1));
        }
        out
    }

    /// Release everything whose deadline passed by `now`, every stream.
    pub fn tick(&mut self, now: Instant) -> Vec<ReceivedFrame> {
        let streams: Vec<StreamId> = self.streams.keys().copied().collect();
        let mut out = Vec::new();
        for s in streams {
            out.extend(self.drain(s, now));
        }
        out
    }

    /// The earliest instant a buffered gap times out, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.streams
            .values()
            .filter_map(|w| {
                let (&head, &(first_seen, _)) = w.buf.iter().next()?;
                (Some(head) != w.next).then(|| w.due(first_seen).0)
            })
            .min()
    }
}

// ─── the receive keys ───────────────────────────────────────────────

/// The DEKs a receiver holds: `(stream, epoch)` → DEK, derived from the room
/// group at the room's current epoch or (R9) the one it just rolled from
/// (its seed kept at the merge, only for an epoch this node was a member
/// of), kept for the two newest epochs (chunks in flight across a roll),
/// dropped (and zeroized) after.
struct KeyRing {
    room_group: CohortGroup,
    /// `(stream, epoch)` → DEK and, once a newer epoch is held, until when
    /// the older one is kept ([`PREVIOUS_EPOCH_KEPT`] from then).
    #[allow(clippy::type_complexity)]
    held: StdMutex<HashMap<(StreamId, u64), (Arc<EpochDek>, Option<Instant>)>>,
}

impl KeyRing {
    async fn dek(&self, stream: StreamId, epoch: Epoch) -> Option<Arc<EpochDek>> {
        {
            let mut held = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            prune_held(&mut held, Instant::now());
            if let Some((d, _)) = held.get(&(stream, epoch.0)) {
                return Some(Arc::clone(d));
            }
        }
        // Derivable at the room's current epoch and the one it just rolled
        // from (R9): a member who left cannot reach the new epoch, a member
        // who joined never had the old.
        let dek = Arc::new(
            crate::transport::av_call_key::received_epoch_dek(
                &self.room_group,
                stream,
                epoch,
                PREVIOUS_EPOCH_KEPT,
            )
            .await
            .ok()??,
        );
        // R9 (a) — from when this node's room group moved, not from when a
        // chunk of the new epoch first came here.
        let until = self
            .room_group
            .moved_at()
            .await
            .unwrap_or_else(Instant::now)
            + PREVIOUS_EPOCH_KEPT;
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let newest = held.keys().map(|(_, e)| *e).max().unwrap_or(0).max(epoch.0);
        held.retain(|(_, e), _| e.saturating_add(1) >= newest);
        if epoch.0.saturating_add(1) < newest {
            return None;
        }
        for ((_, e), (_, u)) in held.iter_mut() {
            if *e < newest && u.is_none() {
                *u = Some(until);
            }
        }
        held.insert(
            (stream, epoch.0),
            (Arc::clone(&dek), (epoch.0 < newest).then_some(until)),
        );
        Some(dek)
    }

    /// R9 (a) — drop (and zeroize, with the last holder) every kept DEK past
    /// its bound, whether or not a chunk asks for one. Run on the watch tick.
    fn sweep(&self) {
        prune_held(
            &mut self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Instant::now(),
        );
    }
}

/// R14 / R9 (a) — the epoch the room rolled from is kept only as long as a
/// publisher may still send under it plus a chunk's life
/// ([`PREVIOUS_EPOCH_KEPT`] from the move).
#[allow(clippy::type_complexity)]
fn prune_held(held: &mut HashMap<(StreamId, u64), (Arc<EpochDek>, Option<Instant>)>, now: Instant) {
    held.retain(|_, (_, until)| until.is_none_or(|u| now <= u));
}

// ─── arrivals routing ───────────────────────────────────────────────

/// Routes a transport's peer-opened A/V links to the call whose addressing
/// group they were dialled in. One per transport
/// ([`ReticulumTransport::av_call_router`]); it owns the transport's A/V
/// arrivals.
pub struct CallRouter {
    calls: StdMutex<HashMap<String, mpsc::Sender<AvArrival>>>,
    unrouted: AtomicU64,
}

impl std::fmt::Debug for CallRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallRouter").finish_non_exhaustive()
    }
}

impl CallRouter {
    /// Start routing `arrivals`.
    pub(crate) fn start(mut arrivals: mpsc::Receiver<AvArrival>) -> Arc<Self> {
        let router = Arc::new(Self {
            calls: StdMutex::new(HashMap::new()),
            unrouted: AtomicU64::new(0),
        });
        let r = Arc::clone(&router);
        tokio::spawn(async move {
            while let Some(arrival) = arrivals.recv().await {
                let group = arrival
                    .address
                    .as_ref()
                    .map(|a| a.group().group_id().to_owned());
                let tx = group.as_ref().and_then(|g| {
                    r.calls
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(g)
                        .cloned()
                });
                if let Some(tx) = tx {
                    let _ = tx.send(arrival).await;
                } else {
                    r.unrouted.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        peer = %arrival.peer.as_str(),
                        group = ?group,
                        "A/V link for no live call on this node — dropped (CIRISEdge#805)"
                    );
                }
            }
        });
        router
    }

    fn register(&self, group: &str) -> mpsc::Receiver<AvArrival> {
        let (tx, rx) = mpsc::channel(64);
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(group.to_owned(), tx);
        rx
    }

    fn unregister(&self, group: &str) {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(group);
    }

    /// Links that arrived for no live call.
    #[must_use]
    pub fn unrouted(&self) -> u64 {
        self.unrouted.load(Ordering::Relaxed)
    }
}

// ─── the call ───────────────────────────────────────────────────────

type Publisher = KeptAvPublisher<Arc<dyn StreamDekRegistrar>>;

/// Frames a receiver never got, per (codec class, layer `(s, t, q)`).
pub type FramesLost = BTreeMap<(u8, (u8, u8, u8)), u64>;

/// A leg this node dialled to a member, carrying its stream.
/// What carries one leg's link ([`Call::leg_info`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegPath {
    /// A punched direct UDP path (CIRISEdge#805 item 8, leviculum#70).
    DirectUdp,
    /// The one-hop interface the link rides (TCP or another), no forwarder.
    Interface,
    /// A forwarder carries it: a member relay or the canonical (no punched
    /// interface, more than one hop).
    Relayed,
    /// leviculum no longer holds the link.
    Gone,
}

impl LegPath {
    /// The stable token: `direct_udp`, `interface`, `relayed`, `gone`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::DirectUdp => "direct_udp",
            Self::Interface => "interface",
            Self::Relayed => "relayed",
            Self::Gone => "gone",
        }
    }
}

/// One leg as [`Call::leg_info`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegInfo {
    /// The member the leg goes to.
    pub member: String,
    /// What carries it.
    pub path: LegPath,
    /// The link's MDU (bytes).
    pub link_mdu: usize,
    /// The most plaintext one Channel message carries (bytes).
    pub channel_limit: usize,
    /// The most plaintext one media message carries on this leg: the
    /// datagram limit on a datagram leg, else the Channel limit.
    pub media_limit: usize,
    /// The largest frame plaintext this leg carries (the media limit less a
    /// chunk's wire overhead and its source signature).
    pub frame_budget: usize,
    /// Whether media rides datagrams on it (leviculum#102).
    pub datagrams: bool,
}

#[derive(Debug, Clone)]
struct OutLeg {
    link_id: [u8; 16],
    /// The Channel limit when the leg came up: the budget's fallback once
    /// leviculum no longer reports the link.
    channel_limit: usize,
    /// The leg's media settings: timed, and (leviculum#102) whether media
    /// rides datagrams, which sets the carrier the budget follows.
    media: Arc<crate::transport::realtime_av_runtime::MediaTtl>,
    /// The leg's direct (punched) anchor, read before its sender moved into
    /// the dispatcher: what the stalled-leg rule's fall-back needs.
    anchor: Option<[u8; 16]>,
}

/// One copy of a frame, on its way to the reorder window.
struct Heard {
    frame: ReceivedFrame,
    at: Instant,
    /// v45.1 — the link it came on, and that link's proof for the reorder
    /// window ([`ReorderWindow::push_on`]).
    leg: [u8; 16],
    clean_since: Option<(u64, u64)>,
    /// v45.1 §e.1 — this node NACKed a gap on `leg` right before this chunk:
    /// how long the stream's next gap is held as recovering.
    recover: Option<Duration>,
    /// v45.1 (frame-auth §6.1) — a verified continuation: the window passes
    /// its slot, nothing is handed out.
    noop: bool,
}

struct Shared {
    room: String,
    own: String,
    scope: CohortScope,
    group_id: String,
    opts: CallOptions,
    room_group: CohortGroup,
    transport: Arc<ReticulumTransport>,
    lifecycle: Arc<ScopeLifecycle>,
    publisher: Mutex<Publisher>,
    /// R13 — woken when a send left a leg owed anything ([`owed_loop`]).
    owed_notify: tokio::sync::Notify,
    /// R14 — a make-before-break roll in progress.
    pending_roll: StdMutex<Option<PendingRoll>>,
    /// R14 — the host asked the next (or the pending) roll to switch now.
    switch_now: AtomicBool,
    keys: KeyRing,
    out_legs: StdMutex<HashMap<String, OutLeg>>,
    dialling: StdMutex<HashMap<String, Instant>>,
    backoff: StdMutex<HashMap<String, Duration>>,
    /// v45.1 (R15) — each dial in flight, by member: notified when an
    /// inbound leg from that member is accepted, which ends a wait for a
    /// link request that may have gone out before the member's address was
    /// live.
    dial_cancel: StdMutex<HashMap<String, (Arc<tokio::sync::Notify>, Instant)>>,
    /// v45.1 (R15) — when an inbound leg from each member was last
    /// accepted: a dial that failed after it started is retried at once.
    inbound_at: StdMutex<HashMap<String, Instant>>,
    /// Test seam: members whose leg was closed for good
    /// ([`Call::close_leg_for_test`]); an inbound leg never re-dials them.
    no_redial: StdMutex<std::collections::HashSet<String>>,
    /// The room epoch this node's call addresses were last moved to.
    addressed_epoch: AtomicU64,
    /// R14/R15 — woken when a make-before-break roll's new key may now be
    /// held on every leg (its bindings went out, an owed binding drained, a
    /// leg joined): the switch is checked then, not at the next watch tick.
    roll_check: tokio::sync::Notify,
    in_links: StdMutex<HashMap<[u8; 16], String>>,
    policies: StdMutex<HashMap<String, ReceiverLayerPolicy>>,
    members: StdMutex<Vec<String>>,
    /// The leaves [`call_members`] last resolved, and what they resolved to:
    /// a binding re-reads the owner bindings only when the leaves moved.
    resolved: StdMutex<Resolved>,
    /// The owner bindings a person leaf's nodes are members through.
    owners: Arc<dyn CallOwners>,
    heard_tx: mpsc::Sender<Heard>,
    events_tx: broadcast::Sender<CallEvent>,
    state: StdMutex<CallState>,
    epochs: StdMutex<Vec<u64>>,
    ended: AtomicBool,
    published: AtomicU64,
    metrics: Option<crate::observability::EdgeMetrics>,
    /// When the join began: `ciris.edge.call.setup.duration`.
    setup_began: std::time::Instant,
    /// The setup has ended, one way or the other.
    setup_done: AtomicBool,
    /// The call's end has been booked.
    summary_done: AtomicBool,
    /// The C3 members this call last told the node's gauge of.
    c3_reported: AtomicU64,
    /// Test seam: hold every relayed copy this long before forwarding it.
    test_relay_delay_ms: AtomicU64,
    /// v45.1 (frame-auth §6.2) — the node's manifest hold: chunks whose
    /// frame manifest has not verified yet, per (link, stream).
    manifest_hold: StdMutex<crate::transport::av_manifest::Hold<([u8; 16], StreamId), Work>>,
    /// Test seam: withhold every `n`th own chunk (`chunk_seq % n == 0`) from
    /// the named member's leg (simulated loss on the direct leg).
    test_withhold: StdMutex<Option<(String, u64)>>,
    /// v45.1 test seam ([`Call::head_last_for_test`]): send a manifest
    /// frame's head after its other chunks.
    test_head_last: AtomicBool,
    /// v45.1 test seam ([`Call::hold_upgrade_for_test`]): no in-epoch
    /// upgrade while set.
    test_hold_upgrade: AtomicBool,
    /// v45.1 test seam ([`Call::pace_for_test`]): pace own video at this
    /// many bits/s (0: the measured rule).
    test_pace_bps: AtomicU64,
    /// v45.1 test seam ([`Call::drop_next_head_for_test`]): manifest heads
    /// still to leave out.
    test_drop_heads: AtomicU64,
    /// v45.1 (§4.2) — each own stream's next `audio_seq` (its life, across
    /// epoch rolls).
    audio_seqs: StdMutex<HashMap<StreamId, u32>>,
    /// v45.1 (§4.3) — while the primary stream is in silence (the last
    /// hand-in was marked), when that hand-in came: the keepalive clock.
    audio_silence: StdMutex<Option<Instant>>,
    /// R13 measurement — per kind of work on the pump and the publish path:
    /// (count, total µs, max µs) ([`Call::stall_profile_for_test`]).
    stall_profile: StdMutex<BTreeMap<&'static str, (u64, u64, u64)>>,
    /// Test seam: withhold every `n`th FORWARDED chunk (`chunk_seq % n ==
    /// 0`) from the named child's leg (loss on a relay's downstream leg).
    test_withhold_forward: StdMutex<Option<(String, u64)>>,
    /// The call-row door, if any.
    record: Option<Arc<dyn CallRecord>>,
    /// The key this node attends as.
    attendee: String,
    /// Attendees already announced on `events()`.
    attendees_known: StdMutex<std::collections::BTreeSet<String>>,
    /// The one `RecordRefused` has fired.
    record_refused: AtomicBool,
    id: CallId,
    /// The federation signer that binds this stream's chunk keys.
    signer: Arc<crate::identity::LocalSigner>,
    /// Verifies other publishers' bindings.
    verifier: Arc<dyn StreamKeyVerifier>,
    /// This node's stream, its chunk key for the publisher's current epoch,
    /// and its bindings. Replaced only under the publisher lock, at the roll
    /// and at `Call::replace_stream`.
    own_key: StdMutex<OwnChunkKey>,
    /// v45 — who attends with which stream; what `AttendeeLeft` fires from.
    attendance: StdMutex<Attendance>,
    /// v45 — a `replace_stream` waiting for its bindings' delivery.
    pending_replace: StdMutex<Option<PendingReplace>>,
    /// v45 (Eric 2026-11-10) — the next `frame_seq` per (own stream, codec
    /// class, layer) of a framed stream, from 0 for the stream's life (an
    /// epoch roll does not restart it; a replacement is a new stream, from
    /// 0); taken only once a frame sealed.
    frame_seqs: StdMutex<HashMap<(StreamId, u8, ChunkLayer), u32>>,
    /// v45 — frames lost per codec class at this receiver (gaps in
    /// `frame_seq`), as the reorder loop's reassembly last counted them.
    frames_lost: Arc<StdMutex<FramesLost>>,
    /// v45.1 — the newest `frame_seq` this receiver saw per (stream, codec
    /// class, layer), handed out or in a frame dropped incomplete: the
    /// `since` a keyframe request carries.
    newest_frame_seq: StdMutex<HashMap<(StreamId, u8, ChunkLayer), u32>>,
    /// v45.1 — each member's [`LegState`] as last reported.
    leg_states: StdMutex<LegBook>,
    /// v45.1 — the host's parent lever as last set
    /// ([`Call::set_parent_eligible`]).
    parent: std::sync::atomic::AtomicU8,
    /// v45.1 — until when this node is inside a handover window (§d).
    handover_until: StdMutex<Option<Instant>>,
    /// v45.1 — the [`CallEvent::BudgetChanged`] debounce (§h C).
    budget_watch: StdMutex<BudgetWatch>,
    /// v45.1 §e.1 — what this node keeps to answer its children's NACKs, and
    /// its own NACK budget per inbound link.
    nack: StdMutex<nack::NackBook<crate::transport::realtime_av::InnerSealed>>,
    /// v45.1 (RECV) — what this node opened on each inbound link, by link:
    /// its peer and its tally.
    recv_tallies: StdMutex<HashMap<[u8; 16], (String, recv::LinkTally)>>,
    /// v45.1 (RECV) — each reporting datagram leg's fold, by member.
    recv_folds: StdMutex<HashMap<String, recv::LegFold>>,
    /// v45.1 (RECV) — when this node last sent its reports (call ms).
    recv_sent_ms: AtomicU64,
    /// v45 — each stream's receive view: bumped only when what this node is
    /// sent of THAT stream may change (its own request_layers for it, a C3
    /// Shed or Decision on it), so a layer it was not being sent for a while
    /// is never booked as lost, and a loss on a layer it was steadily
    /// getting always is.
    layer_views: StdMutex<HashMap<StreamId, u64>>,
    /// v45 — the camera (primary) stream ended while a share went on
    /// (`Call::end_stream_as`): it takes no more frames, and its bindings
    /// are no longer announced.
    primary_ended: AtomicBool,
    /// v45 — this node's other own streams (`Call::add_stream`), by stream.
    /// Lock order: the primary publisher first, then this; never the other
    /// way.
    shares: Mutex<BTreeMap<StreamId, ShareStream>>,
    /// What a share's publisher is made with: the primary's registrar and
    /// event bus.
    registrar: Arc<dyn StreamDekRegistrar>,
    av_events: Option<Arc<crate::events::EventBus>>,
    /// The other streams' bound chunk keys.
    auth: ChunkAuth,
    /// ALM stage 2 — the call's controller state (C1–C7 over C3).
    alm: StdMutex<alm::AlmState>,
    /// ALM C3 — the sender half of each link a member dialled to this node
    /// (the reverse direction carries this node's control frames to it when
    /// this node has no leg of its own to that member).
    in_senders:
        StdMutex<HashMap<String, Arc<crate::transport::realtime_av_runtime::LeviculumAvSender>>>,
    /// ALM C5 — each out-leg's media TTLs (set once its peer takes timed frames).
    leg_ttl: StdMutex<HashMap<String, Arc<crate::transport::realtime_av_runtime::MediaTtl>>>,
    /// ALM C5 — each out-leg's congestion streaks and whether it is shed to
    /// the base layer: `(congested, clean, shed)`.
    leg_cong: StdMutex<HashMap<String, (u32, u32, bool)>>,
    /// ALM C5 — the oldest frame age seen in the inbound queues this window
    /// (ms), for the ladder's `edge:av_queue_age` signal.
    queue_age_ms: AtomicU64,
    /// The node's service ladder, if any.
    load: Option<Arc<crate::load_ladder::SharedLadder>>,
    /// Test seam: every pump holds its next frame until this instant (a
    /// stalled consumer, so queued media ages).
    test_stall_until: StdMutex<Option<Instant>>,
    /// Test seam: this many must-arrive C3 frames fail their FIRST send, as
    /// a congested link refuses them (their resends are untouched).
    test_fail_c3: AtomicU64,
    /// Test seam: the link pacer's floor between two C3 sends to one member
    /// (leviculum refuses a second Channel message inside
    /// `max(1 ms, rtt / window)`), held this long instead: a slow link's
    /// pacing on loopback.
    test_pace_c3: StdMutex<Option<(Duration, HashMap<String, Instant>)>>,
    /// A periodic C3 frame (`OFFER`, `RECV`) still being retried, per
    /// (member, kind, stream): the generation of the newest one, so an
    /// older retry never lands after its replacement.
    periodic_gen: StdMutex<HashMap<(String, Vec<u8>), u64>>,
    /// Test seam (W27): send every leg its chunks in hop layout v3, as to a
    /// peer that said CAPS bit 11.
    test_hop_v3: AtomicBool,
    /// W27 — the members whose legs carry hop layout v3 (3 more bytes per
    /// chunk): the frame budget leaves room for them.
    hop_v3_legs: StdMutex<std::collections::HashSet<String>>,
}

/// This node's stream (it changes only at `Call::replace_stream`), its chunk
/// key at one epoch, and its binding's encodings.
struct OwnChunkKey {
    signer: ChunkSigner,
    /// The v1 binding (every peer).
    wire: Arc<Vec<u8>>,
    /// The v2 binding (codec map, `replaces`), when the host declared codecs
    /// or the stream replaced another (only to peers with `CAP_BINDING_V2`).
    wire_v2: Option<Arc<Vec<u8>>>,
    /// The stream.
    stream: StreamId,
    /// The nonce the stream id was derived from (its binding names it).
    join_nonce: [u8; 32],
    /// The stream this one replaced in place, if any: every epoch's v2
    /// binding says so, signed.
    replaces: Option<StreamId>,
    /// The stream's codec map (fixed for its life).
    codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    /// v45 — its signed kind (0 media, 1 share).
    kind: u8,
    /// v45 — its signed framing (from the codec map, [`framing_for`]).
    framing: u8,
    /// v45.1 — its source-auth mode (`45.1-frame-auth.md` §5.1):
    /// [`AUTH_PER_CHUNK`] (v1 and v2 bindings) or [`AUTH_MANIFEST`] (one v3
    /// binding, video sealed as signed frame manifests).
    ///
    /// [`AUTH_PER_CHUNK`]: crate::transport::av_chunk_auth::AUTH_PER_CHUNK
    /// [`AUTH_MANIFEST`]: crate::transport::av_chunk_auth::AUTH_MANIFEST
    auth: u8,
    /// v45.1 (§9.1) — when this key's mode began, and the first chunk of an
    /// in-epoch upgrade.
    since: Instant,
    upgraded_at: Option<u64>,
}

/// Mint this stream's chunk key for `epoch` and bind it: a v1 binding, and a
/// v2 one when there is a codec map or a replacement to state.
// The map is `Copy` and is kept in the key by value.
#[allow(clippy::too_many_arguments, clippy::large_types_passed_by_value)]
async fn mint_own_key(
    signer: &crate::identity::LocalSigner,
    room: &str,
    join_nonce: [u8; 32],
    stream: StreamId,
    epoch: Epoch,
    codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    replaces: Option<StreamId>,
    kind: u8,
    auth: u8,
) -> Result<OwnChunkKey, CallError> {
    use crate::transport::av_chunk_auth::{V2Members, V3Members, AUTH_MANIFEST, FRAMING_FRAGMENTS};
    let framing = framing_for(codecs.as_ref());
    // Manifest mode needs a framed stream: a frame's head and covered
    // fragments carry the fragment marker.
    let auth = if framing == FRAMING_FRAGMENTS {
        auth
    } else {
        crate::transport::av_chunk_auth::AUTH_PER_CHUNK
    };
    // v45.1 (audio-wire §4.2) — a manifest epoch also marks its audio.
    let framing = if auth == AUTH_MANIFEST {
        crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED
    } else {
        framing
    };
    let key =
        ChunkSigner::generate(stream, epoch).map_err(|e| CallError::Plumbing(e.to_string()))?;
    if auth == AUTH_MANIFEST {
        // One v3 binding, sent alone: no v1 or v2 encoding of this epoch's
        // key exists (§5.1, one mode per bound chunk key).
        let v3 = StreamKeyBinding::sign_v3(
            signer,
            room,
            join_nonce,
            stream,
            epoch,
            key.public(),
            Some(V2Members {
                codecs,
                replaces,
                end: None,
                final_seq: None,
                kind,
                framing,
            }),
            Some(V3Members {
                auth,
                upgrade: None,
            }),
        )
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
        return Ok(OwnChunkKey {
            signer: key,
            wire: Arc::new(v3.to_bytes()),
            wire_v2: None,
            stream,
            join_nonce,
            replaces,
            codecs,
            kind,
            framing,
            auth,
            since: Instant::now(),
            upgraded_at: None,
        });
    }
    let binding = StreamKeyBinding::sign(signer, room, join_nonce, stream, epoch, key.public())
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
    // v45 — every stream signs a v2 binding (its framing, even 0), so a v2
    // receiver never has to guess a chunk's layout.
    let wire_v2 = {
        Some(Arc::new(
            StreamKeyBinding::sign_v2(
                signer,
                room,
                join_nonce,
                stream,
                epoch,
                key.public(),
                Some(V2Members {
                    codecs,
                    replaces,
                    end: None,
                    final_seq: None,
                    kind,
                    framing,
                }),
            )
            .await
            .map_err(|e| CallError::Plumbing(e.to_string()))?
            .to_bytes(),
        ))
    };
    Ok(OwnChunkKey {
        signer: key,
        wire: Arc::new(binding.to_bytes()),
        wire_v2,
        stream,
        join_nonce,
        replaces,
        codecs,
        kind,
        framing,
        auth,
        since: Instant::now(),
        upgraded_at: None,
    })
}

/// v45.1 (`45.1-frame-auth.md` §9) — the source-auth mode a new epoch of
/// this node's streams is bound in: manifest when every member said CAPS
/// bit 10 to this node, else per chunk.
fn auth_for(shared: &Shared) -> u8 {
    if Shared::lock(&shared.alm).room_takes_manifest() {
        crate::transport::av_chunk_auth::AUTH_MANIFEST
    } else {
        crate::transport::av_chunk_auth::AUTH_PER_CHUNK
    }
}

/// v45.1 (`45.1-frame-auth.md` §9, W20) — **the in-epoch upgrade.** Once
/// every member said bit 10, a stream whose epoch began per chunk moves to
/// manifest mode in place, between two publishes: under the publisher lock
/// (the one every publish holds across its seal and send, so no frame
/// straddles the switch) it mints a fresh chunk key, signs one v3 binding
/// with `upgrade = 1`, `first_seq` = the next `chunk_seq` and `prev_key` =
/// the old key, sends it on every leg before that chunk, and swaps signer,
/// mode and binding together. `frame_seq` carries on (it is kept per
/// (stream, class), never per key). The old key's private half goes with
/// the old signer: a resend below `first_seq` is the stored bytes. Shares
/// follow the same rule. Run on the watch tick.
async fn maybe_upgrade(shared: &Arc<Shared>) {
    use crate::transport::av_chunk_auth::{AUTH_MANIFEST, FRAMING_FRAGMENTS};
    let wanted = |k: &OwnChunkKey| k.auth != AUTH_MANIFEST && k.framing == FRAMING_FRAGMENTS;
    if shared.test_hold_upgrade.load(Ordering::Relaxed)
        || !Shared::lock(&shared.alm).room_takes_manifest()
        || Shared::lock(&shared.pending_roll).is_some()
    {
        return;
    }
    let primary =
        wanted(&Shared::lock(&shared.own_key)) && !shared.primary_ended.load(Ordering::Acquire);
    let any_share = shared.shares.lock().await.values().any(|s| wanted(&s.key));
    if !primary && !any_share {
        return;
    }
    let mut publisher = shared.publisher.lock().await;
    let t_hold = Instant::now();
    let epoch = publisher.epoch();
    if primary {
        let first = publisher.next_chunk_seq().0;
        let old = clone_key_view(&Shared::lock(&shared.own_key));
        if old.auth != AUTH_MANIFEST && old.framing == FRAMING_FRAGMENTS {
            let t_sign = Instant::now();
            let upgraded = upgraded_key(shared, &old, epoch, first).await;
            prof(shared, "upgrade.sign", t_sign);
            if let Ok(new) = upgraded {
                let t_send = Instant::now();
                send_bindings_on(shared, &mut publisher, &new.wire, None).await;
                prof(shared, "upgrade.send", t_send);
                *Shared::lock(&shared.own_key) = new;
                shared.count(crate::observability::AV_CALL_BINDING_UPGRADE_SENT);
            }
        }
    }
    let mut held_shares = shared.shares.lock().await;
    for share in held_shares.values_mut() {
        if !wanted(&share.key) || share.publisher.epoch() != epoch {
            continue;
        }
        let first = share.publisher.next_chunk_seq().0;
        let old = clone_key_view(&share.key);
        if let Ok(new) = upgraded_key(shared, &old, epoch, first).await {
            send_bindings_on(shared, &mut publisher, &new.wire, None).await;
            share.key = new;
            shared.count(crate::observability::AV_CALL_BINDING_UPGRADE_SENT);
        }
    }
    prof(shared, "upgrade.hold", t_hold);
}

/// What [`upgraded_key`] reads of a key (all but its signer).
struct KeyView {
    stream: StreamId,
    join_nonce: [u8; 32],
    replaces: Option<StreamId>,
    codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    kind: u8,
    framing: u8,
    auth: u8,
    public: [u8; 32],
}

fn clone_key_view(k: &OwnChunkKey) -> KeyView {
    KeyView {
        stream: k.stream,
        join_nonce: k.join_nonce,
        replaces: k.replaces,
        codecs: k.codecs,
        kind: k.kind,
        framing: k.framing,
        auth: k.auth,
        public: k.signer.public(),
    }
}

/// v45.1 — the manifest key and v3 upgrade binding replacing `old` from
/// chunk `first` of `epoch` (§5.1: `prev_key` = the old key).
async fn upgraded_key(
    shared: &Shared,
    old: &KeyView,
    epoch: Epoch,
    first: u64,
) -> Result<OwnChunkKey, CallError> {
    use crate::transport::av_chunk_auth::{V2Members, V3Members, AUTH_MANIFEST};
    let key =
        ChunkSigner::generate(old.stream, epoch).map_err(|e| CallError::Plumbing(e.to_string()))?;
    let v3 = StreamKeyBinding::sign_v3(
        &shared.signer,
        &shared.room,
        old.join_nonce,
        old.stream,
        epoch,
        key.public(),
        Some(V2Members {
            codecs: old.codecs,
            replaces: old.replaces,
            end: None,
            final_seq: None,
            kind: old.kind,
            framing: crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED,
        }),
        Some(V3Members {
            auth: AUTH_MANIFEST,
            upgrade: Some((first, old.public)),
        }),
    )
    .await
    .map_err(|e| CallError::Plumbing(e.to_string()))?;
    debug_assert!(old.auth != AUTH_MANIFEST);
    Ok(OwnChunkKey {
        signer: key,
        wire: Arc::new(v3.to_bytes()),
        wire_v2: None,
        stream: old.stream,
        join_nonce: old.join_nonce,
        replaces: old.replaces,
        codecs: old.codecs,
        kind: old.kind,
        framing: crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED,
        auth: AUTH_MANIFEST,
        since: Instant::now(),
        upgraded_at: Some(first),
    })
}

/// v45 (CC reading, rc18) — a stream's framing from its codec map: framed
/// ([`FRAMING_FRAGMENTS`]) when it names a class other than audio (`0xFF`),
/// so its video is split to the call's budget; an audio-only or map-less
/// stream is not.
///
/// [`FRAMING_FRAGMENTS`]: crate::transport::av_chunk_auth::FRAMING_FRAGMENTS
fn framing_for(codecs: Option<&crate::transport::av_chunk_auth::CodecMap>) -> u8 {
    use crate::transport::av_chunk_auth::{FRAMING_FRAGMENTS, FRAMING_NONE};
    match codecs {
        Some(m)
            if m.entries()
                .iter()
                .any(|(class, _)| *class != crate::transport::realtime_av::CODEC_OPAQUE) =>
        {
            FRAMING_FRAGMENTS
        }
        _ => FRAMING_NONE,
    }
}

/// The publisher's signed end of its stream at the current epoch, under the
/// current chunk key (v45): a v2 binding with `end` set, the one thing a
/// receiver turns into `AttendeeLeft { Left | Backgrounded }`.
async fn sign_end(
    shared: &Shared,
    end: crate::transport::av_chunk_auth::SignedEnd,
) -> Result<Arc<Vec<u8>>, CallError> {
    // The last chunk_seq this epoch sealed: 5.3.3.1's terminator's job.
    let final_seq = shared
        .publisher
        .lock()
        .await
        .next_chunk_seq()
        .0
        .checked_sub(1)
        .unwrap_or(crate::transport::av_chunk_auth::FINAL_SEQ_NONE);
    // The key's guard ends with this statement: a guard named across the
    // await below would make the future not `Send` (the Python binding
    // runs it on the executor).
    let fields = EndFields::of(&Shared::lock(&shared.own_key));
    sign_end_fields(shared, fields, final_seq, end).await
}

/// What a signed end restates of a stream's current binding.
struct EndFields {
    stream: StreamId,
    join_nonce: [u8; 32],
    key: [u8; 32],
    epoch: Epoch,
    replaces: Option<StreamId>,
    codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    kind: u8,
    framing: u8,
}

impl EndFields {
    fn of(k: &OwnChunkKey) -> Self {
        Self {
            stream: k.stream,
            join_nonce: k.join_nonce,
            key: k.signer.public(),
            epoch: k.signer.epoch(),
            replaces: k.replaces,
            codecs: k.codecs,
            kind: k.kind,
            framing: k.framing,
        }
    }
}

/// v45 — the signed end of the stream `k` binds (a share's), its tail at
/// `final_seq`.
async fn sign_end_of(
    shared: &Shared,
    k: &OwnChunkKey,
    final_seq: u64,
    end: crate::transport::av_chunk_auth::SignedEnd,
) -> Result<Arc<Vec<u8>>, CallError> {
    sign_end_fields(shared, EndFields::of(k), final_seq, end).await
}

async fn sign_end_fields(
    shared: &Shared,
    f: EndFields,
    final_seq: u64,
    end: crate::transport::av_chunk_auth::SignedEnd,
) -> Result<Arc<Vec<u8>>, CallError> {
    let b = StreamKeyBinding::sign_v2(
        &shared.signer,
        &shared.room,
        f.join_nonce,
        f.stream,
        f.epoch,
        f.key,
        Some(crate::transport::av_chunk_auth::V2Members {
            codecs: f.codecs,
            replaces: f.replaces,
            end: Some(end),
            final_seq: Some(final_seq),
            kind: f.kind,
            framing: f.framing,
        }),
    )
    .await
    .map_err(|e| CallError::Plumbing(e.to_string()))?;
    Ok(Arc::new(b.to_bytes()))
}

impl Shared {
    fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// This node's stream now.
    fn stream(&self) -> StreamId {
        Self::lock(&self.own_key).stream
    }

    fn emit(&self, event: CallEvent) {
        // Never waits: a subscriber that fell behind is told it lagged
        // (§h E). An error here only means no subscriber is listening.
        let _ = self.events_tx.send(event);
    }

    fn count(&self, label: &'static str) {
        if let Some(m) = &self.metrics {
            m.inc_av_plane(label);
        }
    }

    /// The first frame heard ends this call's setup.
    fn note_first_frame(&self) {
        use crate::telemetry::CallSetupOutcome;
        if !self.setup_done.swap(true, Ordering::Relaxed) {
            if let Some(m) = &self.metrics {
                m.telemetry
                    .observe_call_setup(CallSetupOutcome::FirstFrame, self.setup_began.elapsed());
            }
        }
    }

    /// The call is over: one summary line, with the decision log's hash and
    /// counts, so a field failure can be matched to a replay. No room, no
    /// peers. Called on every way a call ends; the first call counts.
    fn book_end(&self, cause: &str) {
        use crate::telemetry::CallSetupOutcome;
        use crate::transport::realtime_av_alm::controller::DecisionKind as K;
        if self.summary_done.swap(true, Ordering::Relaxed) {
            return;
        }
        let setup_open = !self.setup_done.swap(true, Ordering::Relaxed);
        if let Some(m) = &self.metrics {
            if setup_open {
                m.telemetry
                    .observe_call_setup(CallSetupOutcome::Ended, self.setup_began.elapsed());
            }
            m.telemetry
                .call_ended(self.c3_reported.swap(0, Ordering::Relaxed));
        }
        let a = Self::lock(&self.alm);
        tracing::info!(
            target: "edge.call.ended",
            cause,
            c7_hash = %a.log_hash(),
            decisions = a.log_len(),
            failovers = a.log_count(K::Failover),
            switches = a.log_count(K::Switch),
            frames_published = self.published.load(Ordering::Relaxed),
            forwarded = a.counts.forwarded,
            stale_dropped = a.counts.stale_dropped,
            offers_refused = a.counts.offers_refused,
            "call ended"
        );
    }
}

/// A live call: this node's stream in a room's call, and every other
/// member's (§4).
///
/// v45.1 — a cheap handle: `Clone` it freely, and every method takes `&self`
/// (`docs/design/45.1-call-recovery.md` §h A). The call ends when the last
/// handle is dropped, or at once for every handle on [`Self::leave`]. No
/// method holds a call lock across an `.await` except the internal
/// publisher lock, which serialises this node's sends on its dispatcher.
#[derive(Clone)]
pub struct Call {
    inner: Arc<CallInner>,
}

/// What every [`Call`] handle shares.
struct CallInner {
    id: CallId,
    shared: Arc<Shared>,
    router: Arc<CallRouter>,
    /// Released frames, to every subscriber (§h E).
    frames_tx: broadcast::Sender<ReceivedFrame>,
    /// The receivers made at join, so what arrives before the host first
    /// reads is kept (up to the channel's size) for [`Call::frames`] /
    /// [`Call::events`]. Taken once each.
    first_frames: StdMutex<Option<broadcast::Receiver<ReceivedFrame>>>,
    first_events: StdMutex<Option<broadcast::Receiver<CallEvent>>>,
    counts: Arc<StdMutex<ReorderCounts>>,
    tasks: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("room", &self.inner.shared.room)
            .field("stream", &self.inner.shared.stream())
            .finish_non_exhaustive()
    }
}

impl Drop for CallInner {
    fn drop(&mut self) {
        self.shared.ended.store(true, Ordering::Relaxed);
        self.shared.book_end("dropped");
        self.router.unregister(&self.shared.group_id);
        for t in Shared::lock(&self.tasks).iter() {
            t.abort();
        }
    }
}

/// How many released frames a subscriber may fall behind before it is told
/// it lagged (`docs/design/45.1-call-recovery.md` §h E): the size of the
/// single receiver before 45.1.
pub const FRAMES_CHANNEL: usize = 256;

/// The same for typed events.
pub const EVENTS_CHANNEL: usize = 64;

/// One item from a [`CallSubscription`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received<T> {
    /// The next item.
    Item(T),
    /// This subscriber fell behind and `n` items it never saw were dropped
    /// for it (counted on the call's metrics). It carries on with the
    /// oldest item still held.
    Lagged(u64),
}

/// v45.1 — one subscriber's view of a call's frames or events
/// ([`Call::subscribe_frames`], [`Call::subscribe_events`]). A slow
/// subscriber lags and is told; it never holds up the call.
pub struct CallSubscription<T> {
    rx: broadcast::Receiver<T>,
    /// Where a lag is counted (not the call itself: a subscriber must not
    /// keep the call's state alive).
    metrics: Option<crate::observability::EdgeMetrics>,
    lagged: &'static str,
}

impl<T> std::fmt::Debug for CallSubscription<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallSubscription")
            .field("lagged", &self.lagged)
            .finish_non_exhaustive()
    }
}

impl<T: Clone> CallSubscription<T> {
    /// The next item, or how many this subscriber missed; `None` once every
    /// handle of the call was dropped and every held item was read (a left
    /// call whose handles are still held just stays quiet).
    pub async fn recv(&mut self) -> Option<Received<T>> {
        match self.rx.recv().await {
            Ok(item) => Some(Received::Item(item)),
            Err(broadcast::error::RecvError::Lagged(n)) => {
                count_n(self.metrics.as_ref(), self.lagged, n);
                Some(Received::Lagged(n))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

/// Count `label` `n` times on `metrics` (`av_plane`).
fn count_n(metrics: Option<&crate::observability::EdgeMetrics>, label: &'static str, n: u64) {
    if let Some(m) = metrics {
        for _ in 0..n {
            m.inc_av_plane(label);
        }
    }
}

/// Feed one broadcast receiver into a bounded mpsc for the single-receiver
/// shape ([`Call::frames`], [`Call::events`]): a full mpsc holds up only
/// this task, so the broadcast lags it (counted) and the call never waits.
fn pipe<T: Clone + Send + 'static>(
    mut rx: broadcast::Receiver<T>,
    size: usize,
    metrics: Option<crate::observability::EdgeMetrics>,
    lagged: &'static str,
) -> (mpsc::Receiver<T>, tokio::task::JoinHandle<()>) {
    let (tx, out) = mpsc::channel::<T>(size);
    let task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(item) => {
                    if tx.send(item).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    count_n(metrics.as_ref(), lagged, n);
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    (out, task)
}

impl Call {
    /// **Join the room's call** (§4): start this node's stream. Joining is
    /// presence, not admission (§3.3): this node must already be an active,
    /// consented member of the room and of its MLS group.
    ///
    /// # Errors
    /// [`CallError::NotARoomMember`], [`CallError::ConsentMissing`],
    /// [`CallError::RoomGroupUnavailable`], [`CallError::Plumbing`].
    #[allow(clippy::too_many_lines)] // one linear join sequence; `Shared` is built in place
    pub async fn join(
        room: &str,
        own_key_id: &str,
        deps: CallDeps,
        opts: CallOptions,
    ) -> Result<Self, CallError> {
        // v45.1: `relay` is the old spelling of an eligible parent; one
        // value from here on, read as `relay` by the forwarding gates.
        let mut opts = opts;
        if opts.relay {
            opts.parent = ParentEligibility::Eligible;
        }
        opts.relay = opts.parent.forwards();
        let CallDeps {
            room_group,
            roster,
            owners,
            transport,
            lifecycle,
            registrar,
            events,
            metrics,
            record,
            signer,
            verifier,
            load,
        } = deps;
        if signer.key_id != own_key_id {
            return Err(CallError::Plumbing(format!(
                "the signer that binds this stream's chunk keys is {}, not the publisher {own_key_id}",
                signer.key_id
            )));
        }
        let attendee = record
            .as_ref()
            .map_or_else(|| own_key_id.to_owned(), |r| r.attendee().to_owned());
        let (leaves_at_join, people_at_join) = admit(
            room,
            own_key_id,
            &attendee,
            &room_group,
            roster.as_ref(),
            owners.as_ref(),
        )
        .await?;
        let members = member_ids(&people_at_join);
        let id = call_id_for_room(room);
        let group_id = call_group_id(id);
        let scope = CohortScope::Cohort {
            cohort_id: room.to_owned(),
        };
        let share_registrar = Arc::clone(&registrar);
        let share_events = events.clone();
        let (stream, join_nonce, epoch, publisher, keep) =
            start_stream(room, own_key_id, &room_group, opts.keep, registrar, events).await?;
        let own_key = mint_own_key(
            &signer,
            room,
            join_nonce,
            stream,
            epoch,
            opts.codecs,
            None,
            crate::transport::av_chunk_auth::STREAM_KIND_MEDIA,
            // No member's CAPS is heard before the call exists: the first
            // epoch starts per chunk and is upgraded in place (§9).
            crate::transport::av_chunk_auth::AUTH_PER_CHUNK,
        )
        .await?;

        // Addresses: the call's group, from the room's destination secret at
        // the room's epoch, for the room's members.
        let snapshot = room_snapshot(&room_group, &group_id, &members).await?;
        lifecycle
            .install(&scope, &snapshot)
            .map_err(|e| CallError::Plumbing(format!("call addresses: {e}")))?;

        let router = transport
            .av_call_router()
            .map_err(|e| CallError::Plumbing(e.to_string()))?;
        let arrivals = router.register(&group_id);

        let members_for_alm = members.clone();
        let alm_seed = {
            let mut b = [0u8; 8];
            ciris_crypto::random::fill(&mut b)
                .map_err(|e| CallError::Plumbing(format!("ALM seed: {e}")))?;
            u64::from_le_bytes(b)
        };
        let (heard_tx, heard_rx) = mpsc::channel::<Heard>(1024);
        let (frames_tx, first_frames) = broadcast::channel::<ReceivedFrame>(FRAMES_CHANNEL);
        let (events_tx, first_events) = broadcast::channel::<CallEvent>(EVENTS_CHANNEL);
        let caps_withheld = transport.av_caps_withheld_for_test();
        let manifest_caps = transport.av_manifest_for_test();
        let opts_hop_v3 = transport.av_hop_v3_for_test();
        let layer_requests = transport.av_layer_requests_enabled();
        let shared = Arc::new(Shared {
            room: room.to_owned(),
            own: own_key_id.to_owned(),
            scope,
            group_id,
            opts,
            room_group: room_group.clone(),
            transport,
            lifecycle,
            publisher: Mutex::new({
                let mut publisher = publisher;
                // R13 — congested work is owed to its leg and drained by
                // `owed_loop`, never slept on under this lock.
                publisher.dispatcher_mut().set_owed_mode(true);
                publisher
            }),
            owed_notify: tokio::sync::Notify::new(),
            pending_roll: StdMutex::new(None),
            switch_now: AtomicBool::new(false),
            keys: KeyRing {
                room_group,
                held: StdMutex::new(HashMap::new()),
            },
            out_legs: StdMutex::new(HashMap::new()),
            dialling: StdMutex::new(HashMap::new()),
            dial_cancel: StdMutex::new(HashMap::new()),
            inbound_at: StdMutex::new(HashMap::new()),
            no_redial: StdMutex::new(std::collections::HashSet::new()),
            addressed_epoch: AtomicU64::new(0),
            roll_check: tokio::sync::Notify::new(),
            backoff: StdMutex::new(HashMap::new()),
            in_links: StdMutex::new(HashMap::new()),
            policies: StdMutex::new(HashMap::new()),
            members: StdMutex::new(members.clone()),
            resolved: StdMutex::new((leaves_at_join, people_at_join)),
            owners,
            heard_tx,
            events_tx,
            state: StdMutex::new(CallState::Live),
            epochs: StdMutex::new(vec![epoch.0]),
            ended: AtomicBool::new(false),
            published: AtomicU64::new(0),
            metrics,
            test_relay_delay_ms: AtomicU64::new(0),
            manifest_hold: StdMutex::new(crate::transport::av_manifest::Hold::default()),
            test_withhold: StdMutex::new(None),
            test_head_last: AtomicBool::new(false),
            test_hold_upgrade: AtomicBool::new(false),
            test_pace_bps: AtomicU64::new(0),
            test_drop_heads: AtomicU64::new(0),
            audio_seqs: StdMutex::new(HashMap::new()),
            audio_silence: StdMutex::new(None),
            stall_profile: StdMutex::new(BTreeMap::new()),
            test_withhold_forward: StdMutex::new(None),
            record,
            attendee,
            attendees_known: StdMutex::new(std::collections::BTreeSet::new()),
            record_refused: AtomicBool::new(false),
            id,
            signer,
            verifier,
            own_key: StdMutex::new(own_key),
            attendance: StdMutex::new(Attendance::default()),
            pending_replace: StdMutex::new(None),
            frame_seqs: StdMutex::new(HashMap::new()),
            frames_lost: Arc::new(StdMutex::new(BTreeMap::new())),
            newest_frame_seq: StdMutex::new(HashMap::new()),
            leg_states: StdMutex::new(LegBook::default()),
            parent: std::sync::atomic::AtomicU8::new(opts.parent.code()),
            handover_until: StdMutex::new(None),
            budget_watch: StdMutex::new(BudgetWatch::default()),
            nack: StdMutex::new(nack::NackBook::default()),
            recv_tallies: StdMutex::new(HashMap::new()),
            recv_folds: StdMutex::new(HashMap::new()),
            recv_sent_ms: AtomicU64::new(0),
            layer_views: StdMutex::new(HashMap::new()),
            primary_ended: AtomicBool::new(false),
            shares: Mutex::new(BTreeMap::new()),
            registrar: share_registrar,
            av_events: share_events,
            auth: ChunkAuth::new(room),
            alm: StdMutex::new({
                let mut a =
                    alm::AlmState::new(own_key_id, stream, &members_for_alm, opts.relay, alm_seed);
                a.withhold_caps(caps_withheld);
                if manifest_caps {
                    a.add_caps(crate::transport::realtime_av_alm::controller::wire::CAP_MANIFEST);
                }
                a.set_layer_requests(layer_requests);
                a
            }),
            in_senders: StdMutex::new(HashMap::new()),
            leg_ttl: StdMutex::new(HashMap::new()),
            leg_cong: StdMutex::new(HashMap::new()),
            queue_age_ms: AtomicU64::new(0),
            load,
            setup_began: std::time::Instant::now(),
            setup_done: AtomicBool::new(false),
            summary_done: AtomicBool::new(false),
            c3_reported: AtomicU64::new(0),
            test_stall_until: StdMutex::new(None),
            test_fail_c3: AtomicU64::new(0),
            test_pace_c3: StdMutex::new(None),
            periodic_gen: StdMutex::new(HashMap::new()),
            test_hop_v3: AtomicBool::new(opts_hop_v3),
            hop_v3_legs: StdMutex::new(std::collections::HashSet::new()),
        });
        if let KeepOutcome::Refused(refused) = keep {
            shared.emit(CallEvent::KeepRefused {
                epoch: refused.epoch,
                reason: refused.kind,
            });
        }
        if let Some(m) = &shared.metrics {
            m.telemetry.call_began();
        }
        tracing::info!(
            room = %room,
            stream = %crate::transport::realtime_av::stream_label(stream),
            epoch = epoch.0,
            relay = opts.relay,
            "CALL JOINED: this node's stream is live in the room's call (CIRISEdge#805 item 5)"
        );

        Shared::lock(&shared.attendees_known).insert(shared.attendee.clone());
        write_call_row(&shared).await;

        let counts = Arc::new(StdMutex::new(ReorderCounts::default()));
        let tasks = vec![
            tokio::spawn(accept_loop(Arc::clone(&shared), arrivals)),
            tokio::spawn(reorder_loop(
                Arc::clone(&shared),
                heard_rx,
                frames_tx.clone(),
                Arc::clone(&counts),
            )),
            tokio::spawn(watch_loop(Arc::clone(&shared))),
            tokio::spawn(owed_loop(Arc::clone(&shared))),
            tokio::spawn(roll_watch(Arc::clone(&shared))),
        ];
        reconcile_legs(&shared);
        let call = Self {
            inner: Arc::new(CallInner {
                id,
                shared,
                router,
                frames_tx,
                first_frames: StdMutex::new(Some(first_frames)),
                first_events: StdMutex::new(Some(first_events)),
                counts,
                tasks: StdMutex::new(tasks),
            }),
        };
        // v45.1 (§4.3) — the audio keepalive, on a weak handle: it never
        // keeps the call alive.
        let weak = Arc::downgrade(&call.inner);
        let keepalive = tokio::spawn(async move {
            loop {
                tokio::time::sleep(AUDIO_KEEPALIVE_TICK).await;
                let Some(inner) = weak.upgrade() else { break };
                let c = Call { inner };
                if c.audio_keepalive_due() {
                    let _ = c.mark_audio(audio_marker::COMFORT).await;
                }
            }
        });
        Shared::lock(&call.inner.tasks).push(keepalive);
        Ok(call)
    }

    /// v45.1 (`45.1-audio-wire.md` §4.3) — whether the primary stream is in
    /// silence under framing 2 and no audio left for
    /// [`AUDIO_KEEPALIVE_MS`].
    fn audio_keepalive_due(&self) -> bool {
        let shared = &self.inner.shared;
        Shared::lock(&shared.own_key).framing
            == crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED
            && Shared::lock(&shared.audio_silence)
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(AUDIO_KEEPALIVE_MS))
    }

    /// v45.1 (`45.1-audio-wire.md` §4.3) — a marker frame: an audio chunk
    /// with no Opus packet carrying `marks` ([`audio_marker::SILENCE_FOLLOWS`],
    /// [`audio_marker::COMFORT`]), in the next slot after the client's last
    /// packet. Under framing 2 only: in a per-chunk epoch it sends nothing
    /// and returns `Ok`.
    ///
    /// # Errors
    /// As [`Self::publish`].
    pub async fn mark_audio(&self, marks: u8) -> Result<(), CallError> {
        if Shared::lock(&self.inner.shared.own_key).framing
            != crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED
        {
            return Ok(());
        }
        self.publish_primary(
            Frame::opaque(Vec::new()),
            PublishOptions::audio_mark(marks | audio_marker::NO_PAYLOAD),
        )
        .await
        .map(|_| ())
    }

    /// The call's handle.
    #[must_use]
    pub fn id(&self) -> CallId {
        self.inner.id
    }

    /// The room.
    #[must_use]
    pub fn room(&self) -> &str {
        &self.inner.shared.room
    }

    /// This node's stream.
    #[must_use]
    pub fn stream(&self) -> StreamId {
        self.inner.shared.stream()
    }

    /// The call's epoch: the room's, as this stream last rolled to it.
    pub async fn epoch(&self) -> Epoch {
        self.inner.shared.publisher.lock().await.epoch()
    }

    /// The largest frame plaintext every member leg carries (#720), or
    /// `None` before any leg is up: each leg's media limit less the chunk's
    /// wire overhead and its source signature.
    ///
    /// The limit is read from the link NOW, so it follows the link's MDU (on
    /// a punched path the probed one, leviculum#104) rather than the 500-byte
    /// base a leg used to be born at: the datagram limit on a leg whose peer
    /// takes datagrams (leviculum#102), else the Channel limit. A leg only
    /// ever moves from the Channel to datagrams, whose limit is the larger,
    /// so a frame sized to an earlier budget still fits.
    #[must_use]
    pub fn chunk_plaintext_budget(&self) -> Option<usize> {
        own_budget(&self.inner.shared)
    }

    /// The codec map `stream`'s verified v2 binding named on this node, or
    /// `None` when only v1 bindings (or none) came.
    #[must_use]
    pub fn stream_codecs(
        &self,
        stream: StreamId,
    ) -> Option<crate::transport::av_chunk_auth::CodecMap> {
        self.inner.shared.auth.codecs_of(stream)
    }

    /// What the chunk source authentication counted on this node: chunks
    /// verified, forged and unbound, bindings installed and refused.
    #[must_use]
    pub fn chunk_auth_counts(&self) -> crate::transport::av_chunk_auth::ChunkAuthCounts {
        self.inner.shared.auth.counts()
    }

    /// ALM stage 2 — every other member's stream with the parents this node
    /// chose for it (the publisher itself, or a member relay).
    #[must_use]
    pub fn alm_parents(&self) -> Vec<AlmParents> {
        Shared::lock(&self.inner.shared.alm).parents()
    }

    /// v45.1 (lead's R5) — the second-path gauge: streams this node hears
    /// through a relay with a standby, and without one.
    #[must_use]
    pub fn alm_second_paths(&self) -> SecondPaths {
        Shared::lock(&self.inner.shared.alm).second_paths()
    }

    /// ALM stage 2 — who holds a commitment on this node's own stream.
    #[must_use]
    pub fn alm_own_children(
        &self,
    ) -> Vec<(String, crate::transport::realtime_av_alm::controller::Role)> {
        Shared::lock(&self.inner.shared.alm).own_children()
    }

    /// ALM stage 2 — who this node forwards `stream` to (admitted, or
    /// draining after a make-before-break shed).
    #[must_use]
    pub fn alm_relay_children(
        &self,
        stream: StreamId,
    ) -> Vec<(String, crate::transport::realtime_av_alm::controller::Role)> {
        Shared::lock(&self.inner.shared.alm).relay_children(stream)
    }

    /// `FSD/CIRIS_MESH.md` §7.4 — the call's `load_ledger` A/V rows: bits/s
    /// committed to this node's own stream and to the streams it relays.
    #[must_use]
    pub fn alm_committed(&self) -> (u64, u64) {
        Shared::lock(&self.inner.shared.alm).committed()
    }

    /// ALM stage 2 — what the controller counted on this call.
    #[must_use]
    pub fn alm_counts(&self) -> AlmCounts {
        Shared::lock(&self.inner.shared.alm).counts.clone()
    }

    /// ALM C7 — the decision log's chained hash, record count and rendered
    /// tail (a field failure replays from it).
    #[must_use]
    pub fn alm_log(&self) -> (String, u64, String) {
        let a = Shared::lock(&self.inner.shared.alm);
        (a.log_hash(), a.log_len(), a.log_tail())
    }

    /// ALM C7 — decision-log records of one kind.
    #[must_use]
    pub fn alm_log_count(
        &self,
        kind: crate::transport::realtime_av_alm::controller::DecisionKind,
    ) -> u64 {
        Shared::lock(&self.inner.shared.alm).log_count(kind)
    }

    /// ALM — the members that said they speak C3.
    #[must_use]
    pub fn alm_c3_peers(&self) -> Vec<String> {
        let a = Shared::lock(&self.inner.shared.alm);
        Shared::lock(&self.inner.shared.members)
            .iter()
            .filter(|m| a.speaks_c3(m))
            .cloned()
            .collect()
    }

    /// `FSD/CIRIS_MESH.md` §7 — the service tier this call runs at.
    #[must_use]
    pub fn service_tier(&self) -> crate::load_ladder::ServiceTier {
        Shared::lock(&self.inner.shared.alm).tier()
    }

    /// Every leg this node has, with what carries it (a punched direct UDP
    /// path, a forwarder, or the one-hop interface it rides), its link MDU,
    /// its media limit (the datagram limit on a datagram leg, else the
    /// Channel limit) and the frame budget that limit implies. Sorted by
    /// member. A leg whose link leviculum no longer holds reads
    /// [`LegPath::Gone`] with zeros.
    #[must_use]
    pub fn leg_info(&self) -> Vec<LegInfo> {
        let legs: Vec<(String, OutLeg)> = Shared::lock(&self.inner.shared.out_legs)
            .iter()
            .map(|(m, l)| (m.clone(), l.clone()))
            .collect();
        let mut v: Vec<LegInfo> = legs
            .into_iter()
            .map(|(member, l)| {
                let datagrams = l.media.uses_datagrams();
                let v3_bytes = hop_v3_overhead(&self.inner.shared, &member);
                let path = self.inner.shared.transport.av_link_path(&l.link_id);
                let limits = self.inner.shared.transport.av_link_limits(&l.link_id);
                let (path, link_mdu) = path.unwrap_or((LegPath::Gone, 0));
                let (channel_limit, media_limit) =
                    limits.map_or((0, 0), |(c, d)| (c, if datagrams { d } else { c }));
                LegInfo {
                    member,
                    path,
                    link_mdu,
                    channel_limit,
                    media_limit,
                    frame_budget: media_limit
                        .saturating_sub(AV_CHUNK_WIRE_OVERHEAD + CHUNK_TRAILER_LEN + v3_bytes),
                    datagrams,
                }
            })
            .collect();
        v.sort_by(|a, b| a.member.cmp(&b.member));
        v
    }

    /// v45 — ask this node's parents for `stream` (the publisher, or the
    /// member relay this node hears it through) for at most `cap`
    /// (`(spatial, temporal, quality)` maxima; `None` withdraws). The cap
    /// rides the tree's own SUBSCRIBE (CC 5.3.3.4): the current primary gets
    /// a re-SUBSCRIBE now, and every later SUBSCRIBE carries it, only to a
    /// parent whose `CAPS` say it takes one (the host's lever, off by
    /// default). Codec-opaque (audio) chunks pass every cap; there is no
    /// audio-only cap (it would go below the base cell, CC 5.3.3.2.4).
    /// Returns whether a SUBSCRIBE went out now.
    pub async fn request_layers(&self, stream: StreamId, cap: Option<ReceiverLayerPolicy>) -> bool {
        bump_layer_view(&self.inner.shared, stream);
        let out = Shared::lock(&self.inner.shared.alm).request_layers(stream, cap);
        let sent = !out.is_empty();
        send_alm(&self.inner.shared, out).await;
        sent
    }

    /// v45.1 — **ask for a switch point** on another member's `stream`, on
    /// `(codec_id, layer)` (a keyframe: the base layer): this node lost its
    /// picture there (a `frame_seq` gap, a frame dropped incomplete). The ask
    /// goes to the stream's primary parent here as a C3 `KEYFRAME_REQUEST`
    /// carrying the newest `frame_seq` this node saw on that class and layer;
    /// relays coalesce it on the way up and the publisher's app gets one
    /// [`CallEvent::KeyframeRequested`] (`docs/design/45.1-call-recovery.md`
    /// §b). At most one ask per (stream, codec, layer) leaves this node per
    /// [`recovery::KEYFRAME_REQUEST_MIN_INTERVAL_MS`]; an ask inside it is
    /// dropped ([`KeyframeAsk::Coalesced`]): ask again if still broken after
    /// it. (A relay keeps its children's folded asks and sends them on once
    /// the interval runs.)
    ///
    /// The ask is cold (W28: a start, not loss repair) when this node has
    /// taken no frame on that class and layer yet; an app that knows better
    /// (it never decoded one) says so with [`Self::request_keyframe_as`].
    pub async fn request_keyframe(
        &self,
        stream: StreamId,
        codec_id: u8,
        layer: ChunkLayer,
    ) -> KeyframeAsk {
        self.request_keyframe_inner(stream, codec_id, layer, None)
            .await
    }

    /// v45.1 — [`Self::request_keyframe`], saying the cause: `cold` when
    /// this receiver never had a switch point there (W28), else loss.
    pub async fn request_keyframe_as(
        &self,
        stream: StreamId,
        codec_id: u8,
        layer: ChunkLayer,
        cold: bool,
    ) -> KeyframeAsk {
        self.request_keyframe_inner(stream, codec_id, layer, Some(cold))
            .await
    }

    async fn request_keyframe_inner(
        &self,
        stream: StreamId,
        codec_id: u8,
        layer: ChunkLayer,
        cold: Option<bool>,
    ) -> KeyframeAsk {
        let since = Shared::lock(&self.inner.shared.newest_frame_seq)
            .get(&(stream, codec_id, layer))
            .copied();
        let cold = cold.unwrap_or(since.is_none());
        let key = recovery::KfKey::new(stream, codec_id, layer);
        let (ask, out) = Shared::lock(&self.inner.shared.alm).request_keyframe(key, since, cold);
        send_alm(&self.inner.shared, out).await;
        ask
    }

    /// v45.1 (RECV) — `member`'s reported delivery over its last report
    /// interval (bits/s): `None` until two reports were folded, and always
    /// for a leg whose peer does not report (`45.1-admission-uplink.md`
    /// §2.5.3 step 7, the pacing bucket's input).
    #[must_use]
    pub fn leg_delivered_bps(&self, member: &str) -> Option<u64> {
        Shared::lock(&self.inner.shared.recv_folds)
            .get(member)
            .and_then(recv::LegFold::delivered_bps)
    }

    /// v45.1 (RECV) — the last closed uplink window's reporting legs: how
    /// many qualified, how many of those were lossy, and whether the uplink
    /// verdict is congested.
    #[must_use]
    pub fn uplink_reports(&self) -> Option<(u32, u32, bool)> {
        Shared::lock(&self.inner.shared.alm).last_egress()
    }

    /// v45.1 — every member's [`LegState`] as last reported (the same
    /// transitions [`CallEvent::LegState`] fires on), sorted by member.
    #[must_use]
    pub fn leg_states(&self) -> Vec<(String, LegState)> {
        Shared::lock(&self.inner.shared.leg_states)
            .states
            .iter()
            .map(|(m, s)| (m.clone(), *s))
            .collect()
    }

    /// v45.1 (lead's Q8) — whether the host must keep its own periodic
    /// keyframe floor on its own `stream`. `false` only when every other
    /// member is a direct primary child of the stream here that sends
    /// keyframe requests (a full mesh of 45.1 nodes): then every receiver
    /// asks for what it lost and the floor only spends uplink. `true` for
    /// every tree, any v45.0.0 receiver, and a stream this node does not
    /// publish (design §b).
    #[must_use]
    pub fn keyframe_floor_needed(&self, stream: StreamId) -> bool {
        Shared::lock(&self.inner.shared.alm).keyframe_floor_needed(stream)
    }

    /// v45.1 — set this node's parent lever mid-call (idempotent). 45.1
    /// seam (§h): the value is kept and read back by
    /// [`Self::parent_eligibility`]; the drain (admission closed, `CAPS`
    /// re-sent without relay, children shed over `PARENT_DRAIN_MS`), the
    /// reopen and their events are call-path-design's build on top of it.
    /// Until that lands, forwarding follows the value given at join.
    pub fn set_parent_eligible(&self, parent: ParentEligibility) {
        self.inner
            .shared
            .parent
            .store(parent.code(), Ordering::Relaxed);
    }

    /// v45.1 — this node's parent lever as last set.
    #[must_use]
    pub fn parent_eligibility(&self) -> ParentEligibility {
        ParentEligibility::from_code(self.inner.shared.parent.load(Ordering::Relaxed))
    }

    /// v45.1 — each call member (a node key, what [`Self::legs`] and
    /// [`CallEvent::LegState`] name) and the person it is in the call for
    /// (§h D), from the last member fold: an MLS leaf (a person) and every
    /// node persist's signed owner rows say it owns
    /// ([`CallOwners::nodes_owned_by`]); a leaf owning no node is its own
    /// member and person. Never inferred. Sorted by member.
    #[must_use]
    pub fn member_people(&self) -> Vec<(String, String)> {
        let mut v = Shared::lock(&self.inner.shared.resolved).1.clone();
        v.sort();
        v
    }

    /// v45.1 — this node is re-dialling its members after its network
    /// changed (call-path-design's handover, 45.1-handover.md §2.2 item 4):
    /// for `window`, a member that loses every path reads
    /// [`LegState::Connecting`], not `Lost`. After it, a member that was up
    /// and is still unreachable reads `Lost`. `Duration::ZERO` ends it now.
    pub fn begin_handover(&self, window: Duration) {
        *Shared::lock(&self.inner.shared.handover_until) =
            (!window.is_zero()).then(|| Instant::now() + window);
    }

    /// leviculum#102 — whether this node's media to `member` rides unordered
    /// datagrams (the member's `CAPS` said it takes them), or `None` when no
    /// leg to it is up.
    #[must_use]
    pub fn leg_uses_datagrams(&self, member: &str) -> Option<bool> {
        Shared::lock(&self.inner.shared.out_legs)
            .get(member)
            .map(|l| l.media.uses_datagrams())
    }

    /// Test seam — the link of this node's leg to `member`, when one is up.
    #[doc(hidden)]
    #[must_use]
    pub fn leg_link_for_test(&self, member: &str) -> Option<[u8; 16]> {
        Shared::lock(&self.inner.shared.out_legs)
            .get(member)
            .map(|l| l.link_id)
    }

    /// The members this node has a leg to.
    #[must_use]
    pub fn legs(&self) -> Vec<String> {
        let mut v: Vec<String> = Shared::lock(&self.inner.shared.out_legs)
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// **Seal once and fan out** (§4). Rolls first if the room's epoch moved
    /// (never seals under a stale epoch), then refuses a frame over the budget
    /// BEFORE sealing: no `chunk_seq` and no nonce are consumed by a refused
    /// frame.
    ///
    /// # Errors
    /// [`CallError::CallEnded`], [`CallError::NoBudget`],
    /// [`CallError::FrameTooLarge`], [`CallError::Plumbing`].
    pub async fn publish(&self, frame: Frame) -> Result<PublishReport, CallError> {
        self.publish_primary(frame, PublishOptions::default()).await
    }

    /// v45.1 — [`Self::publish_on`] with [`PublishOptions`]: mark a keyframe
    /// (or a layer switch frame) a switch point, so keyframe requests it
    /// answers are dropped rather than raised again.
    ///
    /// # Errors
    /// As [`Self::publish_on`].
    pub async fn publish_with(
        &self,
        stream: StreamId,
        frame: Frame,
        opts: PublishOptions,
    ) -> Result<PublishReport, CallError> {
        if stream == self.inner.shared.stream() {
            return self.publish_primary(frame, opts).await;
        }
        self.publish_share(stream, frame, opts).await
    }

    async fn publish_primary(
        &self,
        frame: Frame,
        opts: PublishOptions,
    ) -> Result<PublishReport, CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        let t_roll = Instant::now();
        roll_if_moved(&self.inner.shared).await?;
        prof(&self.inner.shared, "publish.roll", t_roll);
        let t_replace = Instant::now();
        apply_pending_replace(&self.inner.shared, false).await?;
        prof(&self.inner.shared, "publish.pending", t_replace);
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        if self.inner.shared.primary_ended.load(Ordering::Acquire) {
            return Err(CallError::UnknownStream(hex::encode(
                self.inner.shared.stream().0,
            )));
        }
        let budget = self.chunk_plaintext_budget().ok_or(CallError::NoBudget)?;
        let t_lock = Instant::now();
        let mut publisher = self.inner.shared.publisher.lock().await;
        prof(&self.inner.shared, "publish.lock_wait", t_lock);
        let t_send = Instant::now();
        let (stream, framing) = {
            let k = Shared::lock(&self.inner.shared.own_key);
            (k.stream, k.framing)
        };
        let frame = mark_audio_frame(
            &self.inner.shared,
            stream,
            framing,
            &frame,
            opts.audio_mark,
            true,
        )?;
        let fseq = next_frame_seq(&self.inner.shared, stream, &frame);
        // The source signature, under this epoch's chunk key and mode
        // (swapped only under this same lock, at the roll).
        let (sealed, piece_lens, manifest) = {
            let k = Shared::lock(&self.inner.shared.own_key);
            seal_frame(&mut publisher, &k, &frame, budget, fseq, opts)?
        };
        took_frame_seq(&self.inner.shared, stream, &frame, framing, fseq, opts);
        let epoch = publisher.epoch();
        let chunk_seq = sealed[0].0;
        let withhold = Shared::lock(&self.inner.shared.test_withhold).clone();
        let legs = send_pieces(
            &self.inner.shared,
            publisher,
            stream,
            &frame,
            (&piece_lens, manifest),
            &sealed,
            withhold.as_ref(),
        )
        .await?;
        prof(&self.inner.shared, "publish.seal_send", t_send);
        Ok(PublishReport {
            epoch,
            chunk_seq,
            legs,
            fragments: u16::try_from(sealed.len()).unwrap_or(u16::MAX),
        })
    }

    /// Every other member's frames, deduped across legs and in
    /// `(epoch, chunk_seq)` order per stream (§4). Once: the call owns one
    /// frame stream.
    ///
    /// v45.1: the first call on any handle gets it; it holds what arrived
    /// since join (up to [`FRAMES_CHANNEL`]). A reader that falls further
    /// behind loses the oldest, counted `av_call_frames_lagged`; it never
    /// holds up the call. More readers: [`Self::subscribe_frames`].
    pub fn frames(&self) -> Option<mpsc::Receiver<ReceivedFrame>> {
        let first = Shared::lock(&self.inner.first_frames).take()?;
        let (rx, task) = pipe(
            first,
            FRAMES_CHANNEL,
            self.inner.shared.metrics.clone(),
            crate::observability::AV_CALL_FRAMES_LAGGED,
        );
        Shared::lock(&self.inner.tasks).push(task);
        Some(rx)
    }

    /// Typed call events (§5, §8). Once, as [`Self::frames`] (lag counted
    /// `av_call_events_lagged`). More readers: [`Self::subscribe_events`].
    pub fn events(&self) -> Option<mpsc::Receiver<CallEvent>> {
        let first = Shared::lock(&self.inner.first_events).take()?;
        let (rx, task) = pipe(
            first,
            EVENTS_CHANNEL,
            self.inner.shared.metrics.clone(),
            crate::observability::AV_CALL_EVENTS_LAGGED,
        );
        Shared::lock(&self.inner.tasks).push(task);
        Some(rx)
    }

    /// v45.1 — a new reader of the call's frames from now on
    /// (`docs/design/45.1-call-recovery.md` §h E): any number, at any time,
    /// so a host can drop one and take another across a short socket gap
    /// without leaving the call. A reader more than [`FRAMES_CHANNEL`]
    /// behind is told [`Received::Lagged`] (counted
    /// `av_call_frames_lagged`); the call never waits for it.
    #[must_use]
    pub fn subscribe_frames(&self) -> CallSubscription<ReceivedFrame> {
        CallSubscription {
            rx: self.inner.frames_tx.subscribe(),
            metrics: self.inner.shared.metrics.clone(),
            lagged: crate::observability::AV_CALL_FRAMES_LAGGED,
        }
    }

    /// v45.1 — a new reader of the call's typed events from now on, as
    /// [`Self::subscribe_frames`] ([`EVENTS_CHANNEL`] deep, lag counted
    /// `av_call_events_lagged`).
    #[must_use]
    pub fn subscribe_events(&self) -> CallSubscription<CallEvent> {
        CallSubscription {
            rx: self.inner.shared.events_tx.subscribe(),
            metrics: self.inner.shared.metrics.clone(),
            lagged: crate::observability::AV_CALL_EVENTS_LAGGED,
        }
    }

    /// Cap what this node sends `subscriber` (its own stream and, as a relay,
    /// the streams it forwards) at `policy`.
    ///
    /// # Errors
    /// [`CallError::NotARoomMember`] when `subscriber` is not in the room.
    pub async fn set_layer_policy(
        &self,
        subscriber: &str,
        policy: ReceiverLayerPolicy,
    ) -> Result<(), CallError> {
        if !Shared::lock(&self.inner.shared.members)
            .iter()
            .any(|m| m == subscriber)
        {
            return Err(CallError::NotARoomMember {
                key_id: subscriber.to_owned(),
                room: self.inner.shared.room.clone(),
            });
        }
        Shared::lock(&self.inner.shared.policies).insert(subscriber.to_owned(), policy);
        self.inner
            .shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .set_layer_policy(&subscriber.to_owned(), policy);
        Ok(())
    }

    /// Test seam: the next chunk's epoch-local sequence number.
    #[doc(hidden)]
    pub async fn next_chunk_seq_for_test(&self) -> ChunkSeq {
        self.inner
            .shared
            .publisher
            .lock()
            .await
            .publisher()
            .next_chunk_seq()
    }

    /// Test seam: hold every copy this node relays for `delay`.
    #[doc(hidden)]
    pub fn delay_relay_for_test(&self, delay: Duration) {
        self.inner.shared.test_relay_delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Test seam: stall every inbound pump for `d` (a consumer that falls
    /// behind, so queued media ages past [`MEDIA_STALE_BUDGET`]).
    #[doc(hidden)]
    pub fn stall_inbound_for_test(&self, d: Duration) {
        *Shared::lock(&self.inner.shared.test_stall_until) = Some(Instant::now() + d);
    }

    /// Test seam: the next `n` must-arrive C3 frames this node sends fail their
    /// first attempt, as a congested link refuses them.
    #[doc(hidden)]
    pub fn fail_next_c3_for_test(&self, n: u64) {
        self.inner.shared.test_fail_c3.store(n, Ordering::Relaxed);
    }

    /// Test seam: hold this node's C3 sends to each member at least `gap`
    /// apart, refusing one inside it as leviculum's link pacer refuses a
    /// Channel message (`PacingDelay`, a congested send): a slow link's
    /// pacing (`rtt / window`) on loopback.
    #[doc(hidden)]
    pub fn pace_c3_for_test(&self, gap: Duration) {
        *Shared::lock(&self.inner.shared.test_pace_c3) = Some((gap, HashMap::new()));
    }

    /// Periodic C3 frames (`OFFER`, `RECV`) this node never got onto a
    /// member's link before their replacement was due.
    #[must_use]
    pub fn c3_periodic_lost(&self) -> u64 {
        Shared::lock(&self.inner.shared.alm).counts.c3_periodic_lost
    }

    /// Test seam: send one encoded C3 frame to `member` through the call's own
    /// C3 path, whatever this node would itself say (a member that lies).
    #[doc(hidden)]
    pub async fn send_c3_for_test(&self, member: &str, frame: Vec<u8>) {
        send_alm(
            &self.inner.shared,
            vec![alm::Outgoing {
                to: member.to_owned(),
                frame,
            }],
        )
        .await;
    }

    /// Test seam (frame-auth §12): send `inner` as-is, hop-sealed at the
    /// leg's next counter, on this node's leg to `member` only: a chunk
    /// the member meets on its PARENT's link that its publisher never made
    /// (what a lying parent relay would hand down). `false` when no leg.
    #[doc(hidden)]
    pub async fn inject_on_leg_for_test(
        &self,
        member: &str,
        inner: &crate::transport::realtime_av::InnerSealed,
    ) -> bool {
        let mut publisher = self.inner.shared.publisher.lock().await;
        let legs = publisher.dispatcher_mut().subscriber_ids();
        if !legs.iter().any(|l| l == member) {
            return false;
        }
        let exclude: Vec<String> = legs.into_iter().filter(|l| l != member).collect();
        publisher
            .dispatcher_mut()
            .relay_inner_report(inner, &exclude)
            .await
            .is_ok_and(|r| r.iter().any(|(_, leg)| matches!(leg, LegSend::Sent)))
    }

    /// R14 — switch this node's streams to the room's new epoch at the next
    /// roll check instead of make-before-break: a host that suspects a key
    /// exposure (the urgent rotation on another member) asks this.
    pub fn switch_epoch_now(&self) {
        self.inner.shared.switch_now.store(true, Ordering::Release);
    }

    /// R13 — the owed queues (`realtime_av_dispatcher::OwedGauge`): legs
    /// owed anything now, chunks owed now, the most one leg was ever owed,
    /// and what was dropped from them (video, audio, a departed member's) or
    /// drained. None of it is link loss: no loss window or uplink meter
    /// reads it.
    pub async fn owed_gauge(&self) -> crate::transport::realtime_av_dispatcher::OwedGauge {
        self.inner
            .shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .owed_gauge()
    }

    /// R13 test seam: every send on this node's leg to `member` reads as
    /// congested while `on` (what it is owed waits in its owed queue).
    #[doc(hidden)]
    pub async fn congest_leg_for_test(&self, member: &str, on: bool) {
        self.inner
            .shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .set_congested_for_test(&member.to_owned(), on);
        if !on {
            self.inner.shared.owed_notify.notify_one();
        }
    }

    /// Test seam: re-send this stream's binding on every leg now, as the
    /// periodic re-announce does.
    #[doc(hidden)]
    pub async fn reannounce_for_test(&self) {
        reannounce(&self.inner.shared).await;
    }

    /// v45.1 test seam (frame-auth §6.2): send each manifest frame's head
    /// AFTER its continuations and covered fragments, so every receiver
    /// meets fragments before their manifest.
    #[doc(hidden)]
    pub fn head_last_for_test(&self, on: bool) {
        self.inner
            .shared
            .test_head_last
            .store(on, Ordering::Relaxed);
    }

    /// v45.1 (`45.1-frame-auth.md` §9.1) — the source-auth mode of every
    /// stream here: this node's own (primary and shares), with the members
    /// it waits on, and every other stream it holds a binding for.
    #[must_use]
    pub fn stream_auth_modes(&self) -> Vec<StreamAuthMode> {
        use crate::transport::av_chunk_auth::AUTH_MANIFEST;
        let shared = &self.inner.shared;
        let (waiting, without, ms_of) = {
            let a = Shared::lock(&shared.alm);
            let (w, wo) = a.manifest_caps_counts();
            let t0 = a.ms_of(Instant::now());
            (w, wo, move |at: Instant| {
                t0.saturating_sub(u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX))
            })
        };
        let mode_of = |k: &OwnChunkKey| {
            if k.auth == AUTH_MANIFEST {
                AuthMode::Manifest {
                    framing: k.framing,
                    upgraded_at: k.upgraded_at,
                }
            } else {
                AuthMode::PerChunk {
                    waiting_caps: waiting,
                    without_bit_10: without,
                }
            }
        };
        let mut out = Vec::new();
        let mut own = Vec::new();
        {
            let k = Shared::lock(&shared.own_key);
            own.push(k.stream);
            out.push(StreamAuthMode {
                stream: k.stream,
                epoch: k.signer.epoch().0,
                mode: mode_of(&k),
                since_ms: ms_of(k.since),
            });
        }
        if let Ok(shares) = shared.shares.try_lock() {
            for sh in shares.values() {
                own.push(sh.key.stream);
                out.push(StreamAuthMode {
                    stream: sh.key.stream,
                    epoch: sh.key.signer.epoch().0,
                    mode: mode_of(&sh.key),
                    since_ms: ms_of(sh.key.since),
                });
            }
        }
        for (stream, epoch, auth, framing, upgraded_at) in shared.auth.modes() {
            if own.contains(&stream) {
                continue;
            }
            out.push(StreamAuthMode {
                stream,
                epoch,
                mode: if auth == AUTH_MANIFEST {
                    AuthMode::Manifest {
                        framing,
                        upgraded_at,
                    }
                } else {
                    AuthMode::PerChunk {
                        waiting_caps: u16::MAX,
                        without_bit_10: u16::MAX,
                    }
                },
                since_ms: 0,
            });
        }
        out
    }

    /// R13 measurement seam — per kind of work on this call's media pumps and
    /// publish path: (kind, count, total µs, max µs).
    #[doc(hidden)]
    #[must_use]
    pub fn stall_profile_for_test(&self) -> Vec<(&'static str, u64, u64, u64)> {
        Shared::lock(&self.inner.shared.stall_profile)
            .iter()
            .map(|(k, (n, t, m))| (*k, *n, *t, *m))
            .collect()
    }

    /// v45.1 test seam (frame-auth §6.2): what the node's manifest hold
    /// holds now: in all, and the most under one (link, stream).
    #[doc(hidden)]
    #[must_use]
    pub fn manifest_hold_for_test(&self) -> (usize, usize) {
        let h = Shared::lock(&self.inner.shared.manifest_hold);
        (h.total(), h.most_per_key())
    }

    /// v45.1 test seam (frame-auth §6.2): leave out the head of each of
    /// the next `n` manifest frames this node publishes (its fragments go).
    #[doc(hidden)]
    pub fn drop_next_head_for_test(&self, n: u64) {
        self.inner
            .shared
            .test_drop_heads
            .store(n, Ordering::Relaxed);
    }

    /// v45.1 test seam (§e.2): pace this node's own video at `bps` on each
    /// leg (0: its published rate × 1.25).
    #[doc(hidden)]
    pub fn pace_for_test(&self, bps: u64) {
        self.inner
            .shared
            .test_pace_bps
            .store(bps, Ordering::Relaxed);
    }

    /// v45.1 test seam (frame-auth §9): hold back the in-epoch upgrade to
    /// manifest mode while `on`, so a witness can publish on both sides of
    /// it.
    #[doc(hidden)]
    pub fn hold_upgrade_for_test(&self, on: bool) {
        self.inner
            .shared
            .test_hold_upgrade
            .store(on, Ordering::Relaxed);
    }

    /// Test seam: withhold every `every`th own chunk from `member`'s leg.
    #[doc(hidden)]
    pub fn withhold_from_for_test(&self, member: &str, every: u64) {
        *Shared::lock(&self.inner.shared.test_withhold) = Some((member.to_owned(), every));
    }

    /// Test seam: withhold every `every`th chunk this node FORWARDS from
    /// `member`'s leg (`0` stops it).
    #[doc(hidden)]
    pub fn withhold_forward_for_test(&self, member: &str, every: u64) {
        *Shared::lock(&self.inner.shared.test_withhold_forward) = Some((member.to_owned(), every));
    }

    /// Test seam (R15): put `member` in a dial backoff of an hour, as a
    /// member whose last dial failed: only an inbound leg from it dials it
    /// sooner.
    #[doc(hidden)]
    pub fn hold_dial_for_test(&self, member: &str) {
        Shared::lock(&self.inner.shared.dialling)
            .insert(member.to_owned(), Instant::now() + Duration::from_hours(1));
    }

    /// Test seam (R15): dial `member` now (its backoff cleared), as the
    /// roll that follows an Add does.
    #[doc(hidden)]
    pub fn redial_now_for_test(&self, member: &str) {
        let shared = &self.inner.shared;
        if Shared::lock(&shared.dial_cancel).contains_key(member) {
            return;
        }
        Shared::lock(&shared.dialling).remove(member);
        Shared::lock(&shared.backoff).remove(member);
        reconcile_legs(shared);
    }

    /// Test seam (R15): the room epoch this node's call addresses were last
    /// moved to by a roll (0 before any).
    #[doc(hidden)]
    #[must_use]
    pub fn addressed_epoch_for_test(&self) -> u64 {
        self.inner.shared.addressed_epoch.load(Ordering::Acquire)
    }

    /// Test seam (R15): whether a dial to `member` is in flight.
    #[doc(hidden)]
    #[must_use]
    pub fn dial_in_flight_for_test(&self, member: &str) -> bool {
        Shared::lock(&self.inner.shared.dial_cancel).contains_key(member)
    }

    /// Test seam: close this node's leg to `member` and leave it down, as a
    /// path that really died: nothing re-dials it.
    #[doc(hidden)]
    pub async fn close_leg_for_test(&self, member: &str) {
        Shared::lock(&self.inner.shared.no_redial).insert(member.to_owned());
        Shared::lock(&self.inner.shared.dialling)
            .insert(member.to_owned(), Instant::now() + Duration::from_hours(1));
        let link = Shared::lock(&self.inner.shared.out_legs)
            .get(member)
            .map(|l| l.link_id);
        if let Some(link) = link {
            let _ = self.inner.shared.transport.link_teardown(&link).await;
        }
    }

    /// **Who attended** (item 6): the union of the subjects of every row of
    /// this call, plus this node's own attendance. A leaver stays.
    pub async fn attendees(&self) -> Vec<String> {
        self.attendance().await.attendees
    }

    /// [`Self::attendees`] with the call's start (its earliest row).
    pub async fn attendance(&self) -> CallAttendance {
        let mut a = match &self.inner.shared.record {
            Some(r) => r
                .attendance(&self.inner.shared.room, self.inner.id)
                .await
                .unwrap_or_default(),
            None => CallAttendance::default(),
        };
        if !a.attendees.contains(&self.inner.shared.attendee) {
            a.attendees.push(self.inner.shared.attendee.clone());
            a.attendees.sort();
        }
        a
    }

    /// The publishers whose stream key bindings this call holds, sorted. A
    /// witness reads it to say whose bindings were installed, where the
    /// install counter says only how many encodings were.
    #[must_use]
    pub fn bound_publishers_for_test(&self) -> Vec<String> {
        self.inner.shared.auth.publishers()
    }

    /// Where the call stands.
    #[must_use]
    pub fn state(&self) -> CallState {
        Shared::lock(&self.inner.shared.state).clone()
    }

    /// v45 — `stream`'s receive view: how many times what this node is sent
    /// of it may have changed (its own layer requests, parents' sheds and
    /// decisions on it). Steady while the stream's selector and admission
    /// are settled.
    #[must_use]
    pub fn layer_view(&self, stream: StreamId) -> u64 {
        layer_view_of(&self.inner.shared, stream)
    }

    /// v45 (Eric 2026-11-10) — frames this node never handed out, per (codec
    /// class, layer `(s, t, q)`): gaps in the framed streams' `frame_seq` on
    /// layers this node was being sent at both ends of the gap. A base-layer
    /// entry (`(0, 0, 0)`) is a freeze until the next keyframe. Audio (`0xFF`)
    /// is concealed by time and never counted here.
    #[must_use]
    pub fn frames_lost_by_layer(&self) -> FramesLost {
        Shared::lock(&self.inner.shared.frames_lost).clone()
    }

    /// The reorder window's counters so far.
    #[must_use]
    pub fn reorder_counts(&self) -> ReorderCounts {
        *Shared::lock(&self.inner.counts)
    }

    /// v45 — **publish a second stream** beside the camera (a desktop or
    /// window share; CC reading (rc17): a share is a second stream with no
    /// `replaces`). It has its own join nonce and stream id, its own sealing
    /// session (epoch DEK, chunk counter), chunk key and v1/v2 bindings, and
    /// its own codec map (`None`: none, v1 only). Its bindings go out on every
    /// leg before this returns, so its first chunk never beats its key. ALM
    /// takes it as a parent-0 admission of its own: its subscribers and its
    /// shedding are apart from the camera's. Publish on it with
    /// [`Self::publish_on`], end it with [`Self::end_stream`]. At most
    /// [`MAX_OWN_STREAMS`] own streams at once.
    ///
    /// # Errors
    /// [`CallError::CallEnded`]; [`CallError::TooManyStreams`];
    /// [`CallError::RoomGroupUnavailable`] when the stream's DEK cannot be
    /// derived; [`CallError::Plumbing`].
    pub async fn add_stream(
        &self,
        codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    ) -> Result<StreamId, CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        roll_if_moved(&self.inner.shared).await?;
        let shared = &self.inner.shared;
        // Lock order: the primary publisher, then the shares. Under both, no
        // roll lands between the binding and the share's first chunk.
        let mut publisher = shared.publisher.lock().await;
        let mut live_shares = shared.shares.lock().await;
        let own = 1 + live_shares.len();
        if own >= MAX_OWN_STREAMS {
            return Err(CallError::TooManyStreams(own));
        }
        let (join_nonce, stream) = fresh_stream(&shared.room, &shared.own)?;
        let epoch = publisher.epoch();
        let dek = stream_epoch_dek(&shared.room_group, stream, epoch)
            .await
            .map_err(|e| CallError::RoomGroupUnavailable {
                room: shared.room.clone(),
                detail: e.to_string(),
            })?;
        let (share, keep) = KeptAvPublisher::create_room_keyed(
            stream,
            &shared.room,
            epoch,
            dek,
            shared.opts.keep,
            AvKeepTarget {
                cohort_scope: "community".to_owned(),
                group_key_id: shared.room.clone(),
            },
            Arc::clone(&shared.registrar),
            shared.av_events.clone(),
        )
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
        let key = mint_own_key(
            &shared.signer,
            &shared.room,
            join_nonce,
            stream,
            epoch,
            codecs,
            None,
            crate::transport::av_chunk_auth::STREAM_KIND_SHARE,
            auth_for(shared),
        )
        .await?;
        send_bindings_on(shared, &mut publisher, &key.wire, key.wire_v2.as_ref()).await;
        live_shares.insert(
            stream,
            ShareStream {
                publisher: share,
                key,
            },
        );
        drop(live_shares);
        drop(publisher);
        Shared::lock(&shared.alm).add_own_stream(stream);
        tracing::info!(
            stream = %crate::transport::realtime_av::stream_label(stream),
            "CALL STREAM ADDED: this node publishes a second stream (v45)"
        );
        if let KeepOutcome::Refused(r) = keep {
            shared.emit(CallEvent::KeepRefused {
                epoch: r.epoch,
                reason: r.kind,
            });
        }
        Ok(stream)
    }

    /// v45 — [`Self::publish`] on one of this node's own streams: the
    /// primary (`self.stream()`, the same as `publish`) or a share
    /// ([`Self::add_stream`]).
    ///
    /// # Errors
    /// As [`Self::publish`]; [`CallError::UnknownStream`] for a stream this
    /// node does not publish.
    pub async fn publish_on(
        &self,
        stream: StreamId,
        frame: Frame,
    ) -> Result<PublishReport, CallError> {
        self.publish_with(stream, frame, PublishOptions::default())
            .await
    }

    async fn publish_share(
        &self,
        stream: StreamId,
        frame: Frame,
        opts: PublishOptions,
    ) -> Result<PublishReport, CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        roll_if_moved(&self.inner.shared).await?;
        let budget = self.chunk_plaintext_budget().ok_or(CallError::NoBudget)?;
        // Lock order: the primary, then the shares. Sealed and signed under
        // the shares lock (a roll swaps a share's epoch and key together
        // under it), sent under the primary's.
        let mut publisher = self.inner.shared.publisher.lock().await;
        let (piece_lens, sealed, epoch, manifest) = {
            let mut shares = self.inner.shared.shares.lock().await;
            let share = shares
                .get_mut(&stream)
                .ok_or_else(|| CallError::UnknownStream(hex::encode(stream.0)))?;
            let to = publisher.epoch();
            if share.publisher.epoch() < to {
                if let KeepOutcome::Refused(r) =
                    roll_share(&self.inner.shared, &mut publisher, share, to).await?
                {
                    self.inner.shared.emit(CallEvent::KeepRefused {
                        epoch: r.epoch,
                        reason: r.kind,
                    });
                }
            }
            let frame = mark_audio_frame(
                &self.inner.shared,
                stream,
                share.key.framing,
                &frame,
                opts.audio_mark,
                false,
            )?;
            let fseq = next_frame_seq(&self.inner.shared, stream, &frame);
            let (sealed, piece_lens, manifest) =
                seal_frame(&mut share.publisher, &share.key, &frame, budget, fseq, opts)?;
            took_frame_seq(
                &self.inner.shared,
                stream,
                &frame,
                share.key.framing,
                fseq,
                opts,
            );
            (piece_lens, sealed, share.publisher.epoch(), manifest)
        };
        let chunk_seq = sealed[0].0;
        let legs = send_pieces(
            &self.inner.shared,
            publisher,
            stream,
            &frame,
            (&piece_lens, manifest),
            &sealed,
            None,
        )
        .await?;
        Ok(PublishReport {
            epoch,
            chunk_seq,
            legs,
            fragments: u16::try_from(sealed.len()).unwrap_or(u16::MAX),
        })
    }

    /// v45 — **end one share** ([`Self::add_stream`]) and only it: its
    /// signed end (a v2 binding with `end = 3`, "this stream ended", never a
    /// leave, and `final_seq`) goes to every leg
    /// that parses v2, and the share stops. The camera and the call carry on;
    /// a receiver reads [`CallEvent::StreamEnded`], never `AttendeeLeft`,
    /// while the member has another stream. The primary ends only with the
    /// call ([`Self::leave_with`]). Returns once every leg proved the end
    /// delivered (or [`END_FLUSH_CEILING`] passed, counted).
    ///
    /// # Errors
    /// [`CallError::CallEnded`]; [`CallError::UnknownStream`] for the primary
    /// or a stream this node does not publish; [`CallError::Plumbing`].
    pub async fn end_stream(&self, stream: StreamId) -> Result<(), CallError> {
        self.end_stream_as(stream, crate::transport::av_chunk_auth::SignedEnd::Ended)
            .await
    }

    /// v45 — [`Self::end_stream`] saying `why`. For a share, any value. For
    /// the camera (the primary), only while a share is live: a phone sharing
    /// its screen backgrounds its camera (`Backgrounded`, `end = 2`), which a
    /// receiver reads as [`CallEvent::StreamEnded`] for the camera while the
    /// share plays on (a leave value counts as a leave only on a member's
    /// last stream). The camera then takes no more frames ([`Self::publish`]
    /// is [`CallError::UnknownStream`]); the call ends with [`Self::leave`].
    ///
    /// # Errors
    /// As [`Self::end_stream`]; [`CallError::UnknownStream`] for the camera
    /// with no share live, or already ended.
    pub async fn end_stream_as(
        &self,
        stream: StreamId,
        why: crate::transport::av_chunk_auth::SignedEnd,
    ) -> Result<(), CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        let wire = if stream == self.inner.shared.stream() {
            let live_share = !self.inner.shared.shares.lock().await.is_empty();
            if !live_share || self.inner.shared.primary_ended.load(Ordering::Acquire) {
                return Err(CallError::UnknownStream(hex::encode(stream.0)));
            }
            // Under the publisher lock (sign_end takes it for final_seq), no
            // camera chunk follows the end.
            let wire = sign_end(&self.inner.shared, why).await?;
            self.inner
                .shared
                .primary_ended
                .store(true, Ordering::Release);
            wire
        } else {
            let mut shares = self.inner.shared.shares.lock().await;
            let share = shares
                .get(&stream)
                .ok_or_else(|| CallError::UnknownStream(hex::encode(stream.0)))?;
            let final_seq = share
                .publisher
                .next_chunk_seq()
                .0
                .checked_sub(1)
                .unwrap_or(crate::transport::av_chunk_auth::FINAL_SEQ_NONE);
            let wire = sign_end_of(&self.inner.shared, &share.key, final_seq, why).await?;
            shares.remove(&stream);
            Shared::lock(&self.inner.shared.alm).remove_own_stream(stream);
            wire
        };
        let not_v2 = legs_without_binding_v2(&self.inner.shared).await;
        send_binding_paced(&self.inner.shared, &wire, &not_v2, None, false).await;
        let flush_from = Instant::now();
        await_owed_drained(&self.inner.shared, END_FLUSH_CEILING).await;
        let legs: Vec<[u8; 16]> = {
            let not_v2: std::collections::HashSet<&String> = not_v2.iter().collect();
            Shared::lock(&self.inner.shared.out_legs)
                .iter()
                .filter(|(m, _)| !not_v2.contains(m))
                .map(|(_, l)| l.link_id)
                .collect()
        };
        let marks = channel_marks(&self.inner.shared, &legs);
        let unconfirmed = await_delivered(
            &self.inner.shared,
            &marks,
            END_FLUSH_CEILING.saturating_sub(flush_from.elapsed()),
        )
        .await;
        for _ in 0..unconfirmed {
            self.inner
                .shared
                .count(crate::observability::AV_CALL_END_FLUSH_UNCONFIRMED);
        }
        tracing::info!(
            stream = %crate::transport::realtime_av::stream_label(stream),
            ?why,
            unconfirmed,
            "CALL STREAM ENDED: one own stream stopped, the call carries on (v45)"
        );
        Ok(())
    }

    /// v45 — every stream this node publishes in the call: the primary
    /// first, then the shares.
    pub async fn streams(&self) -> Vec<StreamId> {
        let mut out = vec![self.inner.shared.stream()];
        out.extend(self.inner.shared.shares.lock().await.keys().copied());
        out
    }

    /// v45 — **replace this node's stream in place** (a codec change, say):
    /// a fresh join nonce and stream within the same membership, bound first
    /// and switched to once every leg's Channel proved them delivered
    /// (ceiling [`REPLACE_SWITCH_CEILING`]; make-before-break: the old
    /// stream carries on meanwhile), then the old one stops. Its v2 binding
    /// says `replaces: <old>` under the publisher's signature, the only way a
    /// receiver learns it ([`CallEvent::StreamReplaced`], no leave). `codecs`
    /// is the new stream's map (`None`: the old one's). The four-newest-
    /// streams rule bounds it at receivers. Returns the new stream.
    ///
    /// # Errors
    /// [`CallError::CallEnded`]; [`CallError::RoomGroupUnavailable`] when the
    /// new stream's DEK cannot be derived; [`CallError::Plumbing`].
    pub async fn replace_stream(
        &self,
        codecs: Option<crate::transport::av_chunk_auth::CodecMap>,
    ) -> Result<StreamId, CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        let shared = Arc::clone(&self.inner.shared);
        // One replacement at a time: a second one first lands the first.
        apply_pending_replace(&shared, true).await?;
        let mut publisher = shared.publisher.lock().await;
        let epoch = publisher.epoch();
        let (old, codecs) = {
            let k = Shared::lock(&shared.own_key);
            (k.stream, codecs.or(k.codecs))
        };
        let (join_nonce, stream) = fresh_stream(&shared.room, &shared.own)?;
        let dek = stream_epoch_dek(&shared.room_group, stream, epoch)
            .await
            .map_err(|e| CallError::RoomGroupUnavailable {
                room: shared.room.clone(),
                detail: e.to_string(),
            })?;
        let own_key = mint_own_key(
            &shared.signer,
            &shared.room,
            join_nonce,
            stream,
            epoch,
            codecs,
            Some(old),
            crate::transport::av_chunk_auth::STREAM_KIND_MEDIA,
            auth_for(&shared),
        )
        .await?;
        // Make: every leg that parses v2 learns the new stream's `replaces`
        // and framing first, then every leg its key (v1), before its first
        // chunk.
        let wire = Arc::clone(&own_key.wire);
        let wire_v2 = own_key.wire_v2.clone();
        send_bindings_on(&shared, &mut publisher, &wire, wire_v2.as_ref()).await;
        drop(publisher);
        // Break, once every leg's Channel proved the bindings delivered (the
        // old stream publishing meanwhile): publish and the watch tick
        // switch when `ready` is set.
        let ready = Arc::new(AtomicBool::new(false));
        *Shared::lock(&shared.pending_replace) = Some(PendingReplace {
            own_key,
            dek,
            ready: Arc::clone(&ready),
        });
        let legs: Vec<[u8; 16]> = Shared::lock(&shared.out_legs)
            .values()
            .map(|l| l.link_id)
            .collect();
        let marks = channel_marks(&shared, &legs);
        let s = Arc::clone(&shared);
        tokio::spawn(async move {
            let unconfirmed = await_delivered(&s, &marks, REPLACE_SWITCH_CEILING).await;
            for _ in 0..unconfirmed {
                s.count(crate::observability::AV_CALL_REPLACE_SWITCH_UNCONFIRMED);
            }
            ready.store(true, Ordering::Release);
            let _ = apply_pending_replace(&s, false).await;
        });
        Ok(stream)
    }

    /// **Hang up** (§7: an in-room hang-up writes nothing): the signed end of this
    /// node's stream (`Left`, see [`Self::leave_with`]), then close its legs,
    /// stop listening at the call's addresses, end.
    ///
    /// # Errors
    /// [`CallError::CallEnded`] when it already ended.
    pub async fn leave(&self) -> Result<CallSummary, CallError> {
        self.leave_with(crate::transport::av_chunk_auth::SignedEnd::Left)
            .await
    }

    /// v45 — [`Self::leave`], saying why: the publisher's signed end of its
    /// stream (a v2 binding with `end`, the one thing a receiver turns into
    /// [`CallEvent::AttendeeLeft`] `Left` / `Backgrounded`) goes to every leg
    /// whose peer parses v2 bindings, then the legs close. A peer that does
    /// not parse v2 sees the attendee `Lost` once [`ATTENDEE_LOST_AFTER`]
    /// passes.
    ///
    /// # Errors
    /// As [`Self::leave`].
    #[allow(clippy::too_many_lines)] // the leave's steps, in order, in one place
    pub async fn leave_with(
        &self,
        why: crate::transport::av_chunk_auth::SignedEnd,
    ) -> Result<CallSummary, CallError> {
        if let CallState::Ended(cause) = self.state() {
            return Err(CallError::CallEnded(cause));
        }
        // v45 — each share ends first (`end = 3`), then the primary with the
        // leave's own value: a receiver reads the shares as `StreamEnded` and
        // the last stream as `AttendeeLeft`.
        let mut share_ends = Vec::new();
        let shares = std::mem::take(&mut *self.inner.shared.shares.lock().await);
        // With the camera already ended, the last share carries the leave.
        let camera_ended = self.inner.shared.primary_ended.load(Ordering::Acquire);
        let last = shares.keys().next_back().copied();
        for (stream, share) in shares {
            let final_seq = share
                .publisher
                .next_chunk_seq()
                .0
                .checked_sub(1)
                .unwrap_or(crate::transport::av_chunk_auth::FINAL_SEQ_NONE);
            let ended = if camera_ended && Some(stream) == last {
                why
            } else {
                crate::transport::av_chunk_auth::SignedEnd::Ended
            };
            match sign_end_of(&self.inner.shared, &share.key, final_seq, ended).await {
                Ok(w) => share_ends.push(w),
                Err(e) => tracing::warn!(
                    stream = %crate::transport::realtime_av::stream_label(stream),
                    error = %e,
                    "call: a share's signed end could not be made"
                ),
            }
        }
        let primary_end = if self.inner.shared.primary_ended.load(Ordering::Acquire) {
            None
        } else {
            Some(sign_end(&self.inner.shared, why).await)
        };
        match primary_end.unwrap_or_else(|| Ok(Arc::new(Vec::new()))) {
            Ok(wire) => {
                let not_v2 = legs_without_binding_v2(&self.inner.shared).await;
                for w in &share_ends {
                    send_binding_paced(&self.inner.shared, w, &not_v2, None, false).await;
                }
                if !wire.is_empty() {
                    send_binding_paced(&self.inner.shared, &wire, &not_v2, None, false).await;
                }
                // R13 — a congested leg is owed the end: it reaches the
                // Channel from the owed drain, within the same ceiling.
                let flush_from = Instant::now();
                await_owed_drained(&self.inner.shared, END_FLUSH_CEILING).await;
                // Close once each leg's Channel proved the end delivered (a
                // datagram leg's too: the end rides its Channel).
                let legs: Vec<[u8; 16]> = {
                    let not_v2: std::collections::HashSet<&String> = not_v2.iter().collect();
                    Shared::lock(&self.inner.shared.out_legs)
                        .iter()
                        .filter(|(m, _)| !not_v2.contains(m))
                        .map(|(_, l)| l.link_id)
                        .collect()
                };
                let marks = channel_marks(&self.inner.shared, &legs);
                let unconfirmed = await_delivered(
                    &self.inner.shared,
                    &marks,
                    END_FLUSH_CEILING.saturating_sub(flush_from.elapsed()),
                )
                .await;
                for _ in 0..unconfirmed {
                    self.inner
                        .shared
                        .count(crate::observability::AV_CALL_END_FLUSH_UNCONFIRMED);
                }
            }
            Err(e) => tracing::warn!(
                error = %e,
                "call: the signed end of this stream could not be made; peers will read \
                 the attendee as lost"
            ),
        }
        *Shared::lock(&self.inner.shared.state) = CallState::Ended(EndCause::HungUp);
        self.inner.shared.ended.store(true, Ordering::Relaxed);
        self.inner.shared.book_end("hung_up");
        self.inner.router.unregister(&self.inner.shared.group_id);
        let legs: Vec<[u8; 16]> = Shared::lock(&self.inner.shared.out_legs)
            .drain()
            .map(|(_, l)| l.link_id)
            .collect();
        let ins: Vec<[u8; 16]> = Shared::lock(&self.inner.shared.in_links)
            .drain()
            .map(|(l, _)| l)
            .collect();
        for l in legs.iter().chain(ins.iter()) {
            let _ = self.inner.shared.transport.link_teardown(l).await;
        }
        let _ = self
            .inner
            .shared
            .lifecycle
            .leave(&self.inner.shared.scope, &self.inner.shared.group_id);
        let tasks: Vec<_> = Shared::lock(&self.inner.tasks).drain(..).collect();
        for t in tasks {
            t.abort();
        }
        let counts = self.reorder_counts();
        tracing::info!(
            room = %self.inner.shared.room,
            published = self.inner.shared.published.load(Ordering::Relaxed),
            "CALL LEFT: this node's stream ended (CIRISEdge#805 item 5)"
        );
        Ok(CallSummary {
            id: self.inner.id,
            stream: self.inner.shared.stream(),
            epochs: Shared::lock(&self.inner.shared.epochs).clone(),
            frames_published: self.inner.shared.published.load(Ordering::Relaxed),
            frames_received: counts.released,
            frames_skipped: counts.skipped,
            duplicates: counts.duplicates,
        })
    }
}

/// §3.3 — joining is presence, not admission: `own_key_id` must be a call
/// member ([`call_members`]: a leaf of the room's MLS group itself, or a node
/// whose verified owner is one), the attendee it acts for must be itself or
/// that owner (a node acts only for its own owner), and the room member it
/// is in the room as must be on persist's active roster. Returns the room's
/// leaves and the call's members.
async fn admit(
    room: &str,
    own_key_id: &str,
    attendee: &str,
    room_group: &CohortGroup,
    roster: &dyn RoomRoster,
    owners: &dyn CallOwners,
) -> Result<(Vec<String>, Vec<(String, String)>), CallError> {
    let not_member = |key_id: &str| CallError::NotARoomMember {
        key_id: key_id.to_owned(),
        room: room.to_owned(),
    };
    let leaves = room_group.member_key_ids().await;
    let people =
        call_members(&leaves, owners)
            .await
            .map_err(|detail| CallError::RoomGroupUnavailable {
                room: room.to_owned(),
                detail,
            })?;
    if !people.iter().any(|(m, _)| m == own_key_id) {
        return Err(not_member(own_key_id));
    }
    let own_leaf = leaves.iter().any(|m| m == own_key_id);
    // The owner is read only when it is needed, and only persist's binding
    // answers it: an attendee is never taken at its word.
    let owner = if own_leaf && attendee == own_key_id {
        None
    } else {
        owners.owner_of(own_key_id).await
    };
    if !own_leaf && !owner.as_ref().is_some_and(|o| leaves.contains(o)) {
        return Err(not_member(own_key_id));
    }
    if attendee != own_key_id && owner.as_deref() != Some(attendee) {
        // The node would act for a person it is not bound to.
        return Err(not_member(attendee));
    }
    // The roster names the room's member: the attendee, or (a node attending
    // as itself in a room whose leaf is its owner) that owner.
    let principal = if attendee == own_key_id && !own_leaf {
        owner.as_deref().unwrap_or(attendee)
    } else {
        attendee
    };
    let active = roster
        .is_active_member(room, principal)
        .await
        .map_err(|detail| CallError::RoomGroupUnavailable {
            room: room.to_owned(),
            detail: format!("active roster unreadable: {detail}"),
        })?;
    if !active {
        return Err(CallError::ConsentMissing {
            key_id: principal.to_owned(),
            room: room.to_owned(),
        });
    }
    Ok((leaves, people))
}

/// Mint this join's stream (a fresh nonce: a call never reuses a stream) and
/// its room-keyed publisher at the room's current epoch.
async fn start_stream(
    room: &str,
    own_key_id: &str,
    room_group: &CohortGroup,
    keep: AvKeep,
    registrar: Arc<dyn StreamDekRegistrar>,
    events: Option<Arc<crate::events::EventBus>>,
) -> Result<(StreamId, [u8; 32], Epoch, Publisher, KeepOutcome), CallError> {
    let mut join_nonce = [0u8; 32];
    // A stream id whose first bytes read as a binding part or a C3 frame
    // would be taken for one by every receiver: draw again (odds 2^-40 a
    // draw each).
    let stream = loop {
        ciris_crypto::random::fill(&mut join_nonce)
            .map_err(|e| CallError::Plumbing(format!("join nonce: {e}")))?;
        let stream = call_stream_id(room, own_key_id, &join_nonce);
        if !collides_with_binding_part(stream) && !collides_with_control_frame(stream) {
            break stream;
        }
    };
    let epoch = Epoch(room_group.epoch().await);
    let dek = stream_epoch_dek(room_group, stream, epoch)
        .await
        .map_err(|e| CallError::RoomGroupUnavailable {
            room: room.to_owned(),
            detail: e.to_string(),
        })?;
    let (publisher, outcome) = KeptAvPublisher::create_room_keyed(
        stream,
        room,
        epoch,
        dek,
        keep,
        AvKeepTarget {
            cohort_scope: "community".to_owned(),
            group_key_id: room.to_owned(),
        },
        registrar,
        events,
    )
    .await
    .map_err(|e| CallError::Plumbing(e.to_string()))?;
    Ok((stream, join_nonce, epoch, publisher, outcome))
}

/// v45 — `wire` (v1) on every leg of `publisher`, and `wire_v2` on every
/// leg whose peer parses v2.
async fn send_bindings_on(
    shared: &Arc<Shared>,
    publisher: &mut Publisher,
    wire: &Arc<Vec<u8>>,
    wire_v2: Option<&Arc<Vec<u8>>>,
) {
    // CC rc18 — v2 FIRST on every leg that takes it, so its framing is in
    // hand before the epoch's first chunk; then v1 on every leg (a v2 relay
    // keeps it for its v1 children).
    if let Some(v2) = wire_v2 {
        let not_v2 = {
            let legs = publisher.dispatcher_mut().subscriber_ids();
            let a = Shared::lock(&shared.alm);
            legs.into_iter()
                .filter(|l| !a.sends_binding_v2_to(l))
                .collect::<Vec<_>>()
        };
        let report = publisher
            .dispatcher_mut()
            .send_control_owed(
                &not_v2,
                &|limit| StreamKeyBinding::parts(v2, limit),
                owed_key_of(v2),
            )
            .await;
        note_owed(shared, &report);
    }
    // R13 — never waited out under the lock: a congested leg is owed the
    // rest, and the chunks this binding keys wait behind it on that leg. A
    // leg that took the v2 needs nothing more to open them: its v1 copy
    // holds no chunk.
    let v2_legs: Vec<String> = if wire_v2.is_some() {
        let legs = publisher.dispatcher_mut().subscriber_ids();
        let a = Shared::lock(&shared.alm);
        legs.into_iter()
            .filter(|l| a.sends_binding_v2_to(l))
            .collect()
    } else {
        Vec::new()
    };
    let report = publisher
        .dispatcher_mut()
        .send_control_owed(
            &v2_legs,
            &|limit| StreamKeyBinding::parts(wire, limit),
            owed_key_of(wire),
        )
        .await;
    note_owed(shared, &report);
    if !v2_legs.is_empty() {
        let others: Vec<String> = publisher
            .dispatcher_mut()
            .subscriber_ids()
            .into_iter()
            .filter(|l| !v2_legs.contains(l))
            .collect();
        let report = publisher
            .dispatcher_mut()
            .send_control_owed(&others, &|limit| StreamKeyBinding::parts(wire, limit), None)
            .await;
        note_owed(shared, &report);
    }
}

/// R13 — the key a binding's wire delivers: its stream and epoch, from its
/// in-epoch upgrade's first sequence (0 otherwise).
fn owed_key_of(wire: &[u8]) -> Option<crate::transport::realtime_av_dispatcher::OwedKey> {
    let b = StreamKeyBinding::from_bytes(wire).ok()?;
    Some(crate::transport::realtime_av_dispatcher::OwedKey {
        stream: b.stream,
        epoch: b.epoch.0,
        from_seq: b.v3.and_then(|v| v.upgrade).map_or(0, |(first, _)| first),
    })
}

/// R13 — wake the owed drain when a send left anything owed.
fn note_owed(shared: &Shared, report: &[(String, LegSend)]) {
    if report.iter().any(|(_, l)| matches!(l, LegSend::Queued)) {
        shared.owed_notify.notify_one();
    }
}

/// v45 — roll one share to epoch `to`: its new DEK and chunk key, bound on
/// every leg of the primary `publisher` (whose lock the caller holds)
/// before the share's first chunk of `to`. A failure leaves it where it was.
async fn roll_share(
    shared: &Arc<Shared>,
    publisher: &mut Publisher,
    share: &mut ShareStream,
    to: Epoch,
) -> Result<KeepOutcome, CallError> {
    let stream = share.key.stream;
    let dek = stream_epoch_dek(&shared.room_group, stream, to)
        .await
        .map_err(|e| CallError::RoomGroupUnavailable {
            room: shared.room.clone(),
            detail: e.to_string(),
        })?;
    let key = mint_own_key(
        &shared.signer,
        &shared.room,
        share.key.join_nonce,
        stream,
        to,
        share.key.codecs,
        None,
        share.key.kind,
        auth_for(shared),
    )
    .await?;
    let keep = share
        .publisher
        .roll_room_epoch(to, dek)
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
    share.key = key;
    send_bindings_on(
        shared,
        publisher,
        &share.key.wire,
        share.key.wire_v2.as_ref(),
    )
    .await;
    Ok(keep)
}

/// v45 — the `frame_seq` the next framed frame of `stream`'s (codec class,
/// layer) takes (from 0). The caller holds the lock that seals the stream.
fn next_frame_seq(shared: &Shared, stream: StreamId, frame: &Frame) -> u32 {
    Shared::lock(&shared.frame_seqs)
        .get(&(stream, frame.codec_id, frame.layer))
        .copied()
        .unwrap_or(0)
}

/// v45 — a framed frame sealed with `fseq`: the class's next is one more
/// (audio and unframed frames carry none). v45.1: a frame published as a
/// switch point answers the keyframe requests it repairs.
fn took_frame_seq(
    shared: &Shared,
    stream: StreamId,
    frame: &Frame,
    framing: u8,
    fseq: u32,
    opts: PublishOptions,
) {
    if video_framed(framing) && frame.codec_id != crate::transport::realtime_av::CODEC_OPAQUE {
        Shared::lock(&shared.frame_seqs)
            .insert((stream, frame.codec_id, frame.layer), fseq.wrapping_add(1));
        if opts.switch_point {
            Shared::lock(&shared.alm).on_own_switch_point(
                recovery::KfKey::new(stream, frame.codec_id, frame.layer),
                fseq,
            );
        }
    }
}

/// v45 — the plaintexts `frame` is sealed as: itself, on an unframed
/// stream or for audio (`0xFF`), within `budget`; otherwise its marked
/// fragments ([`frame::split`]) of at most `budget` bytes each. Refused
/// before anything is sealed when it does not fit.
/// v45.1 (`45.1-audio-wire.md` §4.3) — in silence an audio chunk leaves at
/// least this often (ms).
pub const AUDIO_KEEPALIVE_MS: u64 = 500;
/// How often the keepalive clock is read.
const AUDIO_KEEPALIVE_TICK: Duration = Duration::from_millis(20);

/// v45.1 — whether a stream's framing splits its video (1, and 2, which
/// also marks its audio).
fn video_framed(framing: u8) -> bool {
    framing == crate::transport::av_chunk_auth::FRAMING_FRAGMENTS
        || framing == crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED
}

/// v45.1 (`45.1-audio-wire.md` §4.2, §4.3) — under framing 2, an audio
/// frame goes out behind its marker with the stream's next `audio_seq`
/// (and any hand-in resets the keepalive clock); otherwise as it is.
fn mark_audio_frame(
    shared: &Shared,
    stream: StreamId,
    framing: u8,
    frame: &Frame,
    marks: u8,
    primary: bool,
) -> Result<Frame, CallError> {
    use audio_marker::{COMFORT, NO_PAYLOAD, SILENCE_FOLLOWS};
    if frame.codec_id != crate::transport::realtime_av::CODEC_OPAQUE {
        if marks != 0 {
            return Err(CallError::Plumbing("an audio mark on a video frame".into()));
        }
        return Ok(frame.clone());
    }
    if marks & !(SILENCE_FOLLOWS | COMFORT | NO_PAYLOAD) != 0
        || (marks & NO_PAYLOAD != 0 && !frame.bytes.is_empty())
    {
        return Err(CallError::Plumbing(
            "an audio mark edge does not know".into(),
        ));
    }
    if primary {
        // Any hand-in, a keepalive's included, resets the clock; a marked
        // one keeps the stream in silence.
        *Shared::lock(&shared.audio_silence) =
            (marks & (SILENCE_FOLLOWS | COMFORT) != 0).then(Instant::now);
    }
    if framing != crate::transport::av_chunk_auth::FRAMING_AUDIO_MARKED {
        return Ok(frame.clone());
    }
    let seq = {
        let mut seqs = Shared::lock(&shared.audio_seqs);
        let n = seqs.entry(stream).or_insert(0);
        let s = *n;
        *n = n.wrapping_add(1);
        s
    };
    Ok(Frame {
        codec_id: frame.codec_id,
        layer: frame.layer,
        bytes: audio_marker::mark(seq, marks, &frame.bytes),
    })
}

fn frame_pieces(
    frame: &Frame,
    framing: u8,
    budget: usize,
    frame_seq: u32,
) -> Result<Vec<Vec<u8>>, CallError> {
    let framed =
        video_framed(framing) && frame.codec_id != crate::transport::realtime_av::CODEC_OPAQUE;
    if !framed {
        if frame.bytes.len() > budget {
            return Err(CallError::FrameTooLarge {
                bytes: frame.bytes.len(),
                budget,
            });
        }
        return Ok(vec![frame.bytes.clone()]);
    }
    frame::split(&frame.bytes, budget, frame_seq).ok_or(CallError::FrameTooLarge {
        bytes: frame.bytes.len(),
        budget: frame::max_frame_len(budget),
    })
}

/// v45 — seal and sign every piece of one frame, consecutive `chunk_seq`s
/// in the publisher's current epoch (the caller holds the lock the roll
/// takes, so a frame never straddles an epoch). A run that would pass the
/// epoch's 2³² `chunk_seq` ceiling is refused before the first seal: the
/// epoch rolls first.
fn seal_pieces(
    publisher: &mut Publisher,
    signer: &ChunkSigner,
    frame: &Frame,
    pieces: &[Vec<u8>],
) -> Result<Vec<(ChunkSeq, crate::transport::realtime_av::InnerSealed)>, CallError> {
    let next = publisher.next_chunk_seq().0;
    let run = u64::try_from(pieces.len()).unwrap_or(u64::MAX);
    if next.saturating_add(run) > u64::from(u32::MAX) + 1 {
        return Err(CallError::ChunkSeqExhausted {
            next,
            fragments: pieces.len(),
        });
    }
    pieces
        .iter()
        .map(|p| {
            let (seq, inner) = publisher
                .seal_next(p, frame.codec_id, frame.layer)
                .map_err(|e| CallError::Plumbing(e.to_string()))?;
            let inner = signer
                .sign(&inner)
                .map_err(|e| CallError::Plumbing(e.to_string()))?;
            Ok((seq, inner))
        })
        .collect()
}

/// v45.1 — seal and sign one frame in its stream's mode: per chunk (v45's
/// pieces, each with the v2 trailer), or, in a manifest epoch, a video frame
/// by the manifest cut (`45.1-frame-auth.md` §5.5: the head, its
/// continuations, the covered fragments, one Ed25519 signature for the
/// frame; the head's flags carry the switch point). Audio carries the v2
/// trailer in both modes. Returns the sealed chunks and each one's
/// plaintext length (what the wire accounting prices).
type SealedFrame = (
    Vec<(ChunkSeq, crate::transport::realtime_av::InnerSealed)>,
    Vec<usize>,
    bool,
);

fn seal_frame(
    publisher: &mut Publisher,
    key: &OwnChunkKey,
    frame: &Frame,
    budget: usize,
    fseq: u32,
    opts: PublishOptions,
) -> Result<SealedFrame, CallError> {
    use crate::transport::av_chunk_auth::{ManifestSealError, AUTH_MANIFEST};
    let manifest = key.auth == AUTH_MANIFEST
        && video_framed(key.framing)
        && frame.codec_id != crate::transport::realtime_av::CODEC_OPAQUE;
    if !manifest {
        let pieces = frame_pieces(frame, key.framing, budget, fseq)?;
        let sealed = seal_pieces(publisher, &key.signer, frame, &pieces)?;
        return Ok((sealed, pieces.iter().map(Vec::len).collect(), false));
    }
    // The run's length is known only once cut: refuse a frame that could
    // pass the epoch's chunk_seq ceiling before the first seal.
    let next = publisher.next_chunk_seq().0;
    let most = u64::try_from(frame::MAX_FRAME_FRAGMENTS).unwrap_or(u64::MAX);
    if next.saturating_add(most) > u64::from(u32::MAX) + 1 {
        return Err(CallError::ChunkSeqExhausted {
            next,
            fragments: frame::MAX_FRAME_FRAGMENTS,
        });
    }
    let flags = if opts.switch_point {
        crate::transport::av_manifest::FLAG_SWITCH_POINT
    } else {
        0
    };
    let (codec, layer) = (frame.codec_id, frame.layer);
    let cut = crate::transport::av_chunk_auth::seal_manifest_frame(
        &key.signer,
        |p| publisher.seal_next(p, codec, layer).map(|(_, inner)| inner),
        &frame.bytes,
        budget,
        fseq,
        flags,
        crate::transport::av_chunk_auth::unix_ms_now(),
    )
    .map_err(|e| match e {
        ManifestSealError::Seal(e) => CallError::Plumbing(e.to_string()),
        ManifestSealError::Sign(e) => CallError::Plumbing(e.to_string()),
        ManifestSealError::TooLarge => CallError::FrameTooLarge {
            bytes: frame.bytes.len(),
            budget: frame::max_frame_len(budget),
        },
    })?
    .ok_or(CallError::FrameTooLarge {
        bytes: frame.bytes.len(),
        budget: frame::max_frame_len(budget),
    })?;
    let lens = cut.iter().map(|i| i.inner_ciphertext().len()).collect();
    Ok((
        cut.into_iter().map(|i| (i.chunk_seq(), i)).collect(),
        lens,
        true,
    ))
}

/// v45.1 (frame-auth §8) — a continuation's second copy follows this many
/// further media chunks of its frame (inside the hold at 64 kbit/s).
const CONT_REPEAT_AFTER: usize = 4;

/// v45 — send one frame's sealed pieces in order. A leg that fails one
/// fragment (congested, too large, gone) gets none of the rest: a partial
/// frame is worth nothing. Each leg's outcome is its first failure, or
/// `Delivered`. `withhold`: the test seam's `(member, every)`.
#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
async fn send_pieces(
    shared: &Arc<Shared>,
    publisher: tokio::sync::MutexGuard<'_, Publisher>,
    stream: StreamId,
    frame: &Frame,
    (piece_lens, manifest): (&[usize], bool),
    sealed: &[(ChunkSeq, crate::transport::realtime_av::InnerSealed)],
    withhold: Option<&(String, u64)>,
) -> Result<Vec<(String, LegOutcome)>, CallError> {
    let mut outcome: BTreeMap<String, LegOutcome> = BTreeMap::new();
    // The head is the first chunk of a manifest frame; the seam sends it last.
    let mut order: Vec<usize> = (0..sealed.len()).collect();
    // A per-chunk chunk's last byte is its signature's: only a manifest
    // frame's chunks carry a kind byte.
    if manifest
        && sealed.len() > 1
        && shared.test_head_last.load(Ordering::Relaxed)
        && sealed[0].1.inner_ciphertext().last() == Some(&crate::transport::av_manifest::KIND_HEAD)
    {
        order.rotate_left(1);
    }
    // v45.1 (frame-auth §5.5 step 5, §8) — each continuation goes a
    // second time, after 4 further media chunks of the frame or right after
    // its last: the same inner unit, re-sealed at a new hop counter.
    let is_cont = |i: usize| {
        manifest
            && sealed[i].1.inner_ciphertext().last()
                == Some(&crate::transport::av_manifest::KIND_CONT)
    };
    let mut plan: Vec<(usize, bool)> = Vec::with_capacity(order.len());
    let mut due: std::collections::VecDeque<(usize, usize)> = std::collections::VecDeque::new();
    for &i in &order {
        plan.push((i, false));
        if is_cont(i) {
            due.push_back((plan.len() + CONT_REPEAT_AFTER, i));
        }
        while due.front().is_some_and(|(at, _)| *at <= plan.len()) {
            if let Some((_, c)) = due.pop_front() {
                plan.push((c, true));
            }
        }
    }
    plan.extend(due.into_iter().map(|(_, c)| (c, true)));
    // v45.1 §e.2 (lead's R1) — pace a video frame larger than the burst at
    // the leg's rate, and let the publisher lock go while it waits, so the
    // stream's audio (sealed and sent by the next publish) overtakes it.
    // Only when every leg takes hop layout v3: there a chunk sent ahead says
    // it claims nothing (delta 0) and the receiver releases it ahead of the
    // gap; a v45.0.0-layout receiver would read the overtaking as a proof
    // that the paced chunks were never sent (the lead's ruling on the
    // dormant bit 11 is asked; until then such legs go unpaced, as today).
    let mut held = Some(publisher);
    let pace = (frame.codec_id != crate::transport::realtime_av::CODEC_OPAQUE
        && plan.len() > PACE_BURST_CHUNKS)
        .then(|| pace_rate(shared))
        .flatten()
        .filter(|_| {
            held.as_mut()
                .is_some_and(|p| p.dispatcher_mut().all_legs_v3())
        });
    let burst = piece_lens.iter().copied().max().unwrap_or(0) as f64 * PACE_BURST_CHUNKS as f64;
    let mut bucket = burst;
    let mut refilled = Instant::now();
    let epoch = sealed.first().map_or(0, |(_, i)| i.epoch().0);
    let mut paced_any = false;
    // The seam's lost head: the frame's head never leaves.
    let drop_head = manifest
        && sealed.len() > 1
        && shared
            .test_drop_heads
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok();
    for (i, again) in plan {
        if drop_head
            && sealed[i].1.inner_ciphertext().last()
                == Some(&crate::transport::av_manifest::KIND_HEAD)
        {
            continue;
        }
        let (len, (seq, inner)) = (&piece_lens[i], &sealed[i]);
        if let Some(rate) = pace {
            let need = *len as f64;
            let now = Instant::now();
            bucket = (bucket + now.duration_since(refilled).as_secs_f64() * rate).min(burst);
            refilled = now;
            if bucket < need {
                // The rest of the frame from here is sealed and unsent.
                if let Some(p) = held.as_mut() {
                    p.dispatcher_mut().set_unsent(stream, epoch, Some(seq.0));
                }
                held = None;
                paced_any = true;
                shared.count(crate::observability::AV_PACE_WAITED);
                tokio::time::sleep(Duration::from_secs_f64((need - bucket) / rate)).await;
                let now = Instant::now();
                bucket = (bucket + now.duration_since(refilled).as_secs_f64() * rate).min(burst);
                refilled = now;
            }
            bucket -= need;
        }
        if held.is_none() {
            held = Some(shared.publisher.lock().await);
        }
        let publisher: &mut Publisher = held.as_mut().expect("held");
        let mut exclude: Vec<String> = outcome
            .iter()
            .filter(|(_, o)| !matches!(o, LegOutcome::Delivered | LegOutcome::Queued))
            .map(|(p, _)| p.clone())
            .collect();
        // Only once the window has measured a gap (two rounds in): before
        // that it runs on its prior, which this seam is not testing. A
        // continuation's second copy is what survives the first's loss.
        if let Some((peer, n)) = withhold.filter(|_| !again) {
            if *n > 0 && seq.0 >= 2 * n && seq.0 % n == 0 {
                exclude.push(peer.clone());
            }
        }
        let legs = send_own_chunk(
            shared,
            publisher,
            stream,
            inner,
            (*len, frame.codec_id, frame.layer),
            exclude,
        )
        .await?;
        for (peer, o) in legs {
            match outcome.get(&peer) {
                Some(prev) if !matches!(prev, LegOutcome::Delivered | LegOutcome::Queued) => {}
                _ => {
                    outcome.insert(peer, o);
                }
            }
        }
    }
    if paced_any {
        let mut p = match held {
            Some(p) => p,
            None => shared.publisher.lock().await,
        };
        p.dispatcher_mut().set_unsent(stream, epoch, None);
    }
    Ok(outcome.into_iter().collect())
}

/// v45.1 §e.2 — the pacer's burst, in chunks of the frame (8 datagrams).
const PACE_BURST_CHUNKS: usize = 8;

/// v45.1 §e.2 — the rate (bytes/s) this node paces its own video at on each
/// leg: the test seam's, else its published rate × 1.25 (until RECV gives
/// datagram legs a measured ceiling); `None` before anything is measured.
#[allow(clippy::cast_precision_loss)]
fn pace_rate(shared: &Shared) -> Option<f64> {
    let forced = shared.test_pace_bps.load(Ordering::Relaxed);
    if forced > 0 {
        return Some(forced as f64 / 8.0);
    }
    let bps = Shared::lock(&shared.alm).own_full_bps();
    (bps > 0.0).then_some(bps * 1.25 / 8.0)
}

/// One own chunk, sealed and signed, out on the primary publisher's legs
/// (v45: the primary's or a share's; a share has no legs of its own). ALM:
/// `stream` goes only to the members that hold a commitment on it (a
/// standby: base/audio only), to C3 members still choosing, and to every
/// pre-C3 peer as before; at service tier 2 this node's own call is audio
/// only (§7.2). `exclude`: legs left out up front (a test seam's).
async fn send_own_chunk(
    shared: &Arc<Shared>,
    publisher: &mut Publisher,
    stream: StreamId,
    inner: &crate::transport::realtime_av::InnerSealed,
    (plaintext_len, codec_id, layer): (usize, u8, ChunkLayer),
    mut exclude: Vec<String>,
) -> Result<Vec<(String, LegOutcome)>, CallError> {
    let base_or_audio = is_base_or_audio(codec_id, layer);
    let wire_len = u64::try_from(plaintext_len + AV_CHUNK_WIRE_OVERHEAD + CHUNK_TRAILER_LEN)
        .unwrap_or(u64::MAX);
    let legs_now = publisher.dispatcher_mut().subscriber_ids();
    {
        let alm = Shared::lock(&shared.alm);
        if alm.tier().own_call_audio_only() && !base_or_audio {
            exclude.clone_from(&legs_now);
        } else {
            exclude.extend(alm.own_exclude_on(stream, &legs_now, base_or_audio));
        }
        // v45 — a child that asked for less gets less.
        exclude.extend(alm.layer_exclude(stream, &legs_now, codec_id, layer));
    }
    let report = publisher
        .dispatcher_mut()
        .relay_inner_report(inner, &exclude)
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
    note_sent_for_nack(shared, publisher.dispatcher_mut(), inner, wire_len);
    note_leg_outcomes(shared, publisher.dispatcher_mut(), &report, wire_len);
    note_owed(shared, &report);
    Shared::lock(&shared.alm).on_own_published_on(stream, wire_len, base_or_audio);
    shared.published.fetch_add(1, Ordering::Relaxed);
    Ok(report
        .into_iter()
        .map(|(peer, leg)| {
            let outcome = leg_outcome(leg);
            if outcome == LegOutcome::Gone {
                Shared::lock(&shared.out_legs).remove(&peer);
                Shared::lock(&shared.alm).on_child_link_down(&peer);
            }
            (peer, outcome)
        })
        .collect())
}

fn leg_outcome(leg: LegSend) -> LegOutcome {
    match leg {
        LegSend::Sent => LegOutcome::Delivered,
        LegSend::FilteredByPolicy => LegOutcome::FilteredByPolicy,
        LegSend::Gone => LegOutcome::Gone,
        LegSend::Failed(AvDispatcherError::Congested) => LegOutcome::Congested,
        LegSend::Failed(AvDispatcherError::ChunkTooLarge(_)) => LegOutcome::TooLarge,
        LegSend::Failed(e) => LegOutcome::Failed(e.to_string()),
        LegSend::Queued => LegOutcome::Queued,
    }
}

/// The call's addressing snapshot: its members at the room's epoch, under
/// the call's destination secret ([`crate::transport::av_call_key::call_destination_secret`]).
async fn room_snapshot(
    room_group: &CohortGroup,
    group_id: &str,
    members: &[String],
) -> Result<ScopeGroupSnapshot, CallError> {
    let secret =
        room_group
            .destination_secret()
            .await
            .map_err(|e| CallError::RoomGroupUnavailable {
                room: group_id.to_owned(),
                detail: e.to_string(),
            })?;
    // The call's own secret, never the room's: the room installs its
    // addresses for the same members at the same epoch.
    let destination_secret =
        crate::transport::av_call_key::call_destination_secret(secret.as_bytes(), group_id)
            .map_err(|e| CallError::Plumbing(format!("call destination secret: {e:?}")))?;
    Ok(ScopeGroupSnapshot {
        group_id: group_id.to_owned(),
        epoch: room_group.epoch().await,
        members: members.to_vec(),
        destination_secret,
    })
}

/// The call's members at the room's CURRENT leaves (a binding may arrive
/// before this node's roll): the last resolution while the leaves are
/// unchanged, a fresh one when they moved. A failed read answers with the
/// members the call last rolled to.
async fn current_members(shared: &Shared) -> Vec<String> {
    let leaves = shared.room_group.member_key_ids().await;
    {
        let memo = Shared::lock(&shared.resolved);
        if memo.0 == leaves {
            return member_ids(&memo.1);
        }
    }
    match call_members(&leaves, shared.owners.as_ref()).await {
        Ok(people) => {
            let members = member_ids(&people);
            *Shared::lock(&shared.resolved) = (leaves, people);
            members
        }
        Err(detail) => {
            tracing::warn!(room = %shared.room, %detail, "call: the members' owner bindings are unreadable");
            Shared::lock(&shared.members).clone()
        }
    }
}

/// **The roll** (§3.2, A3): when the room's epoch moved, every live stream
/// rolls (a new DEK, `chunk_seq` 0, through the keep layer), the call's
/// addresses follow the room, departed members' legs close and joined
/// members are dialled.
#[allow(clippy::too_many_lines)] // one roll, every live stream, in one place
async fn roll_if_moved(shared: &Arc<Shared>) -> Result<(), CallError> {
    let t_epoch = Instant::now();
    let room_epoch = shared.room_group.epoch().await;
    prof(shared, "roll.epoch_read", t_epoch);
    // A replacement waiting out its overlap was minted at the epoch about to
    // end: switch to it first, so the roll rolls the new stream.
    let t_lock1 = Instant::now();
    let ahead = room_epoch > shared.publisher.lock().await.epoch().0;
    prof(shared, "roll.lock1", t_lock1);
    if ahead && Shared::lock(&shared.pending_roll).is_none() {
        apply_pending_replace(shared, true).await?;
    }
    let t_lock2 = Instant::now();
    let mut publisher = shared.publisher.lock().await;
    prof(shared, "roll.lock2", t_lock2);
    let from = publisher.epoch().0;
    if room_epoch <= from {
        return Ok(());
    }
    // R14 — a make-before-break roll in progress: switch once every leg
    // holds the new binding, or at the bound, whichever is first; a room
    // that moved again meanwhile, or a caller's urgent switch, switches now.
    let pending_to = Shared::lock(&shared.pending_roll).as_ref().map(|p| p.to.0);
    if let Some(to) = pending_to {
        let urgent = shared.switch_now.swap(false, Ordering::AcqRel)
            || shared.room_group.urgent_switch(to).await;
        let (due, since) = {
            let p = Shared::lock(&shared.pending_roll);
            p.as_ref().map_or((true, Instant::now()), |p| {
                (p.since.elapsed() >= ROLL_SWITCH_BOUND, p.since)
            })
        };
        let stream = Shared::lock(&shared.own_key).stream;
        let held_everywhere = !publisher.dispatcher_mut().owes_key(stream, to);
        if room_epoch == to && !(urgent || due || held_everywhere) {
            return Ok(());
        }
        let Some(p) = Shared::lock(&shared.pending_roll).take() else {
            return Ok(());
        };
        if room_epoch == to {
            shared.count(if held_everywhere {
                crate::observability::AV_CALL_ROLL_SWITCH_HELD
            } else {
                crate::observability::AV_CALL_ROLL_SWITCH_BOUND
            });
            tracing::info!(
                room = %shared.room,
                from,
                to = room_epoch,
                waited_ms = since.elapsed().as_millis(),
                held_everywhere,
                urgent,
                "call: make-before-break roll switches (R14)"
            );
            return switch_epoch(shared, publisher, from, p.to, p.dek, p.own_key, false).await;
        }
        // The room moved past the pending epoch: that epoch is never used.
        drop(p);
    }
    // The call's members at the new epoch, re-resolved: a removed person's
    // nodes leave with them, and an owner binding withdrawn since the last
    // epoch takes its node out. A read failure leaves the stream where it
    // was, to roll on the next try.
    let t_members = Instant::now();
    let leaves = shared.room_group.member_key_ids().await;
    let people = call_members(&leaves, shared.owners.as_ref())
        .await
        .map_err(|detail| CallError::RoomGroupUnavailable {
            room: shared.room.clone(),
            detail,
        })?;
    prof(shared, "roll.members", t_members);
    let members = member_ids(&people);
    *Shared::lock(&shared.resolved) = (leaves, people);
    if !members.iter().any(|m| *m == shared.own) {
        *Shared::lock(&shared.state) = CallState::Ended(EndCause::Revoked);
        shared.book_end("revoked");
        return Err(CallError::CallEnded(EndCause::Revoked));
    }
    let to = Epoch(room_epoch);
    let (stream, join_nonce, replaces, codecs) = {
        let k = Shared::lock(&shared.own_key);
        (k.stream, k.join_nonce, k.replaces, k.codecs)
    };
    let t_dek = Instant::now();
    let dek = stream_epoch_dek(&shared.room_group, stream, to)
        .await
        .map_err(|e| CallError::RoomGroupUnavailable {
            room: shared.room.clone(),
            detail: e.to_string(),
        })?;
    prof(shared, "roll.dek", t_dek);
    let t_mint = Instant::now();
    // The new epoch's chunk key, bound BEFORE the roll: a failure leaves the
    // stream where it was, to roll on the next try.
    let own_key = mint_own_key(
        &shared.signer,
        &shared.room,
        join_nonce,
        stream,
        to,
        codecs,
        replaces,
        crate::transport::av_chunk_auth::STREAM_KIND_MEDIA,
        auth_for(shared),
    )
    .await?;
    prof(shared, "roll.mint_sign", t_mint);
    // Departed members: no more of this stream for them.
    let before: Vec<String> = Shared::lock(&shared.members).clone();
    let left: Vec<String> = before
        .iter()
        .filter(|m| !members.contains(m))
        .cloned()
        .collect();
    let joined: Vec<String> = members
        .iter()
        .filter(|m| !before.contains(m) && **m != shared.own)
        .cloned()
        .collect();
    for m in &left {
        publisher.remove_subscriber(m);
    }
    let urgent = shared.switch_now.swap(false, Ordering::AcqRel)
        || shared.room_group.urgent_switch(room_epoch).await;
    // R14 — make-before-break only when nobody left (a roll that also
    // removes switches at once: a removed member hears nothing new) and no
    // caller asked for an urgent switch.
    let make_before_break = left.is_empty() && !urgent;
    // Every remaining leg learns the new key before the epoch's first chunk:
    // the v2 binding (codec, framing) first to a leg that takes it, then v1.
    // An ended camera's keys are not announced.
    if !shared.primary_ended.load(Ordering::Acquire) {
        let t_send = Instant::now();
        send_bindings_on(
            shared,
            &mut publisher,
            &own_key.wire,
            own_key.wire_v2.as_ref(),
        )
        .await;
        prof(shared, "roll.send_bindings", t_send);
    }
    Shared::lock(&shared.members).clone_from(&members);
    Shared::lock(&shared.alm).set_members(&members);
    for m in joined {
        shared.emit(CallEvent::MemberJoined { key_id: m });
    }
    if make_before_break {
        // The bound runs from when this node's room group moved, not from
        // when this call noticed.
        let since = shared
            .room_group
            .moved_at()
            .await
            .unwrap_or_else(Instant::now);
        *Shared::lock(&shared.pending_roll) = Some(PendingRoll {
            to,
            dek,
            own_key,
            since,
        });
        drop(publisher);
        readdress(shared, room_epoch, &members).await;
        tracing::info!(
            room = %shared.room,
            from,
            to = room_epoch,
            "call: the room's epoch moved with nobody leaving — the new key goes out, the stream switches once every leg holds it (R14)"
        );
        reconcile_legs(shared);
        shared.roll_check.notify_one();
        return Ok(());
    }
    let r = switch_epoch(shared, publisher, from, to, dek, own_key, true).await;
    close_departed(shared, &left).await;
    readdress(shared, room_epoch, &members).await;
    for m in left {
        // v45 — its key left the room's MLS group: its streams left the call.
        attendee_left(shared, &m, LeaveCause::Removed);
        shared.emit(CallEvent::MemberLeft { key_id: m });
    }
    r
}

/// R14 — a make-before-break roll in progress: the new epoch's DEK and key,
/// whose binding already went out on every leg, and when the room moved.
struct PendingRoll {
    to: Epoch,
    dek: crate::transport::realtime_av::EpochDek,
    own_key: OwnChunkKey,
    since: Instant,
}

/// R14 — the most a make-before-break roll keeps the stream on the old
/// epoch after the room moved: the stalled-leg rule's no-progress bound
/// (`direct_path::DIRECT_LEG_NO_PROGRESS`, 2000 ms). A leg still owed the
/// new binding then gets it through its owed queue like any other.
pub const ROLL_SWITCH_BOUND: Duration = crate::transport::direct_path::DIRECT_LEG_NO_PROGRESS;

/// R14 / R9 — how long a receiver keeps the epoch it just rolled from: the
/// publisher may legitimately send under it for [`ROLL_SWITCH_BOUND`] after
/// the move, and its last chunk lives [`MEDIA_STALE_BUDGET`] at a receiver.
pub const PREVIOUS_EPOCH_KEPT: Duration = ROLL_SWITCH_BOUND.saturating_add(MEDIA_STALE_BUDGET);

/// The stream switch of a roll: the publisher rolls to `to` (new DEK,
/// `chunk_seq` 0, through the keep layer), takes the new key, every share
/// rolls with it. `bindings_sent`: the primary's new binding already went
/// on every leg (an immediate roll sends it just before).
#[allow(clippy::too_many_arguments)]
async fn switch_epoch(
    shared: &Arc<Shared>,
    mut publisher: tokio::sync::MutexGuard<'_, Publisher>,
    from: u64,
    to: Epoch,
    dek: crate::transport::realtime_av::EpochDek,
    own_key: OwnChunkKey,
    _bindings_sent: bool,
) -> Result<(), CallError> {
    let keep = publisher
        .roll_room_epoch(to, dek)
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
    *Shared::lock(&shared.own_key) = own_key;
    // v45 — every share rolls with the primary, bound on every leg before
    // its first chunk of the epoch. One that fails here rolls at its next
    // publish.
    let mut share_keeps = Vec::new();
    {
        let mut live_shares = shared.shares.lock().await;
        for share in live_shares.values_mut() {
            match roll_share(shared, &mut publisher, share, to).await {
                Ok(keep) => share_keeps.push(keep),
                Err(e) => tracing::warn!(
                    stream = %crate::transport::realtime_av::stream_label(share.key.stream),
                    error = %e,
                    "call share: not rolled with the primary; retried at its next chunk"
                ),
            }
        }
    }
    drop(publisher);
    for keep in share_keeps {
        if let KeepOutcome::Refused(r) = keep {
            shared.emit(CallEvent::KeepRefused {
                epoch: r.epoch,
                reason: r.kind,
            });
        }
    }
    Shared::lock(&shared.epochs).push(to.0);
    shared.emit(CallEvent::EpochRolled { from, to: to.0 });
    if let KeepOutcome::Refused(r) = keep {
        shared.emit(CallEvent::KeepRefused {
            epoch: r.epoch,
            reason: r.kind,
        });
    }
    tracing::info!(
        room = %shared.room,
        from,
        to = to.0,
        "CALL ROLLED: the room's epoch moved; new stream DEK, chunk_seq 0 (CIRISEdge#805 A3)"
    );
    reconcile_legs(shared);
    Ok(())
}

/// Close every link to or from a member who left the room.
async fn close_departed(shared: &Arc<Shared>, left: &[String]) {
    let mut closing = Vec::new();
    {
        let mut legs = Shared::lock(&shared.out_legs);
        for m in left {
            if let Some(l) = legs.remove(m) {
                closing.push(l.link_id);
            }
        }
    }
    Shared::lock(&shared.in_links).retain(|link, peer| {
        if left.contains(peer) {
            closing.push(*link);
            false
        } else {
            true
        }
    });
    Shared::lock(&shared.in_senders).retain(|peer, _| !left.contains(peer));
    Shared::lock(&shared.leg_ttl).retain(|peer, _| !left.contains(peer));
    for l in closing {
        let _ = shared.transport.link_teardown(&l).await;
    }
}

/// Move the call's addresses to the room's new epoch; a failure strands the
/// call (Degraded) without stopping its live links.
async fn readdress(shared: &Arc<Shared>, room_epoch: u64, members: &[String]) {
    let outcome = match room_snapshot(&shared.room_group, &shared.group_id, members).await {
        Ok(snapshot) => shared
            .lifecycle
            .advance(&shared.scope, &snapshot, Instant::now())
            .map(|_| ())
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if outcome.is_ok() {
        shared.addressed_epoch.store(room_epoch, Ordering::Release);
    }
    if let Err(reason) = outcome {
        *Shared::lock(&shared.state) = CallState::Degraded {
            epoch: room_epoch,
            reason: reason.clone(),
        };
        shared.emit(CallEvent::Stranded {
            epoch: room_epoch,
            reason,
        });
    }
}

/// Dial every member this node has no leg to (and is not already dialling,
/// and has not just failed to reach).
fn reconcile_legs(shared: &Arc<Shared>) {
    if shared.ended.load(Ordering::Relaxed) {
        return;
    }
    let members: Vec<String> = Shared::lock(&shared.members).clone();
    let now = Instant::now();
    for m in members {
        if m == shared.own || Shared::lock(&shared.out_legs).contains_key(&m) {
            continue;
        }
        {
            let mut dialling = Shared::lock(&shared.dialling);
            if dialling.get(&m).is_some_and(|until| *until > now) {
                continue;
            }
            dialling.insert(m.clone(), now + Duration::from_hours(1));
        }
        let cancel = Arc::new(tokio::sync::Notify::new());
        Shared::lock(&shared.dial_cancel).insert(m.clone(), (Arc::clone(&cancel), Instant::now()));
        let s = Arc::clone(shared);
        tokio::spawn(async move {
            let started = Instant::now();
            let outcome = dial_leg(&s, &m, &cancel).await;
            {
                let mut c = Shared::lock(&s.dial_cancel);
                if c.get(&m).is_some_and(|(n, _)| Arc::ptr_eq(n, &cancel)) {
                    c.remove(&m);
                }
            }
            // R15 — a dial that failed after the member's leg to this node
            // came up (its address is live now) is not a member out of
            // reach: dial again at once, never after the backoff.
            let inbound_since = Shared::lock(&s.inbound_at)
                .get(&m)
                .is_some_and(|t| *t >= started)
                && !Shared::lock(&s.no_redial).contains(&m);
            let again = {
                let mut dialling = Shared::lock(&s.dialling);
                let mut backoff = Shared::lock(&s.backoff);
                match outcome {
                    DialOutcome::Up => {
                        dialling.remove(&m);
                        backoff.remove(&m);
                        false
                    }
                    DialOutcome::Superseded => {
                        dialling.remove(&m);
                        backoff.remove(&m);
                        s.count(crate::observability::AV_DIAL_SUPERSEDED);
                        true
                    }
                    DialOutcome::Failed if inbound_since => {
                        dialling.remove(&m);
                        backoff.remove(&m);
                        true
                    }
                    DialOutcome::Failed => {
                        let b = backoff
                            .get(&m)
                            .map_or(DIAL_BACKOFF_MIN, |b| (*b * 2).min(DIAL_BACKOFF_MAX));
                        backoff.insert(m.clone(), b);
                        dialling.insert(m, Instant::now() + b);
                        false
                    }
                }
            };
            if again {
                reconcile_legs(&s);
            }
        });
    }
}

/// The bindings a new leg to `member` needs before its first chunk: every
/// share's and, for a relay, every binding it holds but the member's own
/// (v2 before v1, CC rc18), then this stream's LAST (while the camera
/// lives). R13: the member opens this stream the moment its binding lands,
/// and the leg joins the roster right after the last part, so nothing may
/// queue between them. Before the leg joins (`all` false) a member that
/// takes v2 gets only the v2; with `all` the v1 copy is named too (a v2
/// relay keeps it for its v1 children), and a dial sends it behind the leg
/// (R13: a v1 ahead of the v2 admitted the member a binding transfer before
/// the leg joined, 41–83 ms in the relay room).
async fn leg_wires(shared: &Arc<Shared>, member: &str, all: bool) -> Vec<Arc<Vec<u8>>> {
    // Whether the member's CAPS already came and say it takes v2. CAPS that
    // land after this read send the v2 bindings themselves
    // (`send_v2_bindings_to`, which waits for the publisher lock and then
    // finds the leg).
    let v2_ok = Shared::lock(&shared.alm).sends_binding_v2_to(member);
    let camera_live = !shared.primary_ended.load(Ordering::Acquire);
    let (own_v1, own_v2) = {
        let k = Shared::lock(&shared.own_key);
        (Arc::clone(&k.wire), k.wire_v2.clone())
    };
    let mut v1: Vec<Arc<Vec<u8>>> = Vec::new();
    let mut v2: Vec<Arc<Vec<u8>>> = Vec::new();
    // v45 — every share's.
    for share in shared.shares.lock().await.values() {
        v1.push(Arc::clone(&share.key.wire));
        v2.extend(share.key.wire_v2.clone().filter(|_| v2_ok));
    }
    if shared.opts.relay {
        for w in shared.auth.bindings_except(member, v2_ok) {
            if StreamKeyBinding::version_of(&w)
                == Some(crate::transport::av_chunk_auth::BINDING_VERSION_V2)
            {
                v2.push(w);
            } else {
                v1.push(w);
            }
        }
    }
    v2.append(&mut v1);
    // R14 — a roll in progress: the new epoch's binding too (a joiner at
    // the new epoch opens nothing else), ahead of the current one.
    if camera_live {
        if let Some(p) = Shared::lock(&shared.pending_roll).as_ref() {
            if let Some(w) = p.own_key.wire_v2.clone().filter(|_| v2_ok) {
                v2.push(w);
            } else {
                v2.push(Arc::clone(&p.own_key.wire));
            }
        }
    }
    if camera_live {
        let own_v2 = own_v2.filter(|_| v2_ok);
        if own_v2.is_none() || all {
            v2.push(own_v1);
        }
        v2.extend(own_v2);
    }
    v2
}

/// How one dial ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOutcome {
    /// The leg is up.
    Up,
    /// It failed: retried after the backoff.
    Failed,
    /// R15 — its wait was ended because the member's address went live
    /// after its link request: dialled again at once.
    Superseded,
}

/// Dial `member`'s call address, name this stream on the new link, and put
/// the link on the publisher's roster with its seal key.
#[allow(clippy::too_many_lines)] // one linear dial: address, link, hello, bindings, roster, C3 reader
async fn dial_leg(shared: &Arc<Shared>, member: &str, cancel: &tokio::sync::Notify) -> DialOutcome {
    let Some(address) =
        shared
            .lifecycle
            .table()
            .send_address(&shared.scope, &shared.group_id, member)
    else {
        return DialOutcome::Failed;
    };
    let link = match shared
        .transport
        .open_av_link_until(member, &address, cancel)
        .await
    {
        Ok(Some(l)) => l,
        Ok(None) => return DialOutcome::Superseded,
        Err(e) => {
            tracing::debug!(peer = %member, error = %e, "call leg: dial failed (will retry)");
            return DialOutcome::Failed;
        }
    };
    if shared.ended.load(Ordering::Relaxed) {
        let _ = shared.transport.link_teardown(&link.link_id).await;
        return DialOutcome::Failed;
    }
    let Some(channel_limit) = link.sender.channel_limit() else {
        return DialOutcome::Failed;
    };
    // The stream hello: the link's first message after the transit KEX.
    let hello = encode_hello(shared.stream());
    let deadline = tokio::time::Instant::now() + HELLO_BUDGET;
    if let Err(e) = send_patiently(&link.sender, &hello, deadline).await {
        tracing::debug!(peer = %member, error = %e, "call leg: hello not sent");
        let _ = shared.transport.link_teardown(&link.link_id).await;
        return DialOutcome::Failed;
    }
    let policy = Shared::lock(&shared.policies)
        .get(member)
        .copied()
        .unwrap_or(shared.opts.default_policy);
    let seal_key = link.transit.seal_key();
    let link_id = link.link_id;
    let media_ttl = link.sender.media_ttl();
    let anchor = link.sender.direct_anchor();
    let leg_inbound = link.inbound;
    // R13 — the bindings go out on the new link BEFORE the publisher lock:
    // a fresh Channel window takes ~10 parts per binding at a few per RTT,
    // and held under the lock that stalled every publish and forward for up
    // to ~0.9 s per dial. The link is on no roster yet, so no chunk can
    // overtake its binding. Only the FIRST binding goes out before the leg
    // joins the roster (this stream's, v2 when the member takes it): the
    // member opens the stream the moment it lands, so its media must not
    // wait on the rest (a v1 copy, shares, a relay's held bindings — about
    // ten Channel parts each). Under the lock the set is read again and
    // everything not yet sent, including what a roll, a share, a newly
    // learned binding or the member's CAPS added meanwhile, goes out paced
    // behind the leg, as `send_v2_bindings_to` does for CAPS that land later.
    let t_sends = Instant::now();
    let sent = leg_wires(shared, member, false).await;
    // R13 (v) — read AFTER the wires: a roll updates the members before it
    // takes the new epoch's key, so wires holding a new epoch's binding are
    // read only once a member it removed is gone from here. A member
    // removed meanwhile gets nothing.
    if !Shared::lock(&shared.members).iter().any(|m| m == member) {
        let _ = shared.transport.link_teardown(&link_id).await;
        return DialOutcome::Failed;
    }
    for wire in &sent {
        let parts = StreamKeyBinding::parts(wire, Some(channel_limit));
        if parts.is_empty() {
            tracing::warn!(
                peer = %member,
                channel_limit,
                "call leg: the link is too small to carry a stream key binding"
            );
            let _ = shared.transport.link_teardown(&link_id).await;
            return DialOutcome::Failed;
        }
        for part in &parts {
            if let Err(e) = send_patiently(&link.sender, part, deadline).await {
                tracing::debug!(peer = %member, error = %e, "call leg: binding not sent");
                let _ = shared.transport.link_teardown(&link_id).await;
                return DialOutcome::Failed;
            }
        }
    }
    prof(shared, "dial.sends", t_sends);
    let mut publisher = shared.publisher.lock().await;
    // R13 (v) — the roll removes a member from the roster and the members
    // under this lock: a member it removed while this dial ran is never put
    // on the roster after it, so no chunk of the new epoch reaches it.
    if !Shared::lock(&shared.members).iter().any(|m| m == member) {
        drop(publisher);
        shared.count(crate::observability::AV_DIAL_MEMBER_GONE);
        let _ = shared.transport.link_teardown(&link_id).await;
        return DialOutcome::Failed;
    }
    let t_hold = Instant::now();
    let leftover: Vec<Arc<Vec<u8>>> = leg_wires(shared, member, true)
        .await
        .into_iter()
        .filter(|w| !sent.iter().any(|s| **s == **w))
        .collect();
    {
        if let Err(e) = publisher.add_subscriber(AvSubscriberLink {
            subscriber: member.to_owned(),
            transit_key: seal_key,
            link_id: link_id.to_vec(),
            outbound_send: Box::new(link.sender),
        }) {
            tracing::warn!(peer = %member, error = %e, "call leg: not added");
            return DialOutcome::Failed;
        }
        publisher
            .dispatcher_mut()
            .set_layer_policy(&member.to_owned(), policy);
        if sends_hop_v3(shared, member) {
            publisher
                .dispatcher_mut()
                .set_hop_v3(&member.to_owned(), true);
            Shared::lock(&shared.hop_v3_legs).insert(member.to_owned());
        }
        // The binding parts just filled the link's Channel window: the leg
        // settles, so the first chunks retry rather than drop.
        publisher.dispatcher_mut().settle(&member.to_owned());
        // R13/R15 — what the leg still lacks goes out now, under the same
        // lock that put it on the roster, one try per part (a congested leg
        // is owed the rest), so no chunk is fanned out to it in between. A
        // binding that keys chunks this leg holds no key for yet (a roll or
        // an upgrade that moved this stream while the dial ran, a share, a
        // relay's held binding) holds those chunks behind it on this leg;
        // one whose chunk key a part already sent delivers (a v1 copy of a
        // v2) holds nothing. Told apart by the chunk key, not by
        // (stream, epoch, first sequence): an upgrade at the epoch's first
        // chunk names the same triple as the key it replaces (R18: B
        // upgraded at chunk 0 while its dial sent the old v1, and the
        // upgrade went out unkeyed; A counted 121 chunks forged).
        let others: Vec<String> = publisher
            .dispatcher_mut()
            .subscriber_ids()
            .into_iter()
            .filter(|l| l != member)
            .collect();
        let chunk_key_of = |w: &[u8]| StreamKeyBinding::from_bytes(w).ok().map(|b| b.chunk_key);
        let mut keyed: Vec<[u8; 32]> = sent.iter().filter_map(|w| chunk_key_of(w)).collect();
        for w in &leftover {
            let new_key = chunk_key_of(w).filter(|k| !keyed.contains(k));
            keyed.extend(new_key);
            let key = new_key.and_then(|_| owed_key_of(w));
            let report = publisher
                .dispatcher_mut()
                .send_control_owed(&others, &|limit| StreamKeyBinding::parts(w, limit), key)
                .await;
            note_owed(shared, &report);
        }
        prof(shared, "dial.hold", t_hold);
        drop(publisher);
    }
    if Shared::lock(&shared.pending_roll).is_some() {
        shared.roll_check.notify_one();
    }
    Shared::lock(&shared.out_legs).insert(
        member.to_owned(),
        OutLeg {
            link_id,
            channel_limit,
            media: Arc::clone(&media_ttl),
            anchor,
        },
    );
    // ALM C5 — media to a peer that takes timed frames rides them; one that
    // takes datagrams (leviculum#102) gets them instead.
    {
        let a = Shared::lock(&shared.alm);
        if a.takes_timed(member) {
            media_ttl.set(alm::AUDIO_TTL, alm::VIDEO_TTL);
        }
        // The host's lever (`set_av_datagrams_enabled`) gates a NEW leg only.
        if a.takes_datagrams(member) && shared.transport.av_datagrams_enabled() {
            media_ttl.set_datagrams();
        }
    }
    Shared::lock(&shared.leg_ttl).insert(member.to_owned(), media_ttl);
    Shared::lock(&shared.leg_cong).remove(member);
    // ALM C3 — the responder's frames ride this leg's reverse direction.
    tokio::spawn(out_leg_reader(
        Arc::clone(shared),
        member.to_owned(),
        link_id,
        leg_inbound,
    ));
    tracing::info!(
        peer = %member,
        link = %hex::encode(link_id),
        channel_limit,
        "call leg UP: this node's stream rides a keyed link to the member (CIRISEdge#805)"
    );
    DialOutcome::Up
}

/// R13 — how long a patient send waits before it tries a full Channel
/// window again: a window frees within about one RTT, and at the former
/// 25 ms a fresh leg's ten binding parts took ~0.26 s on a 1 ms link. The
/// media path retries a settling leg at the same 5 ms
/// (`realtime_av_dispatcher` `SETTLE_RETRY`).
const PATIENT_RETRY: Duration = Duration::from_millis(5);

/// Send one control frame on a fresh leg, waiting out backpressure until
/// `deadline`.
async fn send_patiently(
    sender: &crate::transport::realtime_av_runtime::LeviculumAvSender,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<(), AvDispatcherError> {
    loop {
        match sender.send(bytes).await {
            Ok(()) => return Ok(()),
            Err(AvDispatcherError::Congested) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(PATIENT_RETRY).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// v45.1 (R15) — a member's leg to this node was accepted, so its call
/// address is live: a dial of this node's waiting on a link request that
/// may have gone out before then is ended and made again, and a member in
/// its dial backoff is dialled now.
fn redial_on_inbound(shared: &Arc<Shared>, peer: &str, inbound_took: Duration) {
    let accepted = Instant::now();
    Shared::lock(&shared.inbound_at).insert(peer.to_owned(), accepted);
    if Shared::lock(&shared.out_legs).contains_key(peer)
        || Shared::lock(&shared.no_redial).contains(peer)
    {
        return;
    }
    let in_flight = Shared::lock(&shared.dial_cancel).get(peer).cloned();
    if let Some((cancel, started)) = in_flight {
        // A dial that started after this acceptance found the address live.
        // One that started before may have sent its request while the
        // address was not. A request that met a live address is answered
        // within one round trip, and the member's own leg spent at least one
        // here between its first frame and its acceptance (the transit KEX
        // and the hello): a dial still waiting that long after the
        // acceptance is ended. Two members dialling at once keep their links.
        if started >= accepted {
            return;
        }
        let (s, peer) = (Arc::clone(shared), peer.to_owned());
        tokio::spawn(async move {
            tokio::time::sleep(inbound_took).await;
            let same = Shared::lock(&s.dial_cancel)
                .get(&peer)
                .is_some_and(|(n, _)| Arc::ptr_eq(n, &cancel));
            if same && !Shared::lock(&s.out_legs).contains_key(&peer) {
                cancel.notify_waiters();
            }
        });
        return;
    }
    let waiting = Shared::lock(&shared.dialling).remove(peer).is_some();
    if waiting {
        Shared::lock(&shared.backoff).remove(peer);
        reconcile_legs(shared);
    }
}

/// Accept every link a member dials to this node's call addresses.
async fn accept_loop(shared: Arc<Shared>, mut arrivals: mpsc::Receiver<AvArrival>) {
    while let Some(arrival) = arrivals.recv().await {
        let s = Arc::clone(&shared);
        tokio::spawn(async move { serve_inbound(s, arrival).await });
    }
}

/// One member's link to this node: the transit KEX (with the claim check),
/// the stream hello, then the pump.
async fn serve_inbound(shared: Arc<Shared>, arrival: AvArrival) {
    let arrived = Instant::now();
    // A refusal is named and counted by the transport.
    let Ok(accepted) = shared.transport.accept_av_arrival(arrival).await else {
        return;
    };
    let peer = accepted.arrival.peer.as_str().to_owned();
    let link_id = accepted.arrival.link_id;
    if !Shared::lock(&shared.members).contains(&peer) {
        tracing::warn!(peer = %peer, "call: a link from a non-member — closed");
        let _ = shared.transport.link_teardown(&link_id).await;
        return;
    }
    let open_key = accepted.transit.open_key();
    let crate::transport::av_sink::AvArrival {
        inbound, sender, ..
    } = accepted.arrival;
    let hello = tokio::time::timeout(HELLO_BUDGET, inbound.recv_frame()).await;
    let Some(own_stream) = hello
        .ok()
        .and_then(Result::ok)
        .and_then(|f| (f.dropped_before == 0).then_some(f.bytes))
        .and_then(|b| decode_hello(&b))
    else {
        tracing::warn!(peer = %peer, "call: the link named no stream — closed");
        let _ = shared.transport.link_teardown(&link_id).await;
        return;
    };
    Shared::lock(&shared.in_links).insert(link_id, peer.clone());
    redial_on_inbound(&shared, &peer, arrived.elapsed());
    // ALM C3 — the responder speaks first, on the reverse direction of the
    // link it accepted: a pre-C3 dialler never reads that direction, so the
    // CAPS frame is harmless there, and a C3 dialler answers with its own.
    let sender = Arc::new(sender);
    let caps = {
        let mut alm = Shared::lock(&shared.alm);
        alm.note_publisher(own_stream, &peer);
        alm.caps_frame(shared.transport.av_datagrams_enabled())
    };
    Shared::lock(&shared.in_senders).insert(peer.clone(), Arc::clone(&sender));
    let deadline = tokio::time::Instant::now() + HELLO_BUDGET;
    if send_patiently(&sender, &caps, deadline).await.is_ok() {
        shared.count(crate::observability::ALM_C3_SENT);
    }
    pump(&shared, &peer, own_stream, link_id, &open_key, inbound).await;
    Shared::lock(&shared.in_links).remove(&link_id);
    // C6: the member's frames reached this node only on this link.
    if !Shared::lock(&shared.in_links).values().any(|p| *p == peer) {
        Shared::lock(&shared.alm).on_parent_link_down(&peer);
    }
    let mut senders = Shared::lock(&shared.in_senders);
    if senders.get(&peer).is_some_and(|s| Arc::ptr_eq(s, &sender)) {
        senders.remove(&peer);
    }
}

/// Whether a chunk is base-layer or codec-opaque (audio): what a standby
/// child, a shed leg and a tier-2 own call still carry.
fn is_base_or_audio(codec_id: u8, layer: ChunkLayer) -> bool {
    codec_id == crate::transport::realtime_av::CODEC_OPAQUE || layer == ChunkLayer::BASE
}

/// C1 and C5 on one fan-out's report: every leg's outcome feeds the egress
/// meter, and a leg that stays congested is shed to the base layer until it
/// runs clean (the host's own policy is the cap it is restored to).
fn note_leg_outcomes(
    shared: &Arc<Shared>,
    dispatcher: &mut crate::transport::realtime_av_dispatcher::AvDispatcher,
    report: &[(String, LegSend)],
    wire_len: u64,
) {
    // leviculum#102 — a datagram carries no delivery proof: what such a leg
    // accepted is all the uplink meter can know it delivered.
    // Lock order: `leg_ttl`, then `alm`, then `leg_cong` (nothing takes
    // `leg_ttl` while holding `alm`).
    // v45.1 (RECV) — a leg whose peer reports: its delivery comes with the
    // reports, never at send.
    let reporting: std::collections::HashSet<String> =
        Shared::lock(&shared.recv_folds).keys().cloned().collect();
    let ttl = Shared::lock(&shared.leg_ttl);
    let mut alm = Shared::lock(&shared.alm);
    let mut cong = Shared::lock(&shared.leg_cong);
    for (peer, leg) in report {
        let e = cong.entry(peer.clone()).or_insert((0, 0, false));
        match leg {
            LegSend::Sent => {
                alm.on_sent(peer, wire_len);
                if ttl.get(peer).is_some_and(|t| t.uses_datagrams()) && !reporting.contains(peer) {
                    alm.on_delivered(wire_len);
                }
                e.0 = 0;
                e.1 = e.1.saturating_add(1);
                if e.2 && e.1 >= LEG_RESTORE_AFTER {
                    e.2 = false;
                    let host = Shared::lock(&shared.policies)
                        .get(peer)
                        .copied()
                        .unwrap_or(shared.opts.default_policy);
                    dispatcher.set_layer_policy(peer, host);
                    shared.count(crate::observability::AV_LEG_RESTORED);
                }
            }
            LegSend::Failed(AvDispatcherError::Congested) => {
                shared.count(crate::observability::AV_CHUNK_DROPPED_CONGESTED);
                alm.on_dropped(wire_len);
                e.1 = 0;
                e.0 = e.0.saturating_add(1);
                if !e.2 && e.0 >= LEG_SHED_AFTER {
                    e.2 = true;
                    dispatcher.set_layer_policy(peer, ReceiverLayerPolicy::BLINKING_DOT);
                    alm.counts.legs_shed_to_base += 1;
                    shared.count(crate::observability::AV_LEG_SHED_TO_BASE);
                }
            }
            _ => {}
        }
    }
}

/// Send ALM C3 frames: on this node's own leg to the member when it has
/// one, else on the reverse direction of the member's link to this node.
/// Never to a member that has not said it speaks C3.
async fn send_alm(shared: &Arc<Shared>, out: Vec<alm::Outgoing>) {
    for o in out {
        if !Shared::lock(&shared.alm).speaks_c3(&o.to) {
            continue;
        }
        let refused_by_seam = !is_periodic(&o.frame)
            && shared
                .test_fail_c3
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok();
        if refused_by_seam {
            let s = Arc::clone(shared);
            tokio::spawn(async move { resend_c3(&s, o).await });
            continue;
        }
        let periodic = is_periodic(&o.frame).then(|| {
            let key = (o.to.clone(), periodic_key(&o.frame));
            let mut gens = Shared::lock(&shared.periodic_gen);
            let g = gens.entry(key.clone()).or_insert(0);
            *g = g.wrapping_add(1);
            (key, *g)
        });
        if try_c3(shared, &o.to, &o.frame).await {
            Shared::lock(&shared.alm).counts.c3_sent += 1;
            shared.count(crate::observability::ALM_C3_SENT);
        } else if let Some((key, generation)) = periodic {
            // A link paces its Channel (leviculum: one message per
            // `max(1 ms, rtt / window)`), so the second frame of a tick's
            // burst to one member is refused, the same one every tick.
            // Retried until the pacer lets it through or the next one
            // replaces it, never on the pump.
            let s = Arc::clone(shared);
            tokio::spawn(async move { resend_periodic(&s, o, key, generation).await });
        } else {
            // Everything else changes state on one side only: it must arrive,
            // and it must not hold up the pump or the watch tick waiting.
            let s = Arc::clone(shared);
            tokio::spawn(async move { resend_c3(&s, o).await });
        }
    }
}

/// What a periodic frame's replacement shares with it: its kind and the
/// stream it is about (the frame's bytes 5..38).
fn periodic_key(frame: &[u8]) -> Vec<u8> {
    frame
        .get(5..frame.len().min(38))
        .unwrap_or_default()
        .to_vec()
}

/// One try of a C3 frame to `to`: this node's own leg, else the reverse of
/// the member's link to this node.
async fn try_c3(shared: &Arc<Shared>, to: &str, frame: &[u8]) -> bool {
    {
        let mut pace = Shared::lock(&shared.test_pace_c3);
        if let Some((gap, last)) = pace.as_mut() {
            let now = Instant::now();
            if last.get(to).is_some_and(|t| now.duration_since(*t) < *gap) {
                return false;
            }
            last.insert(to.to_owned(), now);
        }
    }
    if let Some(LegSend::Sent) = control_to(shared, to, frame).await {
        return true;
    }
    let sender = Shared::lock(&shared.in_senders).get(to).cloned();
    match sender {
        Some(s) => crate::transport::realtime_av_dispatcher::AvLinkSender::send(s.as_ref(), frame)
            .await
            .is_ok(),
        None => false,
    }
}

/// A periodic C3 frame (an `OFFER`, a `RECV`) a paced or congested link
/// refused: tried again every [`PATIENT_RETRY`] in its own task until it
/// goes, a newer one for the same member, kind and stream is sent (that
/// one carries the news), or its period ([`alm::OFFER_EVERY_MS`]) is over.
/// Counted lost only then.
async fn resend_periodic(
    shared: &Arc<Shared>,
    o: alm::Outgoing,
    key: (String, Vec<u8>),
    generation: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(alm::OFFER_EVERY_MS);
    let current = || Shared::lock(&shared.periodic_gen).get(&key).copied() == Some(generation);
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(PATIENT_RETRY).await;
        if shared.ended.load(Ordering::Relaxed) || !current() {
            return;
        }
        if try_c3(shared, &o.to, &o.frame).await {
            Shared::lock(&shared.alm).counts.c3_sent += 1;
            shared.count(crate::observability::ALM_C3_SENT);
            shared.count(crate::observability::ALM_C3_RESENT);
            return;
        }
    }
    if current() {
        Shared::lock(&shared.alm).counts.c3_periodic_lost += 1;
        shared.count(crate::observability::ALM_C3_SEND_FAILED);
    }
}

/// Retry a C3 frame a congested link refused, until [`C3_RESEND_BUDGET`]
/// (shorter than a subscriber's request timeout, so a late answer still
/// counts). Each try is one send: the publisher lock is never held to wait.
async fn resend_c3(shared: &Arc<Shared>, o: alm::Outgoing) {
    let deadline = tokio::time::Instant::now() + C3_RESEND_BUDGET;
    while tokio::time::Instant::now() < deadline && !shared.ended.load(Ordering::Relaxed) {
        tokio::time::sleep(C3_RESEND_PAUSE).await;
        if try_c3(shared, &o.to, &o.frame).await {
            Shared::lock(&shared.alm).counts.c3_sent += 1;
            shared.count(crate::observability::ALM_C3_SENT);
            shared.count(crate::observability::ALM_C3_RESENT);
            return;
        }
    }
    shared.count(crate::observability::ALM_C3_SEND_FAILED);
}

/// One C3 frame from `peer`. A dialler hearing the responder's CAPS on its
/// own leg answers with its own (`reply_caps`); a peer that takes timed
/// frames gets its media timed from now on.
/// ALM C5 — `peer` said it takes timed frames (`timed`) or datagrams: this
/// node's media to it rides them from now on.
fn take_media_caps(shared: &Shared, peer: &str, timed: bool, datagrams: bool) {
    if !(timed || datagrams) {
        return;
    }
    if let Some(ttl) = Shared::lock(&shared.leg_ttl).get(peer) {
        if timed {
            ttl.set(alm::AUDIO_TTL, alm::VIDEO_TTL);
        }
        // leviculum#102 — the peer said it takes datagrams.
        if datagrams {
            ttl.set_datagrams();
        }
    }
}

/// v45.1 — for a keyframe request: what this node last published on its
/// class and layer, and the newest it took there (read before the ALM lock:
/// the two are never held together).
fn keyframe_reads(
    shared: &Shared,
    decoded: &Result<WireFrame, crate::transport::realtime_av_alm::controller::wire::WireError>,
) -> (Option<u32>, Option<u32>) {
    match decoded {
        Ok(WireFrame::Keyframe(r)) => (
            Shared::lock(&shared.frame_seqs)
                .get(&(r.stream, r.codec_id, r.layer))
                .map(|next| next.wrapping_sub(1)),
            Shared::lock(&shared.newest_frame_seq)
                .get(&(r.stream, r.codec_id, r.layer))
                .copied(),
        ),
        _ => (None, None),
    }
}

async fn handle_c3(shared: &Arc<Shared>, peer: &str, bytes: &[u8], reply_caps: bool) {
    let rtt = leg_rtt_ms(shared, peer);
    let decoded = decode_c3(bytes, peer);
    // v45.1 — a keyframe request for one of this node's own streams reads
    // what it last published on that class and layer (before the ALM lock:
    // the two are never held together).
    // A relay's ask up names its OWN newest frame on the key, never the
    // child's (CC 5.3.3 condition 4).
    let (published_last, received_last) = keyframe_reads(shared, &decoded);
    let mut raised = None;
    let mut nack_in = None;
    let mut recv_in = None;
    let mut hop_v3 = false;
    let (out, reply, timed, datagrams, binding_v2) = {
        let mut a = Shared::lock(&shared.alm);
        match decoded {
            Ok(WireFrame::Caps(c)) => {
                let first = a.on_caps(peer, c);
                hop_v3 = first
                    && (a.has_cap(
                        peer,
                        crate::transport::realtime_av_alm::controller::wire::CAP_C3_TAIL,
                    ) || shared.test_hop_v3.load(Ordering::Relaxed));
                (
                    Vec::new(),
                    (first && reply_caps)
                        .then(|| a.caps_frame(shared.transport.av_datagrams_enabled())),
                    first && a.takes_timed(peer),
                    first && a.takes_datagrams(peer) && shared.transport.av_datagrams_enabled(),
                    first && a.sends_binding_v2_to(peer),
                )
            }
            Ok(WireFrame::Control(cf)) => {
                // What this node is sent of that stream may change: a new
                // receive view for it, so a layer it stops (or starts) being
                // sent is never a loss.
                if matches!(
                    cf.msg,
                    crate::transport::realtime_av_alm::controller::ControlMsg::Shed { .. }
                        | crate::transport::realtime_av_alm::controller::ControlMsg::Decision(_)
                ) {
                    bump_layer_view(shared, cf.stream);
                }
                (a.on_control(peer, cf, rtt), None, false, false, false)
            }
            Ok(WireFrame::Keyframe(r)) => {
                let (out, event) = a.on_keyframe_request(peer, r, published_last, received_last);
                raised = event;
                (out, None, false, false, false)
            }
            Ok(WireFrame::Nack(n)) => {
                a.label(crate::observability::AV_NACK_RECEIVED);
                nack_in = Some(n);
                (Vec::new(), None, false, false, false)
            }
            Ok(WireFrame::Recv(r)) => {
                a.label(crate::observability::ALM_RECV_RECEIVED);
                recv_in = Some(r);
                (Vec::new(), None, false, false, false)
            }
            Err(e) => {
                a.note_malformed(e);
                (Vec::new(), None, false, false, false)
            }
        }
    };
    if let Some(e) = raised {
        shared.emit(e);
    }
    if let Some(n) = nack_in {
        answer_nack(shared, peer, n).await;
    }
    if let Some(r) = recv_in {
        fold_recv(shared, peer, &r).await;
    }
    // The peer parses v2 bindings: it gets the ones that name the codec.
    if binding_v2 {
        let s = Arc::clone(shared);
        let p = peer.to_owned();
        tokio::spawn(async move { send_v2_bindings_to(&s, &p).await });
    }
    take_media_caps(shared, peer, timed, datagrams);
    if let Some(caps) = reply {
        // Off the pump: a congested leg's reply is retried in its own task.
        send_alm(
            shared,
            vec![alm::Outgoing {
                to: peer.to_owned(),
                frame: caps,
            }],
        )
        .await;
    }
    // W27 — a peer that said bit 11 gets its chunks in hop layout v3.
    if hop_v3 {
        Shared::lock(&shared.hop_v3_legs).insert(peer.to_owned());
        shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .set_hop_v3(&peer.to_owned(), true);
    }
    send_alm(shared, out).await;
}

/// The smoothed RTT of this node's link to `peer` (its own leg, else the
/// member's link to it), or 0 when unmeasured.
fn leg_rtt_ms(shared: &Arc<Shared>, peer: &str) -> f64 {
    let link = Shared::lock(&shared.out_legs)
        .get(peer)
        .map(|l| l.link_id)
        .or_else(|| {
            Shared::lock(&shared.in_links)
                .iter()
                .find(|(_, p)| p.as_str() == peer)
                .map(|(l, _)| *l)
        });
    link.and_then(|l| shared.transport.av_link_stats(&l))
        .and_then(|st| st.srtt_ms)
        .unwrap_or(0.0)
}

/// The reverse direction of a leg this node dialled: the responder's C3
/// frames (its CAPS first). Nothing else rides it.
async fn out_leg_reader(
    shared: Arc<Shared>,
    peer: String,
    link_id: [u8; 16],
    inbound: crate::transport::realtime_av_runtime::PumpReceiver,
) {
    while let Ok(f) = inbound.recv_frame().await {
        if shared.ended.load(Ordering::Relaxed) {
            return;
        }
        if is_control_frame(&f.bytes) {
            handle_c3(&shared, &peer, &f.bytes, true).await;
        }
    }
    // The leg's link closed: unless a fresh leg replaced it, the member holds
    // no commitment here any more.
    let replaced = Shared::lock(&shared.out_legs)
        .get(&peer)
        .is_some_and(|l| l.link_id != link_id);
    if !replaced {
        Shared::lock(&shared.out_legs).remove(&peer);
        Shared::lock(&shared.alm).on_child_link_down(&peer);
    }
}

#[allow(clippy::too_many_lines)] // one linear per-frame sequence: part, open, source check, relay, deliver
async fn pump(
    shared: &Arc<Shared>,
    peer: &str,
    own_stream: StreamId,
    link_id: [u8; 16],
    open_key: &[u8; 32],
    inbound: crate::transport::realtime_av_runtime::PumpReceiver,
) {
    let mut next_seq: u64 = 0;
    let mut gap = HopGap::default();
    let mut stale_skipped: u64 = 0;
    let mut guard = LinkIdGuard::default();
    let mut bindings = BindingAssembler::default();
    // v45.1 — per stream on this link: the last chunk handed to the window,
    // and how many chunks this link had lost or refused by then. A chunk
    // whose stream's entry shows no loss since is the window's proof that
    // the chunk_seqs between were never sent on this link.
    let mut proofs: HashMap<StreamId, ((u64, u64), u64)> = HashMap::new();
    let mut link_losses: u64 = 0;
    while let Ok(frame) = inbound.recv_frame().await {
        if shared.ended.load(Ordering::Relaxed) {
            break;
        }
        let stall = *Shared::lock(&shared.test_stall_until);
        if let Some(until) = stall.filter(|u| *u > Instant::now()) {
            tokio::time::sleep_until(tokio::time::Instant::from_std(until)).await;
        }
        let at = Instant::now();
        // A part carries no hop counter: the drops it reports stay pending for
        // the next chunk.
        let dropped = gap.report(frame.dropped_before);
        // ALM C3 — a control frame takes no hop counter either.
        if is_control_frame(&frame.bytes) {
            let t = Instant::now();
            handle_c3(shared, peer, &frame.bytes, false).await;
            prof(shared, "pump.c3", t);
            continue;
        }
        // ALM C5 — media past its budget is dropped by AGE, oldest first,
        // before it costs an open: it took a hop counter on the sender, so
        // the next frame's open skips it like any reported drop.
        if let Some(queued) = frame.queued_at {
            let age = queued.elapsed();
            shared.queue_age_ms.fetch_max(
                u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            if age > MEDIA_STALE_BUDGET && !BindingAssembler::is_part(&frame.bytes) {
                let _ = gap.report(1);
                stale_skipped += 1;
                tally(shared, link_id, peer, recv::LinkTally::on_lag_skipped);
                Shared::lock(&shared.alm).counts.stale_dropped += 1;
                shared.count(crate::observability::AV_FRAME_STALE_DROPPED);
                continue;
            }
        }
        let frame_len = u64::try_from(frame.bytes.len()).unwrap_or(u64::MAX);
        match bindings.push(&frame.bytes) {
            Part::NotAPart => {}
            Part::Incomplete => continue,
            Part::Malformed => {
                let refusal = AvAuthRefusal::BindingPartMalformed;
                shared.count(crate::observability::AV_CALL_BINDING_REFUSED);
                shared.count(refusal.as_str());
                tracing::debug!(peer = %peer, reason = %refusal, "call: a binding part was refused");
                continue;
            }
            Part::Complete(wire) => {
                let t = Instant::now();
                take_binding(shared, peer, &wire).await;
                prof(shared, "pump.binding", t);
                continue;
            }
        }
        // W27 — the layout is read per chunk, never trial-opened: a stream
        // this node holds at bytes 0..32 is the v45.0.0 layout; else
        // `HOP_V3` and a stream it holds at bytes 1..33 is hop layout v3.
        let v3 = is_hop_v3(shared, &frame.bytes);
        let parsed = if v3 {
            crate::transport::realtime_av::parse_hop_v3(&frame.bytes)
        } else {
            SealedAvChunk::from_bytes(&frame.bytes).ok()
        };
        let Some(sealed) = parsed else {
            shared.count(crate::observability::AV_CALL_FRAME_UNOPENED);
            continue;
        };
        let opened = if v3 {
            crate::transport::realtime_av_dispatcher::open_hop_outer_v3(
                &sealed, open_key, &link_id, next_seq, dropped,
            )
            .map(|(c, (inner, delta))| (c, inner, Some(delta)))
        } else {
            open_hop_outer(&sealed, open_key, &link_id, next_seq, dropped)
                .map(|(c, i)| (c, i, None))
        };
        if v3 && opened.is_some() {
            shared.count(crate::observability::AV_HOP_V3_RECEIVED);
        }
        let Some((opened_at, inner, hop_delta)) = opened else {
            shared.count(crate::observability::AV_CALL_FRAME_UNOPENED);
            if guard.unopened() {
                guard.report_mismatch("call pump", &link_id, shared.metrics.as_ref());
                let _ = shared.transport.link_teardown(&link_id).await;
                break;
            }
            continue;
        };
        guard.opened();
        gap.resolved();
        tally(shared, link_id, peer, |t| t.on_opened(opened_at, frame_len));
        // v45.1 §e.1 — counters this link's sender used that never reached
        // this node, none of them dropped here for age (a resend of media
        // this node itself let go stale would be stale too).
        let missed = (opened_at > next_seq && stale_skipped == 0).then_some((next_seq, opened_at));
        // What the sender put on this link and never reached this node. The
        // counter is dense over what it sent: it advances past nothing its
        // layer policy filtered or its link refused, so this is loss within
        // the policy in force. This node's own age drops took counters too,
        // and those are its own lag, not the path's.
        // Any counter skipped, this node's own age drops included: a chunk
        // was sent on this link and not taken.
        if opened_at != next_seq {
            link_losses += 1;
        }
        let hop_lost = opened_at
            .wrapping_sub(next_seq)
            .saturating_sub(std::mem::take(&mut stale_skipped));
        next_seq = opened_at.wrapping_add(1);
        let signed = inner;
        let recover = match missed {
            Some((from, to)) => nack_gap(shared, peer, link_id, signed.stream_id(), from, to).await,
            None => None,
        };
        // v45.1 — this chunk, then whatever a manifest it installs releases
        // from the hold (§6.2), each checked and handled alike.
        expire_held(shared);
        let mut work = std::collections::VecDeque::from([Work {
            signed,
            at,
            frame_len,
            hop_lost,
            hop_delta,
            recover,
            held_ms: None,
        }]);
        let mut stop = false;
        while let Some(Work {
            signed,
            at,
            frame_len,
            hop_lost,
            hop_delta,
            recover,
            held_ms,
        }) = work.pop_front()
        {
            let stream = signed.stream_id();
            // The source check, before anything else is done with the chunk: it
            // must verify under the key bound to its (stream, epoch), so only the
            // stream's publisher can have made it.
            let t_verify = Instant::now();
            let checked = shared.auth.check_timed(&signed);
            prof(shared, "pump.verify", t_verify);
            let (publisher, inner, source_ms) = match checked {
                Ok(checked) => checked,
                // v45.1 (frame-auth §6.2) — a covered fragment or continuation
                // whose manifest is not installed yet: held, outside every
                // dedupe, never forwarded or handed out, re-checked when this
                // link installs its stream's next manifest, dropped as missing
                // at `HOLD_MS` or on overflow. It counts as a link loss now, so
                // no "never sent" proof (§g) spans it while it waits.
                Err(crate::transport::av_chunk_auth::ChunkAuthError::Held) => {
                    link_losses += 1;
                    hold_chunk(
                        shared,
                        link_id,
                        Work {
                            signed,
                            at,
                            frame_len,
                            hop_lost: 0,
                            hop_delta: None,
                            recover: None,
                            held_ms,
                        },
                    );
                    continue;
                }
                // v45.1 (frame-auth §8) — the second copy of a continuation
                // already installed: counted, passed on (a relay's children
                // get the same two copies), its slot already passed.
                Err(crate::transport::av_chunk_auth::ChunkAuthError::ManifestDup) => {
                    shared.count(crate::observability::AV_CHUNK_MANIFEST_DUP);
                    let job = ForwardJob {
                        stream,
                        link_stream: own_stream,
                        publisher: shared
                            .auth
                            .bound(stream, signed.epoch())
                            .map(|b| b.publisher.to_string())
                            .unwrap_or_default(),
                        base_or_audio: is_base_or_audio(signed.codec_id(), signed.layer()),
                    };
                    forward(shared, &signed, peer, &job).await;
                    continue;
                }
                // v45.1 (frame-auth §6.1) — a verified continuation is forwarded
                // and never handed out: the window passes its slot. A verified
                // stripped head is neither (call-path's standby rule decides).
                Err(e) if e.is_benign() => {
                    if e == crate::transport::av_chunk_auth::ChunkAuthError::Continuation {
                        let publisher = shared
                            .auth
                            .bound(stream, signed.epoch())
                            .map(|b| b.publisher.to_string())
                            .unwrap_or_default();
                        let job = ForwardJob {
                            stream,
                            link_stream: own_stream,
                            publisher,
                            base_or_audio: is_base_or_audio(signed.codec_id(), signed.layer()),
                        };
                        forward(shared, &signed, peer, &job).await;
                        let key = (signed.epoch().0, signed.chunk_seq().0);
                        proofs.insert(stream, (key, link_losses));
                        let pass = Heard {
                            frame: ReceivedFrame {
                                publisher: job.publisher.clone(),
                                stream,
                                epoch: signed.epoch(),
                                chunk_seq: signed.chunk_seq(),
                                codec_id: signed.codec_id(),
                                layer: signed.layer(),
                                bytes: Vec::new(),
                                frame_seq: None,
                                source_ts_ms: 0,
                                audio_mark: None,
                            },
                            at,
                            leg: link_id,
                            clean_since: None,
                            recover,
                            noop: true,
                        };
                        if shared.heard_tx.send(pass).await.is_err() {
                            stop = true;
                            break;
                        }
                        work.extend(take_held(shared, link_id, stream));
                    }
                    continue;
                }
                Err(e) => {
                    let refusal = e.refusal();
                    shared.count(if e.is_forged() {
                        crate::observability::AV_CALL_FRAME_FORGED
                    } else {
                        crate::observability::AV_CALL_FRAME_UNBOUND
                    });
                    shared.count(refusal.as_str());
                    tracing::debug!(
                        peer = %peer,
                        reason = %refusal,
                        stream = %crate::transport::realtime_av::stream_label(stream),
                        epoch = signed.epoch().0,
                        chunk_seq = signed.chunk_seq().0,
                        "call: a chunk not proven its stream's publisher's — dropped, not relayed"
                    );
                    link_losses += 1;
                    continue;
                }
            };
            // A head that just installed its frame releases what this link held.
            work.extend(take_held(shared, link_id, stream));
            // C1, receiver side: this path delivered this chunk.
            let base_or_audio = is_base_or_audio(signed.codec_id(), signed.layer());
            shared.note_first_frame();
            Shared::lock(&shared.alm).on_chunk(
                stream,
                peer,
                signed.epoch().0,
                signed.chunk_seq().0,
                frame_len,
                source_ms,
                base_or_audio,
                hop_lost,
            );
            // Forward as an admitted media parent (ALM), and first-hand copies to
            // pre-C3 members when this node relays (the legacy relay). The
            // signature travels with the chunk.
            let job = ForwardJob {
                stream,
                link_stream: own_stream,
                publisher: publisher.to_string(),
                base_or_audio,
            };
            let delay = shared.test_relay_delay_ms.load(Ordering::Relaxed);
            if delay == 0 {
                forward(shared, &signed, peer, &job).await;
            } else {
                let (s, i, p) = (Arc::clone(shared), signed.clone(), peer.to_owned());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    forward(&s, &i, &p, &job).await;
                });
            }
            let t_dek = Instant::now();
            let dek = shared.keys.dek(stream, inner.epoch()).await;
            prof(shared, "pump.dek", t_dek);
            let Some(dek) = dek else {
                shared.count(crate::observability::AV_CALL_FRAME_NO_KEY);
                link_losses += 1;
                continue;
            };
            let t_open = Instant::now();
            let opened = open_av_inner(&inner, &dek);
            prof(shared, "pump.open", t_open);
            let Ok(bytes) = opened else {
                shared.count(crate::observability::AV_CALL_FRAME_UNOPENED);
                link_losses += 1;
                continue;
            };
            let key = (inner.epoch().0, inner.chunk_seq().0);
            // W27 — on a v3 chunk the hop sender says where its last chunk of
            // this (stream, epoch) on this link was: the chunks between were
            // never sent here, whatever the link lost. Otherwise the dense
            // counter's proof (§g).
            let clean_since = match hop_delta {
                Some(d) => (d != 0 && d != crate::transport::realtime_av::HOP_V3_DELTA_FAR)
                    .then(|| (key.0, key.1.saturating_sub(u64::from(d)))),
                None => proofs
                    .get(&stream)
                    .filter(|(_, losses)| *losses == link_losses)
                    .map(|(k, _)| *k),
            };
            // v45.1 §e.2 (lead's R1) — audio that says it claims nothing
            // (hop-v3 delta 0) may have overtaken paced video of its
            // stream: the window lets it out ahead of the gap, as it does
            // audio behind a recovering one, and holds the video gap.
            let recover = if hop_delta == Some(0)
                && inner.codec_id() == crate::transport::realtime_av::CODEC_OPAQUE
            {
                recover.or(Some(REORDER_WINDOW_MAX))
            } else {
                recover
            };
            if proofs.len() >= 64 && !proofs.contains_key(&stream) {
                proofs.clear();
            }
            proofs.insert(stream, (key, link_losses));
            let heard = Heard {
                frame: ReceivedFrame {
                    publisher: publisher.to_string(),
                    stream,
                    epoch: inner.epoch(),
                    chunk_seq: inner.chunk_seq(),
                    codec_id: inner.codec_id(),
                    layer: inner.layer(),
                    bytes,
                    frame_seq: None,
                    source_ts_ms: source_ms,
                    audio_mark: None,
                },
                at,
                leg: link_id,
                clean_since,
                recover,
                noop: false,
            };
            if shared.heard_tx.send(heard).await.is_err() {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
    }
}

/// R13 measurement — book `since.elapsed()` under `kind`.
fn prof(shared: &Shared, kind: &'static str, since: Instant) {
    let us = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut m = Shared::lock(&shared.stall_profile);
    let e = m.entry(kind).or_insert((0, 0, 0));
    e.0 += 1;
    e.1 = e.1.saturating_add(us);
    e.2 = e.2.max(us);
}

/// v45.1 — one opened chunk on its way through the source check, or back
/// from the manifest hold (§6.2).
struct Work {
    signed: crate::transport::realtime_av::InnerSealed,
    at: Instant,
    frame_len: u64,
    hop_lost: u64,
    hop_delta: Option<u16>,
    recover: Option<Duration>,
    /// When it first went into the hold (hold clock, ms): a chunk released
    /// by a later manifest that still does not fit goes back with its first
    /// time, so it expires `HOLD_MS` after it ARRIVED, not after the latest
    /// release (a lost head's fragments were otherwise re-held by every
    /// later frame of the stream, forever).
    held_ms: Option<u64>,
}

/// The hold's clock (ms).
fn hold_now_ms() -> u64 {
    crate::transport::av_chunk_auth::unix_ms_now()
}

/// v45.1 §6.2 — a chunk dropped from the hold: its manifest never verified
/// here. Counted once, never forwarded, never handed out.
fn drop_held(shared: &Shared, w: &Work) {
    let refusal = crate::transport::av_chunk_auth::AvAuthRefusal::ChunkManifestMissing;
    shared.auth.count_missing();
    shared.count(crate::observability::AV_CALL_FRAME_UNBOUND);
    shared.count(refusal.as_str());
    tracing::debug!(
        stream = %crate::transport::realtime_av::stream_label(w.signed.stream_id()),
        chunk_seq = w.signed.chunk_seq().0,
        "call: a chunk's frame manifest never verified here — dropped, not relayed"
    );
}

/// v45.1 §6.2 — hold `w` for its link and stream; what overflow evicts is
/// dropped as missing.
fn hold_chunk(shared: &Shared, link: [u8; 16], mut w: Work) {
    let key = (link, w.signed.stream_id());
    let at = *w.held_ms.get_or_insert_with(hold_now_ms);
    let evicted = Shared::lock(&shared.manifest_hold).hold(at, &key, w);
    for e in &evicted {
        drop_held(shared, e);
    }
}

/// v45.1 §6.2 — what `link` held for `stream`, to check again now that a
/// manifest of it installed.
fn take_held(shared: &Shared, link: [u8; 16], stream: StreamId) -> Vec<Work> {
    Shared::lock(&shared.manifest_hold).take(&(link, stream))
}

/// v45.1 §6.2 — drop everything held past `HOLD_MS`.
fn expire_held(shared: &Shared) {
    let expired = Shared::lock(&shared.manifest_hold).expire(hold_now_ms());
    for e in &expired {
        drop_held(shared, e);
    }
}

/// A stream key binding completed on `peer`'s link: verify and install it
/// (the hybrid check runs once per binding, never per chunk). A relay forwards
/// a binding it heard first-hand from its publisher to every other leg.
async fn take_binding(shared: &Arc<Shared>, peer: &str, wire: &[u8]) {
    let members = current_members(shared).await;
    let mut installed = false;
    let binding = match shared
        .auth
        .accept_binding(wire, &members, shared.verifier.as_ref())
        .await
    {
        BindingOutcome::Installed(b) => {
            installed = true;
            shared.count(crate::observability::AV_CALL_BINDING_INSTALLED);
            tracing::info!(
                peer = %peer,
                publisher = %b.publisher,
                stream = %crate::transport::realtime_av::stream_label(b.stream),
                epoch = b.epoch.0,
                "call: a stream's chunk key is bound by its publisher's hybrid signature"
            );
            b
        }
        BindingOutcome::Known(b) => b,
        BindingOutcome::Refused(e) => {
            let refusal = e.refusal();
            shared.count(crate::observability::AV_CALL_BINDING_REFUSED);
            shared.count(refusal.as_str());
            tracing::warn!(
                peer = %peer,
                reason = %refusal,
                error = %e,
                "call: a stream key binding was refused"
            );
            return;
        }
    };
    // The one signed statement of who publishes a stream: what an OFFER
    // claiming depth 0 is checked against.
    Shared::lock(&shared.alm).note_bound_publisher(binding.stream, &binding.publisher);
    if installed {
        on_bound(shared, &binding);
    }
    if shared.opts.relay && (installed || binding.publisher == peer) {
        let mut except = vec![peer.to_owned(), binding.publisher.clone()];
        // A v2 binding goes only to the legs that take v2.
        if binding.version() == crate::transport::av_chunk_auth::BINDING_VERSION_V2 {
            except.extend(legs_without_binding_v2(shared).await);
        }
        let wire = Arc::new(wire.to_vec());
        if installed {
            // Before the chunks it keys, which this pump forwards next.
            send_binding_paced(shared, &wire, &except, None, true).await;
        } else {
            // A publisher's periodic re-send passing through: never in the
            // way of the chunks queued behind it on this pump.
            let s = Arc::clone(shared);
            tokio::spawn(async move {
                send_binding_paced(&s, &wire, &except, Some(REANNOUNCE_PART_GAP), false).await;
            });
        }
    }
}

/// The wait between a periodic re-announce's parts. Sent back to back, about
/// ten Channel messages per leg fill the window every
/// [`BINDING_REANNOUNCE`]: media is refused, the RTT spikes, and its smoothed
/// value reads as queue delay for seconds. The egress meter takes that for
/// the uplink, on a schedule, so a measured ceiling never goes stale. A
/// binding nobody lost can arrive half a second later.
pub const REANNOUNCE_PART_GAP: Duration = Duration::from_millis(50);

/// Send a binding's parts on every leg but `except`, ONE PART PER HOLD of the
/// publisher lock. A binding is about ten Channel messages on a base-MTU link;
/// sent whole, it holds every publish and forward for the entire burst, and
/// the chunks behind it miss their reorder deadlines. Between parts the media
/// path runs (its legs are settling, so a chunk retries the window instead of
/// being dropped), for `gap` when nobody is waiting on this binding.
async fn send_binding_paced(
    shared: &Arc<Shared>,
    wire: &Arc<Vec<u8>>,
    except: &[String],
    gap: Option<Duration>,
    keyed: bool,
) {
    // R13 — nothing waits: a congested leg is owed the rest of the binding,
    // sent from the owed drain. Only a binding the legs may not hold yet
    // (`keyed`: a relay's first forward of one it just installed) holds
    // the chunks it keys behind it; a re-send, a v1 copy or a v2 upgrade of
    // a key the leg already holds holds nothing.
    let key = if keyed { owed_key_of(wire) } else { None };
    let Some(gap) = gap else {
        let report = shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .send_control_owed(except, &|limit| StreamKeyBinding::parts(wire, limit), key)
            .await;
        note_owed(shared, &report);
        return;
    };
    for i in 0.. {
        let more = AtomicBool::new(false);
        let report = shared
            .publisher
            .lock()
            .await
            .dispatcher_mut()
            .send_control_owed(
                except,
                &|limit| {
                    let part = StreamKeyBinding::parts(wire, limit).into_iter().nth(i);
                    if part.is_some() {
                        more.store(true, Ordering::Relaxed);
                    }
                    part.into_iter().collect()
                },
                key,
            )
            .await;
        note_owed(shared, &report);
        if !more.load(Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(gap).await;
    }
}

/// R13 — one control frame (C3, CAPS, NACK) to `peer`'s leg: ONE try, with
/// the publisher lock held only for it. Never waited out here: these run on
/// the pump and the watch tick, so a congested leg's C3 is retried by
/// `resend_c3` in its own task (a NACK is never resent).
async fn control_to(shared: &Arc<Shared>, peer: &str, frame: &[u8]) -> Option<LegSend> {
    shared
        .publisher
        .lock()
        .await
        .dispatcher_mut()
        .send_control_to_once(&peer.to_owned(), frame)
        .await
}

/// Re-send this stream's current binding on every leg (a receiver whose
/// inbound queue dropped a part gets it again).
async fn reannounce(shared: &Arc<Shared>) {
    let (wire, wire_v2) = {
        let k = Shared::lock(&shared.own_key);
        (Arc::clone(&k.wire), k.wire_v2.clone())
    };
    // v45 — and every share's (the shares lock is let go before any send);
    // an ended camera's no more.
    let camera_live = !shared.primary_ended.load(Ordering::Acquire);
    let mut v1: Vec<Arc<Vec<u8>>> = camera_live.then_some(wire).into_iter().collect();
    let mut v2: Vec<Arc<Vec<u8>>> = wire_v2.filter(|_| camera_live).into_iter().collect();
    {
        let live_shares = shared.shares.lock().await;
        for share in live_shares.values() {
            v1.push(Arc::clone(&share.key.wire));
            v2.extend(share.key.wire_v2.clone());
        }
    }
    // v2 first (CC rc18), then v1.
    if !v2.is_empty() {
        let not_v2 = legs_without_binding_v2(shared).await;
        for w in &v2 {
            send_binding_paced(shared, w, &not_v2, Some(REANNOUNCE_PART_GAP), false).await;
        }
    }
    for w in &v1 {
        send_binding_paced(shared, w, &[], Some(REANNOUNCE_PART_GAP), false).await;
    }
}

/// v45 — each of `links`' Channel watermark now: its newest message's
/// sequence. Taken right after a message went out on them, it is at or
/// after that message's own (media sent since only makes the wait a little
/// longer, never short). A link with no Channel carried nothing to prove
/// and has no mark; a link leviculum no longer holds is gone.
fn channel_marks(shared: &Arc<Shared>, links: &[[u8; 16]]) -> Vec<([u8; 16], u16)> {
    links
        .iter()
        .filter_map(|l| {
            let seq = shared.transport.av_link_stats(l)?.last_sent_seq?;
            Some((*l, seq))
        })
        .collect()
}

/// v45 — wait until each marked link's Channel proved delivered the
/// message at its mark and everything before it
/// ([`AvLinkStats::delivered_through`], a per-message proof that later
/// traffic in flight does not hide), or `ceiling` passes. Returns how many
/// never did. A link leviculum no longer holds is gone, not unconfirmed.
///
/// [`AvLinkStats::delivered_through`]: crate::transport::alm_link::AvLinkStats::delivered_through
async fn await_delivered(
    shared: &Arc<Shared>,
    marks: &[([u8; 16], u16)],
    ceiling: Duration,
) -> usize {
    let deadline = tokio::time::Instant::now() + ceiling;
    let mut pending: Vec<([u8; 16], u16)> = marks.to_vec();
    loop {
        pending.retain(|(l, seq)| {
            shared
                .transport
                .av_link_stats(l)
                .is_some_and(|st| !st.delivered_through(*seq))
        });
        if pending.is_empty() || tokio::time::Instant::now() >= deadline {
            return pending.len();
        }
        tokio::time::sleep(DELIVERY_POLL).await;
    }
}

/// The legs whose peer has not said it parses a v2 binding.
async fn legs_without_binding_v2(shared: &Arc<Shared>) -> Vec<String> {
    let legs = shared
        .publisher
        .lock()
        .await
        .dispatcher_mut()
        .subscriber_ids();
    let a = Shared::lock(&shared.alm);
    legs.into_iter()
        .filter(|l| !a.sends_binding_v2_to(l))
        .collect()
}

/// `peer` just said it parses v2 bindings: send it this stream's v2 binding
/// and, as a relay, every held v2 binding but its own (it had v1 only).
async fn send_v2_bindings_to(shared: &Arc<Shared>, peer: &str) {
    let mut wires: Vec<Arc<Vec<u8>>> = Shared::lock(&shared.own_key)
        .wire_v2
        .clone()
        .filter(|_| !shared.primary_ended.load(Ordering::Acquire))
        .into_iter()
        .collect();
    wires.extend(
        shared
            .shares
            .lock()
            .await
            .values()
            .filter_map(|s| s.key.wire_v2.clone()),
    );
    if shared.opts.relay {
        wires.extend(
            shared
                .auth
                .bindings_except(peer, true)
                .into_iter()
                .filter(|w| {
                    StreamKeyBinding::version_of(w)
                        == Some(crate::transport::av_chunk_auth::BINDING_VERSION_V2)
                }),
        );
    }
    if wires.is_empty() {
        return;
    }
    let others: Vec<String> = shared
        .publisher
        .lock()
        .await
        .dispatcher_mut()
        .subscriber_ids()
        .into_iter()
        .filter(|l| l != peer)
        .collect();
    for w in &wires {
        send_binding_paced(shared, w, &others, None, false).await;
    }
}

/// What [`forward`] needs to know about one chunk.
struct ForwardJob {
    stream: StreamId,
    /// The stream the link's hello named (its peer's own).
    link_stream: StreamId,
    /// The chunk's verified publisher.
    publisher: String,
    base_or_audio: bool,
}

/// Forward one verified chunk heard from `from`: to the children this node
/// ADMITTED for its stream (ALM; only what arrives from this node's own
/// parent, once each), and — when this node relays — first-hand copies to
/// pre-C3 members (the legacy relay). Never back to `from` or the publisher.
async fn forward(
    shared: &Arc<Shared>,
    inner: &crate::transport::realtime_av::InnerSealed,
    from: &str,
    job: &ForwardJob,
) {
    let mut publisher = shared.publisher.lock().await;
    let t_hold = Instant::now();
    let legs = publisher.dispatcher_mut().subscriber_ids();
    let mut targets: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    {
        let mut alm = Shared::lock(&shared.alm);
        if let Some(ex) = alm.forward_exclude(
            job.stream,
            inner.epoch().0,
            inner.chunk_seq().0,
            from,
            &job.publisher,
            &legs,
            job.base_or_audio,
        ) {
            targets.extend(legs.iter().filter(|l| !ex.contains(l)).cloned());
            // v45 — a child that asked for less gets less.
            for l in alm.layer_exclude(job.stream, &legs, inner.codec_id(), inner.layer()) {
                targets.remove(&l);
            }
        }
        if shared.opts.relay && job.stream == job.link_stream && job.publisher == from {
            targets.extend(
                legs.iter()
                    .filter(|l| l.as_str() != from && !alm.speaks_c3(l))
                    .cloned(),
            );
        }
    }
    if let Some((peer, n)) = Shared::lock(&shared.test_withhold_forward).as_ref() {
        let seq = inner.chunk_seq().0;
        if *n > 0 && seq >= 2 * n && seq.is_multiple_of(*n) {
            targets.remove(peer);
        }
    }
    if targets.is_empty() {
        return;
    }
    let exclude: Vec<String> = legs.into_iter().filter(|l| !targets.contains(l)).collect();
    let wire_len =
        u64::try_from(inner.inner_ciphertext().len() + AV_CHUNK_WIRE_OVERHEAD).unwrap_or(u64::MAX);
    if let Ok(report) = publisher
        .dispatcher_mut()
        .relay_inner_report(inner, &exclude)
        .await
    {
        note_sent_for_nack(shared, publisher.dispatcher_mut(), inner, wire_len);
        note_leg_outcomes(shared, publisher.dispatcher_mut(), &report, wire_len);
        note_owed(shared, &report);
        let sent = report
            .iter()
            .filter(|(_, leg)| matches!(leg, LegSend::Sent))
            .count();
        Shared::lock(&shared.alm).counts.forwarded += sent as u64;
        for _ in 0..sent {
            shared.count(crate::observability::AV_CALL_RELAYED);
        }
    }
    prof(shared, "fwd.hold", t_hold);
}

// ─── v45.1 §e.1: fragment NACK ──────────────────────────────────────

/// Whether a chunk is kept for resend: base-layer video only. Audio is past
/// its play-out by the time a resend lands; an enhancement layer costs
/// quality, not a freeze.
fn resendable(codec_id: u8, layer: ChunkLayer) -> bool {
    codec_id != crate::transport::realtime_av::CODEC_OPAQUE && layer == ChunkLayer::BASE
}

/// After a fan-out: keep a resendable chunk once and index the counter each
/// NACK-capable child's link carried it at.
fn note_sent_for_nack(
    shared: &Arc<Shared>,
    dispatcher: &mut crate::transport::realtime_av_dispatcher::AvDispatcher,
    inner: &crate::transport::realtime_av::InnerSealed,
    wire_len: u64,
) {
    let counters = dispatcher.take_sent_counters();
    index_sent(shared, inner, counters, wire_len);
    // R13 — video a full owed queue dropped: that leg needs a switch point.
    let dropped = dispatcher.take_owed_video_drops();
    if !dropped.is_empty() {
        let s = Arc::clone(shared);
        tokio::spawn(async move { ask_switch_points(&s, dropped).await });
    }
}

/// v45.1 §e.1 / R13 — what a fan-out (or the owed drain) put on the wire:
/// the counters each leg carried `inner` at, indexed for RECV and, for a
/// resendable chunk, for NACK.
fn index_sent(
    shared: &Arc<Shared>,
    inner: &crate::transport::realtime_av::InnerSealed,
    counters: Vec<(String, u64, u64)>,
    wire_len: u64,
) {
    use crate::transport::realtime_av_alm::controller::wire::CAP_FRAGMENT_NACK;
    if counters.is_empty() {
        return;
    }
    note_sent_for_recv(shared, &counters);
    if !resendable(inner.codec_id(), inner.layer()) {
        return;
    }
    let (now, capable): (u64, Vec<(String, u64)>) = {
        let a = Shared::lock(&shared.alm);
        (
            a.now_ms(),
            counters
                .into_iter()
                .filter(|(p, _, _)| a.has_cap(p, CAP_FRAGMENT_NACK))
                .map(|(p, c, _)| (p, c))
                .collect(),
        )
    };
    if capable.is_empty() {
        return;
    }
    let sent: Vec<(String, [u8; 16], u64)> = {
        let legs = Shared::lock(&shared.out_legs);
        capable
            .into_iter()
            .filter_map(|(p, c)| legs.get(&p).map(|l| (p, l.link_id, c)))
            .collect()
    };
    let key = (inner.stream_id(), inner.epoch().0, inner.chunk_seq().0);
    let len = inner.inner_ciphertext().len();
    Shared::lock(&shared.nack).on_sent(now, key, Some((len, inner.clone())), wire_len, &sent);
}

/// The receive pump saw counters `from..to` of `peer`'s link `link_id` go
/// missing just before a chunk of `stream`: NACK them (to a sender that
/// answers NACKs, within this link's budget) and, as a relay, burn one
/// counter on each capable child it forwards `stream` to. The hold the
/// window gives the gap, when anything was asked.
async fn nack_gap(
    shared: &Arc<Shared>,
    peer: &str,
    link_id: [u8; 16],
    stream: StreamId,
    from: u64,
    to: u64,
) -> Option<Duration> {
    use crate::transport::realtime_av_alm::controller::wire::{
        encode_nack, Nack, CAP_FRAGMENT_NACK,
    };
    let (now, capable, children) = {
        let a = Shared::lock(&shared.alm);
        let children: Vec<String> = a
            .relay_children(stream)
            .into_iter()
            .map(|(c, _)| c)
            .filter(|c| c != peer && a.has_cap(c, CAP_FRAGMENT_NACK))
            .collect();
        (a.now_ms(), a.has_cap(peer, CAP_FRAGMENT_NACK), children)
    };
    if !capable {
        return None;
    }
    let frames: Vec<Vec<u8>> = {
        let mut book = Shared::lock(&shared.nack);
        let room = book.ask_room(now, link_id);
        let spans = nack::spans_for_gap(from, to, room);
        let mut link = [0u8; 8];
        link.copy_from_slice(&link_id[..8]);
        spans
            .into_iter()
            .filter(|_| book.take_ask(now, link_id))
            .map(|sp| {
                encode_nack(&Nack {
                    link,
                    base: sp.base,
                    mask: sp.mask,
                })
            })
            .collect()
    };
    if frames.is_empty() {
        shared.count(crate::observability::AV_NACK_RATE);
        return None;
    }
    for f in frames {
        if send_nack(shared, peer, &f).await {
            shared.count(crate::observability::AV_NACK_SENT);
        }
    }
    if !children.is_empty() {
        let mut publisher = shared.publisher.lock().await;
        let burned: Vec<(String, u64)> = children
            .into_iter()
            .filter_map(|c| publisher.dispatcher_mut().burn_counter(&c).map(|n| (c, n)))
            .collect();
        drop(publisher);
        let legs: Vec<([u8; 16], u64)> = {
            let out = Shared::lock(&shared.out_legs);
            burned
                .iter()
                .filter_map(|(c, n)| out.get(c).map(|l| (l.link_id, *n)))
                .collect()
        };
        let mut book = Shared::lock(&shared.nack);
        for (l, n) in legs {
            book.on_burned(now, l, n);
            shared.count(crate::observability::AV_NACK_BURNED);
        }
    }
    let rtt = leg_rtt_ms(shared, peer);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rtt_ms = rtt.max(0.0).round() as u64;
    Some(Duration::from_millis(nack::recover_hold_ms(0, rtt_ms)))
}

/// One NACK frame to `peer`, once: on this node's own leg to it, else the
/// reverse of its link. Never resent: a lost NACK is a lost resend, and the
/// window's hold ends it.
async fn send_nack(shared: &Arc<Shared>, peer: &str, frame: &[u8]) -> bool {
    let sent = control_to(shared, peer, frame).await;
    if let Some(LegSend::Sent) = sent {
        return true;
    }
    let sender = Shared::lock(&shared.in_senders).get(peer).cloned();
    match sender {
        Some(s) => crate::transport::realtime_av_dispatcher::AvLinkSender::send(s.as_ref(), frame)
            .await
            .is_ok(),
        None => false,
    }
}

/// A NACK from `peer`: answered only for the link this node sends `peer`
/// media on, from what it sent there, within `peer`'s resend allowance. A
/// NACK naming any other link is dropped with no answer of any kind.
async fn answer_nack(
    shared: &Arc<Shared>,
    peer: &str,
    n: crate::transport::realtime_av_alm::controller::wire::Nack,
) {
    use crate::observability as o;
    let link = Shared::lock(&shared.out_legs)
        .get(peer)
        .map(|l| l.link_id)
        .filter(|l| l[..8] == n.link);
    let Some(link) = link else {
        shared.count(o::AV_NACK_REFUSED_NOT_CHILD);
        return;
    };
    let now = Shared::lock(&shared.alm).now_ms();
    let span = nack::NackSpan {
        base: n.base,
        mask: n.mask,
    };
    let mut resend = Vec::new();
    {
        let mut book = Shared::lock(&shared.nack);
        for c in span.counters() {
            match book.answer(now, link, c) {
                (nack::Answer::Resend(key), Some((unit, len))) => {
                    let wire = u64::try_from(len + AV_CHUNK_WIRE_OVERHEAD).unwrap_or(u64::MAX);
                    if book.spend(peer, wire) {
                        resend.push((key, unit));
                    } else {
                        shared.count(o::AV_NACK_REFUSED_RATE);
                    }
                }
                (nack::Answer::Placeholder, _) => shared.count(o::AV_NACK_PLACEHOLDER),
                (nack::Answer::Expired, _) => shared.count(o::AV_NACK_EXPIRED),
                _ => shared.count(o::AV_NACK_UNAVAILABLE),
            }
        }
    }
    if resend.is_empty() {
        return;
    }
    let mut publisher = shared.publisher.lock().await;
    let mut answered = Vec::with_capacity(resend.len());
    for (key, unit) in resend {
        match publisher
            .dispatcher_mut()
            .resend_to(&peer.to_owned(), &unit)
            .await
        {
            Some(Ok((counter, bytes))) => {
                shared.count(o::AV_NACK_RESENT);
                answered.push((counter, key));
                note_sent_for_recv(shared, &[(peer.to_owned(), counter, bytes)]);
            }
            _ => shared.count(o::AV_NACK_UNAVAILABLE),
        }
    }
    drop(publisher);
    // A resend is a sent counter like any other: if it is lost too, it may
    // be asked for once more, inside the keep time (from first send) and the
    // child's allowance.
    let mut book = Shared::lock(&shared.nack);
    for (counter, key) in answered {
        book.on_resent(now, link, counter, key);
    }
}

/// W27 (`45.1-wire-registry.md` §3.6) — whether `bytes` is a chunk in hop
/// layout v3: byte 0 is `HOP_V3` and bytes 1..33 name a stream this node
/// holds, while bytes 0..32 do not (that is the v45.0.0 layout). A frame
/// read both ways needs a 31-byte stream-id coincidence.
fn is_hop_v3(shared: &Shared, bytes: &[u8]) -> bool {
    let (Some(old), Some(new)) = (bytes.get(..32), bytes.get(1..33)) else {
        return false;
    };
    if bytes[0] != crate::transport::realtime_av::HOP_V3 {
        return false;
    }
    let id = |b: &[u8]| {
        let mut s = [0u8; 32];
        s.copy_from_slice(b);
        StreamId(s)
    };
    !shared.auth.is_bound(id(old)) && shared.auth.is_bound(id(new))
}

/// W27 — the bytes hop layout v3 adds on `member`'s leg (0 on a v45.0.0
/// layout leg): a frame is cut so its fragments fit the leg in the layout it
/// is sent in.
fn hop_v3_overhead(shared: &Shared, member: &str) -> usize {
    if Shared::lock(&shared.hop_v3_legs).contains(member) {
        crate::transport::realtime_av::HOP_V3_OVERHEAD
    } else {
        0
    }
}

/// W27 — whether this node sends `peer` chunks in hop layout v3: `peer`'s
/// `CAPS` carry bit 11, or the test seam forces it.
fn sends_hop_v3(shared: &Shared, peer: &str) -> bool {
    use crate::transport::realtime_av_alm::controller::wire::CAP_C3_TAIL;
    shared.test_hop_v3.load(Ordering::Relaxed)
        || Shared::lock(&shared.alm).has_cap(peer, CAP_C3_TAIL)
}

// ─── v45.1: RECV, the receiver report ───────────────────────────────

/// One change to the tally of inbound `link` (from `peer`).
fn tally(shared: &Shared, link: [u8; 16], peer: &str, f: impl FnOnce(&mut recv::LinkTally)) {
    let mut t = Shared::lock(&shared.recv_tallies);
    if !t.contains_key(&link) && t.len() >= nack::MAX_NACK_LINKS {
        t.clear();
    }
    let e = t
        .entry(link)
        .or_insert_with(|| (peer.to_owned(), recv::LinkTally::default()));
    f(&mut e.1);
}

/// After a fan-out (or a resend): each reporting datagram leg's ring gets
/// the counter and bytes it carried. A leg's fold starts when its peer is
/// known to report and its media rides datagrams; a re-dialled leg starts a
/// new one.
fn note_sent_for_recv(shared: &Shared, sent: &[(String, u64, u64)]) {
    use crate::transport::realtime_av_alm::controller::wire::CAP_RECV;
    let legs: Vec<(String, [u8; 16], u64, u64)> = {
        let a = Shared::lock(&shared.alm);
        let out = Shared::lock(&shared.out_legs);
        sent.iter()
            .filter(|(p, _, _)| a.has_cap(p, CAP_RECV))
            .filter_map(|(p, c, b)| {
                out.get(p)
                    .filter(|l| l.media.uses_datagrams())
                    .map(|l| (p.clone(), l.link_id, *c, *b))
            })
            .collect()
    };
    if legs.is_empty() {
        return;
    }
    let mut folds = Shared::lock(&shared.recv_folds);
    for (p, link, counter, bytes) in legs {
        let fresh = folds.get(&p).is_none_or(|f| f.link() != link);
        if fresh {
            let max_chunk = shared
                .transport
                .av_link_limits(&link)
                .map_or(u64::from(u16::MAX), |(_, d)| d as u64);
            folds.insert(p.clone(), recv::LegFold::new(link, max_chunk));
        }
        if let Some(f) = folds.get_mut(&p) {
            f.on_sent(counter, bytes);
        }
    }
}

/// Once per offer period: one report per inbound datagram media link that
/// carried media since its last, to a peer that reports, as a datagram on
/// the reverse direction of that link. Never through `send_control_to`
/// (that path retries and settles the leg), never resent.
fn send_recv_reports(shared: &Shared) {
    use crate::transport::realtime_av_alm::controller::wire::{encode_recv, CAP_RECV};
    let now = Shared::lock(&shared.alm).now_ms();
    let last = shared.recv_sent_ms.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < alm::OFFER_EVERY_MS {
        return;
    }
    shared.recv_sent_ms.store(now.max(1), Ordering::Relaxed);
    let due: Vec<(String, Vec<u8>)> = {
        let a = Shared::lock(&shared.alm);
        // A node that does not advertise the bit (a v45.0.0 build, or the
        // test seam's) reports nothing.
        if a.caps_bits() & CAP_RECV == 0 {
            return;
        }
        let mut t = Shared::lock(&shared.recv_tallies);
        t.iter_mut()
            // A report rides a datagram: only to a peer whose leviculum
            // takes them (one without #102 drops a datagram unread), never
            // the Channel.
            .filter(|(link, (peer, _))| {
                a.has_cap(peer, CAP_RECV)
                    && a.takes_datagrams(peer)
                    && shared.transport.av_link_carries_datagrams(link)
            })
            .filter_map(|(link, (peer, tally))| {
                tally
                    .take_report(*link)
                    .map(|r| (peer.clone(), encode_recv(&r)))
            })
            .collect()
    };
    for (peer, frame) in due {
        let sender = Shared::lock(&shared.in_senders).get(&peer).cloned();
        let ok = sender.is_some_and(|s| s.send_report_datagram(&frame).is_ok());
        shared.count(if ok {
            crate::observability::ALM_RECV_SENT
        } else {
            crate::observability::ALM_RECV_SEND_FAILED
        });
    }
}

/// A RECV from `peer`: folded against what this node sent on its leg to
/// `peer`, into the uplink meter.
async fn fold_recv(
    shared: &Arc<Shared>,
    peer: &str,
    r: &crate::transport::realtime_av_alm::controller::wire::RecvReport,
) {
    let next = shared
        .publisher
        .lock()
        .await
        .dispatcher_mut()
        .next_counter(&peer.to_owned());
    let Some(next) = next else {
        shared.count(crate::observability::ALM_RECV_OTHER_LINK);
        return;
    };
    let now = Shared::lock(&shared.alm).now_ms();
    let outcome = match Shared::lock(&shared.recv_folds).get_mut(peer) {
        Some(f) => f.on_report(now, r, next),
        None => recv::Fold::OtherLink,
    };
    if let Some(l) = outcome.label() {
        shared.count(l);
    }
    if let recv::Fold::Folded {
        judged,
        lost,
        delivered,
        ..
    } = outcome
    {
        Shared::lock(&shared.alm).on_reported(peer, judged, lost, delivered);
    }
}

/// v45 — what this node is sent of `stream` may change: a new receive view.
fn bump_layer_view(shared: &Shared, stream: StreamId) {
    *Shared::lock(&shared.layer_views).entry(stream).or_insert(0) += 1;
}

/// v45 — `stream`'s receive view now.
fn layer_view_of(shared: &Shared, stream: StreamId) -> u64 {
    Shared::lock(&shared.layer_views)
        .get(&stream)
        .copied()
        .unwrap_or(0)
}

/// v45 — how long a released chunk waits for its stream's v2 binding (its
/// framing) before it is dropped: the longest reorder window.
pub const FRAMING_HOLD: Duration = REORDER_WINDOW_MAX;

/// v45 (CC rc18) — what this receiver knows of `(stream, epoch)`'s framing:
/// its v2 binding's when installed. With only v1 held it is unframed only
/// when no v2 can be coming, decided from facts this node authenticates
/// itself (CC's condition): its own capability (it does not advertise
/// `CAP_BINDING_V2`, so none is sent to it), or `CAPS` that arrived on this
/// node's own link whose far end is the publisher, link-attributed under E1
/// (`alm.caps` is keyed by the link's peer, never by a relay's word), and
/// lack the bit. Otherwise the chunk waits. A drop here is the receiver's
/// alone: counted, never sent to the publisher, never a reason to evict the
/// stream (its binding and audio stand).
fn framing_state_of(shared: &Shared, f: &ReceivedFrame, publisher: &str) -> frame::FramingState {
    if let Some(f) = shared.auth.signed_framing(f.stream, f.epoch, f.chunk_seq.0) {
        return frame::FramingState::Known(f);
    }
    let a = Shared::lock(&shared.alm);
    if !a.advertises_binding_v2() || a.known_without_binding_v2(publisher) {
        frame::FramingState::Known(crate::transport::av_chunk_auth::FRAMING_NONE)
    } else {
        frame::FramingState::Pending
    }
}

/// v45.1 — a released chunk of a framed stream names its frame's
/// `frame_seq` in every fragment's marker: the newest per (stream, class,
/// layer) is the `since` this node's keyframe asks carry, whether that frame
/// then comes out whole or not.
fn note_newest_frame_seq(shared: &Shared, f: &ReceivedFrame, framing: u8) {
    if !video_framed(framing) || f.codec_id == crate::transport::realtime_av::CODEC_OPAQUE {
        return;
    }
    let Some((_, _, k)) = frame::parse(&f.bytes) else {
        return;
    };
    let mut newest = Shared::lock(&shared.newest_frame_seq);
    let e = newest.entry((f.stream, f.codec_id, f.layer)).or_insert(k);
    if recovery::seq_after(k, *e) {
        *e = k;
    }
}

/// One heard chunk into the window: a recovering hold first, then the chunk.
fn take_heard(window: &mut ReorderWindow, h: Heard) -> Vec<ReceivedFrame> {
    if let Some(hold) = h.recover {
        window.recovering(h.frame.stream, hold, h.at);
    }
    if h.noop {
        return window.pass(h.frame.stream, (h.frame.epoch.0, h.frame.chunk_seq.0), h.at);
    }
    window.push_on(h.frame, h.at, h.leg, h.clean_since)
}

async fn reorder_loop(
    shared: Arc<Shared>,
    mut heard: mpsc::Receiver<Heard>,
    frames: broadcast::Sender<ReceivedFrame>,
    counts: Arc<StdMutex<ReorderCounts>>,
) {
    let mut window = ReorderWindow::new();
    // v45 — a framed stream's fragments become whole frames here, past the
    // window (a missing fragment is a missing chunk: the window waited for
    // it by chunk_seq first).
    let mut frames_of = frame::Reassemblers::default();
    let mut sweep = 0u64;
    // CC rc18 — a chunk released while only its stream's v1 binding is held,
    // and a v2 one may follow, waits (bounded) and is never parsed unframed.
    let mut gate = frame::FramingGate::default();
    let framing_state = |f: &ReceivedFrame| framing_state_of(&shared, f, &f.publisher);
    loop {
        let next = match (window.next_deadline(), gate.next_deadline(FRAMING_HOLD)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let released = match next {
            Some(deadline) => {
                tokio::select! {
                    h = heard.recv() => match h {
                        Some(h) => {
                            if h.noop {
                                frames_of.pass(h.frame.stream, h.frame.layer, h.frame.chunk_seq.0);
                            }
                            take_heard(&mut window, h)
                        }
                        None => return,
                    },
                    () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        window.tick(Instant::now())
                    }
                }
            }
            None => match heard.recv().await {
                Some(h) => {
                    if h.noop {
                        frames_of.pass(h.frame.stream, h.frame.layer, h.frame.chunk_seq.0);
                    }
                    take_heard(&mut window, h)
                }
                None => return,
            },
        };
        let mut whole = Vec::with_capacity(released.len());
        let mut dropped = 0u64;
        sweep = sweep.wrapping_add(1);
        if sweep.is_multiple_of(256) {
            Shared::lock(&shared.newest_frame_seq)
                .retain(|(st, _, _), _| shared.auth.is_bound(*st));
            for r in frames_of.retain(|st| shared.auth.is_bound(st)) {
                dropped += 1;
                shared.count(r.token());
            }
        }
        let now = Instant::now();
        let mut ready = Vec::new();
        for f in released {
            let st = framing_state(&f);
            ready.extend(gate.admit(f, st, now));
        }
        let (late, unknown) = gate.tick(now, FRAMING_HOLD, framing_state);
        ready.extend(late);
        for _ in 0..unknown {
            dropped += 1;
            shared.count(frame::FrameRefusal::FramingUnknown.token());
        }
        for (f, framing) in ready {
            note_newest_frame_seq(&shared, &f, framing);
            frames_of.set_view(f.stream, layer_view_of(&shared, f.stream));
            let out = frames_of.push(f, framing);
            for r in out.refused {
                dropped += 1;
                shared.count(r.token());
            }
            whole.extend(out.frame);
        }
        let declined_new;
        let gave_up_new;
        {
            let mut c = counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = c.frames_dropped;
            let declined_before = c.declined;
            let gave_up_before = c.nack_gave_up;
            *c = window.counts();
            declined_new = c.declined.saturating_sub(declined_before);
            gave_up_new = c.nack_gave_up.saturating_sub(gave_up_before);
            c.frames_dropped = before + dropped;
            c.frames_open = u64::try_from(frames_of.open()).unwrap_or(u64::MAX);
            drop(c);
            *Shared::lock(&shared.frames_lost) = frames_of.lost_by_layer();
        }
        for _ in 0..declined_new {
            shared.count(crate::observability::AV_REORDER_DECLINED);
        }
        for _ in 0..gave_up_new {
            shared.count(crate::observability::AV_NACK_GAVE_UP);
        }
        // Never waits on a reader (§h E): one that fell behind lags and is
        // told; with no reader at all the frame is simply not kept.
        for f in whole {
            let _ = frames.send(f);
        }
    }
}

/// How often (in watch ticks) a call reads its rows for new attendees.
const ATTENDANCE_EVERY_TICKS: u64 = 4;

/// [`BINDING_REANNOUNCE`] in watch ticks.
fn reannounce_ticks() -> u64 {
    u64::try_from(BINDING_REANNOUNCE.as_millis() / WATCH_TICK.as_millis())
        .unwrap_or(1)
        .max(1)
}

/// Write this attendee's call row. A refusal fires `RecordRefused` once and
/// the call carries on; nothing is faked.
async fn write_call_row(shared: &Arc<Shared>) {
    let Some(record) = &shared.record else {
        return;
    };
    let at = chrono::Utc::now();
    if let Err(reason) = record.record_join(&shared.room, shared.id, at).await {
        shared.count(crate::observability::AV_CALL_RECORD_REFUSED);
        if !shared.record_refused.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                room = %shared.room,
                reason = %reason,
                "call row REFUSED — the call stays live; no row is faked (tracked: CIRISEdge#805 item 6)"
            );
            shared.emit(CallEvent::RecordRefused { reason });
        }
    }
}

/// Announce attendees whose rows arrived since the last read.
async fn announce_attendees(shared: &Arc<Shared>) {
    let Some(record) = &shared.record else {
        return;
    };
    let Ok(a) = record.attendance(&shared.room, shared.id).await else {
        return;
    };
    let fresh: Vec<String> = {
        let mut known = Shared::lock(&shared.attendees_known);
        a.attendees
            .into_iter()
            .filter(|k| known.insert(k.clone()))
            .collect()
    };
    for key_id in fresh {
        shared.emit(CallEvent::AttendeeJoined { key_id });
    }
}

/// R13 — **the owed drain**: sends what each leg is owed (binding parts the
/// link refused as congested and the chunks they key, and chunks refused
/// while a leg settled), each tried once per round with the publisher lock
/// held only for the tries, never for a wait; every [`PATIENT_RETRY`] while
/// anything is owed, else asleep until a send owes something. A chunk past
/// [`MEDIA_STALE_BUDGET`] (the receiver's own stale drop) is dropped unsent;
/// a departed member's queue is cut; a leg whose owed head makes no progress
/// for the stalled-leg rule (`direct_path::direct_leg_stalled`) is handled
/// as that rule handles a stalled leg.
async fn owed_loop(shared: Arc<Shared>) {
    loop {
        shared.owed_notify.notified().await;
        loop {
            if shared.ended.load(Ordering::Relaxed) {
                return;
            }
            let members: std::collections::HashSet<String> =
                Shared::lock(&shared.members).iter().cloned().collect();
            let (report, owed_legs) = {
                let mut p = shared.publisher.lock().await;
                let r = p
                    .dispatcher_mut()
                    .drain_owed(MEDIA_STALE_BUDGET, &|m: &String| members.contains(m))
                    .await;
                (r, p.dispatcher_mut().owed_legs())
            };
            for (inner, peer, counter, bytes) in report.sent {
                index_sent(&shared, &inner, vec![(peer, counter, bytes)], bytes);
            }
            if !report.dropped_video.is_empty() {
                ask_switch_points(&shared, report.dropped_video).await;
            }
            for peer in report.gone {
                Shared::lock(&shared.out_legs).remove(&peer);
                Shared::lock(&shared.alm).on_child_link_down(&peer);
            }
            for peer in report.stalled {
                fall_back_stalled_leg(&shared, &peer).await;
            }
            if Shared::lock(&shared.pending_roll).is_some() {
                shared.roll_check.notify_one();
            }
            if !report.pending {
                break;
            }
            tokio::time::sleep(owed_drain_pause(&shared, &owed_legs)).await;
        }
    }
}

/// R14/R15 — a make-before-break roll switches the moment every leg holds
/// its new key, not at the next watch tick: a member joining during the
/// roll can open only the new epoch, and waited up to a tick (250 ms) for
/// its first audio. A room that moved again, the bound and an urgent ask
/// stay with the tick's [`roll_if_moved`].
async fn roll_watch(shared: Arc<Shared>) {
    loop {
        shared.roll_check.notified().await;
        if shared.ended.load(Ordering::Relaxed) {
            return;
        }
        if let Err(CallError::CallEnded(_)) = switch_if_held(&shared).await {
            return;
        }
    }
}

/// [`roll_watch`]'s check: the pending roll's key owed on no leg, at the
/// room's current epoch, switches now.
async fn switch_if_held(shared: &Arc<Shared>) -> Result<(), CallError> {
    let Some(to) = Shared::lock(&shared.pending_roll).as_ref().map(|p| p.to.0) else {
        return Ok(());
    };
    if shared.room_group.epoch().await != to {
        return Ok(());
    }
    let mut publisher = shared.publisher.lock().await;
    let from = publisher.epoch().0;
    let stream = Shared::lock(&shared.own_key).stream;
    if publisher.dispatcher_mut().owes_key(stream, to) {
        return Ok(());
    }
    let Some(p) = Shared::lock(&shared.pending_roll).take_if(|p| p.to.0 == to) else {
        return Ok(());
    };
    shared.count(crate::observability::AV_CALL_ROLL_SWITCH_HELD);
    tracing::info!(
        room = %shared.room,
        from,
        to,
        waited_ms = p.since.elapsed().as_millis(),
        "call: make-before-break roll switches, every leg holds the new key (R14)"
    );
    switch_epoch(shared, publisher, from, p.to, p.dek, p.own_key, false).await
}

/// R13 — wait (never under the publisher lock) until no leg is owed
/// anything, or `ceiling`: what a leave owes its legs reaches their Channels
/// from the owed drain before the leave reads its Channel marks.
async fn await_owed_drained(shared: &Arc<Shared>, ceiling: Duration) {
    let until = Instant::now() + ceiling;
    while Instant::now() < until && shared.publisher.lock().await.dispatcher_mut().has_owed() {
        shared.owed_notify.notify_one();
        tokio::time::sleep(PATIENT_RETRY).await;
    }
}

/// R14 — the owed drain's pause: a Channel window frees within about one
/// RTT, so a quarter of the owed legs' smoothed RTT, clamped to 1–5 ms (the
/// shortest owed leg sets it); 5 ms for a leg with no RTT yet.
fn owed_drain_pause(shared: &Shared, owed: &[String]) -> Duration {
    let legs = Shared::lock(&shared.out_legs);
    owed.iter()
        .map(|p| {
            legs.get(p)
                .and_then(|l| shared.transport.av_link_stats(&l.link_id))
                .and_then(|st| st.srtt_ms)
                .map_or(PATIENT_RETRY, |srtt| {
                    Duration::from_secs_f64((srtt / 4.0).max(0.0) / 1000.0)
                        .clamp(Duration::from_millis(1), PATIENT_RETRY)
                })
        })
        .min()
        .unwrap_or(PATIENT_RETRY)
}

/// R13 — video an owed queue dropped (full, or aged past the receiver's
/// stale budget): each `(leg, stream, codec, layer)` needs a switch point,
/// asked for by the existing mechanism, as if the leg had asked
/// (`KEYFRAME_REQUEST`: raised to the app for an own stream, coalesced and
/// sent up for a relayed one).
async fn ask_switch_points(
    shared: &Arc<Shared>,
    dropped: Vec<(
        String,
        StreamId,
        u8,
        crate::transport::realtime_av::ChunkLayer,
    )>,
) {
    use crate::transport::realtime_av_alm::controller::wire::KeyframeRequest;
    let mut seen = std::collections::HashSet::new();
    for (leg, stream, codec_id, layer) in dropped {
        if !seen.insert((leg.clone(), stream, codec_id, layer)) {
            continue;
        }
        let r = KeyframeRequest {
            stream,
            codec_id,
            layer,
            since: None,
            cold: false,
        };
        let published_last = Shared::lock(&shared.frame_seqs)
            .get(&(stream, codec_id, layer))
            .map(|next| next.wrapping_sub(1));
        let received_last = Shared::lock(&shared.newest_frame_seq)
            .get(&(stream, codec_id, layer))
            .copied();
        let (out, event) =
            Shared::lock(&shared.alm).on_keyframe_request(&leg, r, published_last, received_last);
        if let Some(e) = event {
            shared.emit(e);
        }
        send_alm(shared, out).await;
    }
}

/// R13 — a leg whose owed work made no progress for the stalled-leg rule:
/// handled as that rule handles a stalled direct leg
/// (`ReticulumTransport::fall_back_from_direct`, counted
/// `direct_link_leg_fell_back`): its path is retired if punched and the leg
/// closed, and the member is dialled again.
async fn fall_back_stalled_leg(shared: &Arc<Shared>, peer: &str) {
    let Some(leg) = Shared::lock(&shared.out_legs).remove(peer) else {
        return;
    };
    tracing::info!(
        peer = %peer,
        link = %hex::encode(leg.link_id),
        "call leg: owed work made no progress for the stalled-leg rule — closed (R13)"
    );
    shared
        .publisher
        .lock()
        .await
        .remove_subscriber(&peer.to_owned());
    Shared::lock(&shared.alm).on_child_link_down(peer);
    shared
        .transport
        .fall_back_from_direct(leg.link_id, leg.anchor)
        .await;
}

/// Follow the room: roll when its epoch moves, keep every member's leg up.
async fn watch_loop(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(WATCH_TICK);
    let mut n: u64 = 0;
    let mut sent_expired: HashMap<[u8; 16], LegCounters> = HashMap::new();
    loop {
        tick.tick().await;
        if shared.ended.load(Ordering::Relaxed) {
            return;
        }
        n = n.wrapping_add(1);
        if n.is_multiple_of(ATTENDANCE_EVERY_TICKS) {
            announce_attendees(&shared).await;
        }
        if n.is_multiple_of(reannounce_ticks()) {
            let s = Arc::clone(&shared);
            tokio::spawn(async move { reannounce(&s).await });
        }
        if let Err(CallError::CallEnded(_)) = roll_if_moved(&shared).await {
            return;
        }
        reconcile_legs(&shared);
        let _ = apply_pending_replace(&shared, false).await;
        alm_tick(&shared, &mut sent_expired).await;
        settle_ends(&shared);
        shared.keys.sweep();
        check_lost(&shared);
        update_leg_states(&shared);
        update_budget(&shared);
    }
}

/// The largest frame plaintext one own chunk carries now: the smallest
/// over this node's own legs ([`Call::chunk_plaintext_budget`]).
fn own_budget(shared: &Shared) -> Option<usize> {
    let legs: Vec<(String, OutLeg)> = Shared::lock(&shared.out_legs)
        .iter()
        .map(|(m, l)| (m.clone(), l.clone()))
        .collect();
    legs.iter()
        .map(|(member, l)| {
            let limit = shared.transport.av_link_limits(&l.link_id).map_or(
                l.channel_limit,
                |(channel, datagram)| {
                    if l.media.uses_datagrams() {
                        datagram
                    } else {
                        channel
                    }
                },
            );
            limit.saturating_sub(
                AV_CHUNK_WIRE_OVERHEAD + CHUNK_TRAILER_LEN + hop_v3_overhead(shared, member),
            )
        })
        .min()
}

/// The leaves a call last resolved, and the `(member, person)` pairs they
/// resolved to.
type Resolved = (Vec<String>, Vec<(String, String)>);

/// v45.1 — a budget that settled: the value to raise (`None`: no leg).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settled(Option<u32>);

/// v45.1 — the [`CallEvent::BudgetChanged`] debounce (§h C). At start
/// `raised` is `None` ("no leg"), so the first raise is the first leg's
/// budget once it held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BudgetWatch {
    /// The value last raised.
    raised: Option<u32>,
    /// The value read on the last tick, and on how many ticks in a row.
    reading: Option<u32>,
    held: u32,
}

impl BudgetWatch {
    /// One watch tick reading `now`: the value to raise, when it has held
    /// [`BUDGET_SETTLE_TICKS`] ticks in a row and differs from the last one
    /// raised. A value that comes back before then raises nothing.
    fn tick(&mut self, now: Option<u32>) -> Option<Settled> {
        if self.held > 0 && self.reading == now {
            self.held = self.held.saturating_add(1);
        } else {
            self.reading = now;
            self.held = 1;
        }
        if self.held >= BUDGET_SETTLE_TICKS && self.raised != now {
            self.raised = now;
            Some(Settled(now))
        } else {
            None
        }
    }
}

/// v45.1 — raise [`CallEvent::BudgetChanged`] when the budget settled on a
/// new value (§h C). On the watch tick.
fn update_budget(shared: &Arc<Shared>) {
    let now = own_budget(shared).map(|b| u32::try_from(b).unwrap_or(u32::MAX));
    let raise = Shared::lock(&shared.budget_watch).tick(now);
    if let Some(Settled(frame_budget_bytes)) = raise {
        shared.emit(CallEvent::BudgetChanged { frame_budget_bytes });
    }
}

/// v45.1 — one member's next [`LegState`]: `up` is "linked either way, or
/// heard on some path within the suspect silence"; `ever_up` whether it was
/// ever `Up` in this call; `handover` whether this node is inside a handover
/// window (call-path-design's 45.1-handover.md §2.2 item 4), where a member
/// being re-dialled reads `Connecting`, not `Lost`. Once the window closes, a
/// member that was up and is still unreachable reads `Lost`.
const fn next_leg_state(
    prev: Option<LegState>,
    ever_up: bool,
    up: bool,
    handover: bool,
) -> LegState {
    match (prev, up, handover) {
        (_, true, _) => LegState::Up,
        (_, false, true) => LegState::Connecting,
        (None | Some(LegState::Connecting), false, false) => {
            if ever_up {
                LegState::Lost
            } else {
                LegState::Connecting
            }
        }
        (Some(LegState::Up | LegState::Lost), false, false) => LegState::Lost,
    }
}

/// v45.1 — what [`update_leg_states`] keeps per member.
#[derive(Debug, Default)]
struct LegBook {
    states: BTreeMap<String, LegState>,
    ever_up: std::collections::BTreeSet<String>,
}

/// v45.1 — each member's [`LegState`] from what the call already holds
/// (`docs/design/45.1-call-recovery.md` §d): linked either way (the test
/// [`check_lost`] uses), or its media heard on some path within the
/// selector's suspect silence. One [`CallEvent::LegState`] per change; a
/// member that left the room is forgotten without one.
fn update_leg_states(shared: &Arc<Shared>) {
    let members: Vec<String> = Shared::lock(&shared.members)
        .iter()
        .filter(|m| **m != shared.own)
        .cloned()
        .collect();
    let linked: std::collections::BTreeSet<String> = {
        let outs = Shared::lock(&shared.out_legs);
        let ins = Shared::lock(&shared.in_links);
        outs.keys().chain(ins.values()).cloned().collect()
    };
    let heard: std::collections::BTreeSet<String> = {
        let a = Shared::lock(&shared.alm);
        let within = a.suspect_silence_ms();
        members
            .iter()
            .filter(|m| a.heard_from(m, within))
            .cloned()
            .collect()
    };
    let handover = Shared::lock(&shared.handover_until).is_some_and(|t| Instant::now() < t);
    let mut changed = Vec::new();
    {
        let mut book = Shared::lock(&shared.leg_states);
        let LegBook { states, ever_up } = &mut *book;
        states.retain(|m, _| members.contains(m));
        ever_up.retain(|m| members.contains(m));
        for m in &members {
            let up = linked.contains(m) || heard.contains(m);
            let now = next_leg_state(states.get(m).copied(), ever_up.contains(m), up, handover);
            if now == LegState::Up {
                ever_up.insert(m.clone());
            }
            if states.insert(m.clone(), now) != Some(now) {
                changed.push((m.clone(), now));
            }
        }
    }
    for (member, state) in changed {
        shared.emit(CallEvent::LegState { member, state });
    }
}

/// A fresh join nonce and the stream id it derives, drawn again on the
/// (2^-40) chance its first bytes read as a binding part or a C3 frame.
fn fresh_stream(room: &str, own_key_id: &str) -> Result<([u8; 32], StreamId), CallError> {
    let mut join_nonce = [0u8; 32];
    loop {
        ciris_crypto::random::fill(&mut join_nonce)
            .map_err(|e| CallError::Plumbing(format!("join nonce: {e}")))?;
        let stream = call_stream_id(room, own_key_id, &join_nonce);
        if !collides_with_binding_part(stream) && !collides_with_control_frame(stream) {
            return Ok((join_nonce, stream));
        }
    }
}

/// v45 — switch to a minted replacement once its overlap passed (or at
/// once, `force`): the publisher publishes the new stream from its next
/// chunk, and the old one stops.
async fn apply_pending_replace(shared: &Arc<Shared>, force: bool) -> Result<(), CallError> {
    let due = Shared::lock(&shared.pending_replace)
        .as_ref()
        .is_some_and(|p| force || p.ready.load(Ordering::Acquire));
    if !due {
        return Ok(());
    }
    let mut publisher = shared.publisher.lock().await;
    let Some(p) = Shared::lock(&shared.pending_replace).take() else {
        return Ok(());
    };
    let new = p.own_key.stream;
    let keep = publisher
        .replace_room_stream(new, p.dek)
        .await
        .map_err(|e| CallError::Plumbing(e.to_string()))?;
    let old = std::mem::replace(&mut *Shared::lock(&shared.own_key), p.own_key).stream;
    Shared::lock(&shared.alm).replace_own_stream(new);
    drop(publisher);
    tracing::info!(
        old = %crate::transport::realtime_av::stream_label(old),
        new = %crate::transport::realtime_av::stream_label(new),
        "CALL STREAM REPLACED: this node now publishes the new stream (v45)"
    );
    if let KeepOutcome::Refused(r) = keep {
        shared.emit(CallEvent::KeepRefused {
            epoch: r.epoch,
            reason: r.kind,
        });
    }
    Ok(())
}

/// v45 — one installed binding's word on attendance (see
/// [`Attendance::on_bound`]), its events emitted. Another attendee's signed
/// end waits for its verdict ([`settle_ends`]).
fn on_bound(shared: &Arc<Shared>, b: &StreamKeyBinding) {
    if b.end.is_some() && b.publisher != shared.own {
        Shared::lock(&shared.attendance).defer_end(b, Instant::now());
        return;
    }
    let old_publisher = b.replaces.and_then(|old| {
        Shared::lock(&shared.alm)
            .bound_publisher_of(old)
            .map(str::to_owned)
    });
    let present = shared.auth.heard(b.stream);
    let truncated = b.end.is_some() && settle_truncation(shared, b.stream);
    let events = Shared::lock(&shared.attendance).on_bound(
        &shared.own,
        b,
        old_publisher.as_deref(),
        present,
        truncated,
    );
    for e in events {
        if let CallEvent::StreamReplaced { old, new, .. } = &e {
            Shared::lock(&shared.alm).forget_replaced_stream(*old, *new);
        }
        tracing::info!(event = ?e, "call: attendance (v45)");
        shared.emit(e);
    }
}

/// v45 — the truncation verdict on `stream`'s signed end, counted.
fn settle_truncation(shared: &Arc<Shared>, stream: StreamId) -> bool {
    let truncated = shared.auth.settle_end(stream);
    if truncated {
        shared.count(crate::observability::AV_CALL_STREAM_TRUNCATED);
    }
    truncated
}

/// v45 — every held signed end whose verdict is due: the attendee left,
/// truncated only if a chunk up to its `final_seq` is still missing once
/// [`END_VERDICT_AFTER`] passed (presence too is read then, so a stream
/// whose first chunks came in that window still counts as heard).
fn settle_ends(shared: &Arc<Shared>) {
    let due = Shared::lock(&shared.attendance).due_ends(Instant::now());
    for b in due {
        let present = shared.auth.heard(b.stream);
        let truncated = settle_truncation(shared, b.stream);
        let events =
            Shared::lock(&shared.attendance).on_bound(&shared.own, &b, None, present, truncated);
        for e in events {
            tracing::info!(event = ?e, "call: attendance (v45)");
            shared.emit(e);
        }
    }
}

/// v45 — every stream of `key_id` left the call for `cause`: once.
fn attendee_left(shared: &Arc<Shared>, key_id: &str, cause: LeaveCause) {
    let e = Shared::lock(&shared.attendance).leave_all(key_id, cause, |s| shared.auth.heard(s));
    if let Some(e) = e {
        tracing::info!(event = ?e, "call: attendance (v45)");
        shared.emit(e);
    }
}

/// v45 — `Lost`: an attendee with no leg up (neither this node's leg to it
/// nor its link to this node) for [`ATTENDEE_LOST_AFTER`], whose streams
/// have all been silent on every path that long, and no signed end seen.
fn check_lost(shared: &Arc<Shared>) {
    let now = Instant::now();
    let attendees: Vec<(String, Vec<StreamId>)> = Shared::lock(&shared.attendance)
        .streams
        .iter()
        .map(|(k, s)| (k.clone(), s.clone()))
        .collect();
    let bound_ms = u64::try_from(ATTENDEE_LOST_AFTER.as_millis()).unwrap_or(u64::MAX);
    for (key, streams) in attendees {
        let linked = Shared::lock(&shared.out_legs).contains_key(&key)
            || Shared::lock(&shared.in_links).values().any(|p| *p == key);
        let since = {
            let mut a = Shared::lock(&shared.attendance);
            if linked {
                a.unlinked_since.remove(&key);
                continue;
            }
            *a.unlinked_since.entry(key.clone()).or_insert(now)
        };
        if now.duration_since(since) < ATTENDEE_LOST_AFTER {
            continue;
        }
        let silent = {
            let a = Shared::lock(&shared.alm);
            streams.iter().all(|s| {
                a.stream_last_activity_ms(*s)
                    .is_none_or(|t| a.now_ms().saturating_sub(t) >= bound_ms)
            })
        };
        if silent {
            attendee_left(shared, &key, LeaveCause::Lost);
        }
    }
}

/// One ALM watch tick (stage 2): refresh C1's sender-side inputs from the
/// legs' link stats (queueing delay; timed frames that expired unconfirmed
/// count as drops), apply the service tier, run every selector and
/// admission (C2/C4/C6, the decision log), send the C3 frames they produced,
/// and report this call's load signals to the ladder.
/// One leg's cumulative leviculum counters as the last watch tick read them:
/// timed frames expired unconfirmed, and bytes the link proved delivered.
#[derive(Debug, Clone, Copy)]
struct LegCounters {
    expired: u64,
    delivered: u64,
}

async fn alm_tick(shared: &Arc<Shared>, sent_expired: &mut HashMap<[u8; 16], LegCounters>) {
    maybe_upgrade(shared).await;
    // §6.2 — the hold expires on time, not only when the next chunk comes:
    // a frame whose head was the last thing lost is dropped and counted.
    expire_held(shared);
    let legs: Vec<(String, [u8; 16])> = Shared::lock(&shared.out_legs)
        .iter()
        .map(|(p, l)| (p.clone(), l.link_id))
        .collect();
    for (peer, link) in &legs {
        let stats = shared.transport.av_link_stats(link);
        let expired = shared.transport.av_link_expired(link).sender;
        let delivered = stats.map_or(0, |st| st.bytes_delivered);
        let read = LegCounters { expired, delivered };
        let before = sent_expired.insert(*link, read).unwrap_or(read);
        let mut a = Shared::lock(&shared.alm);
        if let Some(st) = stats {
            a.set_leg_queue_ms(peer, st.queue_delay_ms());
        }
        // §5.1: what the link proved delivered is the uplink meter's rate.
        // A datagram leg proves nothing; its sends count as they leave
        // (`note_leg_outcomes`).
        a.on_delivered(delivered.saturating_sub(before.delivered));
        for _ in before.expired..expired {
            // An expired frame never reached the peer: a drop on this uplink.
            a.on_dropped(1_000);
        }
    }
    sent_expired.retain(|l, _| legs.iter().any(|(_, x)| x == l));
    send_recv_reports(shared);
    let tier = shared
        .load
        .as_ref()
        .map_or(crate::load_ladder::ServiceTier::FullOps, |l| l.tier());
    let c3_legs: Vec<String> = {
        let members = Shared::lock(&shared.members).clone();
        let outs = Shared::lock(&shared.out_legs);
        let ins = Shared::lock(&shared.in_senders);
        let a = Shared::lock(&shared.alm);
        members
            .into_iter()
            .filter(|m| (outs.contains_key(m) || ins.contains_key(m)) && a.speaks_c3(m))
            .collect()
    };
    // v45.1 — what this node itself took on each framed key, read before the
    // ALM lock (the two are never held together): a relay's trail up names
    // its own newest frame.
    let received_last = Shared::lock(&shared.newest_frame_seq).clone();
    let (out, events, labels, gaps, commit) = {
        let mut a = Shared::lock(&shared.alm);
        let mut out = a.set_tier(tier);
        out.extend(a.tick(&c3_legs));
        // v45.1 — keyframe asks folded in the last interval go out once.
        let (kf_out, kf_events) = a.keyframe_tick(|k| {
            received_last
                .get(&(k.stream, k.codec_id, k.chunk_layer()))
                .copied()
        });
        out.extend(kf_out);
        a.events.extend(kf_events);
        a.book_decisions();
        (
            out,
            std::mem::take(&mut a.events),
            std::mem::take(&mut a.labels),
            std::mem::take(&mut a.gaps),
            a.relay_commit_ratio(),
        )
    };
    for l in labels {
        shared.count(l);
    }
    if let Some(m) = &shared.metrics {
        for (cause, gap) in gaps {
            m.telemetry.observe_failover_gap(cause, gap);
        }
        let now = c3_legs.len() as u64;
        let before = shared.c3_reported.swap(now, Ordering::Relaxed);
        m.telemetry.move_c3_peers(before, now);
    }
    for e in events {
        shared.emit(e);
    }
    if let Some(load) = &shared.load {
        load.report(crate::load_ladder::EdgeLoadSignals {
            relay_commit_ratio: commit,
            av_queue_age_ms: shared.queue_age_ms.swap(0, Ordering::Relaxed),
            transit_pps_ratio: 0.0,
        });
    }
    send_alm(shared, out).await;
}

#[cfg(test)]
#[path = "av_call/tests.rs"]
mod tests;
