//! The room's relay tree: one [`RoomTree`] per call per node, sans-I/O.
//!
//! Events in ([`TreeIn`]), actions out ([`TreeOut`]), the clock passed in
//! (`now_ms`, the call's own monotonic clock), randomness a seeded
//! [`SplitMix64`], so a field log replays. The inner [`AlmState`] is the old
//! per-call ALM state, lifted: it keeps every table bounded by the room and
//! returns frames instead of sending them.
//!
//! What it runs:
//!
//! - **This node's stream, as parent 0**: an [`Admission`] (C2) answering the
//!   other members' `SUBSCRIBE`s. A publisher starts at
//!   [`PUBLISHER_INITIAL_PROBE`] direct children into an unmeasured uplink
//!   and widens one step a clean window while members wait (G8 slow
//!   start: the rest hear it through the first child meanwhile); measured
//!   congestion, or an uplink-stall verdict, sheds the most recent
//!   subscribers to member relays (T7) and holds the probe
//!   [`STALL_PROBE_HOLD_MS`].
//! - **Every other member's stream, as subscriber**: a [`ParentSelector`]
//!   (C4/C6) choosing among the publisher itself and the members that
//!   forward it, from their `OFFER`s. Room membership gates candidacy
//!   (CC 5.4.6 / 6.1.6: tree nodes are members). When the publisher cannot
//!   reach this node directly (hard NAT, a failed punch), it simply never
//!   offers here, and the roster members that hear it ARE the candidates.
//! - **Streams this node forwards** (when it offers relay): an [`Admission`]
//!   per stream, with its upstream view refreshed after every selector
//!   decision, so a relay that just lost its parent refuses before a peer in
//!   the same failover wave lands on it.
//!
//! The selector's warm standby is the base/audio layer only; a forwarder
//! sends a standby child only base-layer and codec-opaque (audio) chunks.
//!
//! Members are [`MemberIx`]: the index in the room's roster. Ranks hash the
//! index (RM4, the movers and the over-commit shed must agree across
//! members), so every member must build its roster in the same order: sorted
//! by key id. The wire carries ancestors as 16-byte id hashes, which the
//! roster view maps back.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use super::msg::{
    self, CallFrame, CallFrameOwned, Offer as WireOffer, Refuse, Shed, StampFields, Subscribe,
    MAX_ANCESTORS, MAX_ANCESTORS_47, OFFER_FORWARDING, OFFER_RELAYS, STAMP_LEN,
    SUBSCRIBE_FORWARD_CAPABLE, SUBSCRIBE_NO_PICTURE,
};
use super::rxmove::{self, LatencyFloor, Reading};
use super::selector::OFFER_IS_LIFE_MS;
use super::{
    layer_cap_admits, renumber_keys, Admission, AdmitDecision, ChunkPos, ControlFrame, ControlMsg,
    ControllerConfig, DecisionKind, DecisionLog, EgressMeter, EgressWindow, Layer, LayerPolicy,
    MemberIx, ParentSelector, PathChunk, RefuseReason, Role, SelectorAction, ShedReason,
    SplitMix64, StreamId, SubscribeRequest, CODEC_OPAQUE,
};
use crate::load_ladder::ServiceTier;

/// The budget a media chunk may age end to end before a receiver drops it
/// (row AGE; the old `MEDIA_STALE_BUDGET`).
pub const MEDIA_STALE_BUDGET: Duration = Duration::from_millis(800);

/// Row AGE — whether a chunk whose latency reads `latency_ms` above its AGE
/// floor is stale: past [`MEDIA_STALE_BUDGET`]. The floor is the least
/// `now − source_ts` this receiver has seen for the stream in this epoch
/// (RM1), so a skew between the hosts is in the floor, not the latency.
#[must_use]
pub fn is_stale_end_to_end(latency_ms: Option<i64>) -> bool {
    let budget = i64::try_from(MEDIA_STALE_BUDGET.as_millis()).unwrap_or(i64::MAX);
    latency_ms.is_some_and(|l| l > budget)
}

/// 45.3 (R31) — the latest a stale chunk may be (ms above the stream's
/// floor) and still excuse its carrier's silence: past it, a relay could be
/// living on a stock of old chunks long after the publisher recovered.
pub(super) const STALE_WITNESS_CAP_MS: u64 = 6_000;

/// How often a forwarder offers each stream it can serve.
pub(super) const OFFER_EVERY_MS: u64 = 1_000;
/// The publisher's starting probe allowance, in streams (G8 slow start): an
/// unmeasured uplink takes two copies first (a three-person room is the full
/// mesh it was), and the probe widens while members wait for it. Full fan-out from the first
/// chunk overloaded a capped uplink at once (the 45.1.9 matrix: 250 kbit
/// against three copies of ~190).
pub(super) const PUBLISHER_INITIAL_PROBE: u64 = 2;
/// G8 — after an uplink-stall verdict, how long nothing widens this node's
/// rooms (`Admission::hold_probe`).
pub(super) const STALL_PROBE_HOLD_MS: u64 = 10_000;
/// How long nothing widens this node's rooms after the far ends last said
/// its line has no room ([`TreeIn::NoRoom`]): two of the meter's windows, the
/// clean time a widening waits for anyway.
pub(super) const NO_ROOM_HOLD_MS: u64 = 2_000;
/// Row B1b — under a latched stall verdict, how often a member that holds no
/// commitment here is sent this node's offers (the leg's liveness minimum).
pub(super) const STALL_NONCHILD_OFFER_MS: u64 = 2_000;
/// Row B2 — the longest a non-child's offer interval stretches under the
/// budget (the model accepts ~3.5 s of dead detection on such a leg).
pub(super) const STALL_NONCHILD_OFFER_MAX_MS: u64 = 3_500;
/// Row B2 — what one sealed offer costs on the wire beyond its plaintext
/// (E1 link seal, the Channel and RNS headers), for the budget's arithmetic.
const OFFER_WIRE_OVERHEAD: usize = 120;

/// Row B2, the transition: latched verdict → this node's periodic control
/// (its offers) stays within ¼ of what the uplink carries beyond one media
/// copy (`ceiling − one`, the admission's measured ceiling). Children and
/// parents keep 1 s (F14a); the non-children's interval stretches from
/// [`STALL_NONCHILD_OFFER_MS`] up to [`STALL_NONCHILD_OFFER_MAX_MS`] to fit
/// what is left. Unmeasured: the 2 s minimum.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub(super) fn stall_offer_interval_ms(
    ceiling_bps: Option<f64>,
    one_copy_bps: u64,
    offer_len: usize,
    keep: usize,
    rest: usize,
) -> u64 {
    let Some(c) = ceiling_bps else {
        return STALL_NONCHILD_OFFER_MS;
    };
    let budget = ((c - one_copy_bps as f64) / 4.0).max(0.0);
    let bits = ((offer_len + OFFER_WIRE_OVERHEAD) * 8) as f64;
    let left = budget - keep as f64 * bits;
    if rest == 0 {
        return STALL_NONCHILD_OFFER_MS;
    }
    if left <= 0.0 {
        return STALL_NONCHILD_OFFER_MAX_MS;
    }
    let ms = (rest as f64 * bits * 1000.0 / left).ceil() as u64;
    ms.clamp(STALL_NONCHILD_OFFER_MS, STALL_NONCHILD_OFFER_MAX_MS)
}
/// G8 slow start — how long a member refused for room still gets the
/// publisher's chunks: two offer periods, so a child's OFFER has reached it
/// and it has moved before the bridge ends.
pub(super) const SLOW_START_BRIDGE_MS: u64 = 2 * OFFER_EVERY_MS;
/// How long a member that has not yet chosen a parent for this node's
/// stream keeps receiving it (the join gap: join jitter + one offer + one
/// round trip). Past it, a peer that chose nothing gets nothing.
pub(super) const PROVISIONAL_MS: u64 = 10_000;
/// How long a member whose viewer shows a stream waits for somebody to offer
/// it before it asks a neighbour to take the stream. Where the stream's
/// publisher is a neighbour, its offer comes within [`OFFER_EVERY_MS`], and the
/// wait is longer by that. A member that takes the stream for a neighbour and
/// is not next to its publisher asks on at once.
pub(super) const WANT_AFTER_MS: u64 = 500;
/// How often it asks again while nobody offers the stream.
pub(super) const WANT_EVERY_MS: u64 = 1_000;
/// How long a neighbour's ask holds here: three of its asks may be lost.
pub(super) const WANT_HOLDS_MS: u64 = 3 * WANT_EVERY_MS + 500;
/// In a call larger than one cell: how long a stream that this node's viewer
/// shows may go without any neighbour offering it before the node asks for a
/// link to the stream's publisher ([`TreeOut::WantLink`]). By then the
/// neighbours toward the publisher have been asked five times; where they
/// relay, the stream came long before (within 2.5 s at 101 members). They do
/// not where they are devices that pass nothing on, and then no ask finds a
/// way: the stream is taken from its publisher, as in a call of one cell.
pub(super) const LINK_AFTER_MS: u64 = 5_000;
/// How often it says so again while the stream is still offered by nobody: the
/// word may be lost on the way to the node, and a link may fail to come up.
pub(super) const LINK_EVERY_MS: u64 = 5_000;
/// Members remembered as having sent a stream's binding.
const VIA_MAX: usize = 8;
/// In a call larger than one cell: the streams this node passes on that it
/// offers, in one offer period, to a member that neither takes them here nor
/// asked for them. They go in turn, so a member hears of every stream its
/// neighbour carries, a few a second; one it needs now it asks for. Without
/// the limit a member that shows 49 streams offered each of them to each of
/// its twenty links every second.
pub(super) const UNASKED_OFFERS: usize = 4;
/// How long after a link came up its end counts as one that says nothing of its
/// asks. What an end carries and asks is its first word on a link; until it is
/// here, the end is of no build yet.
pub(super) const OLDER_AFTER_MS: u64 = 2_000;
/// The floor a measured stream rate is never priced below (bits/s).
const MIN_STREAM_BPS: f64 = 16_000.0;
/// The floor a measured audio rate is never priced below (bits/s).
const MIN_AUDIO_BPS: f64 = 8_000.0;
/// Chunks remembered per stream for the forwarding dedupe.
const FORWARD_DEDUPE: usize = 512;

/// The forwarding dedupe of one stream: the `(epoch, seq)` set and its order.
type SeenRing = (BTreeSet<(u64, u64)>, VecDeque<(u64, u64)>);

/// One control frame to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// The member it goes to.
    pub to: MemberIx,
    /// The frame.
    pub frame: CallFrameOwned,
}

/// The roster's id hashes: the 16-byte form an OFFER names its ancestors
/// by, both ways. Rebuilt whenever the roster changes.
#[derive(Debug, Clone, Default)]
pub struct Hashes {
    by_ix: BTreeMap<MemberIx, [u8; 16]>,
    by_hash: BTreeMap<[u8; 16], MemberIx>,
}

impl Hashes {
    /// The table for `members` (`(index, SHA-256(key id)[..16])`).
    #[must_use]
    pub fn new(members: &[(MemberIx, [u8; 16])]) -> Self {
        Self {
            by_ix: members.iter().copied().collect(),
            by_hash: members.iter().map(|(m, h)| (*h, *m)).collect(),
        }
    }
}

/// `msg` of `stream` as the frame it travels in. An ancestor with no hash in
/// the roster (it left) is dropped from the ancestry; an ancestry longer than
/// [`MAX_ANCESTORS`] is cut (a member that offers is at most 4 deep).
fn frame(h: &Hashes, stream: StreamId, msg: &ControlMsg<MemberIx>) -> CallFrameOwned {
    match msg {
        ControlMsg::Subscribe(r) => {
            let l = r.layers.unwrap_or(LayerPolicy::UNCAPPED);
            let forward = if r.forward_capable {
                SUBSCRIBE_FORWARD_CAPABLE
            } else {
                0
            };
            let no_picture = if l.no_picture {
                SUBSCRIBE_NO_PICTURE
            } else {
                0
            };
            CallFrameOwned::Subscribe(Subscribe {
                stream,
                role: r.role,
                flags: forward | no_picture,
                max_spatial: l.max_spatial,
                max_temporal: l.max_temporal,
                max_quality: l.max_quality,
            })
        }
        ControlMsg::Unsubscribe { .. } => CallFrameOwned::Unsubscribe(stream),
        ControlMsg::Decision(AdmitDecision::Admit { role }) => CallFrameOwned::Admit(stream, *role),
        ControlMsg::Decision(AdmitDecision::Refuse {
            reason,
            retry_after_ms,
        }) => CallFrameOwned::Refuse(Refuse {
            stream,
            reason: *reason,
            retry_after_ms: u32::try_from(*retry_after_ms).unwrap_or(u32::MAX),
        }),
        ControlMsg::Shed { reason } => CallFrameOwned::Shed(Shed {
            stream,
            reason: *reason,
        }),
        ControlMsg::Offer(o) => CallFrameOwned::Offer(WireOffer {
            stream,
            depth: o.depth,
            flags: if o.forwarding { OFFER_FORWARDING } else { 0 },
            headroom_bps: o.headroom_bps,
            fwd_headroom_bps: o.forwarder_headroom_bps,
            upstream_latency_ms: o.upstream_latency_ms,
            estimate_age_ms: 0,
            ancestors: o
                .ancestry
                .iter()
                .filter_map(|a| h.by_ix.get(a).copied())
                .take(MAX_ANCESTORS)
                .collect(),
        }),
    }
}

/// The control message a frame carries, from `from`. `None` for a frame that
/// is not a tree message (a binding, a stamp) and for an OFFER naming an
/// ancestor outside the roster: with its ancestry unreadable the loop check
/// is blind, so it is refused (the offerer offers again within a second).
fn unframe(
    h: &Hashes,
    from: MemberIx,
    f: &CallFrame<'_>,
) -> Option<(StreamId, ControlMsg<MemberIx>)> {
    Some(match f {
        CallFrame::Subscribe(s) => {
            let l = if s.flags & SUBSCRIBE_NO_PICTURE != 0 {
                LayerPolicy::SOUND_ONLY
            } else {
                LayerPolicy::upto(s.max_spatial, s.max_temporal, s.max_quality)
            };
            (
                s.stream,
                ControlMsg::Subscribe(SubscribeRequest {
                    subscriber: from,
                    role: s.role,
                    forward_capable: s.flags & SUBSCRIBE_FORWARD_CAPABLE != 0,
                    layers: (l != LayerPolicy::UNCAPPED).then_some(l),
                }),
            )
        }
        CallFrame::Unsubscribe(s) => (*s, ControlMsg::Unsubscribe { subscriber: from }),
        CallFrame::Admit(s, role) => (
            *s,
            ControlMsg::Decision(AdmitDecision::Admit { role: *role }),
        ),
        CallFrame::Refuse(r) => (
            r.stream,
            ControlMsg::Decision(AdmitDecision::Refuse {
                reason: r.reason,
                retry_after_ms: u64::from(r.retry_after_ms),
            }),
        ),
        CallFrame::Shed(s) => (s.stream, ControlMsg::Shed { reason: s.reason }),
        CallFrame::Offer(o) => {
            let mut ancestry = Vec::with_capacity(o.ancestors.len());
            for a in &o.ancestors {
                ancestry.push(*h.by_hash.get(a)?);
            }
            (
                o.stream,
                ControlMsg::Offer(super::Offer {
                    from,
                    depth: o.depth,
                    ancestry,
                    headroom_bps: o.headroom_bps,
                    forwarder_headroom_bps: o.fwd_headroom_bps,
                    upstream_latency_ms: o.upstream_latency_ms,
                    forwarding: o.flags & OFFER_FORWARDING != 0,
                }),
            )
        }
        CallFrame::Binding(_) | CallFrame::Stamp(_) => return None,
    })
}

/// 45.3 (R29) — a relayed stream's latest verified STAMP frame.
#[derive(Debug, Clone)]
struct RelayedStamp {
    /// When it was verified here (call ms).
    at_ms: u64,
    /// The STAMP frame, byte for byte as received.
    frame: Box<[u8; STAMP_LEN]>,
    /// 45.4 — its `(epoch, last_sealed_seq)`.
    sealed: (u64, u64),
}

/// A stream's measured rate: bits/s over 1 s windows, EWMA. It is counted
/// from the stream's first chunk: the time before it says nothing of the
/// stream, and averaged in it made a stream that had just begun look a third
/// of what it was, and a half a second later, so that a node took it for
/// two copies where its line carried one.
#[derive(Debug, Clone, Default)]
struct Rate {
    win_full: u64,
    win_audio: u64,
    since_ms: u64,
    full_bps: f64,
    audio_bps: f64,
    windows: u32,
}

impl Rate {
    fn add(&mut self, now_ms: u64, bytes: u64, audio: bool) {
        if self.windows == 0 && self.win_full == 0 {
            // The first chunk: the first window begins here.
            self.since_ms = now_ms;
        }
        self.win_full += bytes;
        if audio {
            self.win_audio += bytes;
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn roll(&mut self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.since_ms);
        if dt < 1_000 {
            return false;
        }
        if self.windows == 0 && self.win_full == 0 {
            // Nothing of the stream yet: it is priced at the least, as
            // before, and this second is no window of it.
            self.since_ms = now_ms;
            return true;
        }
        let secs = dt as f64 / 1_000.0;
        let full = self.win_full as f64 * 8.0 / secs;
        let audio = self.win_audio as f64 * 8.0 / secs;
        let a = if self.windows == 0 { 1.0 } else { 0.3 };
        self.full_bps = a * full + (1.0 - a) * self.full_bps;
        self.audio_bps = a * audio + (1.0 - a) * self.audio_bps;
        self.windows += 1;
        self.win_full = 0;
        self.win_audio = 0;
        self.since_ms = now_ms;
        true
    }

    /// `(stream_bps, standby_bps)` to price commitments at.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn costs(&self) -> (u64, u64) {
        let full = self.full_bps.max(MIN_STREAM_BPS);
        let audio = self.audio_bps.max(MIN_AUDIO_BPS).min(full);
        (full as u64, audio as u64)
    }
}

/// How deep a stream may be in a call of `members`. A call larger than one cell
/// links a part of its pairs, and a stream has farther to go.
fn depth_of(members: usize) -> u8 {
    if many_cells(members) {
        super::DEPTH_MANY_CELLS
    } else {
        super::DEPTH_ONE_CELL
    }
}

/// Whether a call of `members` is larger than one cell
/// ([`crate::call::cut::CELL`]): its members link to a part of the others.
fn many_cells(members: usize) -> bool {
    members > crate::call::cut::CELL
}

/// A neighbour's ask to take a stream for it.
#[derive(Debug, Clone, Copy)]
struct Want {
    /// It holds until then.
    until: u64,
    /// How many members the ask had passed.
    hops: u8,
    /// The stream was offered to the asker since.
    offered: bool,
}

/// A stream this node needs and has no parent for.
#[derive(Debug, Clone, Copy)]
struct Asking {
    /// Since when.
    since: u64,
    /// When a neighbour was last asked to take it; 0: never.
    last: u64,
    /// How often one was asked.
    sent: u32,
    /// Who was asked last.
    to: Option<MemberIx>,
}

/// One stream's parents, as this node chose them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlmParents {
    /// The stream.
    pub stream: StreamId,
    /// Its publisher, once known.
    pub publisher: Option<MemberIx>,
    /// The primary parent (full stream).
    pub primary: Option<MemberIx>,
    /// The warm standby (base/audio).
    pub standby: Option<MemberIx>,
    /// Primary changes after the first join.
    pub parent_changes: u64,
}

/// What a relay forwarded to one child node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayedTo {
    /// The child node.
    pub child: MemberIx,
    /// Bytes forwarded to it (each chunk's sealed size on the wire).
    pub bytes: u64,
    /// Chunks forwarded to it.
    pub chunks: u64,
    /// The streams forwarded to it.
    pub streams: Vec<StreamId>,
}

/// What the tree counted on a call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlmCounts {
    /// Control frames sent.
    pub c3_sent: u64,
    /// Control frames received and applied.
    pub c3_received: u64,
    /// Control frames that were refused as malformed (an OFFER naming an
    /// ancestor outside the roster).
    pub c3_malformed: u64,
    /// Subscribes this node admitted.
    pub admitted: u64,
    /// Subscribes this node refused, by token.
    pub refused: BTreeMap<&'static str, u64>,
    /// Subscribers this node shed.
    pub shed: u64,
    /// Chunks this node forwarded as an admitted media parent.
    pub forwarded: u64,
    /// Media frames dropped by age before they were opened (C5).
    pub stale_dropped: u64,
    /// Legs shed to the base layer under congestion (C5).
    pub legs_shed_to_base: u64,
    /// `OFFER`s claiming depth 0 from anyone but the stream's publisher, or
    /// before its binding arrived, dropped.
    pub offers_refused: u64,
    /// Bytes this node forwarded as a media parent (each chunk's sealed
    /// size), to every child.
    pub relayed_bytes: u64,
}

/// The room's tree state (see the module docs).
#[allow(clippy::struct_excessive_bools)] // independent switches, each its own lever
pub(super) struct AlmState {
    me: MemberIx,
    cfg: ControllerConfig,
    /// The call's monotonic clock (ms), set by the caller before each event.
    pub(super) now: u64,
    /// The roster's id hashes (ancestry on the wire).
    hashes: Hashes,
    rng: SplitMix64,
    log: DecisionLog,
    own_stream: StreamId,
    /// Whether this node publishes a primary stream ([`Self::own_stream`]).
    /// A listener's tree starts without one; the first published stream is
    /// set by [`Self::set_own_primary`].
    own_set: bool,
    own: Admission<MemberIx>,
    /// v45 — this node's other own streams (a screen share beside the
    /// camera, `Call::add_stream`): each its own parent-0 admission and
    /// measured rate, so a share's children and shedding are its own.
    shares: BTreeMap<StreamId, (Admission<MemberIx>, Rate)>,
    relay_capable: bool,
    relays: BTreeMap<StreamId, Admission<MemberIx>>,
    sels: BTreeMap<StreamId, ParentSelector<MemberIx>>,
    publisher_of: BTreeMap<StreamId, MemberIx>,
    /// The publisher each stream's verified binding names: the one signed
    /// source. `publisher_of` follows it.
    bound_publisher: BTreeMap<StreamId, MemberIx>,
    /// The members this node has a link to now (PeerUp, not PeerDown).
    peers: BTreeSet<MemberIx>,
    /// Whether this node enforces SUBSCRIBE layer caps (applies a child's
    /// cap). Its own SUBSCRIBEs always carry theirs. The host's lever, which a
    /// call sets on (CC 5.3.3.9: "a relay forwards only the streams and layers
    /// downstream asked for").
    layer_requests: bool,
    /// The members whose end said that what it asks for is the most that it
    /// and its listeners need ([`Carries::whole_asks`]). Only their caps are
    /// applied, and only their caps lower what this node asks its own parent
    /// for: a node that asks for what its own viewer shows may have listeners
    /// who show more. Forgotten with the links to the member.
    ///
    /// [`Carries::whole_asks`]: crate::call::wire::Carries::whole_asks
    asks_whole: BTreeSet<MemberIx>,
    /// Members not yet subscribed to one of this node's own streams,
    /// with since when: `(own stream, member)`.
    provisional: BTreeMap<(StreamId, MemberIx), u64>,
    told_publisher: BTreeSet<StreamId>,
    /// Who asked this node to take a stream so that it can be taken from here.
    wanted_by: BTreeMap<StreamId, BTreeMap<MemberIx, Want>>,
    /// The members a stream's binding came from, the first one first: the
    /// way toward its publisher.
    via: BTreeMap<StreamId, Vec<MemberIx>>,
    /// The streams this node needs and has no parent for.
    asking: BTreeMap<StreamId, Asking>,
    /// The streams this node's own viewer shows that nobody offers it: since
    /// when, and when a link to the publisher was last asked for (0: never).
    unoffered: BTreeMap<StreamId, (u64, u64)>,
    /// The publishers a link is asked for, since the caller last read them.
    links_out: Vec<MemberIx>,
    /// The streams that ended on their publisher's word. Nobody is asked to
    /// take one, and no link is asked for on its account.
    ended: BTreeSet<StreamId>,
    /// Since when the link to each neighbour is up.
    linked_at: BTreeMap<MemberIx, u64>,
    /// For a member of the call, the neighbours by the call's cut that lie
    /// nearer to it than this node, with how many links from it they are
    /// ([`TreeIn::Toward`]). Empty in a call of one cell.
    toward: BTreeMap<MemberIx, Vec<(u8, MemberIx)>>,
    /// Asks to send: `(to, stream, hops)`.
    wants_out: Vec<(MemberIx, StreamId, u8)>,
    draining_parent: BTreeMap<StreamId, MemberIx>,
    last_primary: BTreeMap<StreamId, Option<MemberIx>>,
    egress: EgressMeter,
    leg_queue_ms: BTreeMap<MemberIx, f64>,
    /// 45.3 row AGE — per received stream, the chunks this node dropped as
    /// stale end to end within offer-as-life's life: `(call ms, its RM1
    /// latency)`, oldest first. The MOST late of them is what this node
    /// advertises as its upstream latency (offer-as-life at its children):
    /// the model's R29b row (`RelayAdvert.tla`, AdvOverDrops) fails when only
    /// the last drop is kept, since a later, less-late drop then hides an
    /// earlier, later one still inside the window.
    stale_seen: BTreeMap<StreamId, StaleWindow>,
    /// 45.3 (R29) — this node's own stream's backlog STAMP frame while its
    /// uplink is past the stale budget (set by the call each watch tick,
    /// cleared when the backlog is under it): sent with its offers to every
    /// member.
    own_stamp: Option<Box<[u8; STAMP_LEN]>>,
    /// 45.3 (R31) — when the own stamp last went out (call ms).
    last_stamp_ms: u64,
    /// 45.3 (R29) — per relayed stream, the latest STAMP frame this node
    /// verified, with when: forwarded byte for byte with its offers of that
    /// stream while within offer-as-life's life. 45.4: with the stamp's
    /// `(epoch, last_sealed_seq)`, so a relay stops forwarding it once it
    /// has forwarded chunks past it.
    relayed_stamps: BTreeMap<StreamId, RelayedStamp>,
    /// 45.4 — per relayed stream, the highest `(epoch, chunk_seq)` this node
    /// forwarded to any child.
    forwarded_high: BTreeMap<StreamId, (u64, u64)>,
    /// 45.3 (R31) — per received stream, the highest seq of a stale chunk
    /// taken as an excuse: each is usable once.
    witness_seq: BTreeMap<StreamId, u64>,
    /// 45.3 (R31) — per received stream, when a stale chunk was last
    /// forwarded on as this node's children's witness.
    witness_sent_at: BTreeMap<StreamId, u64>,
    /// 45.3 (R34) — direct children offering this node's own stream on, with
    /// when (call ms): the relays its other children may have moved to.
    own_relay_offers: BTreeMap<MemberIx, u64>,
    /// Row ProbeAfterDrain — out legs that cannot read as drained now: their
    /// queue gauge is unmeasured (no `min_rtt` yet, or right after a path
    /// move) or a Channel message is still outstanding on them.
    leg_busy: BTreeSet<MemberIx>,
    members: Vec<MemberIx>,
    /// The members attending the call now; `None` until told (every member).
    attending: Option<BTreeSet<MemberIx>>,
    tier: ServiceTier,
    own_rate: Rate,
    rates: BTreeMap<StreamId, Rate>,
    forwarded_seen: BTreeMap<StreamId, SeenRing>,
    /// RM1 — each received stream's latency floor ([`LatencyFloor`]).
    min_offset: BTreeMap<StreamId, LatencyFloor>,
    /// 45.3 row AGE — the AGE floor, one per (stream, epoch) (CC review):
    /// RM1's rule, restarting at each roll. RM2's lateness keeps the
    /// stream's own floor ([`Self::min_offset`]).
    age_floor: BTreeMap<(StreamId, u64), LatencyFloor>,
    last_offer_ms: u64,
    pub(super) counts: AlmCounts,
    pub(super) labels: Vec<&'static str>,
    /// Failovers waiting on the new parent's first chunk: when the old primary
    /// was last heard, and why it failed.
    failing_over: BTreeMap<StreamId, (u64, crate::call::tree::labels::FailoverCause)>,
    /// Finished failover gaps, for the call to book.
    pub(super) gaps: Vec<(
        crate::call::tree::labels::FailoverCause,
        std::time::Duration,
    )>,
    /// How many of each decision the `av_plane` ledger has heard of.
    booked: BTreeMap<DecisionKind, u64>,
    /// The newest room epoch seen on each stream.
    epochs: BTreeMap<StreamId, u64>,
    /// The layer cap each child's SUBSCRIBE asked this node, as its
    /// parent, for: `(stream, child)`. Absent: everything.
    layer_caps: BTreeMap<(StreamId, MemberIx), LayerPolicy>,
    /// The streams that have carried sound.
    has_sound: BTreeSet<StreamId>,
    /// The cap this node's own viewer takes, per stream. Absent: everything.
    /// What a SUBSCRIBE carries is [`Self::upstream_ask`], which joins the
    /// listeners' caps to it.
    wanted_layers: BTreeMap<StreamId, LayerPolicy>,
    /// What this node last asked each parent for, `(stream, parent)`: it
    /// asks its primary again when what it and its listeners need is no
    /// longer that.
    asked: BTreeMap<(StreamId, MemberIx), Option<LayerPolicy>>,
    /// The streams this node's own viewer does not take (the host
    /// unsubscribed). Such a stream is still taken while somebody takes it
    /// from here, and for no more than they ask ([`Self::upstream_ask`]);
    /// with nobody, its parents are left ([`Self::needed`]).
    declined: BTreeSet<StreamId>,
    /// What the host should hear of (relay status), drained by the caller.
    pub(super) events: Vec<TreeEvent>,
    /// The last `RelayStatus` emitted, and the one seen last tick (a value
    /// is emitted only after it holds for one tick).
    relay_status: Option<(bool, u16)>,
    relay_status_pending: Option<(bool, u16)>,
    /// Primary-parent changes since the caller last read them:
    /// `(stream, new primary)`.
    pub(super) parent_moves: Vec<(StreamId, Option<MemberIx>)>,
    /// Per child node: bytes, chunks and streams forwarded.
    relayed: BTreeMap<MemberIx, (u64, u64, BTreeSet<StreamId>)>,
    /// G8 — this node's uplink is stalled: its legs' Channels hold messages
    /// unproved far past the RTT floor ([`UPLINK_STALL_MS`] on at least
    /// [`UPLINK_STALL_LEGS`] legs). On a datagram uplink this is the only
    /// sender-side sign of a bottleneck past the process (a router, a
    /// bufferbloated cellular queue): the egress meter's refusals never
    /// come (`path_meter` "Limit: datagram legs").
    uplink_stall: bool,
    /// G8 — when the stall was last detected: the verdict holds
    /// [`UPLINK_STALL_LATCH_MS`] past it (the stalled legs' links can die,
    /// and their detection with them, before the queue has drained).
    uplink_stall_seen_ms: Option<u64>,
    /// 45.4 — this node sheds and admits no relay work: see
    /// [`Self::update_relay_hold`].
    relay_hold: bool,
    /// 45.4 — the call's egress budget is in force (its rate set), as the
    /// watch tick last read it.
    budget_in_force: bool,
    /// What that budget leaves media (bits/s on the wire) while it is in
    /// force: see [`Self::line_verdict`].
    line_bps: Option<f64>,
    /// Until when nothing widens because the line has no room
    /// ([`Self::on_no_room`]).
    no_room_until_ms: u64,
    /// The line carried less than was promised when a window was last
    /// folded ([`Self::line_newly_short`]).
    line_short: bool,
    /// 45.3 row DR — [`UplinkDrain`].
    drain: UplinkDrain,
    /// Test seam: rows DR, STALE and AGE off (the backlog is still read).
    drain_off_for_test: bool,
    /// G8 — frames made between ticks (the shed on a stall's rise), sent
    /// with the next tick's.
    pending_out: Vec<Outgoing>,
    /// How old the uplink estimate behind this node's headroom is (ms),
    /// as the budget last said; offered with every OFFER.
    estimate_age_ms: u32,
    /// Row B1b — when each peer was last sent this node's offers.
    offered_at: BTreeMap<MemberIx, u64>,
    /// RM5 — when this node last published each of its own streams (call
    /// ms): a stream published within [`STREAM_LIVE_MS`] is live.
    own_published_ms: BTreeMap<StreamId, u64>,
    /// RM2 — each (stream, delivering peer)'s latency readings.
    readings: BTreeMap<(StreamId, MemberIx), Reading>,
    /// RM2 — streams in a late episode this node already moved in (one move
    /// an episode); the episode ends when the primary reads on time.
    late_moved: BTreeSet<StreamId>,
    /// RM4/RM6 — streams whose current late episode was already counted as
    /// spared or guarded (one label an episode, not one a tick).
    late_noted: BTreeSet<StreamId>,
    /// RM4 — offer periods so far (rotates the order offers go out in).
    offer_round: u64,
}

/// `m`, keyed by a stream and a member, under the members' new indexes.
fn renumber_pairs<V>(
    m: &mut BTreeMap<(StreamId, MemberIx), V>,
    to: &impl Fn(&MemberIx) -> Option<MemberIx>,
) {
    *m = std::mem::take(m)
        .into_iter()
        .filter_map(|((s, p), v)| Some(((s, to(&p)?), v)))
        .collect();
}

/// What the tree tells the host's call layer besides frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeEvent {
    /// This node's relay duty changed (or its child count did, once a value
    /// held for a tick).
    RelayStatus {
        /// Whether this node offers to relay.
        relaying: bool,
        /// How many other members it forwards streams to.
        relaying_for: u16,
    },
}

/// RM5 — an own stream published this recently is live: a direct child's
/// departure from it is read as congestion.
pub(super) const STREAM_LIVE_MS: u64 = 2_000;

/// G8 — a leg whose oldest unproved Channel message has waited this long is
/// stalled: far above any propagation floor this mesh runs at, and under
/// leviculum's ~1.3 s retry budget (leviculum#113).
pub(super) const UPLINK_STALL_MS: u64 = 400;
/// G8 — how many stalled legs make it the UPLINK (not one slow peer). With
/// one leg (a two-person call) there is no verdict, and none is needed: a
/// publisher with one child has nothing to shed.
pub(super) const UPLINK_STALL_LEGS: usize = 2;
/// G8 — the earlier verdict: a leg's oldest unproved Channel message is
/// BACKLOGGED when it was already unproved at the previous watch tick (its
/// age is rising) and has waited this long past the leg's own RTT floor
/// (`min_rtt`, so a long but uncongested path is not a queue). The uplink is
/// stalled when EVERY leg with something unproved is backlogged and there
/// are at least [`UPLINK_STALL_LEGS`] of them: one slow peer is one leg, and
/// a leg that proves its messages in time vetoes the verdict.
pub(super) const UPLINK_BACKLOG_MS: u64 = 200;
/// G8 — how long a stall verdict holds after its last detection: about the
/// time a shed publisher's queue takes to drain the backlog its legs saw.
pub(super) const UPLINK_STALL_LATCH_MS: u64 = 2_000;

/// 45.3 row DR (drain) — the uplink is BACKLOGGED, and this node sends only
/// what a call cannot do without, once the oldest unproved Channel message on
/// its kept leg(s) has waited this long past the leg's RTT floor: the stall
/// verdict's own bound ([`UPLINK_STALL_MS`]), so the drain starts with the
/// shed.
pub(super) const DRAIN_ENTER_MS: u64 = UPLINK_STALL_MS;
/// 45.3 row DR — the backlog is gone once that age stays under this
/// ([`UPLINK_BACKLOG_MS`], the verdict's backlog bound) for
/// [`DRAIN_CLEAR_MS`].
pub(super) const DRAIN_LEAVE_MS: u64 = UPLINK_BACKLOG_MS;
/// 45.3 row DR — how long the backlog must read clear before media resumes:
/// four watch ticks, so one quick proof is not a drained queue.
pub(super) const DRAIN_CLEAR_MS: u64 = 1_000;

/// **45.3 row STALE — never send media that will arrive stale.** Transition:
/// observable, the uplink backlog ([`UplinkDrain`]'s reading); action, while
/// it is over the receivers' media budget (`MEDIA_STALE_BUDGET`, 800 ms) a
/// media chunk handed to the uplink now would be dropped by row AGE at every
/// receiver, so it is dropped here instead, AUDIO INCLUDED, and counted;
/// must never, apply to control. What it buys: the queue drains even when
/// audio alone does not fit, and audio resumes first (video waits for row
/// DR to leave).
pub(super) fn stale_at_sender(backlog_ms: Option<u64>) -> bool {
    let budget = u64::try_from(MEDIA_STALE_BUDGET.as_millis()).unwrap_or(u64::MAX);
    backlog_ms.is_some_and(|b| b > budget)
}

/// **45.3 row DR — the drain.** Transition: observable, the uplink backlog
/// (the least over the legs with traffic of the oldest unproved Channel
/// message's age past its leg's RTT floor, from its SEND, a leg that proved
/// everything it sent lately reading 0, and the own egress queue's age,
/// measured each watch tick; `None` when nothing has traffic, which reads as
/// drained); state, whether media is
/// withheld; action, enter at [`DRAIN_ENTER_MS`], leave once the backlog
/// has read under [`DRAIN_LEAVE_MS`] for [`DRAIN_CLEAR_MS`]; must never,
/// withhold control (the rule is applied to media sends only), or leave on a
/// timer while the backlog still reads high.
#[derive(Debug, Default, Clone)]
pub(super) struct UplinkDrain {
    active: bool,
    clear_since: Option<u64>,
    backlog_ms: Option<u64>,
}

impl UplinkDrain {
    /// Fold one tick's backlog reading at `now`. `Some(true)`: the drain
    /// began this tick; `Some(false)`: it ended; `None`: no change.
    pub(super) fn observe(&mut self, now: u64, backlog_ms: Option<u64>) -> Option<bool> {
        self.backlog_ms = backlog_ms;
        let b = backlog_ms.unwrap_or(0);
        if !self.active {
            if b >= DRAIN_ENTER_MS {
                self.active = true;
                self.clear_since = None;
                return Some(true);
            }
            return None;
        }
        if b < DRAIN_LEAVE_MS {
            let since = *self.clear_since.get_or_insert(now);
            if now.saturating_sub(since) >= DRAIN_CLEAR_MS {
                self.active = false;
                self.clear_since = None;
                return Some(false);
            }
        } else {
            self.clear_since = None;
        }
        None
    }

    /// Whether media is withheld now.
    pub(super) fn active(&self) -> bool {
        self.active
    }

    /// The last backlog reading (ms past the floor), `None` when nothing was
    /// outstanding.
    pub(super) fn backlog_ms(&self) -> Option<u64> {
        self.backlog_ms
    }
}

/// The `ShedReason` a relay that turned off sends its children. The wire
/// has no relay-off code: it carries `UpstreamLost` (the child fails over at
/// once) and the precise reason is the local label
/// [`super::labels::ALM_RELAY_OFF_SHED`].
const RELAY_OFF_WIRE_REASON: ShedReason = ShedReason::UpstreamLost;

impl AlmState {
    /// A fresh state for `me` publishing `own_stream` in a room of `members`.
    pub(super) fn new(
        me: MemberIx,
        own_stream: StreamId,
        members: &[MemberIx],
        relay_capable: bool,
        seed: u64,
    ) -> Self {
        let mut cfg = ControllerConfig::interactive();
        cfg.idle_aware_silence = true;
        cfg.direct_first = true;
        cfg.max_depth = depth_of(members.len());
        let mut own = Admission::publisher(me, cfg.clone(), None);
        own.set_members(members.iter().copied());
        own.set_slow_start(true);
        own.set_probe_backoff(true);
        own.set_shed_on_verdict_only(true);
        own.set_shed_rank(Some(own_stream.0));
        own.set_probe_streams(PUBLISHER_INITIAL_PROBE);
        Self {
            me,
            egress: EgressMeter::new(cfg.meter_window_ms, cfg.congestion_queue_ms),
            cfg,
            now: 0,
            hashes: Hashes::default(),
            own_set: true,
            rng: SplitMix64(seed),
            log: DecisionLog::new(64),
            own_stream,
            own,
            shares: BTreeMap::new(),
            relay_capable,
            relays: BTreeMap::new(),
            sels: BTreeMap::new(),
            publisher_of: BTreeMap::new(),
            bound_publisher: BTreeMap::new(),
            peers: BTreeSet::new(),
            layer_requests: false,
            asks_whole: BTreeSet::new(),
            provisional: BTreeMap::new(),
            told_publisher: BTreeSet::new(),
            wanted_by: BTreeMap::new(),
            via: BTreeMap::new(),
            asking: BTreeMap::new(),
            unoffered: BTreeMap::new(),
            links_out: Vec::new(),
            ended: BTreeSet::new(),
            linked_at: BTreeMap::new(),
            toward: BTreeMap::new(),
            wants_out: Vec::new(),
            draining_parent: BTreeMap::new(),
            last_primary: BTreeMap::new(),
            leg_queue_ms: BTreeMap::new(),
            stale_seen: BTreeMap::new(),
            own_stamp: None,
            last_stamp_ms: 0,
            relayed_stamps: BTreeMap::new(),
            forwarded_high: BTreeMap::new(),
            witness_seq: BTreeMap::new(),
            witness_sent_at: BTreeMap::new(),
            own_relay_offers: BTreeMap::new(),
            leg_busy: BTreeSet::new(),
            members: members.to_vec(),
            attending: None,
            tier: ServiceTier::FullOps,
            own_rate: Rate::default(),
            rates: BTreeMap::new(),
            forwarded_seen: BTreeMap::new(),
            min_offset: BTreeMap::new(),
            age_floor: BTreeMap::new(),
            last_offer_ms: 0,
            counts: AlmCounts::default(),
            labels: Vec::new(),
            failing_over: BTreeMap::new(),
            gaps: Vec::new(),
            booked: BTreeMap::new(),
            epochs: BTreeMap::new(),
            layer_caps: BTreeMap::new(),
            has_sound: BTreeSet::new(),
            wanted_layers: BTreeMap::new(),
            asked: BTreeMap::new(),
            declined: BTreeSet::new(),
            events: Vec::new(),
            relay_status: None,
            relay_status_pending: None,
            parent_moves: Vec::new(),
            relayed: BTreeMap::new(),
            uplink_stall: false,
            uplink_stall_seen_ms: None,
            relay_hold: false,
            budget_in_force: false,
            line_bps: None,
            no_room_until_ms: 0,
            line_short: false,
            drain: UplinkDrain::default(),
            drain_off_for_test: false,
            pending_out: Vec::new(),
            estimate_age_ms: 0,
            offered_at: BTreeMap::new(),
            own_published_ms: BTreeMap::new(),
            readings: BTreeMap::new(),
            late_moved: BTreeSet::new(),
            late_noted: BTreeSet::new(),
            offer_round: 0,
        }
    }

    /// A tree for a node that publishes nothing yet: the first
    /// [`Self::add_published`] stream becomes its primary.
    pub(super) fn listener(
        me: MemberIx,
        members: &[MemberIx],
        relay_capable: bool,
        seed: u64,
    ) -> Self {
        let mut s = Self::new(me, StreamId([0; 32]), members, relay_capable, seed);
        s.own_set = false;
        s
    }

    /// This node publishes `stream`: the primary the first time, a share
    /// (a second stream beside it, a screen share) after. A stream already
    /// published is left as it is.
    pub(super) fn add_published(&mut self, stream: StreamId) {
        if self.is_own(stream) {
            return;
        }
        if self.own_set {
            self.add_own_stream(stream);
            return;
        }
        self.own_set = true;
        self.own_stream = stream;
        self.own.set_shed_rank(Some(stream.0));
        let now = self.now;
        for p in self.peers.clone() {
            if self.members.contains(&p) {
                self.provisional.insert((stream, p), now);
            }
        }
    }

    /// G8 serial redial — whether this node's own stream carried media in
    /// its last measured window (a silent listener's legs carry no media).
    pub(super) fn publishing(&self) -> bool {
        self.own_rate.full_bps > 0.0 || self.own_rate.win_full > 0
    }

    /// G8 — whether the stall verdict holds now (detected, or latched).
    pub(super) fn uplink_stalled(&self) -> bool {
        self.uplink_stall
    }

    /// 45.3 row DR — fold this tick's uplink backlog reading ([`UplinkDrain`]).
    pub(super) fn observe_uplink_backlog(&mut self, backlog_ms: Option<u64>) -> Option<bool> {
        let now = self.now_ms();
        if self.drain_off_for_test {
            self.drain = UplinkDrain::default();
            self.drain.backlog_ms = backlog_ms;
            return None;
        }
        let changed = self.drain.observe(now, backlog_ms);
        if changed == Some(true) {
            self.label(super::labels::ALM_DRAIN_ENTERED);
        }
        changed
    }

    /// Test seam: turn rows DR, STALE and AGE off (`true`) or back on.
    pub(super) fn set_drain_off_for_test(&mut self, off: bool) {
        self.drain_off_for_test = off;
    }

    /// Whether the queue rules (DR, STALE, AGE) are off (a test seam).
    pub(super) fn queue_rules_off(&self) -> bool {
        self.drain_off_for_test
    }

    /// 45.3 row STALE — whether media handed to the uplink now would reach
    /// its receivers stale ([`stale_at_sender`] on this tick's backlog).
    pub(super) fn sends_stale(&self) -> bool {
        !self.drain_off_for_test && stale_at_sender(self.drain.backlog_ms())
    }

    /// 45.3 row DR — whether this node withholds media now.
    pub(super) fn draining(&self) -> bool {
        self.drain.active()
    }

    /// 45.3 row DR — the last uplink backlog reading.
    pub(super) fn uplink_backlog_ms(&self) -> Option<u64> {
        self.drain.backlog_ms()
    }

    /// 45.3 row DR — who the backlog is read on: the members this node's own
    /// stream goes to as a primary (the kept child after a shed).
    pub(super) fn kept_legs(&self) -> Vec<MemberIx> {
        self.own_children()
            .into_iter()
            .filter(|(_, r)| *r == Role::Primary)
            .map(|(p, _)| p)
            .collect()
    }

    /// G8 — whether this watch tick DETECTED this node's uplink stalled (the
    /// call reads its legs' unproved Channel ages). The verdict holds
    /// [`UPLINK_STALL_LATCH_MS`] past the last detection. On its rise it is
    /// counted and this node sheds AT ONCE, not at the next egress window:
    /// at 2-3x overload the stalled legs' links die (Channel retry
    /// exhaustion, ~1.3 s) before a window closes, and their detection with
    /// them (CIRISEdge 45.2.0, the capped witness: verdict 1, shed 0). The
    /// shed keeps ONE direct child (LIFO) and lets the relay work go. While
    /// the verdict holds, every egress window reads congested at that room.
    /// Offers keep their cadence (row D1): only a BACKLOGGED leg's offer is
    /// held, at the send (`alm_offer_held:backlog`).
    pub(super) fn set_uplink_stall(&mut self, detected: bool) {
        // 45.3 — a draining uplink (row DR) is a stalled one. The verdict's
        // own age restarts each time an older message is proved, so under a
        // STANDING queue it stops detecting within seconds and every stall
        // behaviour (one direct child, standbys get nothing, the offers to
        // non-children at the liveness minimum, the probe held) lapsed with
        // the queue still full: W6 saw m0 offer five streams a second to
        // every member, 58 kbit/s of control on a 300 kbit/s cap.
        let detected = detected || self.drain.active();
        let now = self.now_ms();
        if detected {
            self.uplink_stall_seen_ms = Some(now);
        }
        let stalled = self
            .uplink_stall_seen_ms
            .is_some_and(|t| now.saturating_sub(t) < UPLINK_STALL_LATCH_MS);
        let rose = stalled && !self.uplink_stall;
        self.uplink_stall = stalled;
        self.update_relay_hold();
        if detected {
            // No upward re-probe until a hold past the last detection.
            let until = now.saturating_add(STALL_PROBE_HOLD_MS);
            self.own.hold_probe(until);
            for (a, _) in self.shares.values_mut() {
                a.hold_probe(until);
            }
            for a in self.relays.values_mut() {
                a.hold_probe(until);
            }
        }
        if rose {
            self.label(super::labels::ALM_UPLINK_STALL);
            // Nobody unsubscribed keeps this node's own chunks on a stalled
            // uplink (the provisional join window, the slow-start bridge).
            let own: Vec<StreamId> = self.own_admissions().map(|(s, _)| s).collect();
            self.provisional.retain(|(s, _), _| !own.contains(s));
            let w = EgressWindow {
                sent_bps: 0.0,
                delivered_bps: 0.0,
                dropped_bytes: 0,
                max_queue_ms: 0.0,
                congested: true,
                capacity_bps: None,
            };
            let out = self.fold_egress_window(now, w);
            self.pending_out.extend(out);
        }
    }

    /// 45.4 — the watch tick's reading of the egress budget: in force (its
    /// rate set) or not.
    pub(super) fn set_budget_in_force(&mut self, on: bool) {
        self.budget_in_force = on;
        self.update_relay_hold();
    }

    /// The watch tick's reading of what the budget leaves media (bits/s on
    /// the wire); `None`: no budget is in force.
    pub(super) fn set_line(&mut self, media_bps: Option<f64>) {
        let line = media_bps.filter(|m| m.is_finite() && *m >= 0.0);
        let bound = |l: Option<f64>| l.is_some() && many_cells(self.members.len());
        if bound(line) && !bound(self.line_bps) {
            self.label(super::labels::ALM_LINE_BOUND);
        }
        self.line_bps = line;
        self.cap_at_the_line();
    }

    /// The far ends say this node's line has no room. In a call of more than
    /// one cell nothing widens then, and not for [`NO_ROOM_HOLD_MS`] after:
    /// the probe of a publisher that nothing has measured doubles after two
    /// clean windows, and a window is clean for the tree's own meter while a
    /// queue already stands on the line. Before a budget was in force, a
    /// phone whose line carried one copy was at four in its third second.
    ///
    /// It takes nothing back: what was admitted stays until a verdict.
    pub(super) fn on_no_room(&mut self) {
        if !many_cells(self.members.len()) {
            return;
        }
        let now = self.now_ms();
        if now >= self.no_room_until_ms {
            self.label(super::labels::ALM_NO_ROOM);
        }
        let until = now.saturating_add(NO_ROOM_HOLD_MS);
        self.no_room_until_ms = until;
        self.own.hold_probe(until);
        for (a, _) in self.shares.values_mut() {
            a.hold_probe(until);
        }
        for a in self.relays.values_mut() {
            a.hold_probe(until);
        }
    }

    /// The line carries less than is promised on it, and did not when a
    /// window was last folded: the budget has come into force, or has fallen.
    /// The members that are one too many are given up at this tick. A window
    /// is a second, and for as long a phone sent a copy its line did not
    /// carry, after it knew.
    #[allow(clippy::cast_precision_loss)] // bits/s, far below 2^52
    fn line_newly_short(&self) -> bool {
        let short = |line: f64| self.promised_bps() as f64 > line;
        !self.line_short && self.line_verdict().is_some_and(short)
    }

    /// Every admission on this uplink commits no more than the line carries
    /// ([`Self::line_verdict`]).
    fn cap_at_the_line(&mut self) {
        let cap = self.line_verdict();
        self.own.set_line_cap(cap);
        for (a, _) in self.shares.values_mut() {
            a.set_line_cap(cap);
        }
        for a in self.relays.values_mut() {
            a.set_line_cap(cap);
        }
    }

    /// What this node has promised of its uplink: every child of every
    /// stream, its own and those it passes on (bits/s).
    fn promised_bps(&self) -> u64 {
        let own = self.own_admissions().map(|(_, a)| a.committed_bps());
        let passed = self.relays.values().map(Admission::committed_bps);
        own.sum::<u64>() + passed.sum::<u64>()
    }

    /// What this node's line carries, where that is known and the call is
    /// larger than one cell: the most it commits of its uplink, its own
    /// stream and what it passes on together.
    ///
    /// The node's budget knows the line from what the far ends say came
    /// through, and the pacer holds everything the node sends to it. What is
    /// over it the pacer throws away, a part of every copy, and the tree's
    /// own meter sees none of that: it counts what was handed to the pacer.
    /// So a node on a narrow line went on admitting, and every copy of its
    /// stream came in pieces (a phone on 220 kbit/s sent to nine members and
    /// none was handed a whole picture).
    ///
    /// Two things follow from it. Nothing is admitted past the line
    /// ([`Admission::set_line_cap`]). And where the line carries less than
    /// was promised, the window reads congested at what the line carries,
    /// and what is over it is shed as at any other verdict: standbys first,
    /// the last child of an own stream never. A ceiling learned so stands
    /// until it is stale ([`Admission::note_line_verdict`]).
    ///
    /// The budget's rate is no measure of what more the line would carry: it
    /// climbs while the node sends less than it may (to 452 kbit/s on a line
    /// of 220, measured). So room under it is not proof, and is not tried
    /// for often.
    ///
    /// A call of one cell is left as it was. There every member takes a
    /// stream from its publisher, a member that is shed has nobody else to
    /// take it from, and the picture is made smaller for all.
    fn line_verdict(&self) -> Option<f64> {
        self.line_bps.filter(|_| many_cells(self.members.len()))
    }

    /// 45.4 — whether this node holds all relay work now.
    pub(super) fn relay_held(&self) -> bool {
        self.relay_hold
    }

    /// Whether relay admissions are closed now: by the service tier, or by
    /// the relay hold.
    fn relay_admit_closed(&self) -> bool {
        !self.tier.admits_new_relay_work() || self.relay_hold
    }

    /// **45.4 — a node whose own uplink is held relays nothing.** Forwarding
    /// other members' streams on an uplink that cannot carry this node's own
    /// is the load that halves a capped publisher's cap (the 45.3.1 field
    /// matrix: 1.5–5 relayed chunks/s while capped), and another member can
    /// carry it.
    ///
    /// The trigger is the STALL VERDICT (`uplink_stall`: a backlog on two
    /// legs, or the drain), and the hold lasts while the EGRESS BUDGET that
    /// backlog set is in force. Entering on the verdict, not on the budget
    /// alone: one reading over the budget's 200 ms engages it, and shedding
    /// every relay child on a transient would move them for nothing; the
    /// verdict is two legs' evidence, and the predicate the offers already
    /// stop on. Holding past the verdict, through the budget: under a held
    /// cap the verdict lapses whenever the queue drains (the drain leaves
    /// after a second clear, the latch 2 s later) while the cap is still
    /// there, and re-admitting relay children then rebuilds the queue they
    /// left (the field's regrow sawtooth). The budget lifts only after the
    /// backlog has read clear for its `LIFT_AFTER_MS` while under-used: that
    /// is the clear span the hold waits out, so it does not thrash. With no
    /// budget ever in force, the hold ends with the verdict, as before.
    ///
    /// While it holds: every relay child (and every drain) is shed AT ONCE
    /// with the stall's SHED (`OverCommitted`, so each fails over), every
    /// relay admission is closed, and no relay offer goes out.
    fn update_relay_hold(&mut self) {
        let hold = self.uplink_stall || (self.relay_hold && self.budget_in_force);
        let changed = hold != self.relay_hold;
        self.relay_hold = hold;
        if changed {
            let closed = self.relay_admit_closed();
            for a in self.relays.values_mut() {
                a.set_admit_closed(closed);
            }
        }
        if !hold {
            return;
        }
        let now = self.now_ms();
        let mut shed = Vec::new();
        for (stream, a) in &mut self.relays {
            if a.forwarding_to().is_empty() {
                continue;
            }
            self.log.set_stream(Some(stream_label(*stream)));
            for p in a.shed_all_now(now, ShedReason::OverCommitted, &mut self.log) {
                shed.push((*stream, p));
            }
        }
        for (stream, p) in shed {
            self.counts.shed += 1;
            self.label(super::labels::ALM_SHED);
            self.label(super::labels::ALM_RELAY_HOLD_SHED);
            self.pending_out.push(Outgoing {
                to: p,
                frame: frame(
                    &self.hashes,
                    stream,
                    &ControlMsg::Shed {
                        reason: ShedReason::OverCommitted,
                    },
                ),
            });
        }
    }

    /// one chunk of `stream` forwarded to `child`.
    pub(super) fn note_relayed(&mut self, child: MemberIx, stream: StreamId, wire_bytes: u64) {
        self.counts.relayed_bytes = self.counts.relayed_bytes.saturating_add(wire_bytes);
        let e = self.relayed.entry(child.to_owned()).or_default();
        e.0 = e.0.saturating_add(wire_bytes);
        e.1 = e.1.saturating_add(1);
        e.2.insert(stream);
    }

    /// what this node forwarded, per child node.
    pub(super) fn relayed_to(&self) -> Vec<RelayedTo> {
        self.relayed
            .iter()
            .map(|(child, (bytes, chunks, streams))| RelayedTo {
                child: *child,
                bytes: *bytes,
                chunks: *chunks,
                streams: streams.iter().copied().collect(),
            })
            .collect()
    }

    /// Whether this node offers relay now.
    pub(super) fn relay_capable(&self) -> bool {
        self.relay_capable
    }

    /// `TreeIn::Relay`: start or stop relaying, live.
    ///
    /// Off: every relay admission closes (its offer reads no room), every
    /// child is shed make-before-break (the commitment leaves the ledger now,
    /// but this node keeps forwarding to it until it unsubscribes or the
    /// drain passes, so its standby or another relay takes over first), each
    /// is told with a SHED ([`RELAY_OFF_WIRE_REASON`] on the wire, booked
    /// `relay_shed:relay_off`), offers stop, and an emptied relay is dropped
    /// on a later tick. On: admission reopens at the service tier and every
    /// received stream gets a relay admission on the next tick. (A serve seat is
    /// a node the host keeps at off.) Returns the SHED frames to send.
    pub(super) fn set_relay(&mut self, on: bool) -> Vec<Outgoing> {
        if on == self.relay_capable {
            return Vec::new();
        }
        self.relay_capable = on;
        for sel in self.sels.values_mut() {
            sel.set_forward_capable(on);
        }
        let mut out = Vec::new();
        if on {
            let closed = self.relay_admit_closed();
            for a in self.relays.values_mut() {
                a.set_admit_closed(closed);
            }
        } else {
            let now = self.now_ms();
            let mut shed = Vec::new();
            for (stream, a) in &mut self.relays {
                a.set_admit_closed(true);
                self.log.set_stream(Some(stream_label(*stream)));
                for p in a.shed_all_draining(now, RELAY_OFF_WIRE_REASON, &mut self.log) {
                    shed.push((*stream, p));
                }
            }
            for (stream, p) in shed {
                self.counts.shed += 1;
                self.label(super::labels::ALM_SHED);
                self.label(super::labels::ALM_RELAY_OFF_SHED);
                out.push(Outgoing {
                    to: p,
                    frame: frame(
                        &self.hashes,
                        stream,
                        &ControlMsg::Shed {
                            reason: RELAY_OFF_WIRE_REASON,
                        },
                    ),
                });
            }
        }
        let status = (self.relay_capable, self.relaying_for());
        self.relay_status = Some(status);
        self.relay_status_pending = None;
        self.events.push(TreeEvent::RelayStatus {
            relaying: status.0,
            relaying_for: status.1,
        });
        out
    }

    /// how many distinct child NODES this node forwards others'
    /// streams to now (admitted, or draining after a make-before-break shed).
    /// Its own stream's children are not counted: that is publishing, not
    /// relaying. Nodes, not people: the host maps a node to its owner.
    pub(super) fn relaying_for(&self) -> u16 {
        let kids: BTreeSet<MemberIx> = self
            .relays
            .values()
            .flat_map(|a| a.forwarding_to().into_iter().map(|(p, _)| p))
            .collect();
        u16::try_from(kids.len()).unwrap_or(u16::MAX)
    }

    /// The streams this node receives, with the publisher each names.
    pub(super) fn streams_of(&self, publisher: MemberIx) -> Vec<StreamId> {
        self.publisher_of
            .iter()
            .filter(|(_, p)| **p == publisher)
            .map(|(s, _)| *s)
            .collect()
    }

    /// The primary parent this node chose for `stream`, if any.
    pub(super) fn primary_of(&self, stream: StreamId) -> Option<MemberIx> {
        self.sels.get(&stream).and_then(|s| s.primary().copied())
    }

    /// The publisher `stream` names.
    pub(super) fn publisher_of(&self, stream: StreamId) -> Option<MemberIx> {
        self.publisher_of.get(&stream).copied()
    }

    /// The call's monotonic clock (ms).
    pub(super) fn now_ms(&self) -> u64 {
        self.now
    }

    /// The host's layer-cap lever: whether this node applies its children's
    /// caps. A call sets it on; a bare state has it off.
    pub(super) fn set_layer_requests(&mut self, on: bool) {
        self.layer_requests = on;
    }

    /// `peer`'s end said that what it asks for is the most that it and its
    /// listeners need. It holds until the links to it are gone.
    pub(super) fn note_asks_whole(&mut self, peer: MemberIx) {
        self.asks_whole.insert(peer);
    }

    /// The host's viewer takes `stream` or not (`Call::subscribe`,
    /// `Call::unsubscribe`). The next tick leaves the parents of a stream
    /// nobody needs here, or chooses one again. Only a stream the tree knows
    /// is kept, so the set is no larger than the tree's own tables.
    pub(super) fn set_declined(&mut self, stream: StreamId, declined: bool) {
        if !declined {
            self.declined.remove(&stream);
        } else if self.sels.contains_key(&stream) || self.bound_publisher.contains_key(&stream) {
            self.declined.insert(stream);
        }
    }

    /// Whether this node takes `stream` at all: its own viewer shows it,
    /// somebody takes it from here (a listener, one on standby, or one shed
    /// whose drain has not ended), a neighbour asked for it, or a neighbour
    /// cannot ask ([`Self::keeps_for_older`]).
    pub(super) fn needed(&self, stream: StreamId) -> bool {
        !self.declined.contains(&stream)
            || self
                .relays
                .get(&stream)
                .is_some_and(|a| !a.forwarding_to().is_empty())
            || self.asked_for(stream)
            || self.keeps_for_older(stream)
    }

    /// Whether this node relays and has a neighbour in the call that did not
    /// say its asks are whole, and so is of a build that cannot ask for a
    /// stream ([`crate::call::wire::Wants`]). Such a neighbour finds a stream
    /// only where it is offered, and a node of its own build offers every
    /// stream of the call, shown or not. So does this node while it has one:
    /// it keeps every stream but that neighbour's own. A link that came up
    /// less than [`OLDER_AFTER_MS`] ago has not had the time to say it.
    ///
    /// TODO(#1295): drop this once every platform has a release with the
    /// refactor out, with the other support for peers of 47.
    fn keeps_for_older(&self, stream: StreamId) -> bool {
        let publisher = self.publisher_of.get(&stream);
        self.relay_capable
            && self.peers.iter().any(|p| {
                self.members.contains(p)
                    && !self.asks_whole.contains(p)
                    && Some(p) != publisher
                    && self
                        .linked_at
                        .get(p)
                        .is_some_and(|at| self.now.saturating_sub(*at) >= OLDER_AFTER_MS)
            })
    }

    /// Whether a neighbour's ask to take `stream` holds now.
    fn asked_for(&self, stream: StreamId) -> bool {
        self.wanted_by
            .get(&stream)
            .is_some_and(|w| w.values().any(|x| x.until > self.now))
    }

    /// `peer` sent the binding of `stream`: it is a way toward the stream's
    /// publisher, and the first one that did is the nearest.
    pub(super) fn note_via(&mut self, stream: StreamId, peer: MemberIx) {
        let v = self.via.entry(stream).or_default();
        if !v.contains(&peer) && v.len() < VIA_MAX {
            v.push(peer);
        }
    }

    /// `from` asks this node to take `stream`, so that it can take it from
    /// here ([`crate::call::wire::Wants`]). The ask holds for
    /// [`WANT_HOLDS_MS`]. A node that does not relay, a stream of its own
    /// (that is offered to every member anyway), a stream it holds no binding
    /// of, and an ask that has passed too many members are left unanswered:
    /// the asker asks another. Too many: the one who shows the stream may sit
    /// `max_depth` below the publisher, a member that takes an ask of `hops`
    /// sits `hops + 1` above it and at least one below the publisher.
    pub(super) fn on_wants(&mut self, from: MemberIx, stream: StreamId, hops: u8) {
        let now = self.now_ms();
        let takes = self.relay_capable
            && !self.is_own(stream)
            && self.bound_publisher.contains_key(&stream)
            && self.peers.contains(&from)
            && self.members.contains(&from)
            && hops.saturating_add(2) <= self.cfg.max_depth;
        if !takes {
            self.label(super::labels::ALM_WANT_LEFT);
            return;
        }
        self.label(super::labels::ALM_WANT_TAKEN);
        let e = self
            .wanted_by
            .entry(stream)
            .or_default()
            .entry(from)
            .or_insert(Want {
                until: 0,
                hops,
                offered: false,
            });
        e.until = now.saturating_add(WANT_HOLDS_MS);
        e.hops = hops;
    }

    /// How many members an ask of this node for `stream` has passed: none if
    /// its own viewer shows the stream, otherwise one more than the ask it
    /// asks on for. `None`: nobody could take an ask that has passed so many
    /// ([`Self::on_wants`]), so it asks nobody.
    fn want_hops(&self, stream: StreamId) -> Option<u8> {
        let hops = if self.declined.contains(&stream) {
            self.wanted_by
                .get(&stream)
                .and_then(|w| {
                    w.values()
                        .filter(|x| x.until > self.now)
                        .map(|x| x.hops)
                        .min()
                })
                .map_or(1, |h| h.saturating_add(1))
        } else {
            0
        };
        (hops.saturating_add(2) <= self.cfg.max_depth).then_some(hops)
    }

    /// Whom to ask to take `stream`, the `sent`-th time. Never the publisher
    /// (it offers its stream to every member it has a link to), never a member
    /// that asks this node for the same stream, and never an end that did not
    /// say its asks are whole, which does not know the ask.
    ///
    /// Of the others, in a call of more than one cell: the neighbours that lie
    /// nearer the publisher than this node, the nearest first, and of those
    /// equally near the one this node takes the fewest streams from. A viewer
    /// that shows many streams spreads them over the members next to it so,
    /// and does not take them all from the one its links name first. Where
    /// there is none, or in a call of one cell: the members the binding came
    /// from, in the order they sent it, and failing those any neighbour. One
    /// that is left gets no answer, so after two asks the next of the list is
    /// asked; not after one, or a viewer would have two members take a stream
    /// that the first was about to give it.
    fn want_target(&self, stream: StreamId, sent: u32) -> Option<MemberIx> {
        let publisher = self.publisher_of.get(&stream).copied();
        let asked_me = self.wanted_by.get(&stream);
        let ok = |m: &MemberIx| {
            self.peers.contains(m)
                && self.members.contains(m)
                && self.asks_whole.contains(m)
                && Some(*m) != publisher
                && asked_me.is_none_or(|w| w.get(m).is_none_or(|x| x.until <= self.now))
        };
        let mut list: Vec<MemberIx> = Vec::new();
        if let Some(near) = publisher.and_then(|p| self.toward.get(&p)) {
            let mut load: BTreeMap<MemberIx, usize> = BTreeMap::new();
            let taken = self.sels.values().filter_map(|s| s.primary().copied());
            let asked = self.asking.values().filter_map(|a| a.to);
            for m in taken.chain(asked) {
                *load.entry(m).or_insert(0) += 1;
            }
            let mut by: Vec<(u8, usize, MemberIx)> = near
                .iter()
                .filter(|(_, m)| ok(m))
                .map(|(hops, m)| (*hops, load.get(m).copied().unwrap_or(0), *m))
                .collect();
            by.sort_unstable();
            list = by.into_iter().map(|(_, _, m)| m).collect();
        }
        if list.is_empty() {
            list = self
                .via
                .get(&stream)
                .into_iter()
                .flatten()
                .copied()
                .filter(|m| ok(m))
                .collect();
        }
        if list.is_empty() {
            list = self.peers.iter().copied().filter(|m| ok(m)).collect();
        }
        let at = usize::try_from(sent / 2).unwrap_or(0) % list.len().max(1);
        list.get(at).copied()
    }

    /// The neighbours that lie nearer each member than this node, by the
    /// call's cut ([`TreeIn::Toward`]).
    pub(super) fn set_toward(&mut self, toward: BTreeMap<MemberIx, Vec<(u8, MemberIx)>>) {
        self.toward = toward;
    }

    /// The asks to send since the last call: `(to, stream, hops)`.
    pub(super) fn take_wants(&mut self) -> Vec<(MemberIx, StreamId, u8)> {
        std::mem::take(&mut self.wants_out)
    }

    /// The publishers a link was asked for since the last call.
    pub(super) fn take_link_wants(&mut self) -> Vec<MemberIx> {
        std::mem::take(&mut self.links_out)
    }

    /// `stream` ended on its publisher's word. Only a stream the tree knows
    /// is kept, so the set is no larger than the tree's own tables.
    pub(super) fn note_ended(&mut self, stream: StreamId) {
        if self.sels.contains_key(&stream) || self.bound_publisher.contains_key(&stream) {
            self.ended.insert(stream);
        }
        self.asking.remove(&stream);
        self.unoffered.remove(&stream);
    }

    /// A stream this node's own viewer shows, in a call larger than one cell,
    /// that nobody has offered for [`LINK_AFTER_MS`]: the node asks for a link
    /// to its publisher, and again every [`LINK_EVERY_MS`] while that holds.
    ///
    /// Not for a stream this node takes only for others (the one who shows it
    /// asks), not while anybody offers it (an offer without room is a full
    /// relay, and the publisher's line is no wider for a link to it), not for
    /// a stream that ended, and not where the publisher is a neighbour or no
    /// longer a member.
    fn want_link_for(&mut self, s: StreamId, now: u64, primary: Option<MemberIx>) {
        let publisher = self.publisher_of.get(&s).copied();
        let unoffered = many_cells(self.members.len())
            && primary.is_none()
            && !self.declined.contains(&s)
            && !self.ended.contains(&s)
            && publisher.is_some_and(|p| !self.peers.contains(&p) && self.members.contains(&p))
            && !self.sels.get(&s).is_some_and(|sel| sel.offered_by_any(now));
        let Some(p) = publisher.filter(|_| unoffered) else {
            self.unoffered.remove(&s);
            return;
        };
        let (since, told) = *self.unoffered.entry(s).or_insert((now, 0));
        if now.saturating_sub(since) >= LINK_AFTER_MS
            && (told == 0 || now.saturating_sub(told) >= LINK_EVERY_MS)
        {
            self.unoffered.insert(s, (since, now.max(1)));
            if !self.links_out.contains(&p) {
                self.links_out.push(p);
            }
            self.label(super::labels::ALM_LINK_WANTED);
        }
    }

    /// 45.3 (R31 SelfStamp) — whether this node is withholding any of its
    /// own media now: its uplink stalled, a drain on, or row STALE dropping.
    pub(super) fn withholding_media(&self) -> bool {
        self.uplink_stall || self.drain.active() || self.sends_stale()
    }

    /// Whether this node holds its OWN media back at the source now: row DR
    /// (draining) or row STALE (it would arrive stale). An uplink-stall verdict
    /// alone (G8) does not: a stalled publisher sheds to one direct child and
    /// still publishes to it.
    pub(super) fn withholds_own_publishing(&self) -> bool {
        self.drain.active() || self.sends_stale()
    }

    /// 45.3 (R29) — this node's own stream's STAMP frame for its offers, or
    /// none (its uplink is under the stale budget).
    pub(super) fn set_own_stamp(&mut self, frame: Option<Box<[u8; STAMP_LEN]>>) {
        self.own_stamp = frame;
    }

    /// 45.3 (R29) — `peer` carried a publisher's backlog stamp for `stream`
    /// that the call verified (`frame` is its STAMP frame, as received),
    /// `net_age_ms` old net of its declared `backlog_ms`. The selector
    /// learns it; a relay keeps the frame to forward with its own offers.
    /// `sealed` is the stamp's `(epoch, last_sealed_seq)`.
    pub(super) fn on_stamp(
        &mut self,
        peer: MemberIx,
        stream: StreamId,
        sealed: (u64, u64),
        frame: Box<[u8; STAMP_LEN]>,
        backlog_ms: u64,
        net_age_ms: Option<u64>,
    ) {
        let now = self.now_ms();
        if let Some(sel) = self.sels.get_mut(&stream) {
            sel.on_backlog_stamp(now, &peer, backlog_ms, net_age_ms);
        }
        self.relayed_stamps.insert(
            stream,
            RelayedStamp {
                at_ms: now,
                frame,
                sealed,
            },
        );
    }

    /// 45.4 — this node forwarded chunk `(epoch, chunk_seq)` of `stream` to
    /// at least one child.
    pub(super) fn note_forwarded_seq(&mut self, stream: StreamId, epoch: u64, chunk_seq: u64) {
        let e = self
            .forwarded_high
            .entry(stream)
            .or_insert((epoch, chunk_seq));
        if (epoch, chunk_seq) > *e {
            *e = (epoch, chunk_seq);
        }
    }

    /// 45.4 — the relayed stamp of `stream` to forward with its offers now:
    /// one verified within offer-as-life's life, and not superseded by a
    /// chunk this node already forwarded past its `last_sealed_seq`. Such a
    /// stamp is behind at every child that got that chunk (its receiver
    /// refuses it, `ChunkAuthError::StampBehind`), and chunks flowing are
    /// the life it would have claimed.
    fn relayed_stamp_to_forward(&self, stream: StreamId, now: u64) -> Option<&[u8; STAMP_LEN]> {
        let st = self.relayed_stamps.get(&stream)?;
        if now.saturating_sub(st.at_ms) > OFFER_IS_LIFE_MS {
            return None;
        }
        if self
            .forwarded_high
            .get(&stream)
            .is_some_and(|fwd| *fwd > st.sealed)
        {
            return None;
        }
        Some(&st.frame)
    }

    /// 45.3 (R29) — the latency floor's view of a stamp `sent_ms` by the
    /// publisher of `stream` at `epoch`: how far above the stream's floor it
    /// is now (the publisher's clock offset cancelled): the epoch's AGE
    /// floor, else the stream's RM1 floor, `None` with neither confirmed.
    pub(super) fn stamp_age_ms(&self, stream: StreamId, epoch: u64, sent_ms: u64) -> Option<i64> {
        self.latency_now(stream, epoch, sent_ms).or_else(|| {
            let floor = self.min_offset.get(&stream)?.confirmed()?;
            #[allow(clippy::cast_possible_wrap)]
            let offset = self.now as i64 - sent_ms as i64;
            Some(offset.saturating_sub(floor))
        })
    }

    /// The decision log's chained hash (hex).
    pub(super) fn log_hash(&self) -> String {
        self.log.hash_hex()
    }

    /// Records in the decision log.
    pub(super) fn log_len(&self) -> u64 {
        self.log.len()
    }

    /// Records of one kind.
    pub(super) fn log_count(&self, kind: DecisionKind) -> u64 {
        self.log.count(kind)
    }

    /// The decision log's rendered tail.
    pub(super) fn log_tail(&self) -> String {
        self.log.tail()
    }

    /// Tell the `av_plane` ledger of the decisions the log took since last
    /// asked. The log is the one record of them, so the counters cannot drift
    /// from what a field log replays.
    pub(super) fn book_decisions(&mut self) {
        use super::labels as o;
        for (kind, label) in [
            (DecisionKind::Failover, o::ALM_FAILOVER),
            (DecisionKind::Switch, o::ALM_SWITCH),
            (DecisionKind::LoopDetected, o::ALM_LOOP_DETECTED),
            (DecisionKind::OverClaim, o::ALM_OVER_CLAIM),
        ] {
            let seen = self.log.count(kind);
            let booked = self.booked.entry(kind).or_insert(0);
            for _ in *booked..seen {
                self.labels.push(label);
            }
            *booked = seen;
        }
    }

    fn label(&mut self, l: &'static str) {
        self.labels.push(l);
    }

    /// The room's roster changed and with it the members' indexes: each entry
    /// follows its member (`map`, old index to new), and a member with no new
    /// index is gone, as when its links are. Nothing else moves: whom this node
    /// sends to, whom it hears a stream from and what it measured stay as they
    /// were. A tree made anew here forgot its children and told nobody, and
    /// each of them went silent for the rest of the call (#1235).
    ///
    /// The new roster's hashes and members follow ([`TreeIn::Members`]).
    // Every field is named, so that a new one has to be placed here.
    #[allow(clippy::too_many_lines)]
    fn renumber(&mut self, map: &HashMap<MemberIx, MemberIx>) {
        let gone: Vec<MemberIx> = self
            .members
            .iter()
            .chain(&self.peers)
            .copied()
            .filter(|m| !map.contains_key(m))
            .collect();
        for m in gone {
            self.on_peer_down(m);
        }
        let to = |m: &MemberIx| map.get(m).copied();
        let Self {
            me,
            own,
            shares,
            relays,
            sels,
            publisher_of,
            bound_publisher,
            peers,
            provisional,
            draining_parent,
            last_primary,
            leg_queue_ms,
            own_relay_offers,
            leg_busy,
            members,
            attending,
            parent_moves,
            relayed,
            layer_caps,
            asks_whole,
            asked,
            declined: _,
            has_sound: _,
            pending_out,
            offered_at,
            readings,
            cfg: _,
            now: _,
            hashes: _,
            rng: _,
            log: _,
            own_stream: _,
            own_set: _,
            relay_capable: _,
            layer_requests: _,
            told_publisher: _,
            wanted_by,
            via,
            asking,
            unoffered: _,
            links_out,
            ended: _,
            linked_at,
            toward,
            wants_out,
            egress: _,
            stale_seen: _,
            own_stamp: _,
            last_stamp_ms: _,
            relayed_stamps: _,
            forwarded_high: _,
            witness_seq: _,
            witness_sent_at: _,
            tier: _,
            own_rate: _,
            rates: _,
            forwarded_seen: _,
            min_offset: _,
            age_floor: _,
            last_offer_ms: _,
            counts: _,
            labels: _,
            failing_over: _,
            gaps: _,
            booked: _,
            epochs: _,
            wanted_layers: _,
            events: _,
            relay_status: _,
            relay_status_pending: _,
            uplink_stall: _,
            uplink_stall_seen_ms: _,
            relay_hold: _,
            budget_in_force: _,
            line_bps: _,
            no_room_until_ms: _,
            line_short: _,
            drain: _,
            drain_off_for_test: _,
            estimate_age_ms: _,
            own_published_ms: _,
            late_moved: _,
            late_noted: _,
            offer_round: _,
        } = self;
        if let Some(m) = to(me) {
            *me = m;
        }
        own.renumber(&to);
        for (a, _) in shares.values_mut() {
            a.renumber(&to);
        }
        for a in relays.values_mut() {
            a.renumber(&to);
        }
        for s in sels.values_mut() {
            s.renumber(&to);
        }
        for m in [publisher_of, bound_publisher, draining_parent] {
            m.retain(|_, p| to(p).map(|n| *p = n).is_some());
        }
        for p in last_primary.values_mut() {
            *p = p.as_ref().and_then(to);
        }
        *peers = peers.iter().filter_map(to).collect();
        *leg_busy = leg_busy.iter().filter_map(to).collect();
        *asks_whole = asks_whole.iter().filter_map(to).collect();
        *members = members.iter().filter_map(to).collect();
        *attending = attending.take().map(|a| a.iter().filter_map(to).collect());
        renumber_keys(leg_queue_ms, &to);
        renumber_keys(own_relay_offers, &to);
        renumber_keys(relayed, &to);
        renumber_keys(offered_at, &to);
        renumber_pairs(provisional, &to);
        renumber_pairs(layer_caps, &to);
        renumber_pairs(asked, &to);
        renumber_pairs(readings, &to);
        pending_out.retain_mut(|o| to(&o.to).map(|n| o.to = n).is_some());
        for w in wanted_by.values_mut() {
            renumber_keys(w, &to);
        }
        for v in via.values_mut() {
            *v = v.iter().filter_map(to).collect();
        }
        renumber_keys(linked_at, &to);
        renumber_keys(toward, &to);
        for v in toward.values_mut() {
            v.retain_mut(|(_, m)| to(m).map(|n| *m = n).is_some());
        }
        for a in asking.values_mut() {
            a.to = a.to.as_ref().and_then(&to);
        }
        wants_out.retain_mut(|(m, _, _)| to(m).map(|n| *m = n).is_some());
        links_out.retain_mut(|m| to(m).map(|n| *m = n).is_some());
        for (_, p) in parent_moves {
            *p = p.as_ref().and_then(to);
        }
    }

    /// The room's roster (both sides: selectors and admissions).
    pub(super) fn set_members(&mut self, members: &[MemberIx]) {
        self.members = members.to_vec();
        let deep = depth_of(members.len());
        if self.cfg.max_depth != deep {
            self.cfg.max_depth = deep;
            self.own.set_max_depth(deep);
            for (a, _) in self.shares.values_mut() {
                a.set_max_depth(deep);
            }
            for a in self.relays.values_mut() {
                a.set_max_depth(deep);
            }
            for s in self.sels.values_mut() {
                s.set_max_depth(deep);
            }
        }
        self.own.set_members(members.iter().copied());
        for (a, _) in self.shares.values_mut() {
            a.set_members(members.iter().copied());
        }
        for a in self.relays.values_mut() {
            a.set_members(members.iter().copied());
        }
        for s in self.sels.values_mut() {
            s.set_members(members.iter().copied());
        }
        self.provisional.retain(|(_, p), _| members.contains(p));
        self.relayed.retain(|p, _| members.contains(p));
        // A member whose link is already up and who joined the roster since
        // is provisional on every own stream it holds no commitment on.
        let now = self.now_ms();
        let own: Vec<(StreamId, Vec<MemberIx>)> = self
            .own_admissions()
            .map(|(s, a)| {
                let fresh = members
                    .iter()
                    .copied()
                    .filter(|m| self.peers.contains(m) && a.role_of(m).is_none())
                    .collect();
                (s, fresh)
            })
            .collect();
        for (s, fresh) in own {
            for m in fresh {
                self.provisional.entry((s, m)).or_insert(now);
            }
        }
    }

    /// The service tier (§7.2): Admit-close on relays at ≥ 1, A-shed (LIFO,
    /// make-before-break) at 2.
    pub(super) fn set_tier(&mut self, tier: ServiceTier) -> Vec<Outgoing> {
        if tier == self.tier {
            return Vec::new();
        }
        let now = self.now_ms();
        self.tier = tier;
        let closed = self.relay_admit_closed();
        let mut out = Vec::new();
        let mut shed_frames = Vec::new();
        for (stream, a) in &mut self.relays {
            a.set_admit_closed(closed);
            if tier.sheds_relayed_audio() {
                self.log.set_stream(Some(stream_label(*stream)));
                for p in a.shed_all_draining(now, ShedReason::LoadShed, &mut self.log) {
                    shed_frames.push((*stream, p));
                }
            }
        }
        for (stream, p) in shed_frames {
            self.counts.shed += 1;
            self.label(super::labels::ALM_SHED);
            self.label(ShedReason::LoadShed.token());
            out.push(Outgoing {
                to: p,
                frame: frame(
                    &self.hashes,
                    stream,
                    &ControlMsg::Shed {
                        reason: ShedReason::LoadShed,
                    },
                ),
            });
        }
        out
    }

    /// The link to `peer` is up: a member that is now provisional on this
    /// node's own streams (it has not chosen a parent yet), so its first
    /// chunks reach it while its selector learns of them.
    ///
    /// Where it was up already, a newer link took the place of the one in use.
    /// The far end may have lost that one (it changed its network) and with it
    /// what this node subscribed to: it sends on for the provisional window and
    /// then stops, and nothing here tells. So each subscription is said again.
    /// An end that forgot nothing admits it again and changes nothing.
    pub(super) fn on_peer_up(&mut self, peer: MemberIx) {
        // A new link: what the member said of its asks on the old one it says
        // again on this one.
        self.asks_whole.remove(&peer);
        let now = self.now_ms();
        self.linked_at.insert(peer, now);
        if !self.peers.insert(peer) {
            let again: Vec<(StreamId, Role)> = self
                .sels
                .iter()
                .flat_map(|(st, s)| s.subscriptions().into_iter().map(|(p, r)| (*st, p, r)))
                .filter(|(_, p, _)| *p == peer)
                .map(|(st, _, r)| (st, r))
                .collect();
            for (stream, role) in again {
                let frame = self.subscribe_frame(stream, role, peer);
                self.pending_out.push(Outgoing { to: peer, frame });
            }
            return;
        }
        if self.members.contains(&peer) {
            let unheld: Vec<StreamId> = self
                .own_admissions()
                .filter(|(_, a)| a.role_of(&peer).is_none())
                .map(|(s, _)| s)
                .collect();
            for s in unheld {
                self.provisional.insert((s, peer), now);
            }
        }
    }

    /// The link to `peer` is gone, both ways.
    pub(super) fn on_peer_down(&mut self, peer: MemberIx) {
        self.peers.remove(&peer);
        // What it said of its asks it said on those links; a new one says it again.
        self.asks_whole.remove(&peer);
        self.asked.retain(|(_, p), _| *p != peer);
        for w in self.wanted_by.values_mut() {
            w.remove(&peer);
        }
        for v in self.via.values_mut() {
            v.retain(|p| *p != peer);
        }
        self.linked_at.remove(&peer);
        self.on_parent_link_down(peer);
        self.on_child_link_down(peer);
    }

    /// Every link that carried `peer`'s frames to this node is gone: it is
    /// down as a parent (C6), now, not after its silence.
    pub(super) fn on_parent_link_down(&mut self, peer: MemberIx) {
        let now = self.now_ms();
        let p = peer;
        for (st, s) in &mut self.sels {
            self.log.set_stream(Some(stream_label(*st)));
            s.on_link_down(now, &p, &mut self.log);
        }
    }

    /// This node's leg to `peer` is gone: it can no longer send it anything,
    /// so `peer` holds no commitment here.
    pub(super) fn on_child_link_down(&mut self, peer: MemberIx) {
        self.layer_caps.retain(|(_, c), _| *c != peer);
        // Its leg is gone: it no longer counts toward the uplink's drain.
        self.leg_queue_ms.remove(&peer);
        self.leg_busy.remove(&peer);
        let p = peer;
        self.own.release(&p);
        for (a, _) in self.shares.values_mut() {
            a.release(&p);
        }
        for a in self.relays.values_mut() {
            a.release(&p);
        }
        self.provisional.retain(|(_, c), _| *c != peer);
        self.ensure_own_primaries();
    }

    /// `peer` is sent a stream here and gives no sign of life: it holds no
    /// commitment here, as if its link had closed. Nothing else of it is
    /// forgotten, its link is up, and where it lives after all it asks again
    /// and is let in like anybody.
    ///
    /// A member leaves a sender's books when it unsubscribes, when its link
    /// closes, or when the uplink is short. None of that happens where a
    /// device stops and its link has not closed yet, and a publisher whose
    /// line carries one copy went on sending that copy to it and refused
    /// everybody else: in a call of 20 nobody was handed a chunk for the 60
    /// seconds that were watched (CIRISEdge#1332).
    pub(super) fn on_child_silent(&mut self, peer: MemberIx) {
        let p = peer;
        let mut held = self.own.release(&p);
        for (a, _) in self.shares.values_mut() {
            held |= a.release(&p);
        }
        for a in self.relays.values_mut() {
            held |= a.release(&p);
        }
        if !held {
            return;
        }
        self.label(super::labels::ALM_CHILD_SILENT);
        self.provisional.retain(|(_, c), _| *c != peer);
        self.ensure_own_primaries();
    }

    /// An ADMIT this node made for `stream` could not be delivered (the
    /// link refused it for good): the commitment it named is released, so no
    /// slot is held for a child that never heard it was admitted (it asks
    /// again). Row E2 then applies as for any other loss.
    pub(super) fn on_admit_undelivered(&mut self, peer: MemberIx, stream: StreamId) {
        let p = peer;
        if let Some(a) = self.own_admission_mut(stream) {
            a.release(&p);
        } else if let Some(a) = self.relays.get_mut(&stream) {
            a.release(&p);
        }
        self.ensure_own_primaries();
    }

    /// Row E2 — every own stream with any subscriber keeps a PRIMARY: when
    /// its last primary is lost by any cause (a link close, an unsubscribe, a
    /// shed), the oldest standby is promoted at once and told with an ADMIT
    /// as primary (sent with the next tick's frames); its media resumes
    /// because it now holds a primary commitment. With no standby, the next
    /// SUBSCRIBE is admitted whatever the room reads (row S3).
    fn ensure_own_primaries(&mut self) {
        let streams: Vec<StreamId> = self.own_admissions().map(|(s, _)| s).collect();
        for s in streams {
            let promoted = self
                .own_admission_mut(s)
                .and_then(Admission::promote_standby_if_no_primary);
            if let Some(child) = promoted {
                self.label(super::labels::ALM_ADMIT);
                self.pending_out.push(Outgoing {
                    to: child,
                    frame: frame(
                        &self.hashes,
                        s,
                        &ControlMsg::Decision(AdmitDecision::Admit {
                            role: Role::Primary,
                        }),
                    ),
                });
            }
        }
    }

    /// The service tier now.
    pub(super) fn tier(&self) -> ServiceTier {
        self.tier
    }

    /// A verified binding names `publisher` for `stream`. A stream id is
    /// derived from its publisher, so this cannot change once known.
    pub(super) fn note_bound_publisher(&mut self, stream: StreamId, publisher: MemberIx) {
        if self.is_own(stream) {
            return;
        }
        self.bound_publisher.insert(stream, publisher);
        self.publisher_of.insert(stream, publisher);
        self.selector(stream);
    }

    /// Why an `OFFER` from `peer` claiming depth 0 on `stream` is dropped, or
    /// `None` when `peer` is the stream's publisher.
    ///
    /// Depth 0 is the publisher itself, and direct-first takes it over every
    /// relay. An `OFFER` is attributed by the link but not signed, so the
    /// claim is checked against the binding. A claim that fails is dropped
    /// whole, not clamped to a relay's depth: nothing honest sends one (a
    /// forwarder offers its own depth), and a clamped offer would still make
    /// a liar a candidate with a depth and an empty ancestry it made up,
    /// which blinds the loop check. With no binding held yet the claim cannot
    /// be checked, and it is dropped too: chunks cannot be verified without a
    /// binding either, and the publisher offers again within a second.
    fn depth_zero_refusal(&self, stream: StreamId, peer: MemberIx) -> Option<&'static str> {
        match self.bound_publisher.get(&stream) {
            Some(publisher) if *publisher == peer => None,
            Some(_) => Some(super::labels::ALM_OFFER_REFUSED_NOT_PUBLISHER),
            None => Some(super::labels::ALM_OFFER_REFUSED_UNBOUND),
        }
    }

    fn selector(&mut self, stream: StreamId) -> &mut ParentSelector<MemberIx> {
        let (me, cfg, fc, members) = (
            self.me,
            self.cfg.clone(),
            self.relay_capable,
            self.members.clone(),
        );
        self.sels.entry(stream).or_insert_with(|| {
            let mut s = ParentSelector::new(me, cfg, fc);
            s.set_members(members);
            s
        })
    }

    /// The per-leg queueing delay above the propagation floor, from the
    /// leg's link stats (refreshed each watch tick).
    pub(super) fn set_leg_queue_ms(&mut self, peer: MemberIx, ms: f64) {
        self.leg_queue_ms.insert(peer, ms);
    }

    /// Row ProbeAfterDrain — whether `peer`'s out leg cannot read as drained
    /// now (its queue gauge unmeasured, or a message outstanding on it).
    pub(super) fn set_leg_busy(&mut self, peer: MemberIx, busy: bool) {
        if busy {
            self.leg_busy.insert(peer);
        } else {
            self.leg_busy.remove(&peer);
        }
    }

    /// Row ProbeAfterDrain — the uplink measures drained: no stall verdict,
    /// at least one out leg, and every one with a known queue gauge under
    /// `congestion_queue_ms` and nothing outstanding.
    fn uplink_drained(&self) -> bool {
        #[allow(clippy::cast_precision_loss)]
        let limit = self.cfg.congestion_queue_ms as f64;
        !self.uplink_stall
            && !self.leg_queue_ms.is_empty()
            && self.leg_busy.is_empty()
            && self.leg_queue_ms.values().all(|q| *q < limit)
    }

    /// C1, sender side: `bytes` left on `peer`'s leg.
    pub(super) fn on_sent(&mut self, peer: MemberIx, bytes: u64) {
        let now = self.now_ms();
        let q = self.leg_queue_ms.get(&peer).copied().unwrap_or(0.0);
        self.egress.on_sent(now, bytes, q);
    }

    /// C1, sender side: `bytes` refused (congested) or expired unconfirmed.
    pub(super) fn on_dropped(&mut self, bytes: u64) {
        let now = self.now_ms();
        self.egress.on_dropped(now, bytes);
    }

    /// C1, sender side: `bytes` the uplink's links proved delivered
    /// (`docs/AV_ALM_DESIGN.md` §5.1).
    pub(super) fn on_delivered(&mut self, bytes: u64) {
        let now = self.now_ms();
        self.egress.on_delivered(now, bytes);
    }

    /// This node published `bytes` of its own (primary) stream.
    #[cfg(test)]
    pub(super) fn on_own_published(&mut self, bytes: u64, base_or_audio: bool) {
        let now = self.now_ms();
        self.own_published_ms.insert(self.own_stream, now);
        self.own_rate.add(now, bytes, base_or_audio);
    }

    /// v45 — this node published `bytes` of its own `stream` (the primary
    /// or a share).
    pub(super) fn on_own_published_on(
        &mut self,
        stream: StreamId,
        bytes: u64,
        base_or_audio: bool,
    ) {
        let now = self.now_ms();
        self.own_published_ms.insert(stream, now);
        if self.own_set && stream == self.own_stream {
            self.own_rate.add(now, bytes, base_or_audio);
        } else if let Some((_, r)) = self.shares.get_mut(&stream) {
            r.add(now, bytes, base_or_audio);
        }
    }

    /// Whether a standby is sent such a chunk of `stream`: the sound alone, as
    /// `FSD/CIRIS_MESH.md` has it; of a stream with no sound its base layer, so that a
    /// standby shows that it is there.
    fn standby_takes(&self, stream: StreamId, codec_id: u8, layer: Layer) -> bool {
        codec_id == CODEC_OPAQUE || (layer == Layer::BASE && !self.has_sound.contains(&stream))
    }

    /// [`Self::standby_takes`], for a chunk that passes here.
    pub(super) fn note_kind(&mut self, stream: StreamId, codec_id: u8, layer: Layer) -> bool {
        if codec_id == CODEC_OPAQUE {
            self.has_sound.insert(stream);
        }
        self.standby_takes(stream, codec_id, layer)
    }

    /// The members this node's own (primary) chunk must NOT go to, among
    /// `legs`: members that hold no commitment (and are past the
    /// provisional window), and standby children for a chunk above the base
    /// layer.
    #[cfg(test)]
    pub(super) fn own_exclude(&self, legs: &[MemberIx], base_or_audio: bool) -> Vec<MemberIx> {
        self.own_exclude_on(self.own_stream, legs, base_or_audio)
    }

    /// [`Self::own_exclude`] for one of this node's own streams, by that
    /// stream's own admission. A stream this node does not publish excludes
    /// every leg.
    ///
    /// In a call of one cell a member that has not chosen a parent is sent the
    /// stream for the provisional window, so that its first chunks are there
    /// while its selector learns of the stream. In a larger call that is a
    /// copy for each of the twenty links or more a publisher has, whatever its
    /// uplink takes, and most of them go to members that take the stream from
    /// a relay or do not show it. There a member is sent a stream once it has
    /// asked for it and was admitted, and not before.
    pub(super) fn own_exclude_on(
        &self,
        stream: StreamId,
        legs: &[MemberIx],
        base_or_audio: bool,
    ) -> Vec<MemberIx> {
        let now = self.now_ms();
        let adm = self.own_admission(stream);
        let asked_only = many_cells(self.members.len());
        legs.iter()
            .filter(|p| {
                let Some(adm) = adm else {
                    return true;
                };
                let bridged = || {
                    !asked_only
                        && self
                            .provisional
                            .get(&(stream, **p))
                            .is_some_and(|t| now.saturating_sub(*t) < PROVISIONAL_MS)
                };
                match adm.role_of(p) {
                    Some(Role::Primary) => false,
                    Some(Role::Standby) if bridged() => false,
                    // Stall row S1: latched verdict → a standby gets nothing
                    // (an opaque/audio standby is a full second copy).
                    // Beside a picture the sound weighs nothing, and it may be all this
                    // listener has of the speaker.
                    Some(Role::Standby) => {
                        !base_or_audio || (self.uplink_stall && !adm.sound_is_light())
                    }
                    None => !(bridged() || adm.is_draining(p)),
                }
            })
            .copied()
            .collect()
    }

    /// Who this node's own chunk of `stream` goes to now: the members it has
    /// a link to, less [`Self::own_exclude_on`] and less the children whose
    /// layer cap does not admit `codec_id` at `layer`.
    pub(super) fn own_targets(
        &self,
        stream: StreamId,
        codec_id: u8,
        layer: Layer,
    ) -> Vec<MemberIx> {
        let legs: Vec<MemberIx> = self
            .peers
            .iter()
            .copied()
            .filter(|p| self.members.contains(p))
            .collect();
        let base_or_audio = self.standby_takes(stream, codec_id, layer);
        let mut out = self.own_exclude_on(stream, &legs, base_or_audio);
        out.extend(self.layer_exclude(stream, &legs, codec_id, layer));
        legs.into_iter().filter(|l| !out.contains(l)).collect()
    }

    /// Whether `stream` is one of this node's own (the primary or a share).
    pub(super) fn is_own(&self, stream: StreamId) -> bool {
        (self.own_set && stream == self.own_stream) || self.shares.contains_key(&stream)
    }

    /// The admission of this node's own `stream`, if it publishes it.
    fn own_admission(&self, stream: StreamId) -> Option<&Admission<MemberIx>> {
        if self.own_set && stream == self.own_stream {
            Some(&self.own)
        } else {
            self.shares.get(&stream).map(|(a, _)| a)
        }
    }

    fn own_admission_mut(&mut self, stream: StreamId) -> Option<&mut Admission<MemberIx>> {
        if self.own_set && stream == self.own_stream {
            Some(&mut self.own)
        } else {
            self.shares.get_mut(&stream).map(|(a, _)| a)
        }
    }

    /// Every own stream's admission, the primary first.
    fn own_admissions(&self) -> impl Iterator<Item = (StreamId, &Admission<MemberIx>)> {
        std::iter::once((self.own_stream, &self.own))
            .filter(|_| self.own_set)
            .chain(self.shares.iter().map(|(s, (a, _))| (*s, a)))
    }

    /// v45 — `Call::add_stream`: this node now also publishes `stream`, a
    /// parent-0 admission of its own on the same uplink (its commitments
    /// count against every other admission's room, and theirs against its).
    /// Every C3 member is provisional on it, so its first chunks reach each
    /// while that member's selector learns of it.
    pub(super) fn add_own_stream(&mut self, stream: StreamId) {
        if self.is_own(stream) {
            return;
        }
        let mut a = Admission::publisher(self.me, self.cfg.clone(), None);
        a.set_members(self.members.iter().copied());
        a.set_slow_start(true);
        a.set_probe_backoff(true);
        a.set_shed_on_verdict_only(true);
        a.set_shed_rank(Some(stream.0));
        a.set_probe_streams(PUBLISHER_INITIAL_PROBE);
        self.shares.insert(stream, (a, Rate::default()));
        let now = self.now_ms();
        let up: Vec<MemberIx> = self
            .peers
            .iter()
            .copied()
            .filter(|p| self.members.contains(p))
            .collect();
        for p in up {
            self.provisional.insert((stream, p), now);
        }
    }

    /// `Call::end_stream`: this node no longer publishes `stream` (a
    /// share). Its admission, children's layer caps and provisional marks
    /// go; the primary is untouched.
    pub(super) fn remove_own_stream(&mut self, stream: StreamId) {
        if self.shares.remove(&stream).is_some() {
            self.provisional.retain(|(s, _), _| *s != stream);
            self.layer_caps.retain(|(s, _), _| *s != stream);
            self.has_sound.remove(&stream);
        }
    }

    /// v45 — this node's own streams besides the primary.
    #[cfg(test)]
    pub(super) fn share_streams(&self) -> Vec<StreamId> {
        self.shares.keys().copied().collect()
    }

    /// Whether this node forwards `stream`'s chunk `(epoch, seq)` heard from
    /// `from` and, if so, to whom. Only chunks from this node's primary (or
    /// promoting) parent are forwarded, once each, to the admitted children
    /// with a link up (standby children: base/audio only; a child whose layer
    /// cap does not admit the chunk is left out); never back to `from` or the
    /// publisher.
    pub(super) fn forward_targets(
        &mut self,
        stream: StreamId,
        epoch: u64,
        seq: u64,
        from: MemberIx,
        codec_id: u8,
        layer: Layer,
    ) -> Option<Vec<MemberIx>> {
        let base_or_audio = self.standby_takes(stream, codec_id, layer);
        let publisher = self.publisher_of.get(&stream).copied();
        // 45.4 — a held uplink forwards nothing of anyone else's.
        if self.relay_hold {
            return None;
        }
        let adm = self.relays.get(&stream)?;
        let sel = self.sels.get(&stream)?;
        let from_parent = sel.primary().is_some_and(|p| *p == from)
            || sel.promoting().is_some_and(|p| *p == from);
        if !from_parent {
            return None;
        }
        let targets: BTreeSet<MemberIx> = adm
            .forwarding_to()
            .into_iter()
            .filter(|(p, role)| {
                *p != from
                    && Some(*p) != publisher
                    && self.peers.contains(p)
                    && (*role == Role::Primary
                        || (base_or_audio && (!self.uplink_stall || adm.sound_is_light())))
            })
            .map(|(p, _)| p)
            .collect();
        if targets.is_empty() {
            return None;
        }
        let (set, order) = self.forwarded_seen.entry(stream).or_default();
        if !set.insert((epoch, seq)) {
            return None;
        }
        order.push_back((epoch, seq));
        if order.len() > FORWARD_DEDUPE {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
        let legs: Vec<MemberIx> = targets.into_iter().collect();
        let capped = self.layer_exclude(stream, &legs, codec_id, layer);
        let out: Vec<MemberIx> = legs.into_iter().filter(|l| !capped.contains(l)).collect();
        if out.is_empty() {
            return None;
        }
        self.note_forwarded_seq(stream, epoch, seq);
        Some(out)
    }

    /// C1, receiver side: a verified chunk of `stream` from `from`.
    /// `source_ms` is the publisher's signed timestamp; latency is measured
    /// above the fastest delivery seen for the stream, so clock offset
    /// between the hosts cancels. Returns that latency (ms above the RM1
    /// floor; `None` for this node's own stream): 45.3 row AGE drops a chunk
    /// whose latency is past [`MEDIA_STALE_BUDGET`].
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_wrap,
        clippy::too_many_arguments
    )]
    pub(super) fn on_chunk(
        &mut self,
        stream: StreamId,
        from: MemberIx,
        epoch: u64,
        seq: u64,
        bytes: u64,
        source_ms: u64,
        base_or_audio: bool,
        hop_lost: u64,
    ) -> Option<i64> {
        if self.is_own(stream) {
            return None;
        }
        let now = self.now_ms();
        let newest = self.epochs.entry(stream).or_insert(epoch);
        if epoch > *newest {
            *newest = epoch;
            self.labels.push(super::labels::ALM_EPOCH_RESYNC);
            // The AGE floor starts again with the roll; the epoch before
            // stays for the chunks still on their way from it.
            let keep_from = epoch.saturating_sub(1);
            self.age_floor
                .retain(|(s, e), _| *s != stream || *e >= keep_from);
        }
        let offset = now as i64 - source_ms as i64;
        let age_ms = self
            .age_floor
            .entry((stream, epoch))
            .or_insert_with(|| LatencyFloor::empty(now))
            .sample(offset, now);
        // RM1: a better floor wins at once; only an on-time sample
        // re-anchors an old one (drift), never a queued one.
        let latency_ms = self
            .min_offset
            .entry(stream)
            .or_insert_with(|| LatencyFloor::empty(now))
            .sample(offset, now);
        #[allow(clippy::cast_precision_loss)]
        let latency = latency_ms as f64;
        // RM2: per path, so the publisher's own delivery is read alone.
        self.readings
            .entry((stream, from))
            .or_default()
            .push(now, latency);
        // R31 (CC) — a stale chunk is not an arrival: it delivers nothing,
        // so it never resets its carrier's silence (a relay that held fresh
        // chunks to make them stale would otherwise never be silent). It is
        // the publisher's word that its media is late, which excuses the
        // silence only by the rule's own bound (`note_stale_end_to_end`).
        if is_stale_end_to_end(Some(age_ms)) && !self.queue_rules_off() {
            return Some(age_ms);
        }
        let Some(sel) = self.sels.get_mut(&stream) else {
            return Some(age_ms);
        };
        let role = sel
            .subscriptions()
            .into_iter()
            .find(|(p, _)| *p == from)
            .map(|(_, r)| r);
        let chunk = PathChunk {
            pos: ChunkPos { epoch, seq },
            full: !base_or_audio,
            base_or_audio,
            hop_lost,
            bytes,
            latency_ms: latency,
        };
        sel.on_chunk(now, &from, chunk);
        if role == Some(Role::Primary) {
            if let Some((heard, cause)) = self.failing_over.remove(&stream) {
                let gap = std::time::Duration::from_millis(now.saturating_sub(heard));
                self.gaps.push((cause, gap));
            }
        }
        if sel.primary().is_some_and(|p| *p == from) {
            self.rates
                .entry(stream)
                .or_default()
                .add(now, bytes, base_or_audio);
        }
        Some(age_ms)
    }

    /// What every admission on this uplink but `stream`'s commits (bits/s):
    /// every own stream's (the primary and each share) and every relayed
    /// stream's.
    fn external_except(&self, stream: StreamId) -> u64 {
        self.own_admissions()
            .filter(|(s, _)| *s != stream)
            .map(|(_, a)| a.committed_bps())
            .sum::<u64>()
            + self
                .relays
                .iter()
                .filter(|(s, _)| **s != stream)
                .map(|(_, a)| a.committed_bps())
                .sum::<u64>()
    }

    /// 45.3 (row S3) — the RELAY part of [`Self::external_except`]: what the
    /// streams this node forwards for other members commit. Set beside it on
    /// every own admission: a publisher with no primary child admits one
    /// past this, never past its own other streams.
    fn relay_except(&self, stream: StreamId) -> u64 {
        self.relays
            .iter()
            .filter(|(s, _)| **s != stream)
            .map(|(_, a)| a.committed_bps())
            .sum()
    }

    /// The cap of `child` for `stream` that this node goes by, as its parent.
    /// `None`: everything. That is what a child without a cap takes, and what
    /// a child is taken to need whose end has not said that its asks are
    /// whole ([`Self::asks_whole`]): it may have listeners who show more than
    /// its own viewer does.
    fn cap_of(&self, stream: StreamId, child: MemberIx) -> Option<LayerPolicy> {
        if !self.asks_whole.contains(&child) {
            return None;
        }
        self.layer_caps.get(&(stream, child)).copied()
    }

    /// What this node asks a parent for of `stream`: the most that its own
    /// viewer and the listeners it passes the stream on to need (CC 5.3.3.9).
    /// `None`: everything.
    ///
    /// A listener that takes the stream whole counts with its cap, one on
    /// standby with the base layer, which is what a standby is sent. A relay
    /// whose viewer shows a speaker small so still asks for all of it while
    /// one listener behind it shows that speaker large, and one whose viewer
    /// declined the stream asks for what its listeners show.
    pub(super) fn upstream_ask(&self, stream: StreamId) -> Option<LayerPolicy> {
        // Its own viewer: nothing of a stream it declined, else its cap, else
        // everything.
        let mut most = if self.declined.contains(&stream) {
            None
        } else {
            Some(*self.wanted_layers.get(&stream)?)
        };
        if let Some(adm) = self.relays.get(&stream) {
            for (child, role) in adm.forwarding_to() {
                let cap = match role {
                    Role::Primary => self.cap_of(stream, child)?,
                    // A standby is sent the base layer, and none of it where
                    // it said that it takes no picture.
                    Role::Standby => match self.cap_of(stream, child) {
                        Some(c) if c.no_picture => LayerPolicy::SOUND_ONLY,
                        _ => LayerPolicy::BLINKING_DOT,
                    },
                };
                most = Some(most.map_or(cap, |m| m.join(cap)));
            }
        }
        // Nobody needs it: the parents are being left ([`Self::needed`]), and
        // a SUBSCRIBE that still goes out asks for the least there is.
        let most = most.unwrap_or(LayerPolicy::SOUND_ONLY);
        (most != LayerPolicy::UNCAPPED).then_some(most)
    }

    /// The SUBSCRIBE this node sends `parent` for `stream` in `role`. It
    /// carries [`Self::upstream_ask`], whether or not the parent applies it,
    /// and what the parent was asked for is kept ([`Self::reask`]): a parent
    /// keeps the cap of the last SUBSCRIBE it admitted, in either role.
    fn subscribe_frame(
        &mut self,
        stream: StreamId,
        role: Role,
        parent: MemberIx,
    ) -> CallFrameOwned {
        let layers = self.upstream_ask(stream);
        self.asked.insert((stream, parent), layers);
        // "No picture" is a flag that a node up to 47.11.2 refuses the whole
        // SUBSCRIBE for. Such a parent is asked for the least it knows, the
        // base cell; it sends every layer in any case.
        let said = match layers {
            Some(l) if l.no_picture && !self.asks_whole.contains(&parent) => {
                Some(LayerPolicy::BLINKING_DOT)
            }
            other => other,
        };
        frame(
            &self.hashes,
            stream,
            &ControlMsg::Subscribe(SubscribeRequest {
                subscriber: self.me,
                role,
                forward_capable: self.relay_capable,
                layers: said,
            }),
        )
    }

    fn action_frames(
        &mut self,
        stream: StreamId,
        acts: Vec<SelectorAction<MemberIx>>,
    ) -> Vec<Outgoing> {
        acts.into_iter()
            .map(|a| match a {
                SelectorAction::Subscribe { parent, role } => Outgoing {
                    frame: self.subscribe_frame(stream, role, parent),
                    to: parent,
                },
                SelectorAction::Unsubscribe { parent } => {
                    self.asked.remove(&(stream, parent));
                    Outgoing {
                        frame: frame(
                            &self.hashes,
                            stream,
                            &ControlMsg::Unsubscribe {
                                subscriber: self.me,
                            },
                        ),
                        to: parent,
                    }
                }
            })
            .collect()
    }

    /// A relay admission for a stream this node receives (it has chosen a
    /// parent for it), when it offers relay. Made on the tick after the
    /// parent is chosen, and by a SUBSCRIBE that lands before that tick, so
    /// the ledger answers the request and names its own refusal.
    fn ensure_relay(&mut self, s: StreamId) {
        if !self.relay_capable || self.relays.contains_key(&s) {
            return;
        }
        if self.sels.get(&s).is_none_or(|sel| sel.primary().is_none()) {
            return;
        }
        let mut a = Admission::relay(self.me, self.cfg.clone(), None);
        let (full, audio) = self.rates.get(&s).cloned().unwrap_or_default().costs();
        a.set_role_costs(full, audio);
        a.set_members(self.members.iter().copied());
        a.set_admit_closed(self.relay_admit_closed());
        a.set_shed_on_verdict_only(true);
        self.relays.insert(s, a);
        self.sync_upstream(s);
    }

    /// 45.3 row AGE — a received frame of `stream` stamped `source_ms` by its
    /// publisher: how far above the stream's RM1 floor it is NOW (`None`
    /// before the stream's first chunk set a floor). Read at hand-out to the
    /// host: what the pump passed can still go stale waiting on its other
    /// fragments or the reorder window.
    pub(super) fn latency_now(&self, stream: StreamId, epoch: u64, source_ms: u64) -> Option<i64> {
        let floor = self.age_floor.get(&(stream, epoch))?.confirmed()?;
        #[allow(clippy::cast_possible_wrap)]
        let offset = self.now as i64 - source_ms as i64;
        Some(offset.saturating_sub(floor))
    }

    /// 45.3 row AGE — a chunk of `stream` was dropped here as stale end to
    /// end, `latency_ms` above its floor.
    ///
    /// R31 (`RoomStamps.tla`) — the dropped chunk is the publisher's signed
    /// word that its media is late (it verified under the stream's chunk
    /// key): `from` is excused by it, if it is new by `seq` and not past
    /// [`STALE_WITNESS_CAP_MS`] late. Returns whether to forward it on to
    /// this node's children as theirs: one a stream per offer period.
    pub(super) fn note_stale_end_to_end(
        &mut self,
        stream: StreamId,
        from: MemberIx,
        seq: u64,
        latency_ms: i64,
    ) -> bool {
        let now = self.now_ms();
        let l = u64::try_from(latency_ms).unwrap_or(0);
        self.stale_seen.entry(stream).or_default().note(now, l);
        let fresh_seq = self.witness_seq.get(&stream).is_none_or(|last| seq > *last);
        let usable = fresh_seq && l <= STALE_WITNESS_CAP_MS;
        if usable {
            self.witness_seq.insert(stream, seq);
            if let Some(sel) = self.sels.get_mut(&stream) {
                sel.on_stale_witness(now, &from);
            }
        }
        self.sync_upstream(stream);
        let due = self
            .witness_sent_at
            .get(&stream)
            .is_none_or(|at| now.saturating_sub(*at) >= OFFER_EVERY_MS);
        if usable && due {
            self.witness_sent_at.insert(stream, now);
            tracing::debug!(
                target: "ciris_edge::stamp",
                node = %self.me,
                from = %from,
                seq,
                latency_ms = l,
                "stale chunk: excuses its carrier, forwarded on as a witness"
            );
            return true;
        }
        false
    }

    fn sync_upstream(&mut self, stream: StreamId) {
        let view = self
            .sels
            .get(&stream)
            .and_then(ParentSelector::upstream_view);
        // What this node drops as stale is as late as its upstream is: its
        // offer says so while the drops are recent (offer-as-life's life), so
        // a child of a relay with nothing fresh to pass on keeps it.
        let now = self.now_ms();
        let life = OFFER_IS_LIFE_MS;
        let stale = self.stale_seen.get_mut(&stream).map_or(0, |seen| {
            u32::try_from(seen.max_within(now, life)).unwrap_or(u32::MAX)
        });
        if let Some(a) = self.relays.get_mut(&stream) {
            match view {
                Some(u) => a.set_upstream(
                    Some(u.depth),
                    u.ancestry,
                    u.healthy,
                    u.latency_ms.max(stale),
                ),
                None => a.set_upstream(None, Vec::new(), false, 0),
            }
        }
    }

    /// One C3 frame from `peer` (`rtt_ms`: the link's smoothed RTT).
    #[allow(clippy::too_many_lines)]
    pub(super) fn on_control(
        &mut self,
        peer: MemberIx,
        f: ControlFrame<MemberIx>,
        rtt_ms: f64,
    ) -> Vec<Outgoing> {
        let now = self.now_ms();
        let stream = f.stream;
        self.log.set_stream(Some(stream_label(stream)));
        self.counts.c3_received += 1;
        self.label(super::labels::ALM_C3_RECEIVED);
        let mut out = Vec::new();
        match f.msg {
            ControlMsg::Subscribe(req) => {
                if !self.is_own(stream) {
                    self.ensure_relay(stream);
                }
                let (decision, preempted) = if self.is_own(stream)
                    && self.uplink_stall
                    && req.role == Role::Standby
                    && self.own_admission(stream).is_some_and(|a| {
                        a.role_of(&req.subscriber).is_none() && !a.sound_is_light()
                    }) {
                    // Stall row S2: a latched verdict admits no new standby
                    // (a shed child is never left as one).
                    self.provisional.remove(&(stream, peer));
                    (
                        AdmitDecision::Refuse {
                            reason: RefuseReason::Capacity,
                            retry_after_ms: UPLINK_STALL_LATCH_MS,
                        },
                        Vec::new(),
                    )
                } else if self.is_own(stream) {
                    // One refused the picture that asks for the sound meanwhile keeps the
                    // bridge it was given (G8).
                    if req.role == Role::Primary {
                        self.provisional.remove(&(stream, peer));
                    }
                    let ext = self.external_except(stream);
                    let relay = self.relay_except(stream);
                    let (mut rng, mut log) = (self.rng.clone(), std::mem::take(&mut self.log));
                    let a = self.own_admission_mut(stream).expect("own");
                    a.set_external_committed(ext);
                    a.set_external_relay_committed(relay);
                    let d = a.request(now, &req, &mut rng, &mut log);
                    let pre = a.take_preempted();
                    let unmeasured = a.ceiling_bps().is_none();
                    self.rng = rng;
                    self.log = log;
                    // G8 slow start — a member the probe has no room for yet
                    // keeps this node's chunks for SLOW_START_BRIDGE_MS, while
                    // the first children start offering the stream, so the
                    // move to a relay costs it nothing. Only while the uplink
                    // is unmeasured, and not when it is stalled: there the
                    // bridge is the overload.
                    if unmeasured
                        && !self.uplink_stall
                        && matches!(
                            d,
                            AdmitDecision::Refuse {
                                reason: RefuseReason::Capacity,
                                ..
                            }
                        )
                    {
                        let since = now.saturating_sub(PROVISIONAL_MS - SLOW_START_BRIDGE_MS);
                        let e = self.provisional.entry((stream, peer)).or_insert(since);
                        *e = (*e).max(since);
                    }
                    (d, pre)
                } else if self.relays.contains_key(&stream) {
                    let ext = self.external_except(stream);
                    let a = self.relays.get_mut(&stream).expect("present");
                    a.set_external_committed(ext);
                    let d = a.request(now, &req, &mut self.rng, &mut self.log);
                    (d, a.take_preempted())
                } else {
                    // Not forwarding this stream: say so by name.
                    (
                        AdmitDecision::Refuse {
                            reason: RefuseReason::UpstreamUnhealthy,
                            retry_after_ms: self.cfg.backoff_base_ms * 4,
                        },
                        Vec::new(),
                    )
                };
                // v45 — an admitted SUBSCRIBE carries the child's layer cap
                // (or, without one, withdraws it), for a stream this node
                // parents. It is kept whether or not this node applies caps:
                // what this node asks its own parent for reads it too.
                if matches!(decision, AdmitDecision::Admit { .. })
                    && (self.is_own(stream) || self.relays.contains_key(&stream))
                {
                    let key = (stream, peer);
                    match req.layers {
                        Some(cap) => {
                            self.layer_caps.insert(key, cap);
                        }
                        None => {
                            self.layer_caps.remove(&key);
                        }
                    }
                }
                match &decision {
                    AdmitDecision::Admit { .. } => {
                        self.counts.admitted += 1;
                        self.label(super::labels::ALM_ADMIT);
                    }
                    AdmitDecision::Refuse { reason, .. } => {
                        *self.counts.refused.entry(reason.token()).or_insert(0) += 1;
                        self.label(super::labels::ALM_REFUSE);
                        self.label(reason.token());
                    }
                }
                out.push(Outgoing {
                    to: peer,
                    frame: frame(&self.hashes, stream, &ControlMsg::Decision(decision)),
                });
                for v in preempted {
                    self.counts.shed += 1;
                    self.label(super::labels::ALM_SHED);
                    out.push(Outgoing {
                        to: v,
                        frame: frame(
                            &self.hashes,
                            stream,
                            &ControlMsg::Shed {
                                reason: ShedReason::Preempted,
                            },
                        ),
                    });
                }
            }
            ControlMsg::Unsubscribe { .. } => {
                self.layer_caps.remove(&(stream, peer));
                let p = peer;
                if self.is_own(stream) {
                    self.provisional.remove(&(stream, p));
                    let live = self
                        .own_published_ms
                        .get(&stream)
                        .is_some_and(|t| now.saturating_sub(*t) <= STREAM_LIVE_MS);
                    let ext = self.external_except(stream);
                    let relay = self.relay_except(stream);
                    let mut log = std::mem::take(&mut self.log);
                    let mut departed = false;
                    if let Some(a) = self.own_admission_mut(stream) {
                        // RM5: a direct child (a primary in the ledger, not
                        // one being shed: that one counts once, at its shed)
                        // leaving a live stream is congestion.
                        let direct = a.role_of(&p) == Some(Role::Primary) && !a.is_draining(&p);
                        a.release(&p);
                        if direct && live {
                            a.set_external_committed(ext);
                            a.set_external_relay_committed(relay);
                            a.on_departure(now, &mut log);
                            departed = true;
                        }
                    }
                    self.log = log;
                    if departed {
                        self.label(super::labels::ALM_DEPARTURE_CONGESTION);
                    }
                    self.ensure_own_primaries();
                } else if let Some(a) = self.relays.get_mut(&stream) {
                    a.release(&p);
                }
            }
            ControlMsg::Decision(d) => {
                let (acts, late) = match self.sels.get_mut(&stream) {
                    Some(s) => (
                        s.on_decision(now, &peer, &d, &mut self.rng, &mut self.log),
                        s.take_late_moved(),
                    ),
                    None => (Vec::new(), false),
                };
                if late {
                    // RM3: switched on the relay's admit; the publisher is
                    // left in `acts`. One move this late episode.
                    self.late_moved.insert(stream);
                    self.label(super::labels::ALM_LATE_MOVE);
                }
                out.extend(self.action_frames(stream, acts));
                self.sync_upstream(stream);
            }
            ControlMsg::Shed { reason } => {
                if let Some(s) = self.sels.get_mut(&stream) {
                    s.on_shed(now, &peer, &mut self.rng, &mut self.log);
                    self.draining_parent.insert(stream, peer);
                    self.label(reason.token());
                }
                self.sync_upstream(stream);
            }
            ControlMsg::Offer(o) => {
                // R34 — a direct child offering this node's own stream on
                // (depth 1, this node its only ancestor) is a relay its
                // siblings may have moved to: the over-commit shed keeps the
                // lowest-ranked of these, as the movers' RM4 reading does.
                if self.is_own(stream)
                    && o.forwarding
                    && o.depth == 1
                    && o.ancestry.len() == 1
                    && o.ancestry[0] == self.me
                {
                    let now = self.now_ms();
                    self.own_relay_offers.insert(peer, now);
                }
                if self.is_own(stream) || !self.members.contains(&peer) {
                    return out;
                }
                if o.depth == 0 {
                    if let Some(reason) = self.depth_zero_refusal(stream, peer) {
                        self.counts.offers_refused += 1;
                        self.label(super::labels::ALM_OFFER_REFUSED);
                        self.label(reason);
                        let subject = peer;
                        self.log.record(
                            now,
                            &self.me,
                            DecisionKind::OfferRefused,
                            Some(&subject),
                            0,
                            reason,
                        );
                        return out;
                    }
                }
                let mut log = std::mem::take(&mut self.log);
                self.selector(stream).on_offer(now, o, rtt_ms, &mut log);
                self.log = log;
            }
        }
        out
    }

    /// Of `legs`, the children whose SUBSCRIBE layer cap for `stream` does
    /// not admit a chunk of `codec_id` at `layer`: this node sends them
    /// nothing of it. Every other child is untouched. Nobody is left out
    /// while this node's lever is off, and no child whose end has not said
    /// that its asks are whole ([`Self::cap_of`]).
    pub(super) fn layer_exclude(
        &self,
        stream: StreamId,
        legs: &[MemberIx],
        codec_id: u8,
        layer: Layer,
    ) -> Vec<MemberIx> {
        if !self.layer_requests || self.layer_caps.is_empty() {
            return Vec::new();
        }
        legs.iter()
            .filter(|l| {
                self.cap_of(stream, **l)
                    .is_some_and(|cap| !layer_cap_admits(cap, codec_id, layer))
            })
            .copied()
            .collect()
    }

    /// The publisher a verified binding names for `stream`, if any.
    pub(super) fn bound_publisher_of(&self, stream: StreamId) -> Option<MemberIx> {
        self.bound_publisher.get(&stream).copied()
    }

    /// When `stream`'s chunks last arrived on any path (call ms), if ever.
    pub(super) fn stream_last_activity_ms(&self, stream: StreamId) -> Option<u64> {
        self.sels
            .get(&stream)
            .and_then(ParentSelector::last_activity_ms)
    }

    /// This node's own viewer takes at most `cap` of `stream` (`None`:
    /// everything). Kept; the primary is asked again now where that changes
    /// what this node and its listeners need together (CC 5.3.3.4: the ask
    /// rides the tree).
    pub(super) fn request_layers(
        &mut self,
        stream: StreamId,
        cap: Option<LayerPolicy>,
    ) -> Vec<Outgoing> {
        match cap {
            Some(c) => {
                self.wanted_layers.insert(stream, c);
            }
            None => {
                self.wanted_layers.remove(&stream);
            }
        }
        self.reask()
    }

    /// The re-SUBSCRIBEs owed now: one to the primary of each stream that was
    /// last asked for something other than what this node and its listeners
    /// need ([`Self::upstream_ask`]). A listener who asks for more, or for
    /// less, or who comes or goes, changes it; so does this node's own viewer.
    /// Each hop asks its own parent in turn, so a change climbs the tree as far
    /// as somebody has to send more or may send less, and no further.
    pub(super) fn reask(&mut self) -> Vec<Outgoing> {
        let owed: Vec<(StreamId, MemberIx)> = self
            .sels
            .iter()
            .filter_map(|(stream, sel)| Some((*stream, *sel.primary()?)))
            // A stream nobody needs here is left at the next tick, not asked for.
            .filter(|(stream, _)| self.needed(*stream))
            .filter(|(stream, parent)| {
                self.asked.get(&(*stream, *parent)) != Some(&self.upstream_ask(*stream))
            })
            .collect();
        owed.into_iter()
            .map(|(stream, parent)| Outgoing {
                frame: self.subscribe_frame(stream, Role::Primary, parent),
                to: parent,
            })
            .collect()
    }

    /// Scale an admission's headroom (measured bits/s of the stream it
    /// forwards) into the nominal units every selector reasons in.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn nominal(&self, bps: u64, rate: &Rate) -> u64 {
        let (measured, _) = rate.costs();
        let scale = self.cfg.stream_bps as f64 / measured.max(1) as f64;
        // Rounded: exactly one stream of room must read as one stream.
        (bps as f64 * scale).min(u64::MAX as f64 / 2.0).round() as u64
    }

    /// C2 — fold one egress window into every admission on this uplink and
    /// return the sheds it made. While the uplink is stalled (G8) the window
    /// reads congested whatever the (blind) meter said: every relayed stream
    /// and share at one stream's room (that work goes), and this node's own
    /// stream at one stream ABOVE the reserve and whatever the node still
    /// holds elsewhere, so exactly one direct child is kept, never zero.
    #[allow(clippy::cast_precision_loss)] // bits/s, far below 2^52
    fn fold_egress_window(&mut self, now: u64, mut w: EgressWindow) -> Vec<Outgoing> {
        let mut out = Vec::new();
        let one = self.own_rate.costs().0 as f64;
        self.cap_at_the_line();
        #[allow(clippy::cast_precision_loss)] // bits/s, far below 2^52
        let over = self
            .line_verdict()
            .filter(|line| self.promised_bps() as f64 > *line);
        self.line_short = over.is_some();
        if let Some(line) = over {
            w.congested = true;
            w.capacity_bps = Some(w.capacity_bps.map_or(line, |c| c.min(line)));
            let own = std::iter::once(&mut self.own);
            let shares = self.shares.values_mut().map(|(a, _)| a);
            for a in own.chain(shares).chain(self.relays.values_mut()) {
                a.note_line_verdict();
            }
        }
        if self.uplink_stall {
            w.congested = true;
            w.capacity_bps = Some(w.capacity_bps.map_or(one, |c| c.min(one)));
        }
        let streams: Vec<StreamId> = self.relays.keys().copied().collect();
        let mut shed: Vec<(StreamId, MemberIx)> = Vec::new();
        for s in streams {
            let ext = self.external_except(s);
            let a = self.relays.get_mut(&s).expect("present");
            a.set_external_committed(ext);
            self.log.set_stream(Some(stream_label(s)));
            for p in a.on_egress_window(now, &w, &mut self.log) {
                shed.push((s, p));
            }
        }
        let ext = self.external_except(self.own_stream);
        let relay = self.relay_except(self.own_stream);
        self.own.set_external_committed(ext);
        self.own.set_external_relay_committed(relay);
        let drained = self.uplink_drained();
        self.own.set_uplink_drained(now, drained);
        let mut own_w = w;
        if self.uplink_stall {
            own_w.capacity_bps = Some(one + self.cfg.reserve_bps as f64 + ext as f64);
        }
        self.log.set_stream(Some(stream_label(self.own_stream)));
        // R34 — the child the movers spared (the lowest-ranked direct child
        // offering this stream on, as RM4 reads it from offers) is shed
        // last: shedding it strands the members who moved to it.
        let fresh = |at: &u64| now.saturating_sub(*at) <= self.cfg.down_silence_ms;
        let relays: Vec<MemberIx> = self
            .own_relay_offers
            .iter()
            .filter(|(_, at)| fresh(at))
            .map(|(p, _)| *p)
            .collect();
        let spared = rxmove::lowest(self.own_stream, relays.iter().copied());
        self.own.set_spared(spared);
        for p in self.own.on_egress_window(now, &own_w, &mut self.log) {
            shed.push((self.own_stream, p));
        }
        // v45 — each share sheds by its own commitments.
        let shares: Vec<StreamId> = self.shares.keys().copied().collect();
        for s in shares {
            let ext = self.external_except(s);
            let relay = self.relay_except(s);
            let (a, _) = self.shares.get_mut(&s).expect("present");
            a.set_external_committed(ext);
            a.set_external_relay_committed(relay);
            self.log.set_stream(Some(stream_label(s)));
            for p in a.on_egress_window(now, &w, &mut self.log) {
                shed.push((s, p));
            }
        }
        for (s, p) in shed {
            self.counts.shed += 1;
            self.label(super::labels::ALM_SHED);
            out.push(Outgoing {
                to: p,
                frame: frame(
                    &self.hashes,
                    s,
                    &ControlMsg::Shed {
                        reason: ShedReason::OverCommitted,
                    },
                ),
            });
        }
        out
    }

    /// One watch tick: egress windows (C2 measurement and over-commit
    /// shedding), selector ticks (C4/C6) with the upstream refresh after
    /// each decision, relay admissions for newly forwarded streams, offers to
    /// `c3_legs` (the C3 members this node can reach), and the publisher
    /// and draining-parent unsubscribes.
    #[allow(clippy::too_many_lines)]
    pub(super) fn tick(&mut self, c3_legs: &[MemberIx]) -> Vec<Outgoing> {
        let now = self.now_ms();
        let mut out = std::mem::take(&mut self.pending_out);

        // Measured rates price commitments (production streams are the
        // host's bitrate, not a nominal one).
        if self.own_rate.roll(now) {
            let (full, audio) = self.own_rate.costs();
            self.own.set_role_costs(full, audio);
        }
        for (a, r) in self.shares.values_mut() {
            if r.roll(now) {
                let (full, audio) = r.costs();
                a.set_role_costs(full, audio);
            }
        }
        // Every relayed stream is priced at its measured rate (the floor
        // until media flows), on the same footing as this node's own.
        for (s, a) in &mut self.relays {
            let r = self.rates.entry(*s).or_default();
            if r.roll(now) || r.windows == 0 {
                let (full, audio) = r.costs();
                a.set_role_costs(full, audio);
            }
        }

        // C2: one egress window feeds every admission on this uplink.
        if let Some(w) = self.egress.roll(now) {
            let shed = self.fold_egress_window(now, w);
            out.extend(shed);
        } else if self.line_newly_short() {
            // The line's own verdict does not wait for the window to end: it
            // is folded now, with a window that says nothing of its own.
            let quiet = EgressWindow {
                sent_bps: 0.0,
                delivered_bps: 0.0,
                dropped_bytes: 0,
                max_queue_ms: 0.0,
                congested: false,
                capacity_bps: None,
            };
            let shed = self.fold_egress_window(now, quiet);
            out.extend(shed);
        }

        // A neighbour's ask that was not said again has ended.
        self.wanted_by.retain(|_, w| {
            w.retain(|_, x| x.until > now);
            !w.is_empty()
        });

        // C4/C6 per stream; the relay's upstream view is refreshed after
        // every decision (the simultaneous-failover loop).
        let streams: Vec<StreamId> = self.sels.keys().copied().collect();
        for s in streams {
            self.log.set_stream(Some(stream_label(s)));
            let has_children = self
                .relays
                .get(&s)
                .is_some_and(|a| a.ledger().values().any(|c| c.role == Role::Primary));
            let wanted = self.needed(s);
            let mut log = std::mem::take(&mut self.log);
            let sel = self.sels.get_mut(&s).expect("present");
            sel.set_has_children(has_children);
            // A stream nobody needs here: every parent is left, and told so.
            let mut acts = sel.set_wanted(now, wanted, &mut log);
            let left: Vec<MemberIx> = acts
                .iter()
                .filter_map(|a| match a {
                    SelectorAction::Unsubscribe { parent } => Some(*parent),
                    SelectorAction::Subscribe { .. } => None,
                })
                .collect();
            acts.extend(sel.tick(now, &mut self.rng, &mut log));
            if let Some(failed) = sel.take_failover() {
                self.failing_over.insert(s, failed);
            }
            let sound_alone = sel.take_sound_alone();
            self.log = log;
            for _ in 0..sound_alone {
                self.label(super::labels::ALM_SOUND_ALONE);
            }
            out.extend(self.action_frames(s, acts));
            // The publisher sends a member that has not chosen a parent yet
            // (the join gap): it is told too, once, unless it was a parent
            // and has just been told.
            if !wanted {
                if let Some(publisher) = self.publisher_of.get(&s).copied() {
                    if left.contains(&publisher) {
                        self.told_publisher.insert(s);
                    } else if self.peers.contains(&publisher) && self.told_publisher.insert(s) {
                        out.push(Outgoing {
                            to: publisher,
                            frame: frame(
                                &self.hashes,
                                s,
                                &ControlMsg::Unsubscribe {
                                    subscriber: self.me,
                                },
                            ),
                        });
                    }
                }
            }
            let moved = self.receiver_move(s, now);
            out.extend(moved);
            self.sync_upstream(s);

            let sel = &self.sels[&s];
            let primary = sel.primary().copied();
            let standby = sel.standby().copied();
            let asked = sel.primary_pending();
            self.ensure_relay(s);
            // A stream that is needed here and that nobody offers: a
            // neighbour toward its publisher is asked to take it.
            self.want_link_for(s, now, primary);
            if wanted && primary.is_none() && !asked && !self.ended.contains(&s) {
                let a = self.asking.entry(s).or_insert(Asking {
                    since: now,
                    last: 0,
                    sent: 0,
                    to: None,
                });
                let (since, last, sent) = (a.since, a.last, a.sent);
                let near = self
                    .publisher_of
                    .get(&s)
                    .is_some_and(|p| self.peers.contains(p));
                // One that takes it for a neighbour has been waited for already.
                let wait = if near {
                    OFFER_EVERY_MS + WANT_AFTER_MS
                } else if self.declined.contains(&s) {
                    0
                } else {
                    WANT_AFTER_MS
                };
                let due = now.saturating_sub(since) >= wait
                    && (last == 0 || now.saturating_sub(last) >= WANT_EVERY_MS);
                if due {
                    if let (Some(hops), Some(to)) = (self.want_hops(s), self.want_target(s, sent)) {
                        self.wants_out.push((to, s, hops));
                        self.label(super::labels::ALM_WANT_SENT);
                        if let Some(a) = self.asking.get_mut(&s) {
                            a.last = now.max(1);
                            a.sent = sent.saturating_add(1);
                            a.to = Some(to);
                        }
                    }
                }
            } else {
                self.asking.remove(&s);
            }
            // And a neighbour that asked for it is offered it as soon as it
            // can be had here, and not at the next offer period.
            let waiting: Vec<MemberIx> = self
                .wanted_by
                .get(&s)
                .into_iter()
                .flatten()
                .filter(|(m, x)| !x.offered && self.peers.contains(*m))
                .map(|(m, _)| *m)
                .collect();
            if !waiting.is_empty() && self.relay_capable && !self.uplink_stall && !self.relay_hold {
                if let Some(a) = self.relays.get(&s).filter(|a| a.forwarding()) {
                    let mut o = a.offer();
                    let rate = self.rates.get(&s).cloned().unwrap_or_default();
                    o.headroom_bps = self.nominal(o.headroom_bps, &rate);
                    o.forwarder_headroom_bps = self.nominal(o.forwarder_headroom_bps, &rate);
                    let above = o.ancestry.clone();
                    let frame = self.offer_frame(s, o);
                    for m in waiting {
                        if !above.contains(&m) {
                            out.push(Outgoing {
                                to: m,
                                frame: frame.clone(),
                            });
                        }
                        if let Some(x) = self.wanted_by.get_mut(&s).and_then(|w| w.get_mut(&m)) {
                            x.offered = true;
                        }
                    }
                }
            }
            if self.last_primary.get(&s) != Some(&primary) {
                if self.last_primary.get(&s).is_some_and(Option::is_some) {
                    self.label(super::labels::ALM_PARENT_CHANGE);
                }
                self.last_primary.insert(s, primary);
                self.parent_moves.push((s, primary));
            }
            // The publisher keeps sending a C3 member that has not chosen
            // (the join gap): tell it once this node chose another parent. In
            // a call larger than one cell most members have no link to a
            // publisher and are sent nothing unasked: there it is told only
            // over a link that stands, and none is asked for to tell it.
            if let (Some(p), Some(publisher)) = (&primary, self.publisher_of.get(&s).copied()) {
                let uses_publisher = *p == publisher || standby.as_ref() == Some(&publisher);
                let reach = self.peers.contains(&publisher) || !many_cells(self.members.len());
                if uses_publisher {
                    self.told_publisher.remove(&s);
                } else if reach && self.told_publisher.insert(s) {
                    out.push(Outgoing {
                        to: publisher,
                        frame: frame(
                            &self.hashes,
                            s,
                            &ControlMsg::Unsubscribe {
                                subscriber: self.me,
                            },
                        ),
                    });
                }
            }
            // A parent that shed this node make-before-break keeps sending
            // until told: tell it once the replacement primary is up.
            if let Some(d) = self.draining_parent.get(&s).copied() {
                if primary.as_ref().is_some_and(|p| *p != d) {
                    self.draining_parent.remove(&s);
                    out.push(Outgoing {
                        to: d,
                        frame: frame(
                            &self.hashes,
                            s,
                            &ControlMsg::Unsubscribe {
                                subscriber: self.me,
                            },
                        ),
                    });
                }
            }
        }

        // Offers (C3) to every C3 member this node can reach, every
        // OFFER_EVERY_MS, stalled or not. Row D1: latched verdict ∧ a leg
        // with nothing unproved → that leg keeps the normal cadence (its
        // Channel traffic is what a dead peer is noticed by: the gap between
        // messages plus the retry ladder); latched ∧ backlogged leg → its
        // offer is held at the send (av_call `send_alm`). Never a blanket
        // hold-back: 5 s on every leg made a dead listener noticed ~4 s late.
        if now.saturating_sub(self.last_offer_ms) >= OFFER_EVERY_MS || self.last_offer_ms == 0 {
            self.last_offer_ms = now.max(1);
            let own_frame: Option<CallFrameOwned> = self.own_set.then(|| self.own_offer_frame());
            let share_frames: Vec<CallFrameOwned> = self
                .shares
                .iter()
                .map(|(s, (a, r))| {
                    let mut o = a.offer();
                    o.headroom_bps = self.nominal(o.headroom_bps, r);
                    o.forwarder_headroom_bps = self.nominal(o.forwarder_headroom_bps, r);
                    self.offer_frame(*s, o)
                })
                .collect();
            let relay_offers: Vec<(StreamId, Vec<MemberIx>, CallFrameOwned)> = self
                .relays
                .iter()
                // 45.3 — no relay offers while the uplink is stalled: a stalled
                // node relays one stream's room at most (G8) and has none to
                // offer, and its own stream's offer is each leg's liveness
                // (F14a). Offered anyway they were 4 of the 5 offers a second
                // m0 sent every member under the W6 cap.
                .filter(|(_, a)| {
                    self.relay_capable && a.forwarding() && !self.uplink_stall && !self.relay_hold
                })
                .map(|(s, a)| {
                    let mut o = a.offer();
                    let rate = self.rates.get(s).cloned().unwrap_or_default();
                    o.headroom_bps = self.nominal(o.headroom_bps, &rate);
                    o.forwarder_headroom_bps = self.nominal(o.forwarder_headroom_bps, &rate);
                    let mut skip = o.ancestry.clone();
                    if let Some(p) = self.publisher_of.get(s) {
                        skip.push(*p);
                    }
                    (*s, skip, self.offer_frame(*s, o))
                })
                .collect();
            // Row B1b: latched verdict ∧ the peer is neither a child here nor
            // a parent this node receives from → its offers go at
            // the liveness minimum, one per STALL_NONCHILD_OFFER_MS; a child
            // keeps the 1 s cadence. Answers are never delayed (they are not
            // offers). Dead detection on such a leg is then ~2 s + the cold
            // retry ladder.
            let children: BTreeSet<MemberIx> = if self.uplink_stall {
                self.own_admissions()
                    .flat_map(|(_, a)| a.forwarding_to().into_iter().map(|(p, _)| p))
                    .chain(
                        self.relays
                            .values()
                            .flat_map(|a| a.forwarding_to().into_iter().map(|(p, _)| p)),
                    )
                    // F14a: and every node this one receives a stream from
                    // keeps the 1 s cadence too (its leg's evidence).
                    .chain(self.sels.values().flat_map(|sel| {
                        sel.primary()
                            .copied()
                            .into_iter()
                            .chain(sel.standby().copied())
                    }))
                    .collect()
            } else {
                BTreeSet::new()
            };
            let nonchild_every = if self.uplink_stall {
                let keep = c3_legs.iter().filter(|p| children.contains(*p)).count();
                let rest = c3_legs.len().saturating_sub(keep);
                stall_offer_interval_ms(
                    self.own.ceiling_bps(),
                    self.own_rate.costs().0,
                    own_frame
                        .as_ref()
                        .map_or(msg::OFFER_BASE_LEN, msg::wire_len),
                    keep,
                    rest,
                )
            } else {
                OFFER_EVERY_MS
            };
            // RM4 — the receivers spare by the relays' offers, so no offer
            // may be the one always sent last: a leg that refuses the tail
            // of a burst (a busy Channel; the periodic offer is not retried)
            // would starve that stream's relay offers for good. The order
            // rotates each offer period.
            self.offer_round = self.offer_round.wrapping_add(1);
            for peer in c3_legs {
                if !self.members.contains(peer) {
                    continue;
                }
                if self.uplink_stall && !children.contains(peer) {
                    let last = self.offered_at.get(peer).copied().unwrap_or(0);
                    if last != 0 && now.saturating_sub(last) < nonchild_every {
                        continue;
                    }
                }
                self.offered_at.insert(*peer, now.max(1));
                let open: Vec<StreamId> = relay_offers
                    .iter()
                    .filter(|(_, skip, _)| !skip.contains(peer))
                    .map(|(s, _, _)| *s)
                    .collect();
                let offered = self.offered_now(*peer, &open);
                let mut frames: Vec<&CallFrameOwned> = own_frame
                    .iter()
                    .chain(share_frames.iter())
                    .chain(
                        relay_offers
                            .iter()
                            .filter(|(s, _, f)| offered.contains(s) && self.reads_offer(*peer, f))
                            .map(|(_, _, f)| f),
                    )
                    .collect();
                if !frames.is_empty() {
                    let k = usize::try_from(self.offer_round).unwrap_or(0) % frames.len();
                    frames.rotate_left(k);
                }
                for f in frames {
                    out.push(Outgoing {
                        to: *peer,
                        frame: f.clone(),
                    });
                }
                // R29 — the publisher's signed backlog word goes with the
                // offers: its own while backlogged; a relay's, byte for
                // byte, the latest it verified of each stream it offers.
                for s in &offered {
                    if let Some(f) = self.relayed_stamp_to_forward(*s, now) {
                        out.push(Outgoing {
                            to: *peer,
                            frame: CallFrameOwned::Stamp(Box::new(*f)),
                        });
                    }
                }
            }
        }

        // 45.3 (R31 SelfStamp) — the own stamp goes to every C3 member that
        // takes stamps each offer period, whatever the stalled offer cadence:
        // a standby, or a member this node withholds media from, hears its
        // publisher's word at the 1 s cadence (`RoomStamps.tla`
        // StandbyKept: at the stalled non-child cadence a moved listener's
        // standby went Down and it never came back).
        if now.saturating_sub(self.last_stamp_ms) >= OFFER_EVERY_MS || self.last_stamp_ms == 0 {
            if let Some(f) = self.own_stamp.clone() {
                self.last_stamp_ms = now.max(1);
                for peer in c3_legs {
                    if self.members.contains(peer) {
                        out.push(Outgoing {
                            to: *peer,
                            frame: CallFrameOwned::Stamp(f.clone()),
                        });
                    }
                }
            }
        }

        // 45.3 row DR — while media is withheld the backlog must stay
        // visible: an outstanding Channel message on each kept leg every
        // watch tick (the own stream's OFFER, the message the leg already
        // carries each second), or a queue under a second would read as
        // "nothing outstanding", i.e. drained, between offers.
        if self.drain.active() && self.own_set {
            let frame = self.own_offer_frame();
            for peer in self.kept_legs() {
                if c3_legs.contains(&peer)
                    && !out.iter().any(|o| {
                        o.to == peer
                            && matches!(
                                o.frame,
                                CallFrameOwned::Offer(_) | CallFrameOwned::Stamp(_)
                            )
                    })
                {
                    out.push(Outgoing {
                        to: peer,
                        frame: frame.clone(),
                    });
                }
            }
        }

        // a relay turned off keeps forwarding to its draining
        // children until each unsubscribes or its drain passes; then the
        // emptied admission goes.
        if !self.relay_capable {
            for a in self.relays.values_mut() {
                a.expire_drains(now);
            }
            self.relays.retain(|_, a| !a.forwarding_to().is_empty());
        }

        // `RelayStatus`, on change, once a value has held for a
        // tick (a make-before-break hand-off does not fire twice).
        let status = (self.relay_capable, self.relaying_for());
        if self.relay_status == Some(status) {
            self.relay_status_pending = None;
        } else if self.relay_status_pending == Some(status) {
            self.relay_status = Some(status);
            self.relay_status_pending = None;
            self.events.push(TreeEvent::RelayStatus {
                relaying: status.0,
                relaying_for: status.1,
            });
        } else {
            self.relay_status_pending = Some(status);
        }
        out
    }

    /// The own stream's OFFER as this node sends it now: its upstream
    /// latency is its own uplink queue (what a child admitted now waits for
    /// its first chunk; the child's selector owes a new subscription that
    /// much before calling it silent), its headroom in nominal units.
    /// 45.3 — this node's own uplink queue as its own offer states it: the
    /// most queued of its legs' gauges, or the send clock's backlog,
    /// whichever is later (ms). While draining, the legs carry little and
    /// the send clock can read zero; the legs' queue gauges still read the
    /// FIFO. This is also the backlog its signed stamp declares (R29).
    pub(super) fn own_queue_word_ms(&self) -> u64 {
        let queued = self
            .leg_queue_ms
            .values()
            .copied()
            .fold(0.0_f64, f64::max)
            .clamp(0.0, f64::from(u32::MAX));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let queued = queued.round() as u64;
        queued.max(self.uplink_backlog_ms().unwrap_or(0))
    }

    /// Whether `peer` is owed the offer of the stream `s` every offer period:
    /// it takes the stream here, it asked for it, or it is an end of a build
    /// that cannot ask.
    fn owes_offer(&self, s: StreamId, peer: MemberIx) -> bool {
        !self.asks_whole.contains(&peer)
            || self
                .relays
                .get(&s)
                .is_some_and(|a| a.role_of(&peer).is_some())
            || self
                .wanted_by
                .get(&s)
                .is_some_and(|w| w.get(&peer).is_some_and(|x| x.until > self.now))
    }

    /// Which of `streams`, which this node passes on, are offered to `peer` in
    /// this offer period. Every one it is owed. Of the others, those this
    /// node's own viewer shows: all of them in a call of one cell, and
    /// [`UNASKED_OFFERS`] in turn in a larger one. A stream this node takes
    /// only for others is offered to nobody unasked: whoever needs it asks. A
    /// member that passes on forty streams for one viewer would otherwise offer
    /// each of them to each of its twenty links every second.
    fn offered_now(&self, peer: MemberIx, streams: &[StreamId]) -> BTreeSet<StreamId> {
        let mut now: BTreeSet<StreamId> = BTreeSet::new();
        let mut unasked: Vec<StreamId> = Vec::new();
        for s in streams {
            if self.owes_offer(*s, peer) {
                now.insert(*s);
            } else if !self.declined.contains(s) {
                unasked.push(*s);
            }
        }
        if many_cells(self.members.len()) && unasked.len() > UNASKED_OFFERS {
            let round = usize::try_from(self.offer_round).unwrap_or(0);
            let from = round.wrapping_mul(UNASKED_OFFERS) % unasked.len();
            unasked.rotate_left(from);
            unasked.truncate(UNASKED_OFFERS);
        }
        now.extend(unasked);
        now
    }

    /// Whether `peer` reads the OFFER `f`. An end that did not say its asks are
    /// whole is of a build that refuses one of more than three ancestors, and
    /// that takes no stream deeper than 3 either.
    fn reads_offer(&self, peer: MemberIx, f: &CallFrameOwned) -> bool {
        match f {
            CallFrameOwned::Offer(o) => {
                o.ancestors.len() <= MAX_ANCESTORS_47 || self.asks_whole.contains(&peer)
            }
            _ => true,
        }
    }

    /// `o` as the OFFER frame of `stream`: the policy bit (this node offers
    /// to relay) and the age of the uplink estimate its headroom came from.
    fn offer_frame(&self, stream: StreamId, o: super::Offer<MemberIx>) -> CallFrameOwned {
        let mut f = frame(&self.hashes, stream, &ControlMsg::Offer(o));
        if let CallFrameOwned::Offer(w) = &mut f {
            if self.relay_capable {
                w.flags |= OFFER_RELAYS;
            }
            w.estimate_age_ms = self.estimate_age_ms;
        }
        f
    }

    fn own_offer_frame(&self) -> CallFrameOwned {
        let mut own_offer = self.own.offer();
        // 45.3 — the uplink's queue (its legs' gauges, the send clock) is
        // the upstream latency a child admitted now waits for: a publisher
        // past the stale budget sends no media (STALE).
        let word = u32::try_from(self.own_queue_word_ms()).unwrap_or(u32::MAX);
        own_offer.upstream_latency_ms = own_offer.upstream_latency_ms.max(word);
        own_offer.headroom_bps = self.nominal(own_offer.headroom_bps, &self.own_rate);
        own_offer.forwarder_headroom_bps =
            self.nominal(own_offer.forwarder_headroom_bps, &self.own_rate);
        self.offer_frame(self.own_stream, own_offer)
    }

    /// RM2 — ReceiverMoves, once a watch tick for each received stream: a
    /// direct child of the publisher whose media from it reads late moves
    /// itself to a member relay, make-before-break (the relay's admit
    /// switches and leaves the publisher, RM3, in [`Self::on_control`]).
    ///
    /// Transition: observable, the publisher's own delivery of `stream`
    /// (its signed `source_ts_ms` over the RM1 floor) reads late, ≥
    /// [`rxmove::LATE_MS`] on two readings not falling; state, the primary is
    /// the publisher, nothing is pending, this late episode moved nothing
    /// yet, this node is not the lowest-ranked of the publisher's direct
    /// children (RM4, from the offers); action, ask the best member relay
    /// with room, not this node's descendant and offering within 5 s, that
    /// is not a direct child which may itself move (only the spared one, or
    /// a member deeper in the tree); must never, move when spared, move to a
    /// stale offer or one without room, move twice in one episode, or leave
    /// the publisher before the admit.
    ///
    /// Must never (RM2, the loop rule): ask a direct child of the publisher
    /// that may itself move (any but the lowest-ranked). Two late movers
    /// asking each other would both be admitted, each the other's parent: a
    /// loop with the publisher's stream reaching neither.
    fn receiver_move(&mut self, s: StreamId, now: u64) -> Vec<Outgoing> {
        let Some(publisher) = self.bound_publisher.get(&s).copied() else {
            return Vec::new();
        };
        let Some(sel) = self.sels.get(&s) else {
            return Vec::new();
        };
        let primary = sel.primary().copied();
        // The episode ends when the primary (wherever it is) reads on time.
        if let Some(p) = &primary {
            let on_time = self
                .readings
                .get(&(s, *p))
                .and_then(|r| r.current(now))
                .is_some_and(|l| l < rxmove::LATE_MS);
            if on_time {
                self.late_moved.remove(&s);
                self.late_noted.remove(&s);
            }
        }
        if primary.as_ref() != Some(&publisher)
            || sel.primary_pending()
            || self.late_moved.contains(&s)
        {
            return Vec::new();
        }
        let late = self
            .readings
            .get(&(s, publisher))
            .is_some_and(|r| r.sustained_late(now, rxmove::LATE_MS));
        if !late {
            return Vec::new();
        }
        let directs = sel.direct_children_by_offer(now, &publisher);
        // RM6 before RM4: both mean "no move", but the own-downlink verdict
        // does not depend on this node's rank, so it is read (and counted)
        // first, whichever child the publisher keeps.
        if self.own_downlink_slow(s, publisher, now) {
            if self.late_noted.insert(s) {
                self.label(super::labels::ALM_LATE_OWN_DOWNLINK);
            }
            return Vec::new();
        }
        if rxmove::spared(s, self.me, &directs) {
            if self.late_noted.insert(s) {
                self.label(super::labels::ALM_LATE_SPARED);
            }
            return Vec::new();
        }
        // A direct child that is not the spared one may move itself: never
        // a target (two movers onto each other would loop).
        let keep = rxmove::lowest(s, directs.iter().copied());
        let allowed = |c: &MemberIx| !directs.contains(c) || Some(*c) == keep;
        self.log.set_stream(Some(stream_label(s)));
        let mut log = std::mem::take(&mut self.log);
        let act = self
            .sels
            .get_mut(&s)
            .and_then(|sel| sel.late_move(now, &publisher, &allowed, &mut log));
        self.log = log;
        if let Some(SelectorAction::Subscribe { parent, .. }) = &act {
            tracing::debug!(
                target: "ciris_edge::rxmove",
                me = %self.me,
                stream = %super::stream_label(s),
                to = %parent,
                readings = ?self
                    .readings
                    .iter()
                    .map(|((st, from), r)| {
                        (super::stream_label(*st), *from, r.current(now))
                    })
                    .collect::<Vec<_>>(),
                "late from its publisher: asking a member relay"
            );
        }
        if act.is_none() && self.late_noted.insert(s) {
            // Late, not spared, not guarded, and no member relay to move to.
            tracing::debug!(
                target: "ciris_edge::rxmove",
                me = %self.me,
                stream = %super::stream_label(s),
                directs = ?directs,
                candidates = ?self.sels.get(&s).map(ParentSelector::candidates),
                "late from its publisher, no member relay to move to"
            );
        }
        act.map(|a| self.action_frames(s, vec![a]))
            .unwrap_or_default()
    }

    /// RM6 — the own-downlink guard: whether every other source this node
    /// hears reads late too, so the lateness is this node's own downlink and
    /// no relay would help.
    ///
    /// Transition: observable, the current reading of every other path
    /// this node hears (median over the last 250 ms); state, `publisher`'s
    /// stream reads late from it (RM2); action, no move when at least one
    /// other publisher's stream is heard and every such stream reads ≥
    /// [`rxmove::OTHER_LATE_MS`], unless a relayed copy of `publisher`'s
    /// stream reads on time (then this node's downlink is fine); with no
    /// other publisher heard (a one-publisher room) the guard cannot run
    /// and the move goes ahead; must never, move when every source is late.
    /// A relayed copy of `publisher`'s stream never fires the guard: it left
    /// through the same uplink, so it is late whenever that uplink is. Paths
    /// from `publisher` (other streams it relays) are left out for the same
    /// reason.
    fn own_downlink_slow(&self, s: StreamId, publisher: MemberIx, now: u64) -> bool {
        let mut others: Option<bool> = None;
        for ((st, from), r) in &self.readings {
            if *from == publisher {
                continue;
            }
            let Some(l) = r.current(now) else {
                continue;
            };
            if *st == s {
                if l < rxmove::OTHER_LATE_MS {
                    return false;
                }
                continue;
            }
            others = Some(others.unwrap_or(true) && l >= rxmove::OTHER_LATE_MS);
        }
        others == Some(true)
    }

    /// Every stream this node receives, with its chosen parents.
    pub(super) fn parents(&self) -> Vec<AlmParents> {
        self.sels
            .iter()
            .map(|(s, sel)| AlmParents {
                stream: *s,
                publisher: self.publisher_of.get(s).copied(),
                primary: sel.primary().copied(),
                standby: sel.standby().copied(),
                parent_changes: sel.parent_changes(),
            })
            .collect()
    }

    /// Who holds a commitment on this node's own stream, by role.
    pub(super) fn own_children(&self) -> Vec<(MemberIx, Role)> {
        self.own_children_of(self.own_stream)
    }

    /// v45 — who holds a commitment on this node's own `stream` (the
    /// primary or a share), by role.
    pub(super) fn own_children_of(&self, stream: StreamId) -> Vec<(MemberIx, Role)> {
        self.own_admission(stream)
            .map(|a| a.ledger().iter().map(|(p, c)| (*p, c.role)).collect())
            .unwrap_or_default()
    }

    /// Who this node forwards `stream` to, by role.
    pub(super) fn relay_children(&self, stream: StreamId) -> Vec<(MemberIx, Role)> {
        self.relays
            .get(&stream)
            .map(Admission::forwarding_to)
            .unwrap_or_default()
    }

    /// Commitments, own and relayed (bits/s): the `load_ledger`'s A/V rows.
    pub(super) fn committed(&self) -> (u64, u64) {
        (
            self.own_admissions().map(|(_, a)| a.committed_bps()).sum(),
            self.relays.values().map(Admission::committed_bps).sum(),
        )
    }

    /// The worst relay commitment ratio against the learned ceiling (the
    /// ladder's `edge:relay_commit` signal); 0 while unmeasured.
    #[allow(clippy::cast_precision_loss)]
    pub(super) fn relay_commit_ratio(&self) -> f64 {
        self.relays
            .values()
            .chain(self.own_admissions().map(|(_, a)| a))
            .filter_map(|a| {
                a.ceiling_bps()
                    .filter(|c| *c > 0.0)
                    .map(|c| a.committed_bps() as f64 / c)
            })
            .fold(0.0, f64::max)
    }
}

// ─── the sans-I/O face ───────────────────────────────────────────────

/// The tree's watch-tick cadence (ms): the selector's `WATCH_TICK`.
pub const TICK_MS: u64 = 250;

/// One roster member as the tree needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterEntry {
    /// The member's index: its position in the roster, which every member
    /// must build in the same order (sorted by key id).
    pub ix: MemberIx,
    /// The first 16 bytes of `SHA-256(key id)`: how an OFFER names it.
    pub id_hash: [u8; 16],
}

/// The room's members, as plain values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RosterView {
    /// Every member of the roster (this node included).
    pub members: Vec<RosterEntry>,
}

/// What the host fixes about this node's tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeConfig {
    /// This node offers to relay other members' streams (policy: a serve
    /// seat, a metered or a constrained member sets it off).
    pub relay: bool,
    /// This node applies its children's SUBSCRIBE layer caps (CC 5.3.3.9: "a
    /// relay forwards only the streams and layers downstream asked for"). A
    /// call sets it on. Its own SUBSCRIBEs carry what it and its listeners
    /// need either way.
    pub enforce_layers: bool,
}

/// Events into the tree.
#[derive(Debug)]
pub enum TreeIn<'a> {
    /// The watch tick, every [`TICK_MS`] (see [`RoomTree::poll_timeout`]).
    Tick,
    /// A control frame from member `from`'s link. A stamp must already be
    /// checked by the auth layer (the bound chunk key, not behind the
    /// highest chunk verified); a binding is not the tree's (ignored).
    Frame {
        /// The link's attributed member.
        from: MemberIx,
        /// The frame.
        frame: CallFrame<'a>,
    },
    /// A link to `m` is up: it is provisional on this node's own streams
    /// until it chooses a parent.
    PeerUp(MemberIx),
    /// The links to `m` are gone, both ways.
    PeerDown(MemberIx),
    /// This node sends `m` media, and for as long as a viewer waits before
    /// it calls a parent down the far end of that leg has reported nothing.
    /// Its link is still up. Given once when that begins.
    Silent(MemberIx),
    /// The link's smoothed RTT to `m` (ms); 20 until read.
    Rtt {
        /// The member.
        m: MemberIx,
        /// The reading.
        ms: f64,
    },
    /// The far ends of this node's links say its line has no room now: a
    /// queue stands on it, or it loses. Given while that is so.
    NoRoom,
    /// The node budget's reading: its rate (`None`: no budget in force),
    /// the media rate it leaves, whether the stall verdict holds, the
    /// uplink's egress-queue age (`None`: nothing queued) and how old the
    /// estimate behind the headroom is.
    Estimate {
        /// The budget's rate in force.
        rate_bps: Option<f64>,
        /// The media share of it.
        media_bps: Option<f64>,
        /// The uplink-stall verdict.
        stall: bool,
        /// The egress backlog (rows DR and STALE read it).
        backlog_ms: Option<u64>,
        /// The estimate's age.
        estimate_age_ms: u32,
    },
    /// The queue gauge of this node's leg to `m` and whether a message is
    /// outstanding on it.
    Leg {
        /// The member.
        m: MemberIx,
        /// Queueing delay above the propagation floor (ms).
        queue_ms: f64,
        /// A message is outstanding on the leg (or its gauge is unmeasured).
        busy: bool,
    },
    /// `bytes` of media left on the leg to `to` (C1, sender side).
    EgressSent {
        /// The member.
        to: MemberIx,
        /// Bytes.
        bytes: u64,
    },
    /// `bytes` of media were refused (congested) or expired unconfirmed.
    EgressDropped {
        /// Bytes.
        bytes: u64,
    },
    /// `bytes` of media were confirmed delivered.
    EgressDelivered {
        /// Bytes.
        bytes: u64,
    },
    /// This node publishes `stream` (the first is its primary, a second a
    /// share beside it). Idempotent.
    OwnStream {
        /// The stream.
        stream: StreamId,
    },
    /// This node no longer publishes the share `stream`.
    OwnEnd {
        /// The stream.
        stream: StreamId,
    },
    /// This node sealed a chunk of its own `stream`: it prices the stream's
    /// commitments, and `OwnTargets` names who it goes to.
    OwnChunk {
        /// The stream.
        stream: StreamId,
        /// The chunk's size on the wire.
        bytes: u64,
        /// Its codec id.
        codec_id: u8,
        /// Its layer.
        layer: Layer,
    },
    /// A verified chunk of another member's `stream` arrived from `from`.
    Delivered {
        /// The stream.
        stream: StreamId,
        /// The member that carried it.
        from: MemberIx,
        /// Its epoch.
        epoch: u64,
        /// Its chunk_seq.
        seq: u64,
        /// Its size on the wire.
        bytes: u64,
        /// The publisher's source timestamp.
        source_ms: u64,
        /// Its codec id.
        codec_id: u8,
        /// Its layer.
        layer: Layer,
        /// Chunks the hop lost before it (from the link sequence).
        hop_lost: u64,
    },
    /// A verified binding names `publisher` for `stream`.
    Bound {
        /// The stream.
        stream: StreamId,
        /// Its publisher.
        publisher: MemberIx,
    },
    /// The roster changed.
    Members(&'a RosterView),
    /// The members attending the call now (the host's reading of its rows).
    Attendees(&'a [MemberIx]),
    /// Start or stop offering relay (live).
    Relay(bool),
    /// The service tier (§7.2).
    Tier(ServiceTier),
    /// This node's viewer takes at most `cap` of `stream` (`None`:
    /// everything).
    Layers {
        /// The stream.
        stream: StreamId,
        /// The cap.
        cap: Option<LayerPolicy>,
    },
    /// The member's end said that what it asks for on a SUBSCRIBE is the most
    /// that it and its listeners need ([`crate::call::wire::Carries`]).
    AsksWhole(MemberIx),
    /// `from` asks this node to take `stream`, so that it can take the stream
    /// from here ([`crate::call::wire::Wants`]).
    Wants {
        /// Who asks.
        from: MemberIx,
        /// The stream.
        stream: StreamId,
        /// How many members the ask has passed.
        hops: u8,
    },
    /// For each member of the call, the members this node links to by the
    /// call's cut ([`crate::call::cut`]) that lie nearer to it than this node
    /// does, each with how many links from it. Whom to ask for a stream of
    /// that member. Empty in a call of one cell.
    Toward(BTreeMap<MemberIx, Vec<(u8, MemberIx)>>),
    /// The binding of `stream` came from `from`: a way toward its publisher.
    Via {
        /// The stream.
        stream: StreamId,
        /// The member that sent the binding.
        from: MemberIx,
    },
    /// `stream` ended on its publisher's word: nobody is asked to take it
    /// from now on.
    Ended {
        /// The stream.
        stream: StreamId,
    },
    /// This node's viewer takes `stream` or not. A stream it does not take
    /// is still carried for those who take it from here, and left when
    /// nobody does.
    Shown {
        /// The stream.
        stream: StreamId,
        /// Whether the viewer takes it.
        on: bool,
    },
    /// This node's own stream's backlog stamp, signed (`None`: its uplink is
    /// under the stale budget).
    OwnStamp(Option<Box<[u8; STAMP_LEN]>>),
    /// A frame to `to` for `stream` could not be delivered for good: an
    /// ADMIT among them releases the commitment it named.
    SendFailed {
        /// The member.
        to: MemberIx,
        /// The stream.
        stream: StreamId,
        /// The frame that failed.
        frame: CallFrameOwned,
    },
}

/// Actions out of the tree.
#[derive(Debug, Clone, PartialEq)]
pub enum TreeOut {
    /// Send `frame` to `to` (reliably, on its link).
    Send {
        /// The member.
        to: MemberIx,
        /// The frame.
        frame: CallFrameOwned,
    },
    /// Forward the sealed chunk `(epoch, seq)` of `stream`, unchanged, to
    /// these children. `witness`: a stale chunk forwarded on as the
    /// publisher's word that its media is late (R31), not as media.
    Forward {
        /// The stream.
        stream: StreamId,
        /// Its epoch.
        epoch: u64,
        /// Its chunk_seq.
        seq: u64,
        /// The children.
        to: Vec<MemberIx>,
        /// Forwarded as a witness.
        witness: bool,
    },
    /// This node's own chunk of `stream` goes to these members.
    OwnTargets {
        /// The stream.
        stream: StreamId,
        /// The members.
        to: Vec<MemberIx>,
    },
    /// This node's primary parent for `stream` is now `parent` (`None`: it
    /// has none).
    Subscribed {
        /// The stream.
        stream: StreamId,
        /// The parent.
        parent: Option<MemberIx>,
    },
    /// A failover finished: the stream was without a primary for `gap`.
    FailoverGap {
        /// Why it failed over.
        cause: crate::call::tree::labels::FailoverCause,
        /// How long.
        gap: Duration,
    },
    /// Ask `to` to take `stream`, so that this node can take it from there
    /// ([`crate::call::wire::Wants`]).
    Want {
        /// The member.
        to: MemberIx,
        /// The stream.
        stream: StreamId,
        /// How many members the ask has passed.
        hops: u8,
    },
    /// Nobody offers a stream this node's viewer shows: ask the node for a
    /// link to `to`, the stream's publisher (`LINK_AFTER_MS`).
    WantLink {
        /// The publisher.
        to: MemberIx,
    },
    /// Something for the host.
    Event(TreeEvent),
    /// A counter to bump (the label's name).
    Count(&'static str),
}

/// One room's relay tree on one node: events in, actions out.
pub struct RoomTree {
    st: AlmState,
    roster: Vec<MemberIx>,
    last_tick_ms: u64,
    rtt: BTreeMap<MemberIx, f64>,
}

impl RoomTree {
    /// How long a viewer hears nothing of a parent before it calls it down.
    #[must_use]
    pub fn down_silence_ms(&self) -> u64 {
        self.st.cfg.down_silence_ms
    }

    /// A tree for member `me`, seeded for its jitter.
    #[must_use]
    pub fn new(cfg: TreeConfig, me: MemberIx, seed: u64) -> Self {
        let mut st = AlmState::listener(me, &[], cfg.relay, seed);
        st.set_layer_requests(cfg.enforce_layers);
        Self {
            st,
            roster: Vec::new(),
            last_tick_ms: 0,
            rtt: BTreeMap::new(),
        }
    }

    /// The members' indexes moved (`map`, old to new); one that is not in it
    /// left. The tree carries on as it is. [`TreeIn::Members`] and
    /// [`TreeIn::Attendees`] with the new roster come next.
    pub fn renumber(&mut self, map: &HashMap<MemberIx, MemberIx>) {
        self.st.renumber(map);
        let to = |m: &MemberIx| map.get(m).copied();
        self.roster = self.roster.iter().filter_map(to).collect();
        renumber_keys(&mut self.rtt, &to);
    }

    /// When the tree next wants a [`TreeIn::Tick`] (call ms).
    #[must_use]
    pub fn poll_timeout(&self) -> Option<u64> {
        Some(self.last_tick_ms.saturating_add(TICK_MS))
    }

    fn effective(&self) -> Vec<MemberIx> {
        self.roster
            .iter()
            .copied()
            .filter(|m| self.st.attending.as_ref().is_none_or(|a| a.contains(m)))
            .collect()
    }

    fn send(out: &mut Vec<TreeOut>, frames: Vec<Outgoing>) {
        out.extend(frames.into_iter().map(|o| TreeOut::Send {
            to: o.to,
            frame: o.frame,
        }));
    }

    /// Fold one event at `now_ms`; every action goes to `out`.
    #[allow(clippy::too_many_lines)]
    pub fn handle(&mut self, now_ms: u64, ev: TreeIn<'_>, out: &mut Vec<TreeOut>) {
        self.st.now = now_ms;
        // What can change what this node and its listeners need of a stream: a
        // listener's frame, one who is gone, a member who says its asks are
        // whole, and the tick for everything else (a listener shed or expired).
        // Media does not.
        let asks_may_move = matches!(
            ev,
            TreeIn::Tick
                | TreeIn::Frame { .. }
                | TreeIn::PeerDown(_)
                | TreeIn::AsksWhole(_)
                | TreeIn::Shown { .. }
        );
        match ev {
            TreeIn::Tick => {
                self.last_tick_ms = now_ms;
                let legs: Vec<MemberIx> = self
                    .st
                    .peers
                    .iter()
                    .copied()
                    .filter(|p| self.st.members.contains(p))
                    .collect();
                let frames = self.st.tick(&legs);
                Self::send(out, frames);
            }
            TreeIn::Frame { from, frame } => self.on_frame(from, &frame, out),
            TreeIn::PeerUp(m) => self.st.on_peer_up(m),
            TreeIn::PeerDown(m) => {
                self.rtt.remove(&m);
                self.st.on_peer_down(m);
            }
            TreeIn::Silent(m) => self.st.on_child_silent(m),
            TreeIn::Rtt { m, ms } => {
                self.rtt.insert(m, ms);
            }
            TreeIn::Estimate {
                rate_bps,
                media_bps,
                stall,
                backlog_ms,
                estimate_age_ms,
            } => {
                self.st.estimate_age_ms = estimate_age_ms;
                self.st.observe_uplink_backlog(backlog_ms);
                self.st.set_budget_in_force(rate_bps.is_some());
                self.st.set_line(media_bps.filter(|_| rate_bps.is_some()));
                self.st.set_uplink_stall(stall);
            }
            TreeIn::Leg { m, queue_ms, busy } => {
                self.st.set_leg_queue_ms(m, queue_ms);
                self.st.set_leg_busy(m, busy);
            }
            TreeIn::EgressSent { to, bytes } => self.st.on_sent(to, bytes),
            TreeIn::EgressDropped { bytes } => self.st.on_dropped(bytes),
            TreeIn::EgressDelivered { bytes } => self.st.on_delivered(bytes),
            TreeIn::OwnStream { stream } => self.st.add_published(stream),
            TreeIn::NoRoom => self.st.on_no_room(),
            TreeIn::OwnEnd { stream } => self.st.remove_own_stream(stream),
            TreeIn::OwnChunk {
                stream,
                bytes,
                codec_id,
                layer,
            } => {
                if self.st.is_own(stream) {
                    let base = self.st.note_kind(stream, codec_id, layer);
                    self.st.on_own_published_on(stream, bytes, base);
                    let to = self.st.own_targets(stream, codec_id, layer);
                    out.push(TreeOut::OwnTargets { stream, to });
                }
            }
            TreeIn::Delivered {
                stream,
                from,
                epoch,
                seq,
                bytes,
                source_ms,
                codec_id,
                layer,
                hop_lost,
            } => {
                let base = self.st.note_kind(stream, codec_id, layer);
                let age = self
                    .st
                    .on_chunk(stream, from, epoch, seq, bytes, source_ms, base, hop_lost);
                let stale = is_stale_end_to_end(age) && !self.st.queue_rules_off();
                let witness = stale
                    && age.is_some_and(|a| {
                        self.st.counts.stale_dropped += 1;
                        self.st.note_stale_end_to_end(stream, from, seq, a)
                    });
                if stale && !witness {
                    // Dropped by age; counted, nothing to forward.
                } else if let Some(to) = self
                    .st
                    .forward_targets(stream, epoch, seq, from, codec_id, layer)
                {
                    self.st.counts.forwarded += 1;
                    out.push(TreeOut::Forward {
                        stream,
                        epoch,
                        seq,
                        to,
                        witness,
                    });
                }
            }
            TreeIn::Bound { stream, publisher } => self.st.note_bound_publisher(stream, publisher),
            TreeIn::Members(view) => {
                let h: Vec<(MemberIx, [u8; 16])> =
                    view.members.iter().map(|e| (e.ix, e.id_hash)).collect();
                self.st.hashes = Hashes::new(&h);
                self.roster = view.members.iter().map(|e| e.ix).collect();
                let eff = self.effective();
                self.st.set_members(&eff);
            }
            TreeIn::Attendees(a) => {
                self.st.attending = Some(a.iter().copied().collect());
                let eff = self.effective();
                self.st.set_members(&eff);
            }
            TreeIn::Relay(on) => {
                let frames = self.st.set_relay(on);
                Self::send(out, frames);
            }
            TreeIn::Tier(t) => {
                let frames = self.st.set_tier(t);
                Self::send(out, frames);
            }
            TreeIn::Layers { stream, cap } => {
                let frames = self.st.request_layers(stream, cap);
                Self::send(out, frames);
            }
            TreeIn::AsksWhole(m) => self.st.note_asks_whole(m),
            TreeIn::Wants { from, stream, hops } => self.st.on_wants(from, stream, hops),
            TreeIn::Via { stream, from } => self.st.note_via(stream, from),
            TreeIn::Toward(t) => self.st.set_toward(t),
            TreeIn::Shown { stream, on } => self.st.set_declined(stream, !on),
            TreeIn::Ended { stream } => self.st.note_ended(stream),
            TreeIn::OwnStamp(f) => self.st.set_own_stamp(f),
            TreeIn::SendFailed { to, stream, frame } => {
                if matches!(frame, CallFrameOwned::Admit(..)) {
                    self.st.on_admit_undelivered(to, stream);
                }
            }
        }
        if asks_may_move {
            let frames = self.st.reask();
            Self::send(out, frames);
        }
        self.drain(out);
    }

    fn on_frame(&mut self, from: MemberIx, f: &CallFrame<'_>, out: &mut Vec<TreeOut>) {
        match f {
            CallFrame::Binding(_) => {}
            CallFrame::Stamp(b) => {
                let st = StampFields::read(b);
                // No floor yet (nothing of the stream heard): the stamp is
                // not judged for freshness and excuses nothing; it owes a
                // first chunk its backlog only (OfferAsLife.tla "graceraw").
                let age = self.st.stamp_age_ms(st.stream, st.epoch, st.sent_ms);
                let net = age.map(|a| {
                    u64::try_from(a.saturating_sub(i64::from(st.backlog_ms))).unwrap_or(0)
                });
                self.st.on_stamp(
                    from,
                    st.stream,
                    (st.epoch, st.last_sealed_seq),
                    Box::new(**b),
                    u64::from(st.backlog_ms),
                    net,
                );
            }
            other => {
                let Some((stream, msg)) = unframe(&self.st.hashes, from, other) else {
                    self.st.counts.c3_malformed += 1;
                    out.push(TreeOut::Count(super::labels::ALM_C3_MALFORMED));
                    return;
                };
                let rtt = self.rtt.get(&from).copied().unwrap_or(20.0);
                let frames = self.st.on_control(from, ControlFrame { stream, msg }, rtt);
                Self::send(out, frames);
            }
        }
    }

    /// The side channels of a step: counters, events, parent moves, finished
    /// failover gaps.
    fn drain(&mut self, out: &mut Vec<TreeOut>) {
        self.st.book_decisions();
        out.extend(self.st.labels.drain(..).map(TreeOut::Count));
        out.extend(self.st.events.drain(..).map(TreeOut::Event));
        out.extend(
            self.st
                .take_wants()
                .into_iter()
                .map(|(to, stream, hops)| TreeOut::Want { to, stream, hops }),
        );
        out.extend(
            self.st
                .take_link_wants()
                .into_iter()
                .map(|to| TreeOut::WantLink { to }),
        );
        out.extend(
            self.st
                .parent_moves
                .drain(..)
                .map(|(stream, parent)| TreeOut::Subscribed { stream, parent }),
        );
        out.extend(
            self.st
                .gaps
                .drain(..)
                .map(|(cause, gap)| TreeOut::FailoverGap { cause, gap }),
        );
    }

    // ── readings ──

    /// Every stream this node receives, with its chosen parents.
    #[must_use]
    pub fn parents(&self) -> Vec<AlmParents> {
        self.st.parents()
    }

    /// The candidates this node's selector for `stream` knows, with their
    /// health.
    #[must_use]
    pub fn candidates(&self, stream: StreamId) -> Vec<(MemberIx, super::PeerState)> {
        self.st
            .sels
            .get(&stream)
            .map(|s| {
                s.candidates()
                    .into_iter()
                    .map(|(p, st, _)| (p, st))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether this node still reads `m` as a candidate parent of `stream`:
    /// it offered within `down_silence_ms` of the tree's clock.
    #[must_use]
    pub fn offer_fresh(&self, stream: StreamId, m: MemberIx) -> bool {
        self.st
            .sels
            .get(&stream)
            .is_some_and(|s| s.offer_fresh(self.st.now, &m))
    }

    /// Who holds a commitment on this node's own stream, by role.
    #[must_use]
    pub fn own_children(&self) -> Vec<(MemberIx, Role)> {
        self.st.own_children()
    }

    /// Who holds a commitment on this node's own `stream`, by role.
    #[must_use]
    pub fn own_children_of(&self, stream: StreamId) -> Vec<(MemberIx, Role)> {
        self.st.own_children_of(stream)
    }

    /// Who this node forwards `stream` to, by role.
    #[must_use]
    pub fn relay_children(&self, stream: StreamId) -> Vec<(MemberIx, Role)> {
        self.st.relay_children(stream)
    }

    /// Commitments, own and relayed (bits/s).
    #[must_use]
    pub fn committed(&self) -> (u64, u64) {
        self.st.committed()
    }

    /// The worst relay commitment ratio against the learned ceiling.
    #[must_use]
    pub fn relay_commit_ratio(&self) -> f64 {
        self.st.relay_commit_ratio()
    }

    /// What the tree counted.
    #[must_use]
    pub fn counts(&self) -> &AlmCounts {
        &self.st.counts
    }

    /// What this node forwarded, per child.
    #[must_use]
    pub fn relayed_to(&self) -> Vec<RelayedTo> {
        self.st.relayed_to()
    }

    /// Whether this node holds all relay work now (45.4).
    #[must_use]
    pub fn relay_held(&self) -> bool {
        self.st.relay_held()
    }

    /// Whether the uplink-stall verdict holds now (G8).
    #[must_use]
    pub fn uplink_stalled(&self) -> bool {
        self.st.uplink_stalled()
    }

    /// Whether this node withholds its own published media at the source now
    /// (rows DR and STALE; a G8 stall alone still publishes to its one child).
    #[must_use]
    pub fn withholds_own_publishing(&self) -> bool {
        self.st.withholds_own_publishing()
    }

    /// Whether this node withholds its own media now (rows DR, STALE, G8).
    #[must_use]
    pub fn withholding_media(&self) -> bool {
        self.st.withholding_media()
    }

    /// The decision log's rendered tail (for a failing run's report).
    #[must_use]
    pub fn log_tail(&self) -> String {
        self.st.log_tail()
    }

    /// The decision log's chained hash (hex): equal for equal runs.
    #[must_use]
    pub fn log_hash(&self) -> String {
        self.st.log_hash()
    }
}

/// The decision log's name for a stream: its id's first two bytes, hex.
fn stream_label(s: StreamId) -> String {
    format!("{:02x}{:02x}", s.0[0], s.0[1])
}

/// 45.3 row AGE (R29b) — the stale drops of one received stream within a
/// window, kept so the window's MOST late drop is read in O(1): latencies
/// fall front to back, because a drop at least as late as those behind it
/// replaces them (they can never be the maximum again while it is held).
#[derive(Debug, Default)]
pub(super) struct StaleWindow(VecDeque<(u64, u64)>);

impl StaleWindow {
    /// A drop at `now`, `latency_ms` above the stream's floor.
    pub(super) fn note(&mut self, now: u64, latency_ms: u64) {
        while self.0.back().is_some_and(|&(_, l)| l <= latency_ms) {
            self.0.pop_back();
        }
        self.0.push_back((now, latency_ms));
    }

    /// The most late drop no older than `window_ms` at `now`; 0 for none.
    pub(super) fn max_within(&mut self, now: u64, window_ms: u64) -> u64 {
        while self
            .0
            .front()
            .is_some_and(|&(at, _)| now.saturating_sub(at) > window_ms)
        {
            self.0.pop_front();
        }
        self.0.front().map_or(0, |&(_, l)| l)
    }
}

#[cfg(test)]
mod tests {
    use super::super::PeerState;
    use super::*;

    const A: MemberIx = 0;
    const B: MemberIx = 1;
    const C: MemberIx = 2;
    const D: MemberIx = 3;
    const X: MemberIx = 9;
    /// The publishers' wall clock at the call clock's zero.
    const WALL0: u64 = 1_000_000_000;

    /// A table where member `i`'s hash is sixteen bytes of `i`.
    fn test_hashes() -> Hashes {
        let all: Vec<(MemberIx, [u8; 16])> =
            (0..=16u8).map(|i| (MemberIx::from(i), [i; 16])).collect();
        Hashes::new(&all)
    }

    fn test_node(
        me: MemberIx,
        own: StreamId,
        members: &[MemberIx],
        relay: bool,
        seed: u64,
    ) -> AlmState {
        let mut a = AlmState::new(me, own, members, relay, seed);
        a.hashes = test_hashes();
        a
    }

    /// What a frame decodes to: a control message or a stamp.
    #[derive(Debug, PartialEq)]
    enum WireFrame {
        Control(ControlFrame<MemberIx>),
        Stamp(StampFields),
    }

    /// `f` as `from` sent it.
    fn decode(f: &CallFrameOwned, from: MemberIx) -> Result<WireFrame, ()> {
        match f {
            CallFrameOwned::Stamp(b) => Ok(WireFrame::Stamp(StampFields::read(b))),
            other => unframe(&test_hashes(), from, &other.as_frame())
                .map(|(stream, msg)| WireFrame::Control(ControlFrame { stream, msg }))
                .ok_or(()),
        }
    }

    fn encode(stream: StreamId, msg: &ControlMsg<MemberIx>) -> CallFrameOwned {
        frame(&test_hashes(), stream, msg)
    }

    /// A stamp frame tagged `n` (not signed: the tree never checks).
    #[allow(clippy::unnecessary_box_returns)]
    fn stamp(n: u8) -> Box<[u8; STAMP_LEN]> {
        let mut b = Box::new([0u8; STAMP_LEN]);
        b[STAMP_LEN - 1] = n;
        b
    }

    fn s(b: u8) -> StreamId {
        StreamId([b; 32])
    }

    /// A stream's rate is counted from its first chunk. Five seconds pass
    /// before the stream begins: it is priced at the least and no window is
    /// counted. It begins at 5.4 s with 100 kbit/s. The second that ends at
    /// 6.0 s holds 0.6 s of it and is no window; the first window ends one
    /// second after the first chunk, and gives 100 kbit/s.
    /// Mutations: with the idle seconds counted as windows the stream is
    /// priced at 19 kbit/s at 6.0 s; with the window begun before the first
    /// chunk, at 62.
    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s
    fn a_streams_rate_is_counted_from_its_first_chunk() {
        let mut r = Rate::default();
        for t in 1..=5 {
            assert!(r.roll(t * 1_000), "priced again at {t} s");
            assert_eq!(r.costs().0, MIN_STREAM_BPS as u64);
        }
        // 250 bytes every 20 ms: 100 kbit/s.
        let mut priced = Vec::new();
        for t in (5_400..6_400).step_by(20) {
            r.add(t, 250, false);
            if t % 250 == 0 && r.roll(t) {
                priced.push((t, r.costs().0));
            }
        }
        assert_eq!(priced, vec![], "no window before a second of the stream");
        assert!(r.roll(6_400));
        assert_eq!(r.costs().0, 100_000);
    }

    /// 45.3 row DR — the drain enters at the stall bound, holds while the
    /// backlog reads high (however long: no timer ends it), and leaves only
    /// after a full second under the leave bound; a reading back over the
    /// leave bound restarts that second; "nothing outstanding" is drained.
    #[test]
    fn the_drain_enters_at_400_ms_and_leaves_after_a_second_under_200() {
        let mut d = UplinkDrain::default();
        assert_eq!(d.observe(0, Some(DRAIN_ENTER_MS - 1)), None);
        assert!(!d.active());
        assert_eq!(d.observe(250, Some(DRAIN_ENTER_MS)), Some(true));
        // A deep backlog for a minute: still draining.
        for t in (500..60_000).step_by(250) {
            assert_eq!(d.observe(t, Some(9_000)), None);
        }
        assert!(d.active());
        // Under the leave bound, but not for a second yet.
        assert_eq!(d.observe(60_000, Some(DRAIN_LEAVE_MS - 1)), None);
        assert_eq!(d.observe(60_750, Some(10)), None);
        // One reading back over the leave bound restarts the second.
        assert_eq!(d.observe(60_900, Some(DRAIN_LEAVE_MS)), None);
        assert_eq!(d.observe(61_000, None), None);
        assert_eq!(d.observe(61_750, None), None);
        assert_eq!(d.observe(62_000, Some(0)), Some(false));
        assert!(!d.active());
        // Between the bounds it neither enters nor leaves.
        assert_eq!(d.observe(62_250, Some(300)), None);
        assert!(!d.active());
    }

    /// 45.3 R29b (`RelayAdvert.tla`, AdvOverDrops) — a relay advertises the
    /// MOST late stale drop of the last 2.5 s, not the last one: a 1.0 s drop
    /// then a 0.9 s drop reads 1.0 s while the first is in the window, then
    /// 0.9 s once it leaves, then nothing. Mutation: keeping only the last
    /// drop reads 0.9 s at once and fails the first assertion.
    #[test]
    fn a_relay_advertises_its_most_late_stale_drop_of_the_window() {
        let life = OFFER_IS_LIFE_MS;
        let mut w = StaleWindow::default();
        assert_eq!(w.max_within(0, life), 0);
        w.note(0, 1_000);
        w.note(500, 900);
        assert_eq!(w.max_within(600, life), 1_000, "the earlier, later drop");
        assert_eq!(w.max_within(life + 1, life), 900, "the first left");
        assert_eq!(w.max_within(500 + life + 1, life), 0, "both left");
        // A later drop at least as late replaces what it outlives.
        w.note(10_000, 700);
        w.note(10_100, 800);
        assert_eq!(w.0.len(), 1);
        assert_eq!(w.max_within(10_100, life), 800);
    }

    /// 45.3 row STALE — media is dropped at the sender only once the backlog
    /// is past the receivers' budget; nothing outstanding is never stale.
    #[test]
    fn media_is_dropped_at_the_sender_once_the_backlog_is_past_800_ms() {
        assert!(!stale_at_sender(None));
        assert!(!stale_at_sender(Some(0)));
        assert!(!stale_at_sender(Some(800)));
        assert!(stale_at_sender(Some(801)));
        assert!(stale_at_sender(Some(9_000)));
    }

    fn roster() -> Vec<MemberIx> {
        vec![A, B, C]
    }

    /// 45.4 — a relay forwards a publisher's stamp only until it has
    /// forwarded a chunk past the stamp's `last_sealed_seq`: from then on
    /// every child that got that chunk would refuse the stamp as behind
    /// (field nodes counted hundreds of these as "forged"). A newer stamp
    /// forwards again; so does one of a later epoch than the chunks; the
    /// life bound still holds. Mutation: dropping the forwarded check keeps
    /// forwarding the superseded stamp and fails the second assertion.
    #[test]
    fn a_relay_stops_forwarding_a_stamp_once_it_forwarded_chunks_past_it() {
        let life = OFFER_IS_LIFE_MS;
        let mut a = test_node(B, s(2), &roster(), true, 1);
        a.now = 1_000;
        let x = s(1);
        a.on_stamp(A, x, (3, 10), stamp(10), 900, Some(0));
        a.note_forwarded_seq(x, 3, 10);
        assert_eq!(
            a.relayed_stamp_to_forward(x, 1_000),
            Some(&*stamp(10)),
            "chunks up to the stamp's own seq: it still stands"
        );
        a.note_forwarded_seq(x, 3, 11);
        assert_eq!(
            a.relayed_stamp_to_forward(x, 1_000),
            None,
            "a chunk past it went on: the stamp is behind at the child"
        );
        a.note_forwarded_seq(x, 3, 7);
        assert_eq!(a.forwarded_high.get(&x), Some(&(3, 11)), "highest kept");
        a.on_stamp(A, x, (3, 12), stamp(12), 900, Some(0));
        assert_eq!(
            a.relayed_stamp_to_forward(x, 1_000),
            Some(&*stamp(12)),
            "a newer stamp forwards again"
        );
        a.on_stamp(A, x, (4, 0), stamp(40), 900, Some(0));
        a.note_forwarded_seq(x, 4, 0);
        assert!(a.relayed_stamp_to_forward(x, 1_000).is_some(), "new epoch");
        a.note_forwarded_seq(x, 4, 1);
        assert!(a.relayed_stamp_to_forward(x, 1_000).is_none());
        a.on_stamp(A, x, (4, 9), stamp(94), 900, Some(0));
        assert!(a.relayed_stamp_to_forward(x, 1_000 + life).is_some());
        assert!(
            a.relayed_stamp_to_forward(x, 1_001 + life).is_none(),
            "past offer-as-life's life"
        );
    }

    fn deliver(to: &mut AlmState, from: MemberIx, frames: &[Outgoing]) -> Vec<Outgoing> {
        let mut out = Vec::new();
        let me = to.me;
        for f in frames.iter().filter(|f| f.to == me) {
            match decode(&f.frame, from).expect("decodes") {
                WireFrame::Control(cf) => out.extend(to.on_control(from, cf, 20.0)),
                // The sim's stamps are taken as verified, fresh when heard.
                WireFrame::Stamp(st) => {
                    let CallFrameOwned::Stamp(bytes) = &f.frame else {
                        unreachable!("a stamp frame");
                    };
                    to.on_stamp(
                        from,
                        st.stream,
                        (st.epoch, st.last_sealed_seq),
                        bytes.clone(),
                        u64::from(st.backlog_ms),
                        Some(0),
                    );
                }
            }
        }
        out
    }

    /// The C3 admit path between two nodes: B learns A's stream from A's
    /// offer, subscribes, A admits, and A's own chunks then go to B (and to
    /// nobody that never subscribed, past the provisional window).
    #[test]
    fn subscribe_admit_and_send_set() {
        let (sa, sb) = (s(1), s(2));
        let mut a = test_node(A, sa, &roster(), false, 1);
        let mut b = test_node(B, sb, &roster(), false, 2);
        a.on_peer_up(B);
        a.on_peer_up(C);
        b.on_peer_up(A);
        b.note_bound_publisher(sa, A);
        let legs = vec![B, C];
        // Both C3 peers are provisional at first: nobody excluded.
        assert!(a.own_exclude(&legs, false).is_empty());
        let offers = a.tick(&legs);
        let _ = deliver(&mut b, A, &offers);
        let mut sub = Vec::new();
        for _ in 0..12 {
            b.now += 100;
            sub.extend(b.tick(&[A]));
        }
        a.now = b.now;
        assert!(sub.iter().any(|o| o.to == A), "B subscribes to A");
        let decisions = deliver(&mut a, B, &sub);
        assert!(a
            .own_children()
            .iter()
            .any(|(p, r)| *p == B && *r == Role::Primary));
        let _ = deliver(&mut b, A, &decisions);
        assert_eq!(b.parents()[0].primary, Some(A));
        // C never chose: once the provisional window passes it is excluded.
        a.provisional.insert((a.own_stream, C), 0);
        a.now = PROVISIONAL_MS + 1;
        assert_eq!(a.own_exclude(&legs, false), vec![C]);
    }

    /// In a call larger than one cell nobody is sent a stream it has not asked
    /// for. A publishes to 17 members and has links to two of them: neither
    /// is sent its stream while it has not chosen. In a call of 16 both are,
    /// for the provisional window.
    ///
    /// Would catch: the join gap of a small call bridged in a large one, where
    /// a phone with twenty links sends twenty copies up a line that takes one.
    #[test]
    fn a_large_call_sends_a_stream_to_those_who_asked() {
        for (members, sent_unasked) in [(16u32, true), (17, false)] {
            let all: Vec<MemberIx> = (0..members).collect();
            let mut a = test_node(A, s(1), &all, false, 1);
            a.on_peer_up(B);
            a.on_peer_up(C);
            let legs = vec![B, C];
            assert_eq!(
                a.own_exclude(&legs, false).is_empty(),
                sent_unasked,
                "{members} members"
            );
            assert_eq!(a.cfg.max_depth, if sent_unasked { 3 } else { 5 });
        }
    }

    /// v45 — a share is a parent-0 admission of its own: B subscribes to
    /// A's share alone and is A's share child, not its camera child; the
    /// camera's send set is untouched, each stream is offered, and ending
    /// the share leaves the camera's admission and children as they were.
    #[test]
    fn a_share_is_its_own_admission_beside_the_camera() {
        let (cam, share) = (s(1), s(7));
        let mut a = test_node(A, cam, &roster(), false, 1);
        // A loaded box: the share's provisional stamps come some ms after
        // the call's clock started. The window below must be passed from
        // THEIR stamp, not from the clock's start (CIRISEdge 45.1.7: with
        // the reset at exactly PROVISIONAL_MS + 1, any lag of 2 ms or more
        // read C as still fresh).
        std::thread::sleep(Duration::from_millis(5));
        a.on_peer_up(B);
        a.on_peer_up(C);
        a.add_own_stream(share);
        assert!(a.is_own(share) && a.is_own(cam));
        assert_eq!(a.share_streams(), vec![share]);
        let legs = vec![B, C];
        assert!(
            a.own_exclude_on(share, &legs, false).is_empty(),
            "every C3 member is provisional on a new share"
        );
        let offers = a.tick(&legs);
        let offered: BTreeSet<StreamId> = offers
            .iter()
            .filter_map(|o| match decode(&o.frame, A) {
                Ok(WireFrame::Control(cf)) if matches!(cf.msg, ControlMsg::Offer(_)) => {
                    Some(cf.stream)
                }
                _ => None,
            })
            .collect();
        assert_eq!(offered, [cam, share].into_iter().collect(), "both offered");
        let sub = ControlFrame {
            stream: share,
            msg: ControlMsg::Subscribe(SubscribeRequest {
                subscriber: B,
                role: Role::Primary,
                forward_capable: false,
                layers: None,
            }),
        };
        let out = a.on_control(B, sub, 10.0);
        let WireFrame::Control(cf) = decode(&out[0].frame, A).unwrap() else {
            panic!()
        };
        assert!(matches!(
            cf.msg,
            ControlMsg::Decision(AdmitDecision::Admit { .. })
        ));
        assert!(a
            .own_children_of(share)
            .iter()
            .any(|(p, r)| *p == B && *r == Role::Primary));
        assert!(
            a.own_children().is_empty(),
            "the camera's children are its own"
        );
        // Past the window: C never chose either stream, B only the share.
        // Every stamp so far is at or before `lag` on the call's clock.
        let lag = a.now_ms();
        a.now = PROVISIONAL_MS + lag + 1;
        assert_eq!(a.own_exclude_on(share, &legs, false), vec![C]);
        assert_eq!(
            a.own_exclude_on(cam, &legs, false),
            legs,
            "nobody took the camera"
        );
        a.remove_own_stream(share);
        assert!(!a.is_own(share) && a.is_own(cam));
        assert!(a.own_children_of(share).is_empty());
        assert_eq!(
            a.own_exclude_on(share, &legs, false),
            legs,
            "an ended share goes to nobody C3"
        );
    }

    /// Would catch a listener that goes silent ten seconds after its talker
    /// changed networks (CIRISEdge#1161): the talker lost the link and with it
    /// the subscription, the listener's link was only replaced. It subscribes
    /// again, once per stream of that peer, and a first link asks for nothing.
    #[test]
    fn a_replaced_link_says_the_subscriptions_again() {
        let mut talker = test_node(A, s(1), &roster(), true, 1);
        let mut listener = test_node(B, s(2), &roster(), true, 1);
        talker.on_peer_up(B);
        listener.on_peer_up(A);
        assert!(listener.pending_out.is_empty(), "a first link");
        let mut sel = ParentSelector::new(B, ControllerConfig::interactive(), true);
        sel.adopt_primary_for_test(A);
        listener.sels.insert(s(1), sel);
        listener.on_peer_up(C);
        assert!(listener.pending_out.is_empty(), "another peer");
        // The talker's link went; the listener's was replaced.
        talker.on_peer_down(B);
        talker.on_peer_up(B);
        listener.on_peer_up(A);
        let again = std::mem::take(&mut listener.pending_out);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].to, A);
        let WireFrame::Control(f) = decode(&again[0].frame, B).unwrap() else {
            panic!()
        };
        talker.on_control(B, f, 10.0);
        talker.now = talker.now_ms() + PROVISIONAL_MS + 1;
        assert!(talker.own_exclude(&[B], true).is_empty(), "still sent to");
    }

    /// Two in a call: A talks (or not), B listens, frames cross at once.
    struct Pair {
        a: AlmState,
        b: AlmState,
        seq: u64,
        /// What B subscribed, when.
        asked: Vec<u64>,
        /// A answers no SUBSCRIBE with yes from here on.
        full: bool,
        /// A has stopped: it says nothing and answers nothing, and the link
        /// between the two is up.
        stopped: bool,
    }

    impl Pair {
        fn new() -> Self {
            let mut a = test_node(A, s(1), &[A, B], false, 1);
            let mut b = test_node(B, s(2), &[A, B], false, 2);
            a.on_peer_up(B);
            b.on_peer_up(A);
            b.note_bound_publisher(s(1), A);
            Self {
                a,
                b,
                seq: 0,
                asked: Vec::new(),
                full: false,
                stopped: false,
            }
        }

        /// Whether A's next chunk goes to B.
        fn sent_to_b(&self) -> bool {
            self.a.own_exclude(&[B], true).is_empty()
        }

        /// `ms` of the call; the chunks B got.
        fn run(&mut self, ms: u64, talks: bool) -> usize {
            let mut got = 0;
            for _ in 0..ms / 20 {
                self.a.now += 20;
                self.b.now += 20;
                if talks && !self.stopped {
                    self.seq += 1;
                    self.a.on_own_published(300, true);
                    if self.sent_to_b() {
                        got += 1;
                        let at = WALL0 + self.a.now;
                        self.b.on_chunk(s(1), A, 1, self.seq, 300, at, true, 0);
                    }
                }
                if self.a.now.is_multiple_of(TICK_MS) {
                    let mut from_a = self.a.tick(&[B]);
                    if self.stopped {
                        from_a.clear();
                    }
                    let mut to_a = deliver(&mut self.b, A, &from_a);
                    to_a.extend(self.b.tick(&[A]));
                    for f in to_a {
                        let WireFrame::Control(cf) = decode(&f.frame, B).expect("decodes") else {
                            continue;
                        };
                        let asks = cf.stream == s(1) && matches!(cf.msg, ControlMsg::Subscribe(_));
                        if asks {
                            self.asked.push(self.b.now);
                        }
                        let answers = if self.stopped {
                            Vec::new()
                        } else if asks && self.full {
                            vec![Outgoing {
                                to: B,
                                frame: encode(
                                    s(1),
                                    &ControlMsg::Decision(AdmitDecision::Refuse {
                                        reason: RefuseReason::Capacity,
                                        retry_after_ms: 500,
                                    }),
                                ),
                            }]
                        } else {
                            self.a.on_control(B, cf, 20.0)
                        };
                        deliver(&mut self.b, A, &answers);
                    }
                }
            }
            got
        }

        /// A no longer knows that it sends to B, and has told nobody.
        fn forget(&mut self) {
            self.a.own.release(&B);
            self.a.provisional.clear();
            assert!(!self.sent_to_b());
        }
    }

    /// Would catch a call that stays silent for good because the one source
    /// forgot this listener: with nothing arriving on any path, a listener
    /// cannot tell that from a member with nothing to say, so it asks again.
    #[test]
    fn a_listener_its_only_source_forgot_is_heard_again_in_seconds() {
        let mut p = Pair::new();
        assert!(p.run(5_000, true) > 200);
        p.forget();
        assert!(p.run(4_000, true) > 0, "asked at {:?}", p.asked);
        assert_eq!(p.run(20_000, true), 1_000, "every chunk again");
    }

    /// Would catch the price of that without a bound: a member that is muted
    /// for an hour is asked less and less, and is heard at its first word.
    #[test]
    fn a_member_with_nothing_to_say_is_asked_twice_a_minute_at_most() {
        let mut p = Pair::new();
        assert!(p.run(5_000, true) > 200);
        p.asked.clear();
        assert_eq!(p.run(3_600_000, false), 0);
        assert!(p.asked.len() <= 6 + 120, "{}", p.asked.len());
        assert_eq!(p.run(1_000, true), 50, "its first word is heard");
    }

    /// A source that stopped, its link up, is left within seconds. Nothing
    /// arrives on any path, so it is asked again, two seconds on; it says
    /// nothing; and when an unanswered subscribe would have counted as
    /// refused, it is down. When it lives again it is taken back.
    ///
    /// Would catch a listener that reads a source that stopped as one with
    /// nothing to say until its link closes: where every path to a stream ran
    /// through the one member that stopped, nobody looked for another way
    /// (CIRISEdge#1332). The other side of it is the test above: a member
    /// with nothing to say answers, and is kept and asked less and less.
    #[test]
    fn a_source_that_stopped_and_answers_nothing_is_left_in_seconds() {
        use crate::call::tree::selector::{REQUEST_TIMEOUT_MS, RESAY_FIRST_MS};
        let mut p = Pair::new();
        assert!(p.run(5_000, true) > 200);
        p.stopped = true;
        p.asked.clear();
        let waits = RESAY_FIRST_MS + REQUEST_TIMEOUT_MS;
        p.run(waits - 500, true);
        assert_eq!(p.b.parents()[0].primary, Some(A), "asked, and waited for");
        assert_eq!(p.asked.len(), 1, "{:?}", p.asked);
        p.run(1_000, true);
        assert_eq!(p.b.parents()[0].primary, None, "asked at {:?}", p.asked);
        p.stopped = false;
        p.run(30_000, true);
        assert_eq!(p.b.parents()[0].primary, Some(A), "asked at {:?}", p.asked);
        assert_eq!(p.run(5_000, true), 250);
    }

    /// Would catch a listener that takes no for an answer to an ask of its own
    /// and goes on believing that it is served.
    #[test]
    fn a_listener_told_no_when_it_asks_again_looks_for_another_way() {
        let mut p = Pair::new();
        assert!(p.run(5_000, true) > 200);
        p.forget();
        p.full = true;
        p.run(4_000, true);
        assert_eq!(p.b.parents()[0].primary, None, "it is not served");
        p.full = false;
        p.run(30_000, true);
        assert_eq!(p.b.parents()[0].primary, Some(A), "asked at {:?}", p.asked);
        assert_eq!(p.run(5_000, true), 250);
    }

    /// A refusal names its token; a subscribe to a stream this node does not
    /// forward is refused `relay_upstream_unhealthy`.
    #[test]
    fn refuse_is_named() {
        let mut a = test_node(A, s(1), &roster(), true, 1);
        let f = ControlFrame {
            stream: s(9),
            msg: ControlMsg::Subscribe(SubscribeRequest {
                subscriber: B,
                role: Role::Primary,
                forward_capable: false,
                layers: None,
            }),
        };
        let out = a.on_control(B, f, 10.0);
        let WireFrame::Control(cf) = decode(&out[0].frame, A).unwrap() else {
            panic!()
        };
        assert!(matches!(
            cf.msg,
            ControlMsg::Decision(AdmitDecision::Refuse {
                reason: RefuseReason::UpstreamUnhealthy,
                ..
            })
        ));
        assert_eq!(a.counts.refused.get("relay_upstream_unhealthy"), Some(&1));
    }

    /// Tier 2 sheds every relayed child LIFO with a named Shed notice.
    #[test]
    fn tier_two_sheds_relayed_children() {
        let mut a = test_node(A, s(1), &roster(), true, 1);
        let mut adm = Admission::relay(A, ControllerConfig::interactive(), None);
        adm.set_members(roster());
        adm.set_upstream(Some(1), vec![X], true, 10);
        let mut rng = SplitMix64(3);
        let mut log = DecisionLog::default();
        for p in [B, C] {
            let _ = adm.request(
                0,
                &SubscribeRequest {
                    subscriber: p,
                    role: Role::Standby,
                    forward_capable: false,
                    layers: None,
                },
                &mut rng,
                &mut log,
            );
        }
        a.relays.insert(s(7), adm);
        let out = a.set_tier(ServiceTier::ChatAndContacts);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| matches!(
            decode(&o.frame, A),
            Ok(WireFrame::Control(ControlFrame {
                msg: ControlMsg::Shed {
                    reason: ShedReason::LoadShed
                },
                ..
            }))
        )));
        assert!(a.relays[&s(7)].admit_closed());
    }

    /// A relay with two children (B primary, C standby) on stream 7.
    fn relaying_a() -> AlmState {
        let mut a = test_node(A, s(1), &roster(), true, 1);
        let mut adm = Admission::relay(A, ControllerConfig::interactive(), None);
        adm.set_members(roster());
        adm.set_upstream(Some(1), vec![X], true, 10);
        let mut rng = SplitMix64(3);
        let mut log = DecisionLog::default();
        // Standbys: a cold relay's one trial slot holds one primary.
        for (p, role) in [(B, Role::Standby), (C, Role::Standby)] {
            let _ = adm.request(
                0,
                &SubscribeRequest {
                    subscriber: p,
                    role,
                    forward_capable: false,
                    layers: None,
                },
                &mut rng,
                &mut log,
            );
        }
        a.relays.insert(s(7), adm);
        a
    }

    /// 45.3 fixes (a) and (b). (a) A draining uplink (row DR) is a stalled
    /// one, with no detection of the verdict's own: under a standing queue
    /// the verdict stops detecting within seconds. (b) A stalled node sends
    /// no relay offers (it relays one stream's room at most), while its own
    /// stream's offer, each leg's liveness, goes on. Mutations: (a) the drain
    /// not counted, the verdict reads unstalled; (b) the filter gone, stream
    /// 7 is offered from a stalled uplink (4 of m0's 5 offers a second under
    /// the W6 cap).
    #[test]
    fn a_draining_uplink_is_stalled_and_offers_nothing_it_relays() {
        let mut a = relaying_a();
        let legs = [B, C];
        let offers = |out: &[Outgoing], st: StreamId| {
            out.iter()
                .filter(|o| {
                    matches!(
                        decode(&o.frame, A),
                        Ok(WireFrame::Control(ControlFrame { stream, msg: ControlMsg::Offer(_) })) if stream == st
                    )
                })
                .count()
        };
        a.now += 2000;
        let out = a.tick(&legs);
        assert!(offers(&out, s(7)) > 0, "a healthy relay offers: {out:?}");
        // The backlog reads past the drain's entry bound.
        let _ = a.observe_uplink_backlog(Some(DRAIN_ENTER_MS + 100));
        assert!(a.draining());
        a.set_uplink_stall(false);
        assert!(a.uplink_stalled(), "(a) draining is stalled");
        a.now += 2000;
        let out = a.tick(&legs);
        assert_eq!(offers(&out, s(7)), 0, "(b) no relay offer while stalled");
        // 46.0 — the stall now sheds this node's relay children at once (the
        // relay hold), so b and c hold no commitment here and hear the own
        // stream's offer at the non-child cadence (rows B1b, B2), no longer
        // at a child's 1 s. It still goes on: within the longest non-child
        // interval of the last one.
        let mut own = offers(&out, s(1));
        a.now += STALL_NONCHILD_OFFER_MAX_MS;
        let out = a.tick(&legs);
        own += offers(&out, s(1));
        assert_eq!(offers(&out, s(7)), 0, "(b) still no relay offer");
        assert!(own > 0, "the own stream's offer goes on");
    }

    fn sheds(out: &[Outgoing]) -> Vec<(MemberIx, ShedReason)> {
        out.iter()
            .filter_map(|o| match decode(&o.frame, A) {
                Ok(WireFrame::Control(ControlFrame {
                    msg: ControlMsg::Shed { reason },
                    ..
                })) => Some((o.to, reason)),
                _ => None,
            })
            .collect()
    }

    /// 45.4 — a node whose own uplink is held relays nothing. On the stall
    /// verdict every relay child is shed AT ONCE (told `OverCommitted`, so
    /// it fails over; no make-before-break drain is left forwarding), every
    /// relay admission closes, and nothing is forwarded. The hold outlives
    /// the verdict while the egress budget is in force (a held cap's verdict
    /// lapses each time its queue drains), and ends when the budget lifts;
    /// with no budget, it ends with the verdict. Mutations: shedding with
    /// `shed_all_draining` leaves both children forwarded; holding on the
    /// verdict alone reopens admission at the first lapse.
    #[test]
    fn a_held_uplink_sheds_its_relay_children_and_admits_none_until_the_budget_lifts() {
        let mut a = relaying_a();
        a.now = 10_000;
        assert_eq!(a.relaying_for(), 2);
        a.set_budget_in_force(true);
        assert!(!a.relay_held(), "a budget alone holds nothing");
        assert!(!a.relays[&s(7)].admit_closed());
        a.set_uplink_stall(true);
        assert!(a.relay_held());
        let mut shed = sheds(&a.pending_out);
        shed.sort_unstable();
        assert_eq!(
            shed,
            vec![
                (B, ShedReason::OverCommitted),
                (C, ShedReason::OverCommitted)
            ]
        );
        assert!(a.relay_children(s(7)).is_empty(), "nothing left forwarded");
        assert!(a.relays[&s(7)].admit_closed(), "admits none");
        assert!(a
            .labels
            .contains(&super::super::labels::ALM_RELAY_HOLD_SHED));
        assert!(a
            .forward_targets(s(7), 1, 1, X, CODEC_OPAQUE, Layer::BASE)
            .is_none());
        // The verdict lapses (no detection past the latch, no drain), the
        // budget still in force: still held.
        a.now = 10_000 + UPLINK_STALL_LATCH_MS + 1;
        a.set_uplink_stall(false);
        assert!(!a.uplink_stalled());
        assert!(a.relay_held(), "held through the budget");
        assert!(a.relays[&s(7)].admit_closed());
        // The budget lifts (its own clear span passed): released.
        a.set_budget_in_force(false);
        assert!(!a.relay_held());
        assert!(!a.relays[&s(7)].admit_closed(), "admission reopens");
        // With no budget at all, the hold ends with the verdict.
        a.set_uplink_stall(true);
        assert!(a.relay_held());
        a.now = 20_000 + UPLINK_STALL_LATCH_MS;
        a.set_uplink_stall(false);
        assert!(!a.relay_held());
    }

    /// Calls cut — `set_relay(false)` mid-call: every child is shed
    /// make-before-break (told with a code every C3 peer decodes, booked
    /// `relay_shed:relay_off`), forwarding continues to the draining children,
    /// offers stop, `RelayStatus` fires at once, and the emptied relay goes
    /// once the drains pass. `set_relay(true)` reopens.
    #[test]
    fn a_relay_turned_off_hands_its_children_off_and_stops_offering() {
        let mut a = relaying_a();
        assert_eq!(a.relaying_for(), 2);
        let out = a.set_relay(false);
        let mut shed = sheds(&out);
        shed.sort_unstable();
        assert_eq!(
            shed,
            vec![(B, ShedReason::UpstreamLost), (C, ShedReason::UpstreamLost)],
            "every child told, on the code the wire has"
        );
        assert!(a.labels.contains(&super::super::labels::ALM_RELAY_OFF_SHED));
        assert!(matches!(
            a.events.last(),
            Some(TreeEvent::RelayStatus {
                relaying: false,
                relaying_for: 2
            })
        ));
        // Make-before-break: still forwarding to both while they drain.
        let mut kids = a.relay_children(s(7));
        kids.sort();
        assert_eq!(kids.len(), 2, "{kids:?}");
        // No relay offer goes out while off.
        let out = a.tick(&[B, C]);
        assert!(
            !out.iter().any(|o| matches!(
                decode(&o.frame, A),
                Ok(WireFrame::Control(ControlFrame { stream, msg: ControlMsg::Offer(_) })) if stream == s(7)
            )),
            "no offer of the relayed stream"
        );
        // The drains pass: the relay goes, and the status settles to 0.
        a.now = a.cfg.down_silence_ms + 1_000;
        let _ = a.tick(&[]);
        let _ = a.tick(&[]);
        assert!(a.relays.is_empty(), "the emptied relay is dropped");
        assert_eq!(a.relaying_for(), 0);
        assert!(a.events.iter().any(|e| matches!(
            e,
            TreeEvent::RelayStatus {
                relaying: false,
                relaying_for: 0
            }
        )));
        // On again: RelayStatus fires.
        let out = a.set_relay(true);
        assert!(out.is_empty());
        assert!(a.relay_capable());
        assert!(matches!(
            a.events.last(),
            Some(TreeEvent::RelayStatus {
                relaying: true,
                relaying_for: 0
            })
        ));
    }

    /// Calls cut — `RelayStatus` fires on change, only after a value held
    /// one tick, and never on a repeat.
    #[test]
    fn relay_status_fires_on_change_after_holding_a_tick() {
        let mut a = relaying_a();
        let count = |a: &AlmState| {
            a.events
                .iter()
                .filter(|e| matches!(e, TreeEvent::RelayStatus { .. }))
                .count()
        };
        let _ = a.tick(&[]);
        assert_eq!(count(&a), 0, "a first value waits a tick");
        let _ = a.tick(&[]);
        assert_eq!(count(&a), 1);
        assert!(matches!(
            a.events.last(),
            Some(TreeEvent::RelayStatus {
                relaying: true,
                relaying_for: 2
            })
        ));
        let _ = a.tick(&[]);
        let _ = a.tick(&[]);
        assert_eq!(count(&a), 1, "no repeat");
    }

    /// `a_serve_seat_in_the_room_never_relays`, the tree half: a serve seat
    /// is a node the host runs with relay off. Turning relay off sheds what
    /// it relayed, it offers no relay, a relay SUBSCRIBE is refused (the
    /// stream is not one it forwards), and its own stream is still served.
    /// The seat's own offers, were it to send one for a stream it does not
    /// publish, are not a depth-0 claim the binding backs: the receiver
    /// drops them (`a_depth_zero_offer_from_another_member_is_dropped`).
    #[test]
    fn a_serve_seat_never_relays() {
        let mut a = relaying_a();
        let out = a.set_relay(false);
        assert_eq!(sheds(&out).len(), 2, "what it relayed is handed off");
        assert!(!a.relay_capable());
        let sub = |stream| ControlFrame {
            stream,
            msg: ControlMsg::Subscribe(SubscribeRequest {
                subscriber: B,
                role: Role::Standby,
                forward_capable: false,
                layers: None,
            }),
        };
        let out = a.on_control(B, sub(s(9)), 10.0);
        assert!(matches!(
            decode(&out[0].frame, A),
            Ok(WireFrame::Control(ControlFrame {
                msg: ControlMsg::Decision(AdmitDecision::Refuse {
                    reason: RefuseReason::UpstreamUnhealthy,
                    ..
                }),
                ..
            }))
        ));
        assert!(!a.relays.contains_key(&s(9)), "no relay admission is made");
        // Its own stream is publishing, not relaying.
        a.on_peer_up(B);
        let out = a.on_control(B, sub(s(1)), 10.0);
        assert!(matches!(
            decode(&out[0].frame, A),
            Ok(WireFrame::Control(ControlFrame {
                msg: ControlMsg::Decision(AdmitDecision::Admit { .. }),
                ..
            }))
        ));
    }

    /// G8 — a stalled datagram uplink is congested at one stream's room: the
    /// publisher keeps ONE child and sheds the rest (most recent first), its
    /// offers pause, and the stall is counted once on the rise.
    #[test]
    fn a_stalled_uplink_sheds_the_publisher_to_one_child() {
        let mut a = publisher_with(&[B, C, D]);
        a.set_uplink_stall(true);
        a.set_uplink_stall(true);
        assert_eq!(
            a.labels
                .iter()
                .filter(|l| **l == super::super::labels::ALM_UPLINK_STALL)
                .count(),
            1,
            "counted once on the rise"
        );
        let mut out = Vec::new();
        for _ in 0..2 {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(B, 700);
            }
            a.now += 1000;
            out.extend(a.tick(&[B, C, D]));
        }
        let kids = a.own_children();
        assert_eq!(kids.len(), 1, "one child kept: {kids:?}");
        let lowest = [B, C, D]
            .into_iter()
            .min_by_key(|k| spec_rank(s(1), *k))
            .expect("three");
        assert_eq!(kids[0].0, lowest, "the lowest-ranked child is kept (RM4)");
        let shed: Vec<MemberIx> = sheds(&out).into_iter().map(|(p, _)| p).collect();
        assert!(
            [B, C, D]
                .iter()
                .filter(|k| **k != lowest)
                .all(|k| shed.contains(&(*k).to_owned())),
            "{shed:?}"
        );
        // Row D1: the verdict holds back no offers here (a backlogged leg's
        // is held at the send); a leg with nothing outstanding keeps its
        // normal cadence, so a dead peer on it is still noticed in time.
        let offers = out
            .iter()
            .filter(|o| {
                matches!(
                    decode(&o.frame, A),
                    Ok(WireFrame::Control(ControlFrame {
                        msg: ControlMsg::Offer(_),
                        ..
                    }))
                )
            })
            .count();
        assert!(offers >= 2, "an offer each window while stalled: {offers}");
    }

    /// G8 — publisher `a` of a four-person room with `kids` children admitted
    /// in order and six seconds of media behind it (its stream has a
    /// measured rate, the last egress window just closed).
    fn publisher_with(kids: &[MemberIx]) -> AlmState {
        let roster4: Vec<MemberIx> = vec![A, B, C, D];
        let mut a = test_node(A, s(1), &roster4, true, 1);
        let mut rng = SplitMix64(5);
        let mut log = DecisionLog::default();
        // Slow start: each child after the probe's two is admitted once a
        // clean window has shown the uplink carrying the ones before it.
        for p in kids {
            let mut d = None;
            for _ in 0..4 {
                let now = a.now_ms();
                let r = a.own.request(
                    now,
                    &SubscribeRequest {
                        subscriber: *p,
                        role: Role::Primary,
                        forward_capable: true,
                        layers: None,
                    },
                    &mut rng,
                    &mut log,
                );
                if matches!(r, AdmitDecision::Admit { .. }) {
                    d = Some(r);
                    break;
                }
                for _ in 0..30 {
                    a.on_own_published(600, true);
                    a.on_sent(B, 700);
                }
                a.now += 1000;
                let _ = a.tick(&[]);
            }
            assert!(d.is_some(), "{p} admitted within four clean windows");
        }
        for _ in 0..6 {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(B, 700);
            }
            a.now += 1000;
            let _ = a.tick(&[]);
        }
        assert_eq!(a.own_children().len(), kids.len(), "clean uplink: no shed");
        a
    }

    /// G8 — the race the capped matrix lost (CIRISEdge 45.1.9, the loopback
    /// witness on leviculum c75fdeb0): the stall verdict rises between two
    /// egress windows, the stalled legs' links die before the next window
    /// closes, and their detection with them. The shed must go out on the
    /// RISE (one child kept, the newest shed first), and the verdict must
    /// hold for [`UPLINK_STALL_LATCH_MS`] after its last detection, so the
    /// window that closes next still reads the uplink as congested.
    #[test]
    fn a_stall_whose_links_die_before_the_window_closes_still_sheds() {
        let mut a = publisher_with(&[B, C, D]);
        let legs: Vec<MemberIx> = vec![B, C, D];
        a.set_uplink_stall(true);
        // The same watch tick: no egress window has closed yet.
        let mut out = a.tick(&legs);
        // RM4: the kept child is the lowest-ranked; the rest go highest first.
        let mut by_rank = [B, C, D];
        by_rank.sort_by_key(|k| spec_rank(s(1), *k));
        assert_eq!(
            a.own_children(),
            vec![(by_rank[0].to_owned(), Role::Primary)],
            "shed at the rise, to the lowest-ranked child"
        );
        // The stalled legs are gone a tick later: nothing is detected.
        a.now += 250;
        a.set_uplink_stall(false);
        assert!(a.uplink_stalled(), "latched past the last detection");
        a.now += 800;
        a.set_uplink_stall(false);
        for _ in 0..30 {
            a.on_own_published(600, true);
            a.on_sent(B, 700);
        }
        out.extend(a.tick(&legs));
        let shed: Vec<MemberIx> = sheds(&out).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            shed,
            vec![by_rank[2].to_owned(), by_rank[1].to_owned()],
            "highest rank first, once each"
        );
        assert_eq!(a.own_children().len(), 1, "the window keeps one child");
        // The latch ends UPLINK_STALL_LATCH_MS after the last detection.
        a.now += 1000;
        a.set_uplink_stall(false);
        assert!(!a.uplink_stalled(), "released after the latch");
    }

    /// G8 — after a stall verdict nothing widens the publisher's room for
    /// [`STALL_PROBE_HOLD_MS`]: a member refused meanwhile (the demand that
    /// would step the ceiling up a clean window) waits the hold out, then one
    /// step admits it.
    #[test]
    fn no_upward_probe_for_a_hold_after_a_stall() {
        let mut a = publisher_with(&[B]);
        let mut rng = SplitMix64(9);
        let mut log = DecisionLog::default();
        let c = SubscribeRequest {
            subscriber: C,
            role: Role::Primary,
            forward_capable: true,
            layers: None,
        };
        let media = |a: &mut AlmState, ms: u64| {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(B, 700);
            }
            // Row ProbeAfterDrain: the leg's gauge reads drained (the hold
            // is what keeps the room shut here, not a queue).
            a.set_leg_queue_ms(B, 0.0);
            a.now += ms;
        };
        a.set_uplink_stall(true);
        let _ = a.tick(&[]);
        let mut waited = 0u64;
        while waited + 1_000 < STALL_PROBE_HOLD_MS {
            media(&mut a, 1_000);
            waited += 1_000;
            a.set_uplink_stall(false);
            let _ = a.tick(&[]);
            let now = a.now_ms();
            let d = a.own.request(now, &c, &mut rng, &mut log);
            assert!(
                !matches!(d, AdmitDecision::Admit { .. }),
                "admitted {waited} ms after the stall"
            );
        }
        let mut admitted = false;
        for _ in 0..4 {
            media(&mut a, 1_000);
            a.set_uplink_stall(false);
            let _ = a.tick(&[]);
            let now = a.now_ms();
            if matches!(
                a.own.request(now, &c, &mut rng, &mut log),
                AdmitDecision::Admit { .. }
            ) {
                admitted = true;
                break;
            }
        }
        assert!(admitted, "one step once the hold has passed");
        assert_eq!(a.own_children().len(), 2);
    }

    /// Admit `p` on `a`'s own stream in `role`, forward-capable.
    fn admit_as(a: &mut AlmState, p: MemberIx, role: Role) {
        let mut rng = SplitMix64(7);
        let mut log = DecisionLog::default();
        let now = a.now_ms();
        let d = a.own.request(
            now,
            &SubscribeRequest {
                subscriber: p,
                role,
                forward_capable: true,
                layers: None,
            },
            &mut rng,
            &mut log,
        );
        assert!(matches!(d, AdmitDecision::Admit { .. }), "{p}: {d:?}");
    }

    /// Stall row S1 / E1 — under a latched stall verdict P sends ONE copy of
    /// its stream: a standby child (for an opaque / audio stream a full second
    /// copy) gets nothing until the verdict clears.
    #[test]
    fn a_latched_stall_sends_one_copy_per_stream() {
        let mut a = publisher_with(&[B]);
        admit_as(&mut a, C, Role::Standby);
        // Both speak C3 (a pre-C3 peer is served the full mesh as before).
        a.on_peer_up(B);
        a.on_peer_up(C);
        let legs: Vec<MemberIx> = vec![B, C];
        a.uplink_stall = true;
        let excluded = a.own_exclude(&legs, true);
        let copies = legs.iter().filter(|l| !excluded.contains(l)).count();
        assert_eq!(copies, 1, "excluded {excluded:?}");
        a.uplink_stall = false;
        assert!(
            a.own_exclude(&legs, true).is_empty(),
            "fed again once it clears"
        );
    }

    /// Stall rows S2, S3 / E2 — a stall shed takes standbys first and never
    /// the last primary (here the standby is the OLDER commitment, so LIFO
    /// alone would shed the primary), and a shed child asking back as a
    /// standby while the verdict holds is refused.
    #[test]
    fn a_stall_shed_keeps_a_primary_and_admits_no_standby() {
        let roster4: Vec<MemberIx> = vec![A, B, C, D];
        let mut a = test_node(A, s(1), &roster4, true, 1);
        admit_as(&mut a, C, Role::Standby);
        admit_as(&mut a, B, Role::Primary);
        for _ in 0..6 {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(B, 700);
            }
            a.now += 1000;
            let _ = a.tick(&[]);
        }
        a.set_uplink_stall(true);
        let _ = a.tick(&[B, C]);
        assert_eq!(a.own_children(), vec![(B, Role::Primary)]);
        let _ = a.on_control(
            C,
            ControlFrame {
                stream: s(1),
                msg: ControlMsg::Subscribe(SubscribeRequest {
                    subscriber: C,
                    role: Role::Standby,
                    forward_capable: true,
                    layers: None,
                }),
            },
            10.0,
        );
        assert_eq!(
            a.own_children(),
            vec![(B, Role::Primary)],
            "no standby re-admitted under the verdict"
        );
    }

    /// F14a — a SILENT listener (it publishes nothing) still sends one fresh
    /// Channel message a second on its own leg toward the node it receives a
    /// stream from: its own stream's OFFER, to every C3 leg,
    /// the publisher included. That keeps evidence flowing on both of the
    /// publisher's links to it (leviculum's same-key form).
    #[test]
    fn a_silent_listener_offers_on_its_leg_to_its_parent_each_second() {
        let roster: Vec<MemberIx> = vec![A, B];
        // Its own uplink is clear (a listener's is not the bottleneck); were
        // it stalled, row B1b keeps a parent at 1 s too.
        let mut b = test_node(B, s(2), &roster, true, 1);
        let mut offers = 0;
        for _ in 0..3 {
            b.now += 1000;
            for o in b.tick(&[A]) {
                if o.to == A
                    && matches!(
                        decode(&o.frame, B),
                        Ok(WireFrame::Control(ControlFrame {
                            msg: ControlMsg::Offer(_),
                            ..
                        }))
                    )
                {
                    offers += 1;
                }
            }
        }
        assert!(offers >= 3, "one a second toward the parent: {offers}");
    }

    /// Row B1b — under a latched verdict a member that is not a child gets
    /// this node's offers once per STALL_NONCHILD_OFFER_MS; a child keeps the
    /// 1 s cadence.
    #[test]
    fn a_latched_stall_offers_non_children_every_two_seconds() {
        let mut a = publisher_with(&[B]);
        let (mut to_b, mut to_c) = (0, 0);
        for _ in 0..4 {
            a.now += 1000;
            a.uplink_stall = true;
            for o in a.tick(&[B, C]) {
                if matches!(
                    decode(&o.frame, A),
                    Ok(WireFrame::Control(ControlFrame {
                        msg: ControlMsg::Offer(_),
                        ..
                    }))
                ) {
                    if o.to == B {
                        to_b += 1;
                    } else if o.to == C {
                        to_c += 1;
                    }
                }
            }
        }
        assert!(to_b >= 4, "the child keeps 1 s: {to_b}");
        assert!(to_c <= 2, "a non-child at 2 s: {to_c}");
    }

    /// Row B2 — the non-children's offer interval fits ¼ of the leftover
    /// capacity, between 2 s and 3.5 s.
    #[test]
    fn the_stall_offer_budget_stretches_non_children_within_bounds() {
        // A roomy leftover: the 2 s floor.
        assert_eq!(
            stall_offer_interval_ms(Some(2_000_000.0), 100_000, 100, 1, 2),
            2_000
        );
        // ~30 kbit/s leftover -> 7.5 kbit/s budget; one kept leg at 1 s
        // (~1.8 kbit/s) leaves ~5.7 for two others: ~0.6 s, so the floor.
        assert_eq!(
            stall_offer_interval_ms(Some(130_000.0), 100_000, 100, 1, 2),
            2_000
        );
        // Many non-children on a thin leftover stretch to the cap.
        assert_eq!(
            stall_offer_interval_ms(Some(104_000.0), 100_000, 100, 1, 10),
            3_500
        );
        assert_eq!(stall_offer_interval_ms(None, 100_000, 100, 1, 2), 2_000);
    }

    /// The ADMIT-as-primary frames in `out`, by recipient.
    fn primary_admits(out: &[Outgoing]) -> Vec<MemberIx> {
        out.iter()
            .filter(|o| {
                matches!(
                    decode(&o.frame, A),
                    Ok(WireFrame::Control(ControlFrame {
                        msg: ControlMsg::Decision(AdmitDecision::Admit {
                            role: Role::Primary
                        }),
                        ..
                    }))
                )
            })
            .map(|o| o.to)
            .collect()
    }

    /// An ADMIT that could not be delivered leaves no commitment behind.
    #[test]
    fn an_undelivered_admit_releases_its_commitment() {
        let mut a = publisher_with(&[B, C]);
        a.on_admit_undelivered(C, s(1));
        assert_eq!(a.own_children(), vec![(B, Role::Primary)]);
        // A member that holds no commitment changes nothing.
        a.on_admit_undelivered(D, s(1));
        assert_eq!(a.own_children(), vec![(B, Role::Primary)]);
    }

    /// Row E2, cause: a link close — the publisher's last primary's leg goes
    /// while a standby remains: the standby is promoted at once and told.
    #[test]
    fn a_lost_primary_link_promotes_the_standby() {
        let mut a = publisher_with(&[B]);
        admit_as(&mut a, C, Role::Standby);
        a.on_child_link_down(B);
        assert_eq!(a.own_children(), vec![(C, Role::Primary)]);
        assert_eq!(primary_admits(&a.tick(&[])), vec![C]);
    }

    /// Row E2, cause: an unsubscribe — the same when the last primary leaves.
    #[test]
    fn an_unsubscribing_primary_promotes_the_standby() {
        let mut a = publisher_with(&[B]);
        admit_as(&mut a, C, Role::Standby);
        let _ = a.on_control(
            B,
            ControlFrame {
                stream: s(1),
                msg: ControlMsg::Unsubscribe { subscriber: B },
            },
            10.0,
        );
        assert_eq!(a.own_children(), vec![(C, Role::Primary)]);
        assert_eq!(primary_admits(&a.tick(&[])), vec![C]);
    }

    /// G8 — a stalled uplink with ONE child has nothing to shed: the verdict
    /// keeps the last direct path whatever the reserve or the relay work.
    #[test]
    fn a_stall_never_sheds_the_last_child() {
        let mut a = publisher_with(&[B]);
        a.set_uplink_stall(true);
        let mut out = a.tick(&[B]);
        for _ in 0..3 {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(B, 700);
            }
            a.now += 1000;
            a.set_uplink_stall(true);
            out.extend(a.tick(&[B]));
        }
        assert!(sheds(&out).is_empty(), "{:?}", sheds(&out));
        assert_eq!(a.own_children().len(), 1);
    }

    // ── ReceiverMoves (docs/design/call_congestion, rows RM1–RM6, N4) ────

    /// The rank every member computes for `member` on `stream` (RM4):
    /// sha256(stream id ‖ the member's canonical encoding), the first eight
    /// bytes big-endian. Spelled out here so the test is the specification.
    fn spec_rank(stream: StreamId, member: MemberIx) -> u64 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(stream.0);
        h.update(member.to_be_bytes());
        let d = h.finalize();
        u64::from_be_bytes(d[..8].try_into().expect("eight bytes"))
    }

    /// A chunk of `stream` from `from`, sent `delay_ms` ago by its signed
    /// clock.
    fn late_chunk(n: &mut AlmState, stream: StreamId, from: MemberIx, seq: u64, delay_ms: u64) {
        let src = WALL0 + n.now - delay_ms;
        n.on_chunk(stream, from, 1, seq, 300, src, true, 0);
    }

    /// The receiver's floor for `stream` (its minimum clock offset).
    fn floor_of(n: &AlmState, stream: StreamId) -> i64 {
        n.min_offset[&stream].floor()
    }

    /// 45.3 row AGE (CC review; R27 confirm0) — the AGE floor lives one
    /// (stream, epoch), and a floor needs its confirming pair. The
    /// publisher's clock steps 2 s ahead for ONE chunk: that chunk only
    /// proposes a floor, no second chunk confirms it, and the on-time chunks
    /// after it stay fresh, then and forty seconds on. The roll starts the
    /// floor again: the new epoch's first chunk proposes, its second
    /// confirms, and none is stale. Mutations: a lower offset taken at once
    /// (45.3 before confirm0) reads every later chunk 2 s late; a floor kept
    /// per stream across epochs carries a poisoned floor past the roll.
    #[test]
    fn a_publisher_clock_step_for_one_chunk_poisons_nothing() {
        let mut b = test_node(B, s(2), &roster(), true, 2);
        b.on_peer_up(A);
        b.note_bound_publisher(s(1), A);
        let stale = |l: Option<i64>| super::super::is_stale_end_to_end(l);
        let chunk = |b: &mut AlmState, epoch: u64, seq: u64, ahead_ms: u64| {
            let src = WALL0 + b.now + ahead_ms;
            let l = b.on_chunk(s(1), A, epoch, seq, 300, src, true, 0);
            b.now += 33;
            l
        };
        let mut seq = 0;
        for _ in 0..30 {
            assert!(!stale(chunk(&mut b, 1, seq, 0)), "on time");
            seq += 1;
        }
        // One chunk stamped 2 s ahead: it proposes a floor nobody confirms.
        assert!(!stale(chunk(&mut b, 1, seq, 2_000)));
        seq += 1;
        for _ in 0..30 {
            assert!(
                !stale(chunk(&mut b, 1, seq, 0)),
                "the step poisoned the floor"
            );
            seq += 1;
        }
        b.now += 40000;
        assert!(!stale(chunk(&mut b, 1, seq, 0)), "forty seconds on");
        // The roll: the floor starts again, fresh from its first chunk.
        for k in 0..30 {
            assert!(!stale(chunk(&mut b, 2, k, 0)), "fresh in the new epoch");
        }
    }

    /// RM1 — observable: a chunk's signed `source_ts_ms` against the wall
    /// clock; state: the stream queued 500 ms behind its floor for 40 s;
    /// action: the floor stays; must never: re-anchor while the stream is
    /// late. Mutation (45.2.0 before RM1): the floor was replaced once 30 s
    /// old, so after 30 s of queueing the latency read 0 and the late signal
    /// was gone.
    #[test]
    fn a_stream_late_for_forty_seconds_still_reads_late() {
        let mut b = test_node(B, s(2), &roster(), true, 2);
        b.on_peer_up(A);
        b.note_bound_publisher(s(1), A);
        let mut seq = 0;
        for _ in 0..100 {
            late_chunk(&mut b, s(1), A, seq, 0);
            seq += 1;
            b.now += 20;
        }
        let on_time = floor_of(&b, s(1));
        for _ in 0..2_000 {
            late_chunk(&mut b, s(1), A, seq, 500);
            seq += 1;
            b.now += 20;
        }
        assert!(
            floor_of(&b, s(1)) - on_time < 50,
            "the floor moved {} ms during 40 s of queueing",
            floor_of(&b, s(1)) - on_time
        );
    }

    /// N4 — observable: the egress window; state: a permanent cap of one
    /// stream, a member waiting (demand), each widening read congested at
    /// once (the probe failed); action: every widening waits 2 windows ×
    /// 2^fails after the last congestion or widening, fails ≤ 2; must never:
    /// widen sooner. Mutation (45.2.0 before N4): the demand step widened
    /// every clean window, so a capped publisher probed, overloaded and shed
    /// every other second (probe, late, leave, repeat).
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn a_capped_publishers_probe_backs_off_instead_of_oscillating() {
        let mut a = publisher_with(&[B]);
        let one = a.own_rate.costs().0 as f64;
        let mut rng = SplitMix64(11);
        let mut log = DecisionLog::default();
        let win = |congested: bool, sent: f64| EgressWindow {
            sent_bps: sent,
            delivered_bps: sent,
            dropped_bytes: u64::from(congested) * 1_000,
            max_queue_ms: if congested { 500.0 } else { 0.0 },
            congested,
            capacity_bps: congested.then_some(one),
        };
        // The cap is measured: one stream.
        a.now += 1000;
        let now = a.now_ms();
        let _ = a.own.on_egress_window(now, &win(true, one), &mut log);
        let mut widenings = Vec::new();
        for w in 0..60u64 {
            a.now += 1000;
            let now = a.now_ms();
            let mut admitted = false;
            for p in [B, C] {
                if a.own.role_of(&p.to_owned()).is_none() {
                    let r = SubscribeRequest {
                        subscriber: p.to_owned(),
                        role: Role::Primary,
                        forward_capable: true,
                        layers: None,
                    };
                    admitted |= matches!(
                        a.own.request(now, &r, &mut rng, &mut log),
                        AdmitDecision::Admit { .. }
                    );
                }
            }
            if admitted {
                widenings.push(w);
            }
            // Two copies into a one-copy cap read congested; one is clean.
            let two = a.own.ledger().len() > 1;
            let _ = a.own.on_egress_window(now, &win(two, one), &mut log);
            assert!(!a.own.ledger().is_empty(), "never zero direct children");
        }
        assert!(
            widenings.len() <= 9,
            "{} widenings in 60 windows under a permanent cap: {widenings:?}",
            widenings.len()
        );
        let gaps: Vec<u64> = widenings.windows(2).map(|p| p[1] - p[0]).collect();
        assert!(
            gaps.iter().skip(2).all(|g| *g >= 8),
            "the wait reaches 8 windows and stays: {gaps:?}"
        );
    }

    /// **`ShedMovers.tla` `MoversParented`**, and RM4 — the relay the movers
    /// chose is never shed. Observable: an uplink-stall verdict; state: three
    /// direct children; action: the stall shed keeps the LOWEST-RANKED child by
    /// hash(stream id ‖ member key), the same order every receiver computes;
    /// must never: keep a different child than the receivers spare, keep
    /// zero, or keep two. The lowest-ranked child is admitted last here, so
    /// the mutation (45.2.0 before RM4: LIFO by admission) sheds it.
    #[test]
    fn a_stall_shed_keeps_the_lowest_ranked_child() {
        let mut kids = vec![B, C, D];
        kids.sort_by_key(|k| std::cmp::Reverse(spec_rank(s(1), *k)));
        let lowest = *kids.last().expect("three");
        let mut a = publisher_with(&kids);
        a.set_uplink_stall(true);
        let out = a.tick(&[B, C, D]);
        assert_eq!(
            a.own_children(),
            vec![(lowest.to_owned(), Role::Primary)],
            "the lowest-ranked child is kept"
        );
        let mut shed: Vec<MemberIx> = sheds(&out).into_iter().map(|(p, _)| p).collect();
        shed.sort_unstable();
        let mut want: Vec<MemberIx> = kids
            .iter()
            .filter(|k| **k != lowest)
            .map(|k| (*k).to_owned())
            .collect();
        want.sort_unstable();
        assert_eq!(shed, want, "every other child is shed, once");
    }

    /// RM5 — observable: a direct child's UNSUBSCRIBE while this node's
    /// stream is live; state: two direct children on an unmeasured probe;
    /// action: room = the children left, no widening for 2 windows × 2^fails
    /// (fails = 1 now); must never: widen sooner. Mutation (45.2.0 before
    /// RM5): the slot the leaver freed was offered at once, so the next
    /// member landed straight back on the congested uplink.
    #[test]
    fn a_direct_childs_departure_is_read_as_congestion() {
        let mut a = publisher_with(&[B, C]);
        let leave = Outgoing {
            to: A,
            frame: encode(s(1), &ControlMsg::Unsubscribe { subscriber: B }),
        };
        let _ = deliver(&mut a, B, &[leave]);
        assert_eq!(a.own_children().len(), 1, "the premise: b left");
        assert_eq!(a.own.offer().headroom_bps, 0, "room = the children left");
        let mut rng = SplitMix64(13);
        let mut log = DecisionLog::default();
        let d = SubscribeRequest {
            subscriber: D,
            role: Role::Primary,
            forward_capable: true,
            layers: None,
        };
        let mut admitted_after = None;
        for w in 1..=8u64 {
            for _ in 0..30 {
                a.on_own_published(600, true);
                a.on_sent(C, 700);
            }
            // Row ProbeAfterDrain: c's leg reads drained, so the room may
            // re-open once the backoff allows.
            a.set_leg_queue_ms(C, 0.0);
            a.now += 1000;
            let _ = a.tick(&[]);
            let now = a.now_ms();
            if matches!(
                a.own.request(now, &d, &mut rng, &mut log),
                AdmitDecision::Admit { .. }
            ) {
                admitted_after = Some(w);
                break;
            }
        }
        let w = admitted_after.expect("the room widens again after the backoff");
        assert!(w >= 4, "widened {w} windows after a departure (backoff 4)");
    }

    /// RM4 — the rank the shed uses is the rank spelled out above.
    #[test]
    fn the_shed_rank_is_the_specified_hash() {
        for m in [A, B, 4_000_000_000] {
            assert_eq!(super::super::hash_rank(&s(7).0, &m), spec_rank(s(7), m));
        }
    }

    /// A receiver `me` of `a`'s stream s(1) in a room of a, b, c, d: joined
    /// to `a` directly, with each of `relays` offering it as a direct child
    /// of `a` (depth 1) with room, every subscribe answered Admit, two
    /// seconds of on-time media. Returns the receiver and the frames it sent.
    fn joined_receiver(me: MemberIx, relays: &[MemberIx]) -> (AlmState, Vec<Outgoing>) {
        let roster4: Vec<MemberIx> = vec![A, B, C, D];
        let mut n = test_node(me, s(9), &roster4, true, 3);
        for p in [A, B, C, D].into_iter().filter(|p| *p != me) {
            n.on_peer_up(p);
        }
        n.note_bound_publisher(s(1), A);
        let mut sent = Vec::new();
        for (seq, step) in (0u64..).zip(0..200u64) {
            n.now += 20;
            late_chunk(&mut n, s(1), A, seq, 0);
            if let Some(sb) = n.sels.get(&s(1)).and_then(|x| x.standby().copied()) {
                late_chunk(&mut n, s(1), sb, seq, 0);
            }
            if step % 50 == 0 {
                offers_to(&mut n, relays);
            }
            if step % 12 == 0 {
                let out = n.tick(&[]);
                sent.extend(answer_admits(&mut n, &out));
                sent.extend(out);
            }
        }
        (n, sent)
    }

    /// `a`'s offer (depth 0) and each relay's (depth 1 under `a`, room) to `n`.
    fn offers_to(n: &mut AlmState, relays: &[MemberIx]) {
        let me = n.me;
        let a = Outgoing {
            to: me,
            frame: offer_frame(s(1), A),
        };
        let _ = deliver(n, A, &[a]);
        for r in relays {
            let f = Outgoing {
                to: me,
                frame: encode(
                    s(1),
                    &ControlMsg::Offer(super::super::Offer {
                        from: *r,
                        depth: 1,
                        ancestry: vec![A],
                        headroom_bps: 100_000_000,
                        forwarder_headroom_bps: 100_000_000,
                        upstream_latency_ms: 0,
                        forwarding: true,
                    }),
                ),
            };
            let _ = deliver(n, *r, &[f]);
        }
    }

    /// Answer every SUBSCRIBE in `out` with an Admit from its parent, except
    /// to `hold` (whose answer the test gives itself).
    fn answer_admits_but(
        n: &mut AlmState,
        out: &[Outgoing],
        hold: Option<MemberIx>,
    ) -> Vec<Outgoing> {
        let mut more = Vec::new();
        for o in out {
            if let Ok(WireFrame::Control(ControlFrame {
                stream,
                msg: ControlMsg::Subscribe(req),
            })) = decode(&o.frame, n.me)
            {
                if Some(o.to) == hold {
                    continue;
                }
                let admit = Outgoing {
                    to: n.me,
                    frame: encode(
                        stream,
                        &ControlMsg::Decision(AdmitDecision::Admit { role: req.role }),
                    ),
                };
                more.extend(deliver(n, o.to, &[admit]));
            }
        }
        more
    }

    fn answer_admits(n: &mut AlmState, out: &[Outgoing]) -> Vec<Outgoing> {
        answer_admits_but(n, out, None)
    }

    /// Whether `out` holds a `kind` frame (subscribe / unsubscribe) to `to`.
    fn sends(out: &[Outgoing], to: MemberIx, subscribe: bool) -> bool {
        out.iter().filter(|o| o.to == to).any(|o| {
            matches!(
                (decode(&o.frame, X), subscribe),
                (
                    Ok(WireFrame::Control(ControlFrame {
                        msg: ControlMsg::Subscribe(_),
                        ..
                    })),
                    true
                ) | (
                    Ok(WireFrame::Control(ControlFrame {
                        msg: ControlMsg::Unsubscribe { .. },
                        ..
                    })),
                    false
                )
            )
        })
    }

    /// RM2 + RM3 — observable: the median latency of `a`'s stream as `a`
    /// itself delivers it, ≥ 300 ms over the last 250 ms of chunks and not
    /// falling; state: this node's primary is `a`, nothing pending, it is not
    /// the lowest-ranked of `a`'s direct children (RM4, from the offers), a
    /// member that is not its descendant offers the stream with room;
    /// action: subscribe to that member, keep `a` until it admits (RM3), then
    /// switch and unsubscribe `a`; must never: unsubscribe `a` before the
    /// admit, move when spared, move to a direct child that may itself move.
    /// Mutation (45.2.0 before RM2): nothing moves; the child waits for a
    /// shed notice queued behind the very backlog that made it late.
    #[test]
    fn a_late_direct_child_moves_to_the_kept_child_make_before_break() {
        let mut kids = [B, C, D];
        kids.sort_by_key(|k| (spec_rank(s(1), *k), *k));
        let (kept, mover) = (kids[0], kids[2]);
        let others: Vec<MemberIx> = kids.iter().copied().filter(|k| *k != mover).collect();
        let (mut n, _) = joined_receiver(mover, &others);
        assert_eq!(n.primary_of(s(1)), Some(A), "the premise");
        // a's queue: its chunks now arrive 400 ms late.
        let mut asked_at = None;
        let mut sent = Vec::new();
        for step in 0..60u64 {
            n.now += 20;
            late_chunk(&mut n, s(1), A, 10_000 + step, 400);
            if step % 50 == 0 {
                offers_to(&mut n, &others);
            }
            if step % 12 == 11 {
                let out = n.tick(&[]);
                sent.extend(answer_admits_but(&mut n, &out, Some(kept)));
                if asked_at.is_none() && sends(&out, kept, true) {
                    asked_at = Some(step * 20);
                }
                sent.extend(out);
                if asked_at.is_some() {
                    break;
                }
            }
        }
        let at = asked_at.expect("the late child asks the kept child");
        assert!(at <= 1_000, "asked {at} ms after its media turned late");
        assert!(
            !sends(&sent, others[1], true),
            "never onto a child that may move"
        );
        assert!(!sends(&sent, A, false), "a is kept until the relay admits");
        assert_eq!(n.primary_of(s(1)), Some(A));
        // The admit: switch, then leave a.
        let admit = Outgoing {
            to: mover.to_owned(),
            frame: encode(
                s(1),
                &ControlMsg::Decision(AdmitDecision::Admit {
                    role: Role::Primary,
                }),
            ),
        };
        let out = deliver(&mut n, kept, &[admit]);
        assert_eq!(n.primary_of(s(1)), Some(kept), "switched on the admit");
        assert!(sends(&out, A, false), "and only then left a: {out:?}");
    }

    /// RM4 — the lowest-ranked of `a`'s direct children never moves on late
    /// media: it is the child `a`'s shed keeps.
    #[test]
    fn the_lowest_ranked_direct_child_is_spared() {
        let mut kids = [B, C, D];
        kids.sort_by_key(|k| (spec_rank(s(1), *k), *k));
        let me = kids[0];
        let (mut n, _) = joined_receiver(me, &kids[1..]);
        assert_eq!(n.primary_of(s(1)), Some(A), "the premise");
        let mut sent = Vec::new();
        for step in 0..150u64 {
            n.now += 20;
            late_chunk(&mut n, s(1), A, 10_000 + step, 400);
            if step % 50 == 0 {
                offers_to(&mut n, &kids[1..]);
            }
            if step % 12 == 11 {
                let out = n.tick(&[]);
                sent.extend(answer_admits(&mut n, &out));
                sent.extend(out);
            }
        }
        assert_eq!(n.primary_of(s(1)), Some(A), "spared: {sent:?}");
        assert!(!sends(&sent, A, false));
    }

    /// RM6 — observable: `a`'s stream late ≥ 300 ms from `a`, and every
    /// other source this node hears late ≥ 150 ms; state: as RM2; action: no
    /// move (it is this node's downlink, and a relay would not help); must
    /// never: move. With another publisher heard on time the move goes
    /// ahead, and so it does with no other source at all (the one-publisher
    /// room). A relayed copy of `a`'s stream rides `a`'s uplink, so late it
    /// proves nothing; on time it shows this node's downlink is fine.
    /// Mutation (45.2.0 before RM6): the slow receiver moved for nothing.
    #[test]
    fn a_receiver_whose_own_downlink_is_slow_does_not_move() {
        let mut kids = [B, C, D];
        kids.sort_by_key(|k| (spec_rank(s(1), *k), *k));
        let (kept, mover, other) = (kids[0], kids[2], kids[1]);
        for other_late in [true, false] {
            let (mut n, _) = joined_receiver(mover, &[kept, other]);
            n.note_bound_publisher(s(5), other);
            // `other` publishes too, heard from it directly: on time first.
            for step in 0..20u64 {
                n.now += 20;
                late_chunk(&mut n, s(1), A, 9_000 + step, 0);
                late_chunk(&mut n, s(5), other, step, 0);
            }
            let mut sent = Vec::new();
            for step in 0..100u64 {
                n.now += 20;
                late_chunk(&mut n, s(1), A, 10_000 + step, 400);
                late_chunk(
                    &mut n,
                    s(5),
                    other,
                    100 + step,
                    if other_late { 400 } else { 20 },
                );
                if step % 50 == 0 {
                    offers_to(&mut n, &[kept, other]);
                }
                if step % 12 == 11 {
                    let out = n.tick(&[]);
                    sent.extend(answer_admits_but(&mut n, &out, Some(kept)));
                    sent.extend(out);
                }
            }
            assert_eq!(
                sends(&sent, kept, true),
                !other_late,
                "other publisher late={other_late}: {sent:?}"
            );
            if other_late {
                assert!(n
                    .labels
                    .contains(&super::super::labels::ALM_LATE_OWN_DOWNLINK));
            }
        }
    }

    // ── #945: three real controllers, C3 through the real encoder ────────

    const NAMES: [MemberIx; 3] = [A, B, C];

    /// The mesh's nodes, indexed by member (`u32`) or by position.
    struct Nodes(Vec<AlmState>);

    impl std::ops::Index<u32> for Nodes {
        type Output = AlmState;
        fn index(&self, i: u32) -> &AlmState {
            &self.0[i as usize]
        }
    }

    impl std::ops::IndexMut<u32> for Nodes {
        fn index_mut(&mut self, i: u32) -> &mut AlmState {
            &mut self.0[i as usize]
        }
    }

    impl std::ops::Index<usize> for Nodes {
        type Output = AlmState;
        fn index(&self, i: usize) -> &AlmState {
            &self.0[i]
        }
    }

    impl std::ops::IndexMut<usize> for Nodes {
        fn index_mut(&mut self, i: usize) -> &mut AlmState {
            &mut self.0[i]
        }
    }

    impl std::ops::Deref for Nodes {
        type Target = Vec<AlmState>;
        fn deref(&self) -> &Vec<AlmState> {
            &self.0
        }
    }

    impl std::ops::DerefMut for Nodes {
        fn deref_mut(&mut self) -> &mut Vec<AlmState> {
            &mut self.0
        }
    }
    /// One chunk's size on the wire (bytes).
    const CHUNK: u64 = 300;
    /// A layer above the base.
    const ENHANCED: Layer = Layer {
        spatial: 0,
        temporal: 1,
        quality: 0,
    };
    /// One media step: a chunk period (ms).
    const STEP_MS: u64 = 20;

    /// A publishes, C relays, B subscribes. Every frame between them is
    /// encoded and decoded as on a link, and which chunk reaches which path
    /// is what `own_exclude` and `forward_exclude` say, so a standby skips
    /// exactly what production skips. Time moves by shifting each clock.
    #[allow(clippy::struct_excessive_bools)] // independent test switches
    struct Mesh {
        nodes: Nodes,
        sa: StreamId,
        epoch: u64,
        seq: u64,
        ticks: u64,
        /// Whether C's offers reach B.
        c_offers_to_b: bool,
        /// Withhold every `n`th chunk of A's direct leg to B.
        withhold_b: Option<u64>,
        /// Withhold every `n`th chunk of the relay's leg to B.
        withhold_standby: Option<u64>,
        /// Whether A's leg to B is up.
        a_to_b_up: bool,
        /// A's leg to B is capped at the base layer (a host cap or a C5
        /// shed: the dispatcher filters above it, before the hop counter).
        a_caps_b: bool,
        /// The relay's leg to B is capped at the base layer.
        c_caps_b: bool,
        /// Never send every `n`th base-or-audio chunk on A's leg to B.
        withhold_base_b: Option<u64>,
        /// Base-or-audio chunks A's fan-out has reached B's leg with.
        base_to_b: u64,
        /// Lose every `n`th chunk A's leg to B really sent, on the wire.
        wire_lose_b: Option<u64>,
        /// A's hop counter on the leg to B.
        hop_to_b: u64,
        /// Hop counters B has not seen a chunk for yet.
        hop_gap_b: u64,
    }

    impl Mesh {
        fn new() -> Self {
            let sa = s(1);
            let roster = roster();
            let mut nodes = Nodes(vec![
                test_node(A, sa, &roster, false, 1),
                test_node(B, s(2), &roster, false, 2),
                test_node(C, s(3), &roster, true, 3),
            ]);
            for (i, n) in nodes.iter_mut().enumerate() {
                for (j, peer) in NAMES.iter().enumerate() {
                    if i != j {
                        n.on_peer_up(*peer);
                    }
                }
            }
            for n in [B, C] {
                nodes[n].note_bound_publisher(sa, A);
            }
            Self {
                nodes,
                sa,
                epoch: 1,
                seq: 0,
                ticks: 0,
                c_offers_to_b: true,
                withhold_b: None,
                withhold_standby: None,
                a_to_b_up: true,
                a_caps_b: false,
                c_caps_b: false,
                withhold_base_b: None,
                base_to_b: 0,
                wire_lose_b: None,
                hop_to_b: 0,
                hop_gap_b: 0,
            }
        }

        fn advance(&mut self, ms: u64) {
            for n in self.nodes.iter_mut() {
                n.now += ms;
            }
        }

        fn route(&mut self, mut q: VecDeque<(usize, Outgoing)>) {
            while let Some((from, o)) = q.pop_front() {
                let to = NAMES.iter().position(|n| *n == o.to).expect("a member");
                match decode(&o.frame, NAMES[from]).expect("decodes") {
                    WireFrame::Control(cf) => {
                        for r in self.nodes[to].on_control(NAMES[from], cf, 20.0) {
                            q.push_back((to, r));
                        }
                    }
                    WireFrame::Stamp(st) => {
                        let b = u64::from(st.backlog_ms);
                        self.nodes[to].on_stamp(
                            NAMES[from],
                            st.stream,
                            (st.epoch, st.last_sealed_seq),
                            {
                                let CallFrameOwned::Stamp(bytes) = &o.frame else {
                                    unreachable!("a stamp frame");
                                };
                                bytes.clone()
                            },
                            b,
                            Some(0),
                        );
                    }
                }
            }
        }

        fn tick(&mut self) {
            let mut q = VecDeque::new();
            for i in [A as usize, B as usize, C as usize] {
                let legs: Vec<MemberIx> = NAMES
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| {
                        *j != i && (i != C as usize || *j != B as usize || self.c_offers_to_b)
                    })
                    .map(|(_, n)| *n)
                    .collect();
                for o in self.nodes[i].tick(&legs) {
                    q.push_back((i, o));
                }
            }
            self.route(q);
        }

        /// One chunk of A's stream, as the fan-out and the relay send it.
        fn chunk(&mut self, base_or_audio: bool) {
            let (sa, epoch, seq) = (self.sa, self.epoch, self.seq);
            self.seq += 1;
            let at = WALL0 + self.nodes[A].now;
            // Tier 2: the chunk is sealed, its seq spent, and it goes nowhere.
            if self.nodes[A].tier().own_call_audio_only() && !base_or_audio {
                return;
            }
            let legs = vec![B, C];
            let excluded = self.nodes[A].own_exclude(&legs, base_or_audio);
            self.nodes[A].on_own_published(CHUNK, base_or_audio);
            let mut withheld = self.withhold_b.is_some_and(|n| seq % n == 0);
            if base_or_audio {
                self.base_to_b += 1;
                withheld |= self
                    .withhold_base_b
                    .is_some_and(|n| self.base_to_b.is_multiple_of(n));
            }
            let filtered = self.a_caps_b && !base_or_audio;
            if !excluded.contains(&legs[0]) && !withheld && !filtered && self.a_to_b_up {
                self.nodes[A].on_sent(B, CHUNK);
                self.hop_to_b += 1;
                if self
                    .wire_lose_b
                    .is_some_and(|n| self.hop_to_b.is_multiple_of(n))
                {
                    self.hop_gap_b += 1;
                } else {
                    let lost = std::mem::take(&mut self.hop_gap_b);
                    self.nodes[B].on_chunk(sa, A, epoch, seq, CHUNK, at, base_or_audio, lost);
                }
            }
            if excluded.contains(&legs[1]) {
                return;
            }
            self.nodes[A].on_sent(C, CHUNK);
            self.nodes[C].on_chunk(sa, A, epoch, seq, CHUNK, at, base_or_audio, 0);
            let c_legs = [A, B];
            let (codec, layer) = if base_or_audio {
                (CODEC_OPAQUE, Layer::BASE)
            } else {
                (0x04, ENHANCED)
            };
            let forward = self.nodes[C].forward_targets(sa, epoch, seq, A, codec, layer);
            let dropped = self.withhold_standby.is_some_and(|n| seq % n == 0)
                || (self.c_caps_b && !base_or_audio);
            if forward.is_some_and(|to| to.contains(&c_legs[1])) && !dropped {
                self.nodes[C].on_sent(B, CHUNK);
                self.nodes[B].on_chunk(sa, C, epoch, seq, CHUNK, at, base_or_audio, 0);
            }
        }

        /// `ms` of media: each period one base-or-audio chunk and
        /// `enhancement` chunks above it, ticking at 10 Hz.
        fn run(&mut self, ms: u64, enhancement: u64, mut each_tick: impl FnMut(&Self)) {
            for _ in 0..ms / STEP_MS {
                self.advance(STEP_MS);
                self.chunk(true);
                for _ in 0..enhancement {
                    self.chunk(false);
                }
                self.ticks += 1;
                if self.ticks.is_multiple_of(5) {
                    self.tick();
                    each_tick(self);
                }
            }
        }

        /// `ms` of A's host starved: it publishes, its links refuse nearly
        /// everything and nothing arrives anywhere (a window sends a trickle
        /// and drops the rest).
        fn starve(&mut self, ms: u64) {
            for _ in 0..ms / STEP_MS {
                self.advance(STEP_MS);
                self.nodes[A].on_own_published(CHUNK, true);
                self.nodes[A].on_sent(B, 1);
                self.nodes[A].on_dropped(CHUNK);
                self.ticks += 1;
                if self.ticks.is_multiple_of(5) {
                    self.tick();
                }
            }
        }

        /// A's stream rolls: a new epoch, `chunk_seq` back to 0.
        fn roll(&mut self) {
            self.epoch += 1;
            self.seq = 0;
        }

        fn b_sel(&self) -> &ParentSelector<MemberIx> {
            &self.nodes[B].sels[&self.sa]
        }

        fn b_parents(&self) -> AlmParents {
            self.nodes[B]
                .parents()
                .into_iter()
                .find(|p| p.stream == self.sa)
                .expect("B hears A's stream")
        }

        fn state_of(&self, p: MemberIx) -> Option<PeerState> {
            self.b_sel().state_of(&p.to_owned())
        }
    }

    fn degraded_ticks(states: &[PeerState]) -> usize {
        states.iter().filter(|s| **s == PeerState::Degraded).count()
    }

    fn offer_frame(stream: StreamId, from: MemberIx) -> CallFrameOwned {
        encode(
            stream,
            &ControlMsg::Offer(super::super::Offer {
                from,
                depth: 0,
                ancestry: Vec::new(),
                headroom_bps: 100_000_000,
                forwarder_headroom_bps: 100_000_000,
                upstream_latency_ms: 0,
                forwarding: true,
            }),
        )
    }

    fn is_candidate(sel: &ParentSelector<MemberIx>, p: MemberIx) -> bool {
        sel.candidates().iter().any(|(c, _, _)| *c == p)
    }

    /// #945 item 2: C claims depth 0 on A's stream and the binding names A.
    /// The claim changes nothing and is logged and counted.
    #[test]
    fn a_depth_zero_offer_from_another_member_is_dropped() {
        let mut m = Mesh::new();
        let frame = offer_frame(m.sa, C);
        m.route(VecDeque::from([(C as usize, Outgoing { to: B, frame })]));
        assert_eq!(m.nodes[B].parents()[0].publisher, Some(A));
        assert!(!is_candidate(m.b_sel(), C), "never scored");
        assert_eq!(m.nodes[B].counts.offers_refused, 1);
        assert_eq!(m.nodes[B].log_count(DecisionKind::OfferRefused), 1);
        assert!(m.nodes[B].log_tail().contains("not_publisher"));
        assert!(m.nodes[B]
            .labels
            .contains(&super::super::labels::ALM_OFFER_REFUSED_NOT_PUBLISHER));
    }

    /// The v44 CI stall, deterministically: a few seconds of a starved host
    /// must not silence a publisher for the rest of its call. The congestion
    /// sheds, as it should; then the stream comes back on the one stream a
    /// publisher always keeps, and the mesh regrows when the ceiling goes
    /// stale. Mutations: with no floor A keeps nobody and offers no room, so
    /// nobody hears it again; with no staleness the ceiling binds for good.
    #[test]
    fn a_starved_publisher_is_heard_again() {
        let mut m = Mesh::new();
        m.run(30_000, 1, |_| {});
        assert_eq!(m.b_parents().primary, Some(A), "the premise");
        assert_eq!(m.b_parents().standby, Some(C), "the premise");

        m.starve(8_000);
        assert!(
            m.nodes[A].counts.shed > 0,
            "the premise: A shed: {}",
            m.nodes[A].log_tail()
        );
        assert!(
            !m.nodes[A].own_children().is_empty(),
            "a publisher keeps one child: {}",
            m.nodes[A].log_tail()
        );

        // The stream is back well before the ceiling goes stale.
        m.run(10_000, 1, |_| {});
        let heard = |m: &Mesh, n: MemberIx| {
            m.nodes[n]
                .parents()
                .iter()
                .find(|p| p.stream == m.sa)
                .is_some_and(|p| p.primary.is_some())
        };
        assert!(
            heard(&m, B) && heard(&m, C),
            "both hear A: B {:?}; A {}\nB {}\nC {}",
            m.b_parents(),
            m.nodes[A].log_tail(),
            m.nodes[B].log_tail(),
            m.nodes[C].log_tail()
        );

        // And the direct mesh regrows once the ceiling is stale.
        m.run(
            super::super::admission::CEILING_STALE_MS + 20_000,
            1,
            |_| {},
        );
        assert_eq!(
            m.b_parents().primary,
            Some(A),
            "direct first, again: {}",
            m.nodes[B].log_tail()
        );
        assert_eq!(m.b_parents().standby, Some(C));
        assert_eq!(m.nodes[A].own_children().len(), 2, "both direct");
    }

    /// #945 item 2: a depth-0 claim that cannot be checked yet is dropped,
    /// and the publisher's next offer, once its binding is in, gets through.
    #[test]
    fn a_depth_zero_offer_waits_for_the_binding() {
        let sa = s(1);
        let mut b = test_node(B, s(2), &roster(), false, 2);
        let offer = |b: &mut AlmState| {
            let WireFrame::Control(cf) = decode(&offer_frame(sa, A), A).unwrap() else {
                panic!()
            };
            b.on_control(A, cf, 20.0);
        };
        offer(&mut b);
        assert!(b.sels.is_empty(), "no selector from an unchecked claim");
        assert_eq!(b.counts.offers_refused, 1);
        assert!(b
            .labels
            .contains(&super::super::labels::ALM_OFFER_REFUSED_UNBOUND));
        b.note_bound_publisher(sa, A);
        offer(&mut b);
        assert!(is_candidate(&b.sels[&sa], A));
        assert_eq!(b.counts.offers_refused, 1, "the publisher passes");
    }

    /// #945 item 1: `chunk_seq` restarts at every roll. Neither path lost
    /// anything, so neither goes Degraded. Mutation: back to one key across
    /// epochs and both read a loss of about 1.0 for the roll's window.
    #[test]
    fn an_epoch_roll_is_a_resync_on_every_path() {
        let mut m = Mesh::new();
        m.run(15_000, 0, |_| {});
        let p = m.b_parents();
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(p.standby, Some(C), "{p:?}");
        m.roll();
        let (mut primary, mut standby) = (Vec::new(), Vec::new());
        m.run(12_000, 0, |m| {
            primary.extend(m.state_of(A));
            standby.extend(m.state_of(C));
        });
        assert_eq!(
            (degraded_ticks(&primary), degraded_ticks(&standby)),
            (0, 0),
            "ticks Degraded after a loss-free roll: primary {primary:?} standby {standby:?}"
        );
    }

    /// #945 item 1, the failover: a roll on a healthy direct primary must not
    /// hand the stream to a relay. C's standby joins just after the roll, so
    /// its meter never saw it: reading the roll as loss leaves the primary
    /// scoring far below a clean standby.
    #[test]
    fn an_epoch_roll_does_not_move_a_direct_primary() {
        let mut m = Mesh::new();
        m.c_offers_to_b = false;
        m.run(15_000, 0, |_| {});
        assert_eq!(m.b_parents().primary, Some(A));
        assert_eq!(m.b_parents().standby, None);
        m.roll();
        m.c_offers_to_b = true;
        m.run(20_000, 0, |_| {});
        let p = m.b_parents();
        assert_eq!(p.standby, Some(C), "the standby came up: {p:?}");
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(
            p.parent_changes,
            0,
            "the direct primary stayed: {}",
            m.nodes[B].log_tail()
        );
    }

    /// `a_layered_standby_is_not_read_as_lossy_on_a_live_call`, the
    /// controller half (#945 item 3): a standby gets base and audio only, in
    /// a `chunk_seq` shared with the layers above, so its path shows gaps it
    /// never owed. The live-call half (real links) is the room witness's.
    #[test]
    fn a_layered_standby_is_not_read_as_lossy_on_a_live_call() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        let p = m.b_parents();
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(p.standby, Some(C), "{p:?}");
        let mut standby = Vec::new();
        m.run(10_000, 2, |m| standby.extend(m.state_of(C)));
        assert_eq!(
            degraded_ticks(&standby),
            0,
            "a clean standby read as Degraded: {standby:?}"
        );
    }

    /// #945 item 3: a standby that really drops base chunks still measures
    /// as lossy. Mutation: ignoring a standby's gaps with nothing in their
    /// place reads it as clean, and it would out-score an honest primary.
    #[test]
    fn a_standby_that_drops_base_chunks_is_lossy() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        assert_eq!(m.b_parents().standby, Some(C));
        m.withhold_standby = Some(4);
        let mut standby = Vec::new();
        m.run(6_000, 2, |m| standby.extend(m.state_of(C)));
        assert!(
            degraded_ticks(&standby) > 0,
            "a quarter of the base chunks lost on the standby: {standby:?}"
        );
    }

    /// #945 item 3, the takeover: A's direct leg to B really loses chunks and
    /// C's standby path loses none. The primary is Degraded, so direct-first
    /// no longer holds it, and the clean standby takes over by score. With a
    /// standby's skipped layers read as loss it can never win.
    /// v44 — the decision log is the record; the ledger is told from it, so
    /// the counter and a replayed log cannot disagree. A's direct path goes
    /// silent while the stream runs on through C.
    #[test]
    fn a_failover_reaches_the_ledger_with_its_gap_and_cause() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        assert_eq!(m.b_parents().primary, Some(A));
        m.withhold_b = Some(1);
        m.run(20_000, 2, |_| {});
        let b = &mut m.nodes[B];
        let failovers = b.log_count(DecisionKind::Failover);
        assert!(failovers >= 1, "{}", b.log_tail());
        b.labels.clear();
        b.book_decisions();
        let booked = |labels: &[&str]| {
            labels
                .iter()
                .filter(|l| **l == super::super::labels::ALM_FAILOVER)
                .count() as u64
        };
        assert_eq!(booked(&b.labels), failovers);
        b.labels.clear();
        b.book_decisions();
        assert_eq!(booked(&b.labels), 0, "booked once, never twice");
        let (cause, gap) = b.gaps.pop().expect("the new parent's chunk closed the gap");
        assert_eq!(cause, crate::call::tree::labels::FailoverCause::LinkDown);
        assert!(
            gap >= std::time::Duration::from_millis(100),
            "the gap runs from when the old primary was last heard: {gap:?}"
        );
        assert!(b.failing_over.is_empty());
    }

    #[test]
    fn every_decision_the_ledger_names_reaches_it() {
        use super::super::labels as o;
        let mut a = test_node(A, s(0), &roster(), false, 1);
        let me = A;
        for kind in [
            DecisionKind::Switch,
            DecisionKind::LoopDetected,
            DecisionKind::OverClaim,
            DecisionKind::Admit,
        ] {
            a.log.record(0, &me, kind, None, 0, "test");
        }
        a.book_decisions();
        assert_eq!(
            a.labels,
            vec![o::ALM_SWITCH, o::ALM_LOOP_DETECTED, o::ALM_OVER_CLAIM]
        );
    }

    #[test]
    fn a_newer_epoch_is_one_resync_per_stream() {
        let mut a = test_node(A, s(0), &roster(), false, 1);
        a.on_chunk(s(1), B, 1, 5, 100, 0, true, 0);
        assert!(a.labels.is_empty(), "the first epoch seen is no resync");
        a.on_chunk(s(1), C, 2, 0, 100, 0, true, 0);
        a.on_chunk(s(1), B, 2, 0, 100, 0, true, 0);
        a.on_chunk(s(1), B, 1, 6, 100, 0, true, 0);
        let n = a
            .labels
            .iter()
            .filter(|l| **l == super::super::labels::ALM_EPOCH_RESYNC)
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn a_lossy_primary_gives_way_to_a_clean_layered_standby() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        assert_eq!(m.b_parents().standby, Some(C));
        m.withhold_b = Some(4);
        m.run(30_000, 2, |_| {});
        let p = m.b_parents();
        assert!(
            p.parent_changes > 0,
            "the clean standby took over: {p:?}\n{}",
            m.nodes[B].log_tail()
        );
    }

    /// #945 finding A: a closed link is a hard signal. B fails over on the
    /// next tick, with no time for silence to pass, to the standby that is
    /// still delivering. Mutation: `PeerHealth::update` reading "subscribed"
    /// as "heard" flips Down to Recovering and no failover comes.
    #[test]
    fn a_primary_link_close_fails_over_at_once() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        let p = m.b_parents();
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(p.standby, Some(C), "{p:?}");

        m.a_to_b_up = false;
        m.nodes[B].on_parent_link_down(A);
        m.tick();
        let (p, log) = (m.b_parents(), m.nodes[B].log_tail());
        assert_eq!(
            m.nodes[B].log_count(DecisionKind::Failover),
            1,
            "one tick after the close, with no silence: {log}"
        );
        assert_eq!(p.primary, Some(C), "{p:?}\n{log}");
        assert_eq!(p.parent_changes, 1, "{p:?}\n{log}");
    }

    /// #945 finding A: a link that comes back before the failover does not
    /// strand a parent in Down: a chunk that really arrives clears it.
    #[test]
    fn a_closed_link_that_delivers_again_recovers() {
        let mut m = Mesh::new();
        m.run(15_000, 2, |_| {});
        m.nodes[B].on_parent_link_down(A);
        assert_eq!(m.state_of(A), Some(PeerState::Down));
        m.advance(STEP_MS);
        m.chunk(true);
        m.tick();
        assert_eq!(m.state_of(A), Some(PeerState::Recovering));
        assert_eq!(m.nodes[B].log_count(DecisionKind::Failover), 0);
    }

    /// B's primary A and standby C, with A's leg carrying `enhancement`
    /// layers above the base.
    fn settled(enhancement: u64) -> Mesh {
        let mut m = Mesh::new();
        m.run(15_000, enhancement, |_| {});
        let p = m.b_parents();
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(p.standby, Some(C), "{p:?}");
        m
    }

    /// Run on and give A's health per tick, the parents staying put.
    fn primary_states(m: &mut Mesh, ms: u64, enhancement: u64) -> Vec<PeerState> {
        let mut states = Vec::new();
        m.run(ms, enhancement, |m| states.extend(m.state_of(A)));
        states
    }

    /// #945 finding B: a leg capped at the base layer, by a C5 shed or a host
    /// cap, skips the layers above it. The dispatcher filters them before the
    /// hop counter and the standby delivers nothing A did not, so it is no
    /// loss, the parents stay, and the cap's end changes nothing either.
    #[test]
    fn a_primary_capped_at_the_base_layer_reads_no_loss() {
        let mut m = settled(2);
        m.a_caps_b = true;
        let capped = primary_states(&mut m, 20_000, 2);
        m.a_caps_b = false;
        let restored = primary_states(&mut m, 10_000, 2);
        assert_eq!(degraded_ticks(&capped), 0, "capped: {capped:?}");
        assert_eq!(degraded_ticks(&restored), 0, "restored: {restored:?}");
        let p = m.b_parents();
        assert_eq!(p.primary, Some(A), "{p:?}");
        assert_eq!(p.parent_changes, 0, "{}", m.nodes[B].log_tail());
    }

    /// #945 finding B: at tier 2 a publisher seals its layers and sends them
    /// to nobody. No path owed them.
    #[test]
    fn a_publisher_shedding_its_own_layers_reads_no_loss_anywhere() {
        let mut m = settled(2);
        let _ = m.nodes[A].set_tier(ServiceTier::ChatAndContacts);
        let (mut primary, mut standby) = (Vec::new(), Vec::new());
        m.run(20_000, 2, |m| {
            primary.extend(m.state_of(A));
            standby.extend(m.state_of(C));
        });
        assert_eq!(degraded_ticks(&primary), 0, "primary: {primary:?}");
        assert_eq!(degraded_ticks(&standby), 0, "standby: {standby:?}");
        assert_eq!(m.b_parents().parent_changes, 0);
    }

    /// `a_primary_dropping_base_is_read_as_lossy_on_a_live_call`, the
    /// controller half (#945 finding B): the other side of the two above. A
    /// capped leg that really drops base chunks reads lossy and gives way to
    /// the clean standby. The chunks are never sent, so no hop counter shows
    /// them: only the standby's delivery of what A went past does. Mutation:
    /// dropping that reading makes this path clean, and the call stays on it.
    #[test]
    fn a_primary_dropping_base_is_read_as_lossy_on_a_live_call() {
        let mut m = settled(2);
        m.a_caps_b = true;
        m.withhold_base_b = Some(4);
        let states = primary_states(&mut m, 30_000, 2);
        assert!(degraded_ticks(&states) > 0, "{states:?}");
        assert!(
            m.b_parents().parent_changes > 0,
            "{}",
            m.nodes[B].log_tail()
        );
    }

    /// #945 finding B: the same drop on an uncapped primary, one base chunk in
    /// four among two enhancement layers each. Reading it over every chunk
    /// that arrived would dilute it below the threshold: base and audio are
    /// measured against base and audio.
    #[test]
    fn dropped_base_chunks_are_not_diluted_by_the_layers_above() {
        let mut m = settled(8);
        m.withhold_base_b = Some(6);
        let states = primary_states(&mut m, 12_000, 8);
        assert!(degraded_ticks(&states) > 0, "{states:?}");
    }

    /// #945 finding B: with no second path, the hop counter is the reading: a
    /// sent chunk that never arrived is loss whatever its layer, here on a
    /// capped leg where every `chunk_seq` gap also means nothing. Mutation:
    /// ignoring `hop_lost` reads this path clean.
    #[test]
    fn a_sole_capped_path_reads_its_hop_gaps() {
        let mut m = Mesh::new();
        m.c_offers_to_b = false;
        m.run(15_000, 2, |_| {});
        assert_eq!(m.b_parents().primary, Some(A));
        assert_eq!(m.b_parents().standby, None);
        m.a_caps_b = true;
        m.wire_lose_b = Some(5);
        let states = primary_states(&mut m, 8_000, 2);
        assert!(degraded_ticks(&states) > 0, "{states:?}");
    }

    /// #945 finding B: at the call layer `full` was the link's role, so a
    /// make-before-break confirmed on any chunk. C can only send B the base
    /// layer, so promoting it would lose the video: it must not confirm.
    #[test]
    fn a_make_before_break_does_not_confirm_on_base_chunks() {
        let mut m = settled(2);
        m.c_caps_b = true;
        m.withhold_b = Some(4);
        m.run(30_000, 2, |_| {});
        let log = m.nodes[B].log_tail();
        assert_eq!(m.nodes[B].log_count(DecisionKind::Switch), 0, "{log}");
        assert!(
            m.nodes[B].log_count(DecisionKind::PromoteStart) > 0,
            "{log}"
        );
        assert!(log.contains("promote failed"), "{log}");
        assert_eq!(m.b_parents().primary, Some(A), "{log}");
    }

    /// #945 finding B: a stream with nothing above the base has no other
    /// chunk to confirm on. Mutation: requiring an enhancement chunk strands
    /// every audio-only call on a lossy parent.
    #[test]
    fn a_make_before_break_confirms_when_nothing_is_layered() {
        let mut m = settled(0);
        m.withhold_b = Some(4);
        m.run(30_000, 0, |_| {});
        let log = m.nodes[B].log_tail();
        assert!(m.nodes[B].log_count(DecisionKind::Switch) > 0, "{log}");
        assert!(m.b_parents().parent_changes > 0, "{log}");
    }

    /// A SUBSCRIBE for `stream` in `role` to `to`, carrying `cap`.
    fn subscribe_with(
        stream: StreamId,
        to: MemberIx,
        role: Role,
        cap: Option<LayerPolicy>,
    ) -> Outgoing {
        Outgoing {
            to,
            frame: encode(
                stream,
                &ControlMsg::Subscribe(SubscribeRequest {
                    subscriber: 0,
                    role,
                    forward_capable: false,
                    layers: cap,
                }),
            ),
        }
    }

    /// `m` as a call sets its trees up: every node applies its children's caps,
    /// and every end told the others that its asks are whole (`Carries`).
    fn obeying(mut m: Mesh) -> Mesh {
        for (i, n) in m.nodes.iter_mut().enumerate() {
            n.set_layer_requests(true);
            for (j, peer) in NAMES.iter().enumerate() {
                if i != j {
                    n.note_asks_whole(*peer);
                }
            }
        }
        m
    }

    /// v45 — a receiver's layer cap rides its SUBSCRIBE to its parent and
    /// caps what the parent sends that child alone: A (the publisher) drops
    /// B's copies above (0, 0, 0) and sends C everything; a relay (C)
    /// applies a cap for a stream it forwards the same way; audio passes
    /// every cap; a node that does not parent the stream keeps nothing; and a
    /// re-SUBSCRIBE without a cap withdraws it.
    #[test]
    fn a_subscribe_layer_cap_caps_that_child_alone() {
        const CODEC_AV1_SVC: u8 = 0x01;
        let mut m = obeying(settled(1));
        let sa = m.sa;
        let base = Layer::BASE;
        let upper = Layer {
            spatial: 1,
            temporal: 0,
            quality: 0,
        };
        let kids = vec![B, C];
        assert!(
            m.nodes[A]
                .layer_exclude(sa, &kids, CODEC_AV1_SVC, upper)
                .is_empty(),
            "the premise: nobody asked"
        );
        // B asks its parent (A) for the base layer only: a re-SUBSCRIBE.
        let out = m.nodes[B].request_layers(sa, Some(LayerPolicy::BLINKING_DOT));
        assert_eq!(
            out.iter().map(|o| o.to).collect::<Vec<_>>(),
            [A],
            "one hop, to the primary"
        );
        assert!(
            matches!(
                decode(&out[0].frame, B),
                Ok(WireFrame::Control(ControlFrame {
                    msg: ControlMsg::Subscribe(SubscribeRequest {
                        role: Role::Primary,
                        layers: Some(LayerPolicy::BLINKING_DOT),
                        ..
                    }),
                    ..
                }))
            ),
            "the cap rides the tree's own SUBSCRIBE"
        );
        m.route(out.into_iter().map(|o| (B as usize, o)).collect());
        assert_eq!(m.b_parents().primary, Some(A), "B stays on A");
        let a = &m.nodes[A];
        assert_eq!(a.layer_exclude(sa, &kids, CODEC_AV1_SVC, upper), [B]);
        assert!(a.layer_exclude(sa, &kids, CODEC_AV1_SVC, base).is_empty());
        assert!(
            a.layer_exclude(sa, &kids, CODEC_OPAQUE, base).is_empty(),
            "audio passes"
        );
        // A relay applies it for a stream it forwards (B's standby there:
        // the re-SUBSCRIBE keeps B's role).
        assert!(
            m.nodes[C].relays.contains_key(&sa),
            "the premise: C forwards A"
        );
        let cap = LayerPolicy {
            max_spatial: 0,
            max_temporal: 1,
            max_quality: 0,
            no_picture: false,
        };
        let _ = deliver(
            &mut m.nodes[C],
            B,
            &[subscribe_with(sa, C, Role::Standby, Some(cap))],
        );
        let legs = vec![A, B];
        let t2 = Layer {
            spatial: 0,
            temporal: 2,
            quality: 0,
        };
        assert_eq!(m.nodes[C].layer_exclude(sa, &legs, CODEC_AV1_SVC, t2), [B]);
        assert!(m.nodes[C]
            .layer_exclude(sa, &legs, CODEC_AV1_SVC, base)
            .is_empty());
        // Not a parent of the stream: kept nowhere.
        let other = s(9);
        let _ = deliver(
            &mut m.nodes[A],
            B,
            &[subscribe_with(other, A, Role::Primary, Some(cap))],
        );
        assert!(m.nodes[A]
            .layer_exclude(other, &kids, CODEC_AV1_SVC, t2)
            .is_empty());
        // Withdrawn: everything again.
        let out = m.nodes[B].request_layers(sa, None);
        m.route(out.into_iter().map(|o| (B as usize, o)).collect());
        assert!(m.nodes[A]
            .layer_exclude(sa, &kids, CODEC_AV1_SVC, upper)
            .is_empty());
    }

    /// What a relay asks its parent for is, on each axis, the most of its own
    /// viewer's cap and its listeners': a listener on standby counts as the base
    /// layer, which is what it is sent; one with no cap, or whose end never said
    /// that its asks are whole, as everything.
    ///
    /// Would catch: a relay's ask that is its own viewer's cap alone; a join
    /// that takes the least on an axis; a standby that raises the ask; the cap
    /// of an end that may have listeners of its own taken for all it needs.
    #[test]
    fn a_relays_ask_is_the_most_on_each_axis_of_its_own_and_its_listeners() {
        let mut m = obeying(settled(1));
        let sa = m.sa;
        let role = |m: &Mesh| m.nodes[C].relays[&sa].role_of(&B);
        assert_eq!(
            role(&m),
            Some(Role::Standby),
            "the premise: B stands by at C"
        );
        assert_eq!(
            m.nodes[C].upstream_ask(sa),
            None,
            "its own viewer takes all"
        );
        let own = LayerPolicy {
            max_spatial: 1,
            max_temporal: 0,
            max_quality: 0,
            no_picture: false,
        };
        let out = m.nodes[C].request_layers(sa, Some(own));
        assert_eq!(out.iter().map(|o| o.to).collect::<Vec<_>>(), [A]);
        assert_eq!(
            m.nodes[C].upstream_ask(sa),
            Some(own),
            "a standby is sent the base layer, which the cap holds"
        );
        assert!(m.nodes[C].reask().is_empty(), "asked once");
        // B takes the whole stream from C, up to a cap of its own.
        let theirs = LayerPolicy {
            max_spatial: 0,
            max_temporal: 2,
            max_quality: 0,
            no_picture: false,
        };
        let ask = |m: &mut Mesh, cap| {
            let _ = deliver(
                &mut m.nodes[C],
                B,
                &[subscribe_with(sa, C, Role::Primary, cap)],
            );
            m.nodes[C].upstream_ask(sa)
        };
        let both = LayerPolicy {
            max_spatial: 1,
            max_temporal: 2,
            max_quality: 0,
            no_picture: false,
        };
        assert_eq!(ask(&mut m, Some(theirs)), Some(both));
        assert_eq!(role(&m), Some(Role::Primary), "the premise: C admitted B");
        let out = m.nodes[C].reask();
        assert_eq!(out.len(), 1, "one SUBSCRIBE, to the primary");
        assert!(
            matches!(
                decode(&out[0].frame, C),
                Ok(WireFrame::Control(ControlFrame {
                    msg: ControlMsg::Subscribe(SubscribeRequest {
                        role: Role::Primary,
                        layers: Some(l),
                        ..
                    }),
                    ..
                })) if l == both
            ),
            "it carries the most on each axis"
        );
        // A listener with no cap takes everything, and so C asks for it.
        assert_eq!(ask(&mut m, None), None);
        // A new link to B: what B's end said of its asks holds no longer, and
        // its cap is not taken for all that is needed behind it.
        assert_eq!(ask(&mut m, Some(theirs)), Some(both));
        m.nodes[C].on_peer_up(B);
        assert_eq!(m.nodes[C].upstream_ask(sa), None);
        assert!(m.nodes[C]
            .layer_exclude(
                sa,
                &[A, B],
                0x01,
                Layer {
                    spatial: 1,
                    temporal: 0,
                    quality: 0
                }
            )
            .is_empty());
    }

    /// The relay-on N=4 room of the server's av_mesh runs, on the production
    /// [`AlmState`] with an injected clock: every member publishes 30 Hz of
    /// opaque (all-"audio") chunks and offers relay; C3 frames are routed at
    /// once; each node's uplink is a per-second byte budget (a rate cap), and
    /// a stalled receiver delays delivery without limiting any rate.
    mod mesh4 {
        use super::*;
        use std::collections::{BTreeMap, HashSet};

        const N: usize = 4;
        const NAMES: [MemberIx; N] = [A, B, C, D];
        const CHUNK: u64 = 300;
        const STEP_MS: u64 = 33;
        /// One stream, as a rate: 30 chunks/s of `CHUNK` bytes.
        const STREAM_BYTES_PER_S: u64 = 30 * CHUNK;
        /// Re-open probes a held cap may see over 120 s: one per dwell (10 s)
        /// at most, and every probe that fails doubles the wait from the 2 s
        /// base (2 windows x 2^fails): gaps of 10, 10, 16, 32, 64 s fit five
        /// in 120 s. Without the doubling past the dwell: one per ~10 s.
        const HELD_CAP_PROBES_MAX: u64 = 5;

        /// A delivery held back by a stalled receiver: released at `at`.
        struct Held {
            at: u64,
            from: usize,
            to: usize,
            stream: usize,
            seq: u64,
            source_ms: u64,
        }

        pub(super) struct World {
            nodes: Vec<AlmState>,
            streams: [StreamId; N],
            now: u64,
            steps: u64,
            seq: [u64; N],
            /// Per node: bytes/s its uplink carries (`None`: unlimited).
            pub(super) cap: [Option<u64>; N],
            window_start: u64,
            window_bytes: [u64; N],
            /// A receiver whose deliveries (and acks) are held back until the
            /// end of each stall, `(node, from_ms, to_ms)`, repeating.
            pub(super) stall: Option<(usize, Vec<(u64, u64)>)>,
            held: Vec<Held>,
            /// What each member heard of each stream: `(rx, stream) -> seqs`.
            heard: BTreeMap<(usize, usize), HashSet<u64>>,
            /// Each stream's chunks by when they were published.
            published: Vec<Vec<(u64, u64)>>,
        }

        impl World {
            pub(super) fn new() -> Self {
                let roster: Vec<MemberIx> = NAMES.to_vec();
                let streams = [s(1), s(2), s(3), s(4)];
                let mut nodes: Vec<AlmState> = (0..N)
                    .map(|i| test_node(NAMES[i], streams[i], &roster, true, i as u64 + 1))
                    .collect();
                for (i, n) in nodes.iter_mut().enumerate() {
                    n.now = 0;
                    for (j, peer) in NAMES.iter().enumerate() {
                        if i != j {
                            n.on_peer_up(*peer);
                            n.note_bound_publisher(streams[j], *peer);
                        }
                    }
                }
                Self {
                    nodes,
                    streams,
                    now: 0,
                    steps: 0,
                    seq: [0; N],
                    cap: [None; N],
                    window_start: 0,
                    window_bytes: [0; N],
                    stall: None,
                    held: Vec::new(),
                    heard: BTreeMap::new(),
                    published: vec![Vec::new(); N],
                }
            }

            fn legs(i: usize) -> Vec<MemberIx> {
                (0..N).filter(|j| *j != i).map(|j| NAMES[j]).collect()
            }

            fn idx(name: MemberIx) -> usize {
                NAMES.iter().position(|n| *n == name).expect("a member")
            }

            fn stalled(&self, rx: usize) -> Option<u64> {
                let (node, spans) = self.stall.as_ref()?;
                if *node != rx {
                    return None;
                }
                spans
                    .iter()
                    .find(|(from, to)| self.now >= *from && self.now < *to)
                    .map(|(_, to)| *to)
            }

            /// `from` puts one chunk of stream `stream` on its leg to `to`:
            /// within its uplink's budget it is accepted, and delivered now or,
            /// to a stalled receiver, when the stall ends.
            fn send(&mut self, from: usize, to: usize, stream: usize, seq: u64, source_ms: u64) {
                if let Some(cap) = self.cap[from] {
                    if self.window_bytes[from] + CHUNK > cap {
                        self.nodes[from].on_dropped(CHUNK);
                        return;
                    }
                }
                self.window_bytes[from] += CHUNK;
                if let Some(until) = self.stalled(to) {
                    // The stalled peer acks late: the link backs up and, now
                    // and then, refuses a frame (one per stalled second).
                    self.nodes[from].set_leg_queue_ms(NAMES[to], 400.0);
                    if seq.is_multiple_of(30) {
                        self.nodes[from].on_dropped(CHUNK);
                        return;
                    }
                    self.nodes[from].on_sent(NAMES[to], CHUNK);
                    self.held.push(Held {
                        at: until,
                        from,
                        to,
                        stream,
                        seq,
                        source_ms,
                    });
                    return;
                }
                self.nodes[from].set_leg_queue_ms(NAMES[to], 0.0);
                self.nodes[from].on_sent(NAMES[to], CHUNK);
                self.nodes[from].on_delivered(CHUNK);
                self.arrive(from, to, stream, seq, source_ms);
            }

            fn arrive(&mut self, from: usize, to: usize, stream: usize, seq: u64, source_ms: u64) {
                let st = self.streams[stream];
                self.nodes[to].on_chunk(st, NAMES[from], 1, seq, CHUNK, source_ms, true, 0);
                if self.heard.entry((to, stream)).or_default().insert(seq) {
                    // First copy: forward it where this node is a parent.
                    let targets = self.nodes[to].forward_targets(
                        st,
                        1,
                        seq,
                        NAMES[from],
                        CODEC_OPAQUE,
                        Layer::BASE,
                    );
                    if let Some(targets) = targets {
                        for l in &targets {
                            let k = Self::idx(*l);
                            self.send(to, k, stream, seq, source_ms);
                        }
                    }
                }
            }

            fn release_held(&mut self) {
                let now = self.now;
                let (due, rest): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.held)
                    .into_iter()
                    .partition(|h| h.at <= now);
                self.held = rest;
                for h in due {
                    self.nodes[h.from].on_delivered(CHUNK);
                    self.arrive(h.from, h.to, h.stream, h.seq, h.source_ms);
                }
            }

            fn route(&mut self, mut q: VecDeque<(usize, Outgoing)>) {
                while let Some((from, o)) = q.pop_front() {
                    let to = Self::idx(o.to);
                    match decode(&o.frame, NAMES[from]).expect("decodes") {
                        WireFrame::Control(cf) => {
                            for r in self.nodes[to].on_control(NAMES[from], cf, 20.0) {
                                q.push_back((to, r));
                            }
                        }
                        WireFrame::Stamp(st) => {
                            let b = u64::from(st.backlog_ms);
                            self.nodes[to].on_stamp(
                                NAMES[from],
                                st.stream,
                                (st.epoch, st.last_sealed_seq),
                                {
                                    let CallFrameOwned::Stamp(bytes) = &o.frame else {
                                        unreachable!("a stamp frame");
                                    };
                                    bytes.clone()
                                },
                                b,
                                Some(0),
                            );
                        }
                    }
                }
            }

            fn tick(&mut self) {
                let mut q = VecDeque::new();
                for i in 0..N {
                    let _ = self.nodes[i].set_tier(ServiceTier::FullOps);
                    for o in self.nodes[i].tick(&Self::legs(i)) {
                        q.push_back((i, o));
                    }
                }
                self.route(q);
            }

            fn step(&mut self) {
                self.now += STEP_MS;
                self.steps += 1;
                // The world's clock, not the host's: `t0.elapsed()` added
                // each step's compute time to every node's clock, so a run's
                // outcome moved with the box's load.
                for n in &mut self.nodes {
                    n.now = self.now;
                }
                if self.now >= self.window_start + 1_000 {
                    self.window_start = self.now;
                    self.window_bytes = [0; N];
                }
                self.release_held();
                let at = WALL0 + self.now;
                for i in 0..N {
                    let seq = self.seq[i];
                    self.seq[i] += 1;
                    self.published[i].push((self.now, seq));
                    let legs = Self::legs(i);
                    let excluded = self.nodes[i].own_exclude(&legs, true);
                    self.nodes[i].on_own_published(CHUNK, true);
                    for l in legs.iter().filter(|l| !excluded.contains(l)) {
                        let k = Self::idx(*l);
                        self.send(i, k, i, seq, at);
                    }
                }
                if self.steps.is_multiple_of(5) {
                    self.tick();
                }
            }

            pub(super) fn run_until(&mut self, ms: u64) {
                while self.now < ms {
                    self.step();
                }
            }

            /// Share of `stream`'s chunks published in `[from, to)` that
            /// every other member heard (the worst member).
            #[allow(clippy::cast_precision_loss)]
            pub(super) fn worst_heard(&self, stream: usize, from: u64, to: u64) -> f64 {
                let owed: Vec<u64> = self.published[stream]
                    .iter()
                    .filter(|(t, _)| *t >= from && *t < to)
                    .map(|(_, s)| *s)
                    .collect();
                (0..N)
                    .filter(|rx| *rx != stream)
                    .map(|rx| {
                        let got = self.heard.get(&(rx, stream));
                        let n = owed
                            .iter()
                            .filter(|s| got.is_some_and(|g| g.contains(s)))
                            .count();
                        n as f64 / owed.len().max(1) as f64
                    })
                    .fold(1.0, f64::min)
            }

            pub(super) fn sheds(&self) -> u64 {
                self.nodes.iter().map(|n| n.counts.shed).sum()
            }

            pub(super) fn shed_by(&self, i: usize) -> u64 {
                self.nodes[i].counts.shed
            }

            /// The publisher of `stream`'s re-open steps so far.
            pub(super) fn reopen_steps(&self, stream: usize) -> u64 {
                self.nodes[stream].own.reopen_steps()
            }

            /// Every listener's primary changes on `stream`'s publisher's
            /// stream so far.
            pub(super) fn moves(&self, stream: usize) -> u64 {
                (0..N)
                    .filter(|rx| *rx != stream)
                    .filter_map(|rx| self.nodes[rx].sels.get(&self.streams[stream]))
                    .map(ParentSelector::parent_changes)
                    .sum()
            }

            pub(super) fn tail(&self) -> String {
                self.nodes
                    .iter()
                    .map(|n| format!("--- {} ---\n{}", n.me, n.log_tail()))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }

        /// A stall is not a cap: one member's acks stop for 1.5 s every 10 s
        /// (a busy host), with its links backing up past the old 150 ms bar
        /// and refusing a frame a second while it lasts, and no uplink has
        /// any rate limit. Nobody sheds and everyone hears everything. The
        /// avmesh4n/avmesh4rel shape. Mutation (v45.0.0 meter): the backed-up
        /// legs made every sender's uplink "congested", each learned its send
        /// rate as a ceiling, and shed.
        #[test]
        fn n4_a_stall_sheds_nobody() {
            let mut w = World::new();
            let spans = (2..6u64)
                .map(|k| (k * 10_000, k * 10_000 + 1_500))
                .collect();
            w.stall = Some((3, spans));
            w.run_until(60_000);
            assert_eq!(w.sheds(), 0, "a stall shed someone\n{}", w.tail());
            for st in 0..N {
                // A refused frame is a lost frame: the stall costs its few.
                let h = w.worst_heard(st, 10_000, 58_000);
                assert!(h >= 0.99, "stream {st} heard {h}\n{}", w.tail());
            }
        }

        /// Row ProbeAfterDrain under a cap that never lifts: the publisher's
        /// re-probes get rarer (N4, PROBE_FAILS_MAX above the dwell), so its
        /// listeners are not moved on a fixed ~10 s rhythm for the life of
        /// the call. Moves over 120 s of a held cap, after it settles.
        #[test]
        fn n4_a_held_cap_reprobes_ever_more_rarely() {
            let mut w = World::new();
            w.run_until(20_000);
            w.cap[0] = Some(STREAM_BYTES_PER_S * 5 / 2);
            w.run_until(50_000);
            let (m0, p0) = (w.moves(0), w.reopen_steps(0));
            w.run_until(170_000);
            let (m1, p1) = (w.moves(0), w.reopen_steps(0));
            eprintln!(
                "[N4HELD] over 120 s of a held cap: {} re-open probes, {} listener moves",
                p1 - p0,
                m1 - m0
            );
            assert!(
                p1 - p0 <= HELD_CAP_PROBES_MAX,
                "{} probes over 120 s of a held cap\n{}",
                p1 - p0,
                w.tail()
            );
        }

        /// A real cap sheds, and recovers once lifted: `a`'s uplink carries
        /// two and a half streams from 20 s to 50 s (it owes three). `a`
        /// sheds; within the bound after the lift every member hears `a`'s
        /// stream whole again. Mutation (v45.0.0): the ceiling stood until
        /// stale (60-240 s), nobody asked, and the shed members stayed shed.
        #[test]
        fn n4_a_rate_cap_sheds_and_recovers_within_the_bound() {
            /// Lift to whole again, at most.
            const BOUND_MS: u64 = 20_000;
            let mut w = World::new();
            w.run_until(20_000);
            assert_eq!(w.shed_by(0), 0, "the premise: no shed before the cap");
            w.cap[0] = Some(STREAM_BYTES_PER_S * 5 / 2);
            w.run_until(50_000);
            assert!(w.shed_by(0) > 0, "a real cap sheds\n{}", w.tail());
            w.cap[0] = None;
            w.run_until(50_000 + BOUND_MS + 20_000);
            let h = w.worst_heard(0, 50_000 + BOUND_MS, 50_000 + BOUND_MS + 18_000);
            assert!(
                h >= 0.999,
                "a's stream heard {h} from {BOUND_MS} ms after the lift\n{}",
                w.tail()
            );
        }
    }
}
