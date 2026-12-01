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
//! - [`keys`](super::keys): the publisher's own key per stream
//!   ([`CallKeys`]); [`OwnKeys`] for this node's own streams. A missing key is a
//!   wait.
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
//! once. The host then hands the survivors a new key (`UseKey`); every publisher
//! rolls its own streams under its new mint, and the removed member never holds
//! it.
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
use super::inner::HopKey;
use super::keys::{CallKeys, OwnKeys};
use super::port::{wire_bytes, Lane, LinkId, PaceUnit};
use super::recv::{Ctx, LinkRx, ReceiveStage, RecvOut, Route};
use super::send::{class_of, MediaFrame, OwnStream, SealedUnit, Sender};
use super::tree::{RoomTree, RosterEntry, RosterView, TreeConfig, TreeIn, TreeOut};
use super::types::{CallId, KeyName, LayerPolicy, MemberIx, ReceivedFrame, RoomRef, StreamId};
use super::wire::{decode, encode, CallFrame};
use crate::store_port::PeerRef;

/// Members one call attends at once.
pub const MAX_ATTENDEES: usize = 16;
/// Members of the room's roster.
pub const MAX_ROSTER: usize = 256;
/// How long a peer's link may be gone before the attendee is reported lost.
pub const ATTENDEE_LOST_AFTER_MS: u64 = 5_000;
/// How long with no link to anyone, while others attend, before the call is
/// reported stranded.
pub const STRANDED_AFTER_MS: u64 = 5_000;
/// The least change in the budget's media rate that is reported as a new target.
pub const TARGET_BITRATE_STEP: f64 = 0.10;
/// How long after a signed end the truncation verdict is taken: the reorder
/// window's ceiling.
pub const END_VERDICT_AFTER_MS: u64 = super::recv::REORDER_WINDOW_MAX_MS;
/// Ended streams awaiting their verdict.
pub const MAX_ENDING: usize = 32;

// ------------------------------------------------------------- the host's view

/// One roster member as the host gives it.
#[derive(Clone, Debug)]
pub struct RosterMember {
    /// The member's identity reference.
    pub peer: PeerRef,
    /// The member's 32-byte identity thumbprint. The roster is indexed by it.
    pub thumbprint: [u8; 32],
    /// The member's verifying key.
    pub key: Box<CompositePublicKey>,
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
    /// The host's handle for the call. Never key input.
    pub call_id: CallId,
    /// This node's identity reference: the binding's publisher.
    pub me: PeerRef,
    /// Signs this node's bindings.
    pub signer: Arc<dyn BindingSigner + Send + Sync>,
    /// The room key the host names current for this node's own streams.
    pub key: KeyName,
    /// The roster.
    pub roster: Roster,
    /// Who has joined, the host's reading of its rows.
    pub attendees: Vec<PeerRef>,
    /// Offer to relay other members' streams.
    pub relay: bool,
    /// The default receive policy.
    pub layers: LayerPolicy,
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
    /// A video frame went missing: the encoder should send a keyframe.
    KeyframeWanted {
        /// The own stream.
        stream: StreamId,
    },
    /// The node budget leaves media this rate: the encoder's target.
    TargetBitrate {
        /// Bits per second.
        bps: u64,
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
    /// Stop handing a stream to the host. It is still relayed if asked.
    Unsubscribe {
        /// The stream.
        stream: StreamId,
    },
    /// The host names a new key for this node's own streams.
    UseKey(KeyName),
    /// Start or stop offering to relay.
    SetRelay(bool),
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
    /// The host.
    Host(HostCmd),
    /// A datagram arrived on `link`.
    Media {
        /// The link.
        link: LinkId,
        /// The link layer's sequence number for it.
        link_seq: u32,
        /// The datagram.
        bytes: &'a [u8],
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
    },
    /// `link` to member `m` is gone: the member is down only if it was the
    /// link in use.
    LinkDown {
        /// The member.
        m: MemberIx,
        /// The link.
        link: LinkId,
    },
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
    /// `bytes` of media went out on the leg to `to`.
    EgressSent {
        /// The member.
        to: MemberIx,
        /// Bytes.
        bytes: u64,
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
    /// A counter to bump.
    Count(&'static str),
}

// ------------------------------------------------------------------ the core

struct OwnMeta {
    binding: StreamKeyBinding,
    wire: Vec<u8>,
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
    bytes: Arc<[u8]>,
    class: super::types::Class,
    deadline_ms: u64,
}

/// One call's state.
pub struct CallCore {
    room: RoomRef,
    call_id: CallId,
    me: PeerRef,
    me_ix: MemberIx,
    signer: Arc<dyn BindingSigner + Send + Sync>,
    own_keys: OwnKeys,
    relay: bool,
    roster_version: u64,
    members: Vec<Member>,
    index: HashMap<PeerRef, MemberIx>,
    attendees: Vec<PeerRef>,
    bindings: Bindings,
    recv: ReceiveStage,
    sender: Sender,
    tree: RoomTree,
    tree_seed: u64,
    links: BTreeMap<MemberIx, LinkId>,
    link_member: HashMap<LinkId, MemberIx>,
    down_since: BTreeMap<MemberIx, u64>,
    lost_reported: HashSet<MemberIx>,
    own: BTreeMap<StreamId, OwnMeta>,
    subscribed: HashSet<StreamId>,
    bound_streams: BTreeMap<StreamId, MemberIx>,
    ending: Vec<(StreamId, u64)>,
    rng: StdRng,
    next_announce_ms: u64,
    stranded_since: Option<u64>,
    stranded_reported: bool,
    last_target_bps: Option<u64>,
    counts: BTreeMap<&'static str, u64>,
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
            own_keys: OwnKeys::new(start.key),
            relay: start.relay,
            roster_version: 0,
            members: Vec::new(),
            index: HashMap::new(),
            attendees: Vec::new(),
            bindings: Bindings::new(start.room.clone()),
            recv: ReceiveStage::new(start.room),
            sender: Sender::new(),
            tree: RoomTree::new(
                TreeConfig {
                    relay: start.relay,
                    enforce_layers: false,
                },
                0,
                seed,
            ),
            tree_seed: seed,
            links: BTreeMap::new(),
            link_member: HashMap::new(),
            down_since: BTreeMap::new(),
            lost_reported: HashSet::new(),
            own: BTreeMap::new(),
            subscribed: HashSet::new(),
            bound_streams: BTreeMap::new(),
            ending: Vec::new(),
            rng,
            next_announce_ms: BINDING_REANNOUNCE_MS,
            stranded_since: None,
            stranded_reported: false,
            last_target_bps: None,
            counts: BTreeMap::new(),
        };
        core.recv.set_emit_verified(true);
        core.install_roster(&start.roster, true)?;
        // The tree is made for the member this node is, which the roster says.
        core.tree = RoomTree::new(
            TreeConfig {
                relay: start.relay,
                enforce_layers: false,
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
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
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
    }

    fn drop_member(&mut self, now_ms: u64, ix: MemberIx, out: &mut Vec<CoreOut>) {
        self.bindings.drop_member(ix);
        if let Some(link) = self.links.remove(&ix) {
            self.link_member.remove(&link);
            self.recv.remove_link(link);
        }
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerDown(ix), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.bound_streams.retain(|_, p| *p != ix);
        self.recv.forget_member(ix);
        self.bump("call_member_dropped", out);
    }

    /// A continuing member's index moved: every table keyed by index is rebuilt.
    /// Links follow their members; bindings are replayed against the new roster;
    /// the tree starts again from what the core knows.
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
        self.recv.remap_members(&map);
        self.refresh_peer_names();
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
        self.tree_seed = self.tree_seed.wrapping_add(1);
        self.tree = RoomTree::new(
            TreeConfig {
                relay: self.relay,
                enforce_layers: false,
            },
            self.me_ix,
            self.tree_seed,
        );
        self.push_roster_to_tree(now_ms, out);
        let mut t = Vec::new();
        for s in self.own.keys().copied().collect::<Vec<_>>() {
            self.tree
                .handle(now_ms, TreeIn::OwnStream { stream: s }, &mut t);
        }
        for m in self.links.keys().copied().collect::<Vec<_>>() {
            self.tree.handle(now_ms, TreeIn::PeerUp(m), &mut t);
        }
        for (stream, publisher) in self.bindings.stream_publishers() {
            self.bound_streams.insert(stream, publisher);
            self.tree
                .handle(now_ms, TreeIn::Bound { stream, publisher }, &mut t);
        }
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.refresh_routes();
        // What this node vouches for goes out again.
        let own: Vec<Vec<u8>> = self.own.values().map(|o| o.wire.clone()).collect();
        for w in own {
            self.broadcast(&binding_msg(&w), None, out);
        }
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

    fn on_link_up(
        &mut self,
        now_ms: u64,
        m: MemberIx,
        link: LinkId,
        rx: LinkRx,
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
        self.links.insert(m, link);
        self.link_member.insert(link, m);
        self.down_since.remove(&m);
        self.lost_reported.remove(&m);
        self.stranded_since = None;
        self.stranded_reported = false;
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerUp(m), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        // Everything this node can vouch for goes to the new peer: its own
        // bindings, and the ones it holds.
        let own: Vec<Vec<u8>> = self.own.values().map(|o| o.wire.clone()).collect();
        for w in own {
            self.send_bytes(m, binding_msg(&w), out);
        }
        let held: Vec<Arc<[u8]>> = self.bindings.bindings_except(m);
        for w in held {
            self.send_bytes(m, binding_msg(&w), out);
        }
        self.emit_reach(out);
    }

    fn on_link_down(&mut self, now_ms: u64, m: MemberIx, gone: LinkId, out: &mut Vec<CoreOut>) {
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
        self.down_since.entry(m).or_insert(now_ms);
        let mut t = Vec::new();
        self.tree.handle(now_ms, TreeIn::PeerDown(m), &mut t);
        self.exec_tree(now_ms, t, &mut Carry::default(), out);
        self.emit_reach(out);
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

    fn broadcast(&mut self, bytes: &[u8], except: Option<MemberIx>, out: &mut Vec<CoreOut>) {
        if bytes.is_empty() {
            return;
        }
        let to: Vec<MemberIx> = self
            .links
            .keys()
            .copied()
            .filter(|m| Some(*m) != except)
            .collect();
        for m in to {
            out.push(CoreOut::Control {
                to: m,
                bytes: bytes.to_vec(),
            });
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
                    for m in to {
                        self.pace_to(m, &bytes, class, deadline_ms, out);
                    }
                }
                TreeOut::OwnTargets { stream, to } => {
                    let Some((s, u)) = carry.own.as_ref().filter(|(s, _)| *s == stream) else {
                        continue;
                    };
                    let _ = s;
                    let (bytes, class, deadline_ms) =
                        (Arc::clone(&u.bytes), u.class, u.deadline_ms);
                    for m in to {
                        self.pace_to(m, &bytes, class, deadline_ms, out);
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
        }
    }

    fn pace_to(
        &mut self,
        m: MemberIx,
        bytes: &Arc<[u8]>,
        class: super::types::Class,
        deadline_ms: u64,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(link) = self.links.get(&m).copied() else {
            self.bump("call_no_link", out);
            if let Some(mem) = self.members.get(m as usize) {
                out.push(CoreOut::NeedLink(mem.peer.clone()));
            }
            return;
        };
        out.push(CoreOut::Pace(PaceUnit {
            class,
            link,
            bytes: Arc::clone(bytes),
            wire_bytes: wire_bytes(bytes.len()),
            deadline_ms: Some(deadline_ms),
            lane: Lane::Datagram,
        }));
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

    /// Fold one event at `now_ms`. `keys` is the room-key store, read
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
            CoreIn::Host(cmd) => self.on_host(now_ms, cmd, keys, out),
            CoreIn::Media {
                link,
                link_seq,
                bytes,
            } => self.on_media(now_ms, link, link_seq, bytes, keys, out),
            CoreIn::Control { from, bytes } => self.on_control(now_ms, from, bytes, out),
            CoreIn::LinkUp { m, link, rx } => self.on_link_up(now_ms, m, link, rx, out),
            CoreIn::LinkDown { m, link } => self.on_link_down(now_ms, m, link, out),
            CoreIn::Rekey {
                link,
                key,
                previous,
            } => self.recv.rekey_link(link, key, previous),
            CoreIn::Member { publisher, answer } => {
                let results = self.bindings.on_member(&publisher, &answer);
                for r in results {
                    self.after_binding(now_ms, None, r.map(Some), out);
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
                self.exec_tree(now_ms, t, &mut Carry::default(), out);
            }
            CoreIn::Rtt { m, ms } => self.feed_tree(now_ms, TreeIn::Rtt { m, ms }, out),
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
                self.target_bitrate(media_bps, out);
            }
            CoreIn::Leg { m, queue_ms, busy } => {
                self.feed_tree(now_ms, TreeIn::Leg { m, queue_ms, busy }, out);
            }
            CoreIn::EgressSent { to, bytes } => {
                self.feed_tree(now_ms, TreeIn::EgressSent { to, bytes }, out);
            }
            CoreIn::EgressDropped { bytes } => {
                self.feed_tree(now_ms, TreeIn::EgressDropped { bytes }, out);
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

    #[allow(clippy::cast_precision_loss)]
    fn target_bitrate(&mut self, media_bps: Option<f64>, out: &mut Vec<CoreOut>) {
        let Some(m) = media_bps else {
            return;
        };
        if !(m.is_finite() && m >= 0.0) {
            return;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bps = m as u64;
        let moved = self.last_target_bps.is_none_or(|l| {
            let (a, b) = (bps as f64, l as f64);
            (a - b).abs() > b * TARGET_BITRATE_STEP
        });
        if moved {
            self.last_target_bps = Some(bps);
            out.push(CoreOut::Event(CallEvent::TargetBitrate { bps }));
        }
    }

    fn on_tick(&mut self, now_ms: u64, out: &mut Vec<CoreOut>) {
        if self.tree.poll_timeout().is_some_and(|t| now_ms >= t) {
            self.feed_tree(now_ms, TreeIn::Tick, out);
        }
        let mut r = Vec::new();
        self.recv.tick(now_ms, &mut r);
        for o in r {
            if let RecvOut::Deliver(f) = o {
                out.push(CoreOut::Frame(f));
            }
        }
        for _ in self.bindings.expire(now_ms) {
            self.bump("av_binding_hold_expired", out);
        }
        if now_ms >= self.next_announce_ms {
            self.next_announce_ms = now_ms + BINDING_REANNOUNCE_MS;
            let own: Vec<Vec<u8>> = self.own.values().map(|o| o.wire.clone()).collect();
            for w in own {
                self.broadcast(&binding_msg(&w), None, out);
            }
        }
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
            self.recv.remove_route(s);
            self.bound_streams.remove(&s);
            self.subscribed.remove(&s);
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
                if self.attendees.contains(&peer) {
                    out.push(CoreOut::Event(CallEvent::AttendeeLost { peer }));
                }
            }
        }
        // Stranded: attendees to reach, a link to none.
        let others = self.attendees.iter().filter(|p| **p != self.me).count();
        if others > 0 && self.links.is_empty() {
            let since = *self.stranded_since.get_or_insert(now_ms);
            if !self.stranded_reported && now_ms.saturating_sub(since) >= STRANDED_AFTER_MS {
                self.stranded_reported = true;
                out.push(CoreOut::Event(CallEvent::Stranded));
            }
        } else {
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
        for o in routs {
            match o {
                RecvOut::Deliver(f) => out.push(CoreOut::Frame(f)),
                RecvOut::Forward { .. } => {}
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
                } => {
                    let mut carry = Carry {
                        verified: Some(Verified {
                            stream,
                            epoch,
                            seq,
                            bytes: Arc::clone(&bytes),
                            class,
                            deadline_ms,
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

    fn on_control(&mut self, now_ms: u64, from: MemberIx, bytes: &[u8], out: &mut Vec<CoreOut>) {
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
                        out.push(CoreOut::AskMember { publisher });
                    }
                    other => {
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

    /// A binding was accepted, or refused: tell the tree and the host, and pass
    /// a new one on.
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
        self.bound_streams.insert(bound.stream, bound.publisher);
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
        if !known {
            self.subscribed.insert(bound.stream);
            if let Some(publisher) = publisher_peer {
                out.push(CoreOut::Event(CallEvent::TrackBound {
                    stream: bound.stream,
                    publisher,
                    kind: bound.kind,
                }));
            }
        }
        self.refresh_routes();
        if let Some(end) = bound.end {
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
        // Pass a binding on to everyone but where it came from and its owner.
        if !known || bound.end.is_some() {
            let wire = arrived.map(|(_, b)| b.to_vec()).or_else(|| {
                self.bindings
                    .wire_of(bound.stream, bound.epoch)
                    .map(|w| w.to_vec())
            });
            if let Some(w) = wire {
                let from = arrived.map(|(f, _)| f);
                let to: Vec<MemberIx> = self
                    .links
                    .keys()
                    .copied()
                    .filter(|m| Some(*m) != from && *m != bound.publisher)
                    .collect();
                for m in to {
                    out.push(CoreOut::Control {
                        to: m,
                        bytes: binding_msg(&w),
                    });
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
            HostCmd::Media { stream, frame } => self.push_media(now_ms, stream, &frame, out),
            HostCmd::Subscribe { stream, cap } => {
                self.subscribed.insert(stream);
                self.refresh_routes();
                self.feed_tree(now_ms, TreeIn::Layers { stream, cap }, out);
            }
            HostCmd::Unsubscribe { stream } => {
                self.subscribed.remove(&stream);
                self.refresh_routes();
            }
            HostCmd::UseKey(name) => self.use_key(now_ms, &name, keys, out),
            HostCmd::SetRelay(on) => {
                self.relay = on;
                self.feed_tree(now_ms, TreeIn::Relay(on), out);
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
        let Some(name) = self.own_keys.current().cloned() else {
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
        let Some(dek) = keys.stream_dek(&name, &stream) else {
            self.bump("call_key_not_held", out);
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "call_key_not_held",
            }));
            return;
        };
        let Ok(signer) = ChunkSigner::generate(&mut self.rng, stream, name.epoch) else {
            return;
        };
        let binding = StreamKeyBinding {
            room: self.room.clone(),
            publisher: self.me.clone(),
            join_nonce: nonce,
            stream,
            epoch: name.epoch,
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
            .add_stream(OwnStream::new(stream, name.epoch, signer, dek, framing))
            .is_err()
        {
            out.push(CoreOut::Event(CallEvent::PublishRefused {
                reason: "call_streams_full",
            }));
            return;
        }
        self.own.insert(
            stream,
            OwnMeta {
                binding,
                wire: wire.clone(),
            },
        );
        self.feed_tree(now_ms, TreeIn::OwnStream { stream }, out);
        self.broadcast(&binding_msg(&wire), None, out);
        out.push(CoreOut::Event(CallEvent::TrackPublished { stream }));
    }

    fn end_stream(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        how: SignedEnd,
        out: &mut Vec<CoreOut>,
    ) {
        let Some(meta) = self.own.remove(&stream) else {
            return;
        };
        let last = self.sender.stream(stream).map_or(FINAL_SEQ_NONE, |s| {
            s.next_seq().checked_sub(1).unwrap_or(FINAL_SEQ_NONE)
        });
        let mut ended = meta.binding;
        ended.end = Some(EndStatement {
            how,
            final_seq: last,
        });
        if let Ok(wire) = ended.sign(self.signer.as_ref()) {
            self.broadcast(&binding_msg(&wire), None, out);
        }
        self.sender.remove_stream(stream);
        self.feed_tree(now_ms, TreeIn::OwnEnd { stream }, out);
    }

    fn use_key(
        &mut self,
        now_ms: u64,
        name: &KeyName,
        keys: &dyn CallKeys,
        out: &mut Vec<CoreOut>,
    ) {
        let epoch = name.epoch;
        self.own_keys.use_key(name.clone());
        let streams: Vec<StreamId> = self.own.keys().copied().collect();
        for stream in streams {
            let Some(dek) = keys.stream_dek(name, &stream) else {
                self.bump("call_key_not_held", out);
                continue;
            };
            let Ok(signer) = ChunkSigner::generate(&mut self.rng, stream, epoch) else {
                continue;
            };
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
            // The new binding goes out before the first chunk of the new epoch.
            self.broadcast(&binding_msg(&wire), None, out);
        }
        let _ = now_ms;
        out.push(CoreOut::Event(CallEvent::KeyRolled { epoch }));
    }

    fn push_media(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        frame: &MediaFrame,
        out: &mut Vec<CoreOut>,
    ) {
        let video = class_of(frame.codec) == super::types::Class::Video;
        let units = match self.sender.push(now_ms, stream, frame, false) {
            Ok(u) => u,
            Err(e) => {
                self.bump(e.token(), out);
                return;
            }
        };
        if units.is_empty() {
            // Dropped late at the source: a video frame owes a keyframe.
            if self.sender.keyframe_wanted(stream, video, false, now_ms) {
                out.push(CoreOut::Event(CallEvent::KeyframeWanted { stream }));
            }
            return;
        }
        let mut sent_any = false;
        for u in units {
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
            sent_any |= t
                .iter()
                .any(|o| matches!(o, TreeOut::OwnTargets { to, .. } if !to.is_empty()));
            let mut carry = Carry {
                verified: None,
                own: Some((stream, u)),
            };
            self.exec_tree(now_ms, t, &mut carry, out);
        }
        if self.sender.keyframe_wanted(stream, video, sent_any, now_ms) {
            out.push(CoreOut::Event(CallEvent::KeyframeWanted { stream }));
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
