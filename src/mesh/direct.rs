//! The direct-link policy: when a link that crosses a transport node is
//! moved onto a punched UDP path.
//!
//! A direct link is not a second link. It is the same link, moved onto a
//! punched path by the Reticulum stack itself; the link keeps its handle, its
//! seal and its attribution. This module owns only policy: whom to propose
//! to, when, the tie-break, retries, acceptance, retirement, the upgrade
//! guard. It is a pure core: events in, actions out, a clock passed in, every
//! table bounded. It reads no store and opens no socket; the caller asks the
//! store (`StorePort::may_go_direct`) when told [`DirectAction::AskStanding`]
//! and feeds the answer back.
//!
//! # Rules
//!
//! - **D1** One predicate gates every proposal, every answer and every
//!   escalation: the store's `may_go_direct`, as [`Standing`].
//! - **D2** A link is proposed on only when attributed and
//!   [`PathKind::Forwarded`], or when its path is unknown here and the peer
//!   itself asked to move it. A neighbour or a direct link never is.
//! - **D3** The link's initiator proposes. The responder yields for
//!   `glare_wait_ms` (plus or minus `jitter_pct`), then proposes; a REQUEST
//!   from the initiator clears the yield.
//! - **D4** One proposal per peer in flight. A proposal or an accept with no
//!   outcome after `proposal_stale_ms` is dropped as gone.
//! - **D5** Retries: base doubling to the cap, `PunchFailed` flat,
//!   `PunchMissed` at the base for [`PUNCH_TRIES`] tries and then like
//!   `PunchFailed` (the evidence says whether another try can go otherwise:
//!   `RetryIsEvidenceFunction` in leviculum's `Strategy.tla`), `Glare`
//!   at the base without doubling, a lost path at the base with attempts
//!   reset, a closed link forgotten once per base window. A "not yet" doubles:
//!   it says as much of a stranger as of a contact whose rows are on the way,
//!   and who gave it proposes itself once its answer turns (D7), so nobody
//!   waits for the retry. The predicate is asked again before every retry.
//! - **D6** leviculum's background re-proposal is off; this core owns every
//!   proposal (a host fact; nothing to do here).
//! - **D7** A request on an unattributed link is answered "not yet" at once: on
//!   a slow device it comes before this end knows whose link it is, and once it
//!   does it proposes itself (#1240). A `Yes` is
//!   accepted; anything else is held up to `standing_wait_ms`, asked again
//!   every `standing_poll_ms` and on every standing change. At the deadline it
//!   is answered [`Verdict::NotYet`], for a `No` as for a `Waiting`: nobody
//!   learns from the answer whether they are blocked or not known yet, and a
//!   `No` that turns a second later was none (#1274). A "not yet" lifts the
//!   transport's cooldown at both ends. This node remembers that it gave one,
//!   and proposes at once when its answer is Yes: a wait is not left to the
//!   proposer's retry (`WaitNotBackedOffAsRefusal`).
//! - **D8** Escalation equals the predicate answer, handed before `Propose`
//!   and before `Answer(Accept)`, and again only when it changes.
//! - **D9** Standing lost means retire, and the peer's retry is cancelled.
//! - **D10** The upgrade guard is on from a propose or an accept until the
//!   outcome, and off by `upgrade_guard_ms` whatever happens.
//! - **D11** A stalled direct link is retired to its relay.
//! - **D12** A closed link is forgotten, with one free release per base window.
//! - **D18** Bounds: peers, links, held requests, one retry per peer.
//!
//! # Peers of the 47 line (temporary)
//!
//! CC 5.3.3.10 allows no address for a direct path before the carrier seals
//! what it sends under the carrier key, and has no clause for an older peer.
//! No node of the 47 line gives that key. Direct paths with such a peer stay
//! as they were all the same, so that links with agents already released are
//! not broken, back to Edge 47.7.0 (the agent release 3.1.1). The owner
//! decided it on 2027-01-01, as a listed difference from the text. An older
//! peer is one that answered the streams statement `no_handler`, under the
//! per-frame seal (`mesh::node::streams`); silence and a timeout say nothing.
//!
//! TODO(#1295): drop this support once every platform has a release with the
//! refactor (Edge 48) out. Then no direct path is proposed or accepted on a
//! link whose carrier does not seal under the carrier key, whoever the peer
//! is; the carrier's `links_need_host_key()` is on; and a link whose far end
//! gives no key is closed.
//!
//! # Models
//!
//! `PunchTrust` (`NoEscalationWhileFalse`, `NoProposalWhileAnonymous`,
//! `RetryStops`, `RetrySettled`, `DirectBound`, `DirectSettled`,
//! `WaitNotBackedOffAsRefusal`), `DirectStanding` (`RetryOffBeforeRetire`,
//! `NoReproposeWithheld`). The core owns every retry and asks the predicate
//! afresh before each one (variant `coreowns`; the cached variant
//! `coreowns-cached` retries on the answer cached at the failure, and
//! `no_retry_on_a_cached_answer` is its witness).
//!
//! Every call returns exactly one [`DirectAction::WakeAt`] for the earliest
//! pending timer, and none when nothing is pending.

use std::collections::{BTreeMap, HashMap, VecDeque};

use super::link::LinkHandle;
use crate::store_port::{MayShow, PeerRef, PortError};

use super::link::REJECT_BUSY;
pub use super::link::{DirectFailure, PathKind};

/// The reject reason a node sends for a request it held and could not say yes
/// to: "not yet". It lifts the transport's cooldown on the link at both ends.
pub const REJECT_NOT_YET: u8 = 0x13;

/// A link was attributed on a forwarded path: the only kind proposed on (D2).
pub const SEEN_FORWARDED: &str = "direct_link_seen_forwarded";
/// A link was attributed to a neighbour: nothing to move, never proposed on.
pub const SEEN_NEIGHBOUR: &str = "direct_link_seen_neighbour";
/// A link was attributed already on a direct path.
pub const SEEN_DIRECT: &str = "direct_link_seen_direct";
/// A link was attributed with no path known to its peer: never proposed on.
pub const SEEN_UNKNOWN: &str = "direct_link_seen_unknown";
/// A proposer's store could not say whether the link may go direct: nothing
/// is proposed, and it is asked again at the recheck cadence.
pub const STANDING_WAITING: &str = "direct_standing_waiting";
/// A proposal waits out the peer's transport cooldown: the peer proposed on
/// the link recently and would refuse this one as busy.
pub const WAIT_PEER_COOLDOWN: &str = "direct_wait_peer_cooldown";
/// Past the peer's cooldown, so the slack added to it.
pub const COOLDOWN_MARGIN_MS: u64 = 2_000;
/// A proposal skipped because the peer has no standing (D1).
pub const SKIPPED_NO_STANDING: &str = "direct_skipped_no_standing";
/// A retry dropped because the peer no longer has standing (D5).
pub const RETRY_DROPPED_NO_STANDING: &str = "direct_retry_dropped_no_standing";
/// An attempt ended under way because its peer lost standing.
pub const ENDED_NO_STANDING: &str = "direct_attempt_ended_no_standing";
/// A direct link retired because its peer lost standing (D9).
pub const RETIRED_NO_STANDING: &str = "direct_link_retired_no_standing";
/// A direct link retired because the store has not been able to say Yes for
/// `waiting_max_ms`: not a No, so it is asked on and the link may return.
pub const RETIRED_STANDING_WAITING: &str = "direct_link_retired_standing_waiting";
/// A link that came up on an unknown path has one now.
pub const PATH_LEARNED: &str = "direct_path_learned";
/// A wait cut short because the store's answer about the peer turned to Yes.
pub const WAKE_STANDING: &str = "direct_wake_standing";
/// A wait cut short because the network changed at this end, or the peer came
/// back on a new link (its own may have).
pub const WAKE_NETWORK: &str = "direct_wake_network";
/// A direct link retired because it stopped acking (D11).
pub const RETIRED_STALLED: &str = "direct_link_retired_stalled";
/// Proposing is on but there is no facilitator, so nothing is proposed (D14).
pub const OFF_NO_FACILITATOR: &str = "direct_link_off_no_facilitator";
/// A request refused because accepting is off.
pub const REQUEST_REFUSED_OFF: &str = "direct_request_refused_off";
/// A request refused because there is no facilitator to answer through.
pub const REQUEST_NO_FACILITATOR: &str = "direct_request_no_facilitator";
/// A request on a link that is not attributed.
pub const REQUEST_UNATTRIBUTED: &str = "direct_request_unattributed";
/// A request refused because the peer already has a proposal in flight or a
/// direct path.
pub const REQUEST_BUSY: &str = "direct_request_busy";
/// A request was taken on a link whose path this node does not know (it is
/// the link's responder and holds no path to the proposer yet). The request
/// is the proposer's word that the link is forwarded; it is answered by the
/// store like any other.
pub const REQUEST_PATH_UNKNOWN: &str = "direct_request_path_unknown";
/// A held request answered "not yet" at its deadline.
pub const REQUEST_NOT_YET: &str = "direct_request_not_yet";
/// A held request refused at its deadline.
pub const REQUEST_REFUSED_NO_STANDING: &str = "direct_request_refused_no_standing";
/// A request refused because `max_held_requests` are held (D18).
pub const HELD_FULL: &str = "direct_held_full";
/// A peer not tracked because every entry was busy (D18).
pub const PEERS_FULL: &str = "direct_peers_full";
/// A link not tracked because `max_links` are tracked (D18).
pub const LINKS_FULL: &str = "direct_links_full";
/// A link not tracked because its peer already has the most links tracked.
pub const PEER_LINKS_FULL: &str = "direct_peer_links_full";
/// An event for a link the core does not track.
pub const EVENT_UNKNOWN_LINK: &str = "direct_event_unknown_link";
/// A proposal or an accept dropped as gone after `proposal_stale_ms`.
pub const PROPOSAL_STALE: &str = "direct_proposal_stale";
/// The upgrade guard cut off by its bound rather than by an outcome.
pub const GUARD_EXPIRED: &str = "direct_guard_expired";
/// The layer refused a proposal.
pub const PROPOSE_REFUSED: &str = "direct_propose_refused";
/// A stall on a link that is not direct: the stall guard closes it, not this core.
pub const STALL_NOT_DIRECT: &str = "direct_stall_not_direct";

/// Tries at a punch that is a draw before the long wait: the birthday's three
/// tranches in `Strategy.tla`, and the most one pair may escalate in leviculum's
/// five-minute budget.
pub const PUNCH_TRIES: u32 = 3;

/// Most links tracked for one peer. The dialler keeps one; a second is a
/// transient duplicate.
const PEER_LINKS_MAX: usize = 4;

/// The core's limits and delays.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct DirectConfig {
    /// Propose upgrades (default on, CC 5.4.6).
    pub proposing: bool,
    /// Answer requests (default on, still gated by D1).
    pub accepting: bool,
    /// A facilitator is configured. Proposing and accepting need one.
    pub has_facilitator: bool,
    /// First retry delay (leviculum's `PROPOSAL_COOLDOWN_MS`).
    pub retry_base_ms: u64,
    /// Longest doubled retry delay.
    pub retry_cap_ms: u64,
    /// Jitter on every delay, plus or minus this percent.
    pub jitter_pct: u8,
    /// Delay after `PunchFailed`.
    pub punch_failed_ms: u64,
    /// How long a responder yields to the initiator.
    pub glare_wait_ms: u64,
    /// The upgrade guard's bound.
    pub upgrade_guard_ms: u64,
    /// A proposal with no outcome after this is dropped as gone.
    pub proposal_stale_ms: u64,
    /// How long a request is held for a standing answer.
    pub standing_wait_ms: u64,
    /// How often a held request asks again.
    pub standing_poll_ms: u64,
    /// How often a direct link's standing is read again.
    pub standing_recheck_ms: u64,
    /// How long a direct link outlives its last Yes while the store answers
    /// Waiting. The peer has the address already; this bounds how long it goes
    /// on seeing it in use. Long enough for a missing row to come with any of
    /// ten replication rounds, and for the store or its node to restart.
    pub waiting_max_ms: u64,
    /// The peers woken by one network change start within this of it, not all
    /// in the same instant.
    pub network_spread_ms: u64,
    /// How long the peer's transport refuses this node's proposals on a link
    /// after the peer proposed on it (leviculum's `PROPOSAL_COOLDOWN_MS`). A
    /// node that refused the peer's proposal waits this out, plus
    /// [`COOLDOWN_MARGIN_MS`], before proposing itself.
    pub peer_cooldown_ms: u64,
    /// Peers tracked.
    pub max_peers: usize,
    /// Links tracked.
    pub max_links: usize,
    /// Requests held at once.
    pub max_held_requests: usize,
    /// Seed of the jitter.
    pub seed: u64,
}

impl Default for DirectConfig {
    fn default() -> Self {
        Self {
            proposing: true,
            accepting: true,
            has_facilitator: true,
            retry_base_ms: 60_000,
            retry_cap_ms: 1_800_000,
            jitter_pct: 25,
            punch_failed_ms: 3_600_000,
            glare_wait_ms: 30_000,
            upgrade_guard_ms: 54_000,
            proposal_stale_ms: 60_000,
            standing_wait_ms: 4_000,
            standing_poll_ms: 250,
            standing_recheck_ms: 5_000,
            waiting_max_ms: 300_000,
            network_spread_ms: 3_000,
            peer_cooldown_ms: super::link::PEER_PROPOSAL_COOLDOWN_MS,
            max_peers: 4_096,
            max_links: 1_024,
            max_held_requests: 64,
            seed: 0x9E37_79B9_7F4A_7C15,
        }
    }
}

/// The store's answer to the address question, as the core reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The peer may be shown the address.
    Yes,
    /// It may not.
    No,
    /// The store cannot say yet. Never read as `No`, never as `Yes`.
    Waiting,
}

impl From<&MayShow> for Standing {
    fn from(m: &MayShow) -> Self {
        match m {
            MayShow::Yes => Self::Yes,
            MayShow::No => Self::No,
            MayShow::Waiting(_) => Self::Waiting,
        }
    }
}

/// Read a store's answer to `may_go_direct` as the core's [`Standing`]. A
/// store that cannot answer reads as `Waiting`: never `No` (a wait is not a
/// refusal) and never `Yes` (nothing is shown on a guess).
#[must_use]
pub fn standing_of(answer: &Result<MayShow, PortError>) -> Standing {
    match answer {
        Ok(m) => Standing::from(m),
        Err(PortError::Unavailable(_) | PortError::Corrupt(_)) => Standing::Waiting,
    }
}

/// What the core answers a peer's request with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Take the link direct.
    Accept,
    /// Refuse.
    Reject,
    /// Refuse with [`REJECT_NOT_YET`]: the store has not said yes. This node
    /// proposes once it does.
    NotYet,
}

/// What the core is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectEvent {
    /// The node started.
    Start {
        /// Now.
        now_ms: u64,
    },
    /// From `peer.rs`, once a link is attributed. `path` is `path_of` then.
    LinkAttributed {
        /// The link.
        link: LinkHandle,
        /// The peer the link reaches.
        peer: PeerRef,
        /// True at the end that dialled.
        initiator: bool,
        /// The link's path now.
        path: PathKind,
        /// Now.
        now_ms: u64,
    },
    /// The path of a link attributed on an unknown one, read again.
    PathRead {
        /// The link.
        link: LinkHandle,
        /// Its path now.
        path: PathKind,
        /// Now.
        now_ms: u64,
    },
    /// The link closed. Its punched interface went with it.
    LinkClosed {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// The peer asked to take the link direct.
    Requested {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// The link moved onto a punched interface.
    Up {
        /// The link.
        link: LinkHandle,
        /// True when this node proposed.
        proposed: bool,
        /// Now.
        now_ms: u64,
    },
    /// An upgrade ended without a direct path. The link is untouched.
    Failed {
        /// The link.
        link: LinkHandle,
        /// Why.
        failure: DirectFailure,
        /// True when this node proposed.
        proposed: bool,
        /// Now.
        now_ms: u64,
    },
    /// The punched interface went down; the link is back on its relay.
    Down {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// The answer to [`DirectAction::AskStanding`].
    Standing {
        /// The peer asked about.
        peer: PeerRef,
        /// The answer.
        answer: Standing,
        /// Now.
        now_ms: u64,
    },
    /// A room, contact or tier changed for this peer (`None`: for all).
    StandingChanged {
        /// The peer, or all peers.
        peer: Option<PeerRef>,
        /// Now.
        now_ms: u64,
    },
    /// The network changed under this node: another address, another NAT. What
    /// failed on the old one says nothing about this one.
    NetworkChanged {
        /// Now.
        now_ms: u64,
    },
    /// The layer refused `propose_direct` (cooldown, busy).
    ProposeRefused {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// D11, from the stall guard.
    StalledDirect {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// Now.
        now_ms: u64,
    },
}

impl DirectEvent {
    const fn now_ms(&self) -> u64 {
        match self {
            Self::Start { now_ms }
            | Self::LinkAttributed { now_ms, .. }
            | Self::PathRead { now_ms, .. }
            | Self::LinkClosed { now_ms, .. }
            | Self::Requested { now_ms, .. }
            | Self::Up { now_ms, .. }
            | Self::Failed { now_ms, .. }
            | Self::Down { now_ms, .. }
            | Self::Standing { now_ms, .. }
            | Self::StandingChanged { now_ms, .. }
            | Self::NetworkChanged { now_ms }
            | Self::ProposeRefused { now_ms, .. }
            | Self::StalledDirect { now_ms, .. }
            | Self::Tick { now_ms } => *now_ms,
        }
    }
}

/// What the core asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectAction {
    /// Ask the store `may_go_direct(me, peer)` and feed back a
    /// [`DirectEvent::Standing`]. An unavailable store answers `Waiting`.
    AskStanding {
        /// The peer.
        peer: PeerRef,
    },
    /// Hand the link's punch escalation setting to the layer.
    SetEscalation {
        /// The link.
        link: LinkHandle,
        /// Whether the punch may escalate.
        allowed: bool,
    },
    /// Turn the upgrade guard on or off.
    Guard {
        /// The link.
        link: LinkHandle,
        /// On or off.
        on: bool,
    },
    /// Propose taking the link direct.
    Propose {
        /// The link.
        link: LinkHandle,
    },
    /// Answer the peer's request.
    Answer {
        /// The link.
        link: LinkHandle,
        /// What to answer.
        verdict: Verdict,
        /// Why, as the token counted beside it. `None` for an accept.
        why: Option<&'static str>,
    },
    /// End the attempt running on the link, before any more of it: the peer
    /// has no standing. Nothing running is no error.
    End {
        /// The link.
        link: LinkHandle,
    },
    /// Move the link back onto its relayed path.
    Retire {
        /// The link.
        link: LinkHandle,
        /// Why, as a telemetry token.
        token: &'static str,
    },
    /// To the dialler and the shaper: this link's path is now this.
    PathIs {
        /// The link.
        link: LinkHandle,
        /// Its path.
        path: PathKind,
    },
    /// Count this token.
    Count {
        /// The token.
        token: &'static str,
    },
    /// Call again with a `Tick` at this time.
    WakeAt {
        /// When.
        now_ms: u64,
    },
}

/// What the core knows of one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDirect {
    /// Nothing in flight, nothing scheduled.
    Idle,
    /// The responder is giving the initiator time to propose.
    Yielding {
        /// When the yield began.
        since_ms: u64,
    },
    /// Waiting for the store's answer before proposing.
    Asking,
    /// A proposal this node made is in flight.
    Proposing,
    /// A request this node holds or accepted is in flight.
    Accepting,
    /// The peer's link is on a punched path.
    Direct,
    /// A retry is scheduled.
    BackingOff {
        /// When it fires.
        until_ms: u64,
    },
}

/// Why a peer is not on a direct path ([`DirectLinks::why`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotDirect {
    /// No attributed identity link to the peer is up.
    NoLink,
    /// The link does not cross a transport node: there is nothing to move.
    Neighbour,
    /// This node does not know the link's path, so it does not propose. The
    /// peer still may.
    PathUnknown,
    /// No facilitator is configured: nothing is proposed or accepted.
    NoFacilitator,
    /// Proposing is off on this node. The peer still may propose.
    Off,
    /// This node's store answered No: its person has not accepted the peer's.
    NoStanding,
    /// This node's store cannot say yet. It is asked again.
    StandingWaiting,
    /// An upgrade is running, or the peer's request is held for an answer.
    InProgress,
    /// The last try ended without a direct path and the next is booked. A
    /// failure of `Rejected` is the PEER's refusal, with its reason byte.
    BackingOff {
        /// How the last try ended; `None` after a lost path.
        failure: Option<DirectFailure>,
        /// When the next try begins, from now.
        retry_in_ms: u64,
    },
    /// The first try is about to begin.
    Starting,
}

impl NotDirect {
    /// The stable name, for a status read. It names no peer and no address.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::NoLink => "not_direct_no_link",
            Self::Neighbour => "not_direct_neighbour",
            Self::PathUnknown => "not_direct_path_unknown",
            Self::NoFacilitator => "not_direct_no_facilitator",
            Self::Off => "not_direct_off",
            Self::NoStanding => "not_direct_no_standing",
            Self::StandingWaiting => "not_direct_standing_waiting",
            Self::InProgress => "not_direct_in_progress",
            Self::BackingOff { .. } => "not_direct_backing_off",
            Self::Starting => "not_direct_starting",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Yielding {
        link: LinkHandle,
        since: u64,
        until: u64,
    },
    Asking {
        link: LinkHandle,
        retry: bool,
        reask_at: Option<u64>,
    },
    Proposing {
        link: LinkHandle,
        since: u64,
    },
    Accepting {
        link: LinkHandle,
        since: u64,
    },
    Direct {
        link: LinkHandle,
    },
    BackingOff {
        until: u64,
    },
}

struct Peer {
    phase: Phase,
    attempts: u32,
    last_failure: Option<DirectFailure>,
    /// When the one free start of this window was last used: a closed direct
    /// link, a changed network. One per `retry_base_ms`, so neither a flapping
    /// link nor a flapping network is proposed on every time.
    released_at: Option<u64>,
    /// When the peer last proposed to this node (its request arrived). The
    /// peer's transport refuses this node's proposals for its cooldown after.
    requested_at: Option<u64>,
    /// The peer's last request was answered "not yet": its transport takes a
    /// proposal from here at once, and it waits.
    said_not_yet: bool,
    /// The store's last answer about the peer, for [`DirectLinks::why`] and to
    /// see it turn. Nothing is proposed or accepted on it (D1, D5): a turn to
    /// Yes only ends a wait, and the store is asked again first.
    last_answer: Option<Standing>,
    /// The first Waiting after the last Yes. Only a Yes clears it.
    waiting_since: Option<u64>,
    links: Vec<LinkHandle>,
    touch: u64,
}

struct Link {
    peer: PeerRef,
    initiator: bool,
    path: PathKind,
    /// The last relayed path seen, for `Down`.
    relay: PathKind,
    guard_until: Option<u64>,
    escalation: bool,
    /// The peer asked to take this link direct while its path was unknown
    /// here: its word that the link is forwarded.
    asked: bool,
    /// When this node last proposed on the link: its transport refuses another
    /// proposal for the same cooldown as the peer's.
    proposed_at: Option<u64>,
}

struct Held {
    peer: PeerRef,
    deadline: u64,
    next_poll: u64,
    last: Standing,
}

/// The direct-link policy. See the module docs.
pub struct DirectLinks {
    cfg: DirectConfig,
    peers: BTreeMap<PeerRef, Peer>,
    links: HashMap<LinkHandle, Link>,
    held: HashMap<LinkHandle, Held>,
    /// Links not attributed here yet whose far end has proposed, oldest first.
    early: VecDeque<LinkHandle>,
    rng: u64,
    seq: u64,
    now: u64,
    next_recheck: Option<u64>,
    /// When the network last changed.
    network_at: Option<u64>,
}

const fn is_forwarded(p: PathKind) -> bool {
    matches!(p, PathKind::Forwarded { .. })
}

impl DirectLinks {
    /// A core with these limits.
    #[must_use]
    pub fn new(cfg: DirectConfig) -> Self {
        let rng = if cfg.seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            cfg.seed
        };
        Self {
            cfg,
            peers: BTreeMap::new(),
            links: HashMap::new(),
            held: HashMap::new(),
            early: VecDeque::new(),
            rng,
            seq: 0,
            now: 0,
            next_recheck: None,
            network_at: None,
        }
    }

    /// What the core knows of `peer`.
    #[must_use]
    pub fn state(&self, peer: &PeerRef) -> Option<PeerDirect> {
        self.peers.get(peer).map(|p| match p.phase {
            Phase::Idle => PeerDirect::Idle,
            Phase::Yielding { since, .. } => PeerDirect::Yielding { since_ms: since },
            Phase::Asking { .. } => PeerDirect::Asking,
            Phase::Proposing { .. } => PeerDirect::Proposing,
            Phase::Accepting { .. } => PeerDirect::Accepting,
            Phase::Direct { .. } => PeerDirect::Direct,
            Phase::BackingOff { until } => PeerDirect::BackingOff { until_ms: until },
        })
    }

    /// Why `peer` is not on a direct path now; `None` when it is. A reading
    /// for the host: the core decides nothing on it.
    #[must_use]
    pub fn why(&self, peer: &PeerRef) -> Option<NotDirect> {
        let Some(p) = self.peers.get(peer).filter(|p| !p.links.is_empty()) else {
            return Some(NotDirect::NoLink);
        };
        match p.phase {
            Phase::Direct { .. } => return None,
            Phase::Proposing { .. } | Phase::Accepting { .. } => {
                return Some(NotDirect::InProgress)
            }
            _ => {}
        }
        if !p.links.iter().any(|l| self.movable(*l)) {
            let near = p.links.iter().any(|l| {
                self.links
                    .get(l)
                    .is_some_and(|k| k.path == PathKind::Neighbour)
            });
            return Some(if near {
                NotDirect::Neighbour
            } else {
                NotDirect::PathUnknown
            });
        }
        if !self.cfg.has_facilitator {
            return Some(NotDirect::NoFacilitator);
        }
        if !self.cfg.proposing {
            return Some(NotDirect::Off);
        }
        match p.last_answer {
            Some(Standing::No) => return Some(NotDirect::NoStanding),
            Some(Standing::Waiting) => return Some(NotDirect::StandingWaiting),
            Some(Standing::Yes) | None => {}
        }
        Some(match p.phase {
            Phase::BackingOff { until } => NotDirect::BackingOff {
                failure: p.last_failure,
                retry_in_ms: until.saturating_sub(self.now),
            },
            _ => NotDirect::Starting,
        })
    }

    /// How many failures count against `peer`'s next try (zero after an
    /// upgrade, or a lost path).
    #[must_use]
    pub fn attempts(&self, peer: &PeerRef) -> u32 {
        self.peers.get(peer).map_or(0, |p| p.attempts)
    }

    /// Links on a punched path now.
    #[must_use]
    pub fn direct_count(&self) -> usize {
        self.links
            .values()
            .filter(|l| l.path == PathKind::Direct)
            .count()
    }

    /// Peers tracked.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Requests held.
    #[must_use]
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Whether the upgrade guard is on for `link`.
    #[must_use]
    pub fn guard_on(&self, link: LinkHandle) -> bool {
        self.links
            .get(&link)
            .is_some_and(|l| l.guard_until.is_some())
    }

    /// Feed one event; run the actions it returns.
    pub fn on(&mut self, ev: DirectEvent) -> Vec<DirectAction> {
        let mut out = Vec::new();
        self.now = self.now.max(ev.now_ms());
        match ev {
            DirectEvent::Start { .. } | DirectEvent::Tick { .. } => {}
            DirectEvent::LinkAttributed {
                link,
                peer,
                initiator,
                path,
                ..
            } => self.attributed(link, &peer, initiator, path, &mut out),
            DirectEvent::PathRead { link, path, .. } => self.path_read(link, path, &mut out),
            DirectEvent::LinkClosed { link, .. } => self.closed(link, &mut out),
            DirectEvent::Requested { link, .. } => self.requested(link, &mut out),
            DirectEvent::Up { link, .. } => self.up(link, &mut out),
            DirectEvent::Failed { link, failure, .. } => self.failed(link, failure, &mut out),
            DirectEvent::Down { link, .. } => self.down(link, &mut out),
            DirectEvent::Standing { peer, answer, .. } => self.standing(&peer, answer, &mut out),
            DirectEvent::StandingChanged { peer, .. } => self.standing_changed(peer, &mut out),
            DirectEvent::NetworkChanged { .. } => self.network_changed(),
            DirectEvent::ProposeRefused { link, .. } => self.propose_refused(link, &mut out),
            DirectEvent::StalledDirect { link, .. } => self.stalled(link, &mut out),
        }
        self.pump(&mut out);
        if let Some(at) = self.earliest() {
            out.push(DirectAction::WakeAt { now_ms: at });
        }
        out
    }

    // ---- randomness

    fn next_rand(&mut self) -> u64 {
        // xorshift64
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    /// `delay` plus or minus `jitter_pct` percent.
    fn jitter(&mut self, delay: u64) -> u64 {
        let pct = u64::from(self.cfg.jitter_pct.min(100));
        let span = pct * 20 + 1; // permille range width
        let permille = 1000 - pct * 10 + self.next_rand() % span;
        delay.saturating_mul(permille) / 1000
    }

    // ---- tables

    fn touch(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Make room for `peer`, or say there is none. Evicts the least recently
    /// touched peer with no link, no proposal and no backoff.
    fn admit_peer(&mut self, peer: &PeerRef, out: &mut Vec<DirectAction>) -> bool {
        if self.peers.contains_key(peer) {
            return true;
        }
        if self.peers.len() >= self.cfg.max_peers {
            let free = self
                .peers
                .iter()
                .filter(|(_, p)| {
                    p.links.is_empty()
                        && matches!(p.phase, Phase::Idle)
                        && p.released_at
                            .is_none_or(|t| self.now.saturating_sub(t) >= self.cfg.retry_base_ms)
                })
                .min_by_key(|(_, p)| p.touch)
                .map(|(k, _)| k.clone());
            if let Some(k) = free {
                self.peers.remove(&k);
            } else {
                out.push(DirectAction::Count { token: PEERS_FULL });
                return false;
            }
        }
        let touch = self.touch();
        self.peers.insert(
            peer.clone(),
            Peer {
                phase: Phase::Idle,
                attempts: 0,
                last_failure: None,
                released_at: None,
                requested_at: None,
                said_not_yet: false,
                last_answer: None,
                waiting_since: None,
                links: Vec::new(),
                touch,
            },
        );
        true
    }

    fn set_phase(&mut self, peer: &PeerRef, phase: Phase) {
        let t = self.touch();
        if let Some(p) = self.peers.get_mut(peer) {
            p.phase = phase;
            p.touch = t;
        }
    }

    fn phase_of(&self, peer: &PeerRef) -> Option<Phase> {
        self.peers.get(peer).map(|p| p.phase)
    }

    /// Whether this node may propose on `link`: its path is forwarded, or is
    /// unknown here and the peer asked to move it. A responder often holds no
    /// path to the proposer. It refused while its person had not accepted the
    /// contact, and when they did it could not propose: the pair waited out
    /// the proposer's doubled backoff, up to 30 minutes.
    fn movable(&self, link: LinkHandle) -> bool {
        self.links
            .get(&link)
            .is_some_and(|l| is_forwarded(l.path) || (l.asked && l.path == PathKind::Unknown))
    }

    fn peer_of(&self, link: LinkHandle) -> Option<PeerRef> {
        self.links.get(&link).map(|l| l.peer.clone())
    }

    // ---- events

    fn attributed(
        &mut self,
        link: LinkHandle,
        peer: &PeerRef,
        initiator: bool,
        path: PathKind,
        out: &mut Vec<DirectAction>,
    ) {
        if let Some(l) = self.links.get_mut(&link) {
            // Attributed twice: take the newer facts, start nothing.
            l.initiator = initiator;
            l.path = path;
            if is_forwarded(path) {
                l.relay = path;
            }
            return;
        }
        if self.links.len() >= self.cfg.max_links {
            out.push(DirectAction::Count { token: LINKS_FULL });
            return;
        }
        if !self.admit_peer(peer, out) {
            return;
        }
        let full = self
            .peers
            .get(peer)
            .is_some_and(|p| p.links.len() >= PEER_LINKS_MAX);
        if full {
            out.push(DirectAction::Count {
                token: PEER_LINKS_FULL,
            });
            return;
        }
        let before = self.early.len();
        self.early.retain(|l| *l != link);
        let early = self.early.len() < before;
        self.links.insert(
            link,
            Link {
                peer: peer.clone(),
                initiator,
                path,
                relay: if is_forwarded(path) {
                    path
                } else {
                    PathKind::Forwarded { hops: 2 }
                },
                guard_until: None,
                escalation: false,
                asked: early,
                proposed_at: None,
            },
        );
        let now = self.now;
        if let Some(p) = self.peers.get_mut(peer) {
            p.links.push(link);
            if early {
                p.requested_at = Some(now);
                p.said_not_yet = true;
            }
        }
        // Why a link is or is not proposed on is counted, never silent.
        out.push(DirectAction::Count {
            token: match path {
                PathKind::Forwarded { .. } => SEEN_FORWARDED,
                PathKind::Neighbour => SEEN_NEIGHBOUR,
                PathKind::Direct => SEEN_DIRECT,
                PathKind::Unknown => SEEN_UNKNOWN,
            },
        });
        out.push(DirectAction::PathIs { link, path });
        if path == PathKind::Direct {
            if matches!(
                self.phase_of(peer),
                Some(Phase::Idle | Phase::BackingOff { .. })
            ) {
                self.set_phase(peer, Phase::Direct { link });
                self.arm_recheck();
            }
            return;
        }
        if self.movable(link) {
            match self.phase_of(peer) {
                Some(Phase::Idle) => self.begin(peer, false, out),
                // The peer is back on a new link: its network may have
                // changed, which it has no other way to say.
                Some(Phase::BackingOff { .. })
                    if self.peers.get(peer).is_some_and(|p| p.links.len() == 1) =>
                {
                    self.fresh_start(peer);
                }
                _ => {}
            }
        }
    }

    /// A responder often holds no route to the peer when its link comes up, so
    /// the link's path is unknown. Once the route is here the link is like any
    /// other: proposed on if it is forwarded.
    fn path_read(&mut self, link: LinkHandle, path: PathKind, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        if l.path != PathKind::Unknown || path == PathKind::Unknown {
            return;
        }
        l.path = path;
        if is_forwarded(path) {
            l.relay = path;
        }
        let peer = l.peer.clone();
        out.push(DirectAction::Count {
            token: PATH_LEARNED,
        });
        out.push(DirectAction::PathIs { link, path });
        if is_forwarded(path) && matches!(self.phase_of(&peer), Some(Phase::Idle)) {
            self.begin(&peer, false, out);
        }
    }

    // ---- early ends of a wait

    /// When the peer may be proposed to on the link [`Self::begin`] would pick:
    /// after this node's own cooldown on it.
    fn cooled_at(&self, peer: &PeerRef) -> u64 {
        self.peers
            .get(peer)
            .and_then(|p| {
                p.links
                    .iter()
                    .filter(|l| self.movable(**l))
                    .min_by_key(|l| l.0)
            })
            .and_then(|l| self.links.get(l)?.proposed_at)
            .map_or(0, |t| {
                t.saturating_add(self.cfg.peer_cooldown_ms)
                    .saturating_add(COOLDOWN_MARGIN_MS)
            })
    }

    /// End the peer's wait at `at`, or when this node's cooldown is over if
    /// that is later. Never lengthens a wait.
    fn wait_until(&mut self, peer: &PeerRef, at: u64) {
        let at = at.max(self.cooled_at(peer));
        if let Some(Phase::BackingOff { until }) = self.phase_of(peer) {
            if at < until {
                self.set_phase(peer, Phase::BackingOff { until: at });
            }
        }
    }

    /// The path to `peer` is not the one its failures were on: forget them and
    /// try soon. Once per base window; a second change inside it is tried when
    /// the window ends, so a network that flaps costs one punch a window.
    fn fresh_start(&mut self, peer: &PeerRef) {
        let (now, base) = (self.now, self.cfg.retry_base_ms);
        if !matches!(self.phase_of(peer), Some(Phase::BackingOff { .. })) {
            return;
        }
        let spread = self.next_rand() % self.cfg.network_spread_ms.max(1);
        let Some(p) = self.peers.get_mut(peer) else {
            return;
        };
        p.attempts = 0;
        let from = match p.released_at {
            Some(t) if now.saturating_sub(t) < base => t.saturating_add(base),
            _ => {
                p.released_at = Some(now);
                now
            }
        };
        self.wait_until(peer, from.saturating_add(spread));
    }

    fn network_changed(&mut self) {
        self.network_at = Some(self.now);
        let peers: Vec<PeerRef> = self.peers.keys().cloned().collect();
        for p in peers {
            self.fresh_start(&p);
        }
    }

    /// Start the sequence for `peer` on its lowest-handle forwarded link.
    /// The initiator asks the store at once; the responder yields first.
    /// `retry` marks a retry, so a refusal is counted as a dropped retry.
    fn begin(&mut self, peer: &PeerRef, retry: bool, out: &mut Vec<DirectAction>) {
        let Some(p) = self.peers.get(peer) else {
            return;
        };
        if !matches!(p.phase, Phase::Idle) {
            return;
        }
        let link = p
            .links
            .iter()
            .copied()
            .filter(|l| self.movable(*l) && !self.held.contains_key(l))
            .min_by_key(|l| l.0);
        let Some(link) = link else {
            return;
        };
        if !self.cfg.proposing {
            return;
        }
        if !self.cfg.has_facilitator {
            out.push(DirectAction::Count {
                token: OFF_NO_FACILITATOR,
            });
            return;
        }
        let initiator = self.links.get(&link).is_some_and(|l| l.initiator);
        // The peer proposed to this node and was refused or held (it waits
        // for this node's person): its transport refuses a proposal from here
        // until its cooldown is over, as busy. Wait that out, then propose at
        // once, with no glare wait: the peer is backing off, not proposing.
        // Proposing into the cooldown cost a refusal and a 60 s retry, so a
        // link went direct a minute or two after the contact was accepted.
        // After a "not yet" there is no cooldown.
        let cooled = self
            .peers
            .get(peer)
            .and_then(|p| p.requested_at.map(|t| (t, p.said_not_yet)))
            .filter(|(t, _)| self.now.saturating_sub(*t) < self.cfg.retry_cap_ms)
            .map(|(t, lifted)| {
                let cooldown = if lifted {
                    0
                } else {
                    self.cfg.peer_cooldown_ms + COOLDOWN_MARGIN_MS
                };
                t.saturating_add(cooldown)
            });
        if let Some(not_before) = cooled {
            if not_before > self.now {
                out.push(DirectAction::Count {
                    token: WAIT_PEER_COOLDOWN,
                });
                self.set_phase(
                    peer,
                    Phase::Yielding {
                        link,
                        since: self.now,
                        until: not_before,
                    },
                );
                return;
            }
        }
        if initiator || cooled.is_some() {
            self.set_phase(
                peer,
                Phase::Asking {
                    link,
                    retry,
                    reask_at: None,
                },
            );
            out.push(DirectAction::AskStanding { peer: peer.clone() });
        } else {
            let wait = self.jitter(self.cfg.glare_wait_ms);
            self.set_phase(
                peer,
                Phase::Yielding {
                    link,
                    since: self.now,
                    until: self.now.saturating_add(wait),
                },
            );
        }
    }

    fn closed(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        self.held.remove(&link);
        self.early.retain(|l| *l != link);
        let Some(l) = self.links.remove(&link) else {
            return;
        };
        let peer = l.peer;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        p.links.retain(|x| *x != link);
        // Another link to the peer may run over the path this one was punched
        // onto: it has the path from now on, and the peer sees this node's
        // address as before. So its standing is asked on, and lost standing
        // ends the path.
        let heir = p
            .links
            .iter()
            .copied()
            .filter(|x| {
                self.links
                    .get(x)
                    .is_some_and(|l| l.path == PathKind::Direct)
            })
            .min_by_key(|x| x.0);
        if let (Phase::Direct { link: pl }, Some(heir)) = (p.phase, heir) {
            if pl == link {
                self.set_phase(&peer, Phase::Direct { link: heir });
                self.arm_recheck();
                return;
            }
        }
        match p.phase {
            Phase::Direct { link: pl }
            | Phase::Proposing { link: pl, .. }
            | Phase::Accepting { link: pl, .. }
                if pl == link =>
            {
                // D12: the punched interface went with its last link. A new link
                // carries no cooldown, so the peer is forgotten at once, once
                // per base window; a second close inside it backs off by base.
                let base = self.cfg.retry_base_ms;
                let now = self.now;
                let second = p.released_at.is_some_and(|t| now.saturating_sub(t) < base);
                p.attempts = 0;
                p.last_failure = None;
                if second {
                    let until = now.saturating_add(self.jitter(base));
                    self.set_phase(&peer, Phase::BackingOff { until });
                } else {
                    if let Some(p) = self.peers.get_mut(&peer) {
                        p.released_at = Some(now);
                    }
                    self.set_phase(&peer, Phase::Idle);
                }
            }
            Phase::Asking { link: pl, .. } | Phase::Yielding { link: pl, .. } if pl == link => {
                self.set_phase(&peer, Phase::Idle);
            }
            _ => {}
        }
        // Another forwarded link of the peer, if the dialler kept one.
        if matches!(self.phase_of(&peer), Some(Phase::Idle)) {
            self.begin(&peer, false, out);
        }
    }

    fn requested(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        if self.held.contains_key(&link) {
            return;
        }
        let Some(peer) = self.peer_of(link) else {
            out.push(DirectAction::Count {
                token: REQUEST_UNATTRIBUTED,
            });
            if !self.early.contains(&link) {
                if self.early.len() >= self.cfg.max_held_requests {
                    self.early.pop_front();
                }
                self.early.push_back(link);
            }
            out.push(DirectAction::Answer {
                link,
                verdict: Verdict::NotYet,
                why: Some(REQUEST_UNATTRIBUTED),
            });
            return;
        };
        // The peer proposed now, so its transport refuses ours for its
        // cooldown, whatever this node answers.
        let now = self.now;
        if let Some(p) = self.peers.get_mut(&peer) {
            p.requested_at = Some(now);
            p.said_not_yet = false;
        }
        if !self.cfg.accepting {
            out.push(DirectAction::Count {
                token: REQUEST_REFUSED_OFF,
            });
            out.push(DirectAction::Answer {
                link,
                verdict: Verdict::Reject,
                why: Some(REQUEST_REFUSED_OFF),
            });
            return;
        }
        if !self.cfg.has_facilitator {
            out.push(DirectAction::Count {
                token: REQUEST_NO_FACILITATOR,
            });
            out.push(DirectAction::Answer {
                link,
                verdict: Verdict::Reject,
                why: Some(REQUEST_NO_FACILITATOR),
            });
            return;
        }
        // One proposal per peer in flight, and no request on a path already
        // direct: the layer would refuse a crossed one itself.
        let busy = matches!(
            self.phase_of(&peer),
            Some(Phase::Proposing { .. } | Phase::Accepting { .. } | Phase::Direct { .. })
        );
        // A link this node KNOWS is a neighbour's or already direct has
        // nothing to move. A link whose path it does not know is not that: a
        // responder often holds no path to the proposer in the first seconds
        // of a link, and refusing it as busy cost the proposer a doubled
        // backoff for a link that could go direct.
        let path = self.links.get(&link).map(|l| l.path);
        let nothing_to_move = matches!(path, Some(PathKind::Neighbour | PathKind::Direct));
        if busy || nothing_to_move {
            out.push(DirectAction::Count {
                token: REQUEST_BUSY,
            });
            out.push(DirectAction::Answer {
                link,
                verdict: Verdict::Reject,
                why: Some(REQUEST_BUSY),
            });
            return;
        }
        if path == Some(PathKind::Unknown) {
            out.push(DirectAction::Count {
                token: REQUEST_PATH_UNKNOWN,
            });
            if let Some(l) = self.links.get_mut(&link) {
                l.asked = true;
            }
        }
        if self.held.len() >= self.cfg.max_held_requests {
            out.push(DirectAction::Count { token: HELD_FULL });
            out.push(DirectAction::Answer {
                link,
                verdict: Verdict::Reject,
                why: Some(HELD_FULL),
            });
            return;
        }
        // The initiator's REQUEST arrived: this node's yield is over, and the
        // upgrade is the peer's to run.
        self.set_phase(
            &peer,
            Phase::Accepting {
                link,
                since: self.now,
            },
        );
        self.held.insert(
            link,
            Held {
                peer: peer.clone(),
                deadline: self.now.saturating_add(self.cfg.standing_wait_ms),
                next_poll: self.now.saturating_add(self.cfg.standing_poll_ms),
                last: Standing::Waiting,
            },
        );
        out.push(DirectAction::AskStanding { peer });
    }

    fn up(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            out.push(DirectAction::Count {
                token: EVENT_UNKNOWN_LINK,
            });
            return;
        };
        l.path = PathKind::Direct;
        let peer = l.peer.clone();
        if l.guard_until.take().is_some() {
            out.push(DirectAction::Guard { link, on: false });
        }
        self.held.remove(&link);
        if let Some(p) = self.peers.get_mut(&peer) {
            p.attempts = 0;
            p.last_failure = None;
        }
        self.set_phase(&peer, Phase::Direct { link });
        self.arm_recheck();
        out.push(DirectAction::PathIs {
            link,
            path: PathKind::Direct,
        });
        // `DirectNotify`: a link going direct is a standing event.
        out.push(DirectAction::AskStanding { peer });
    }

    /// The retry delay for `failure` after `attempts` failures, and whether
    /// the failure counts as an attempt (a wait is not a failure).
    fn delay_for(&self, failure: DirectFailure, attempts: u32) -> (u64, bool) {
        let base = self.cfg.retry_base_ms;
        match failure {
            DirectFailure::PunchMissed if attempts + 1 < PUNCH_TRIES => (base, true),
            DirectFailure::PunchFailed | DirectFailure::PunchMissed => {
                (self.cfg.punch_failed_ms, true)
            }
            // Busy is "not now" (an upgrade in flight, or the peer's proposal
            // cooldown): not a refusal, never doubled.
            DirectFailure::Glare
            | DirectFailure::Rejected(REJECT_BUSY)
            | DirectFailure::Ended(_) => (base, false),
            _ => {
                let factor = 1u64.checked_shl(attempts.min(16)).unwrap_or(u64::MAX);
                (base.saturating_mul(factor).min(self.cfg.retry_cap_ms), true)
            }
        }
    }

    fn failed(&mut self, link: LinkHandle, failure: DirectFailure, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            out.push(DirectAction::Count {
                token: EVENT_UNKNOWN_LINK,
            });
            return;
        };
        let peer = l.peer.clone();
        if failure == DirectFailure::Rejected(REJECT_NOT_YET) {
            // This end's transport has lifted its cooldown as well.
            l.proposed_at = None;
        }
        if l.guard_until.take().is_some() {
            out.push(DirectAction::Guard { link, on: false });
        }
        out.push(DirectAction::Count {
            token: failure.token(),
        });
        self.held.remove(&link);
        let mine = matches!(
            self.phase_of(&peer),
            Some(Phase::Proposing { link: pl, .. } | Phase::Accepting { link: pl, .. }) if pl == link
        );
        if !mine {
            return;
        }
        // The network changed while the try ran: it failed on a path that is
        // gone, which is no reason to wait out the hour of a failed punch.
        let began = match self.phase_of(&peer) {
            Some(Phase::Proposing { since, .. } | Phase::Accepting { since, .. }) => since,
            _ => self.now,
        };
        let crossed = self.network_at.is_some_and(|t| t >= began);
        self.back_off(&peer, failure);
        if crossed {
            out.push(DirectAction::Count {
                token: WAKE_NETWORK,
            });
            self.fresh_start(&peer);
        }
    }

    fn back_off(&mut self, peer: &PeerRef, failure: DirectFailure) {
        let attempts = self.peers.get(peer).map_or(0, |p| p.attempts);
        let (delay, counts) = self.delay_for(failure, attempts);
        let until = self.now.saturating_add(self.jitter(delay));
        if let Some(p) = self.peers.get_mut(peer) {
            if counts {
                p.attempts = p.attempts.saturating_add(1);
            }
            p.last_failure = Some(failure);
        }
        self.set_phase(peer, Phase::BackingOff { until });
    }

    fn down(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            out.push(DirectAction::Count {
                token: EVENT_UNKNOWN_LINK,
            });
            return;
        };
        // Back on the relayed path it came from (a forwarded link, so more
        // than one hop).
        let path = l.relay;
        let was_direct = l.path == PathKind::Direct;
        l.path = path;
        let peer = l.peer.clone();
        out.push(DirectAction::PathIs { link, path });
        if !was_direct {
            return;
        }
        if matches!(self.phase_of(&peer), Some(Phase::Direct { link: pl }) if pl == link) {
            // A lost path: the base, attempts reset to zero.
            let until = self.now.saturating_add(self.jitter(self.cfg.retry_base_ms));
            if let Some(p) = self.peers.get_mut(&peer) {
                p.attempts = 0;
                p.last_failure = None;
            }
            self.set_phase(&peer, Phase::BackingOff { until });
        } else if matches!(self.phase_of(&peer), Some(Phase::Idle)) {
            // Retired for lost standing: the retire is done; read the
            // predicate again before anything is proposed.
            self.begin(&peer, true, out);
        }
    }

    fn propose_refused(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        let peer = l.peer.clone();
        if l.guard_until.take().is_some() {
            out.push(DirectAction::Guard { link, on: false });
        }
        out.push(DirectAction::Count {
            token: PROPOSE_REFUSED,
        });
        if matches!(self.phase_of(&peer), Some(Phase::Proposing { link: pl, .. }) if pl == link) {
            // Cooldown or busy is not a failure: the base, no doubling.
            self.back_off(&peer, DirectFailure::Glare);
        }
    }

    fn stalled(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        let Some(l) = self.links.get(&link) else {
            out.push(DirectAction::Count {
                token: EVENT_UNKNOWN_LINK,
            });
            return;
        };
        if l.path != PathKind::Direct {
            out.push(DirectAction::Count {
                token: STALL_NOT_DIRECT,
            });
            return;
        }
        let peer = l.peer.clone();
        out.push(DirectAction::Retire {
            link,
            token: RETIRED_STALLED,
        });
        // The path is lost: the base, attempts reset. `Down` follows.
        let until = self.now.saturating_add(self.jitter(self.cfg.retry_base_ms));
        if let Some(p) = self.peers.get_mut(&peer) {
            p.attempts = 0;
            p.last_failure = None;
        }
        self.set_phase(&peer, Phase::BackingOff { until });
    }

    // ---- standing

    fn standing(&mut self, peer: &PeerRef, answer: Standing, out: &mut Vec<DirectAction>) {
        let Some(phase) = self.phase_of(peer) else {
            return;
        };
        let now = self.now;
        let mut turned = false;
        if let Some(p) = self.peers.get_mut(peer) {
            turned = answer == Standing::Yes
                && matches!(p.last_answer, Some(Standing::No | Standing::Waiting));
            p.last_answer = Some(answer);
            match answer {
                Standing::Yes => p.waiting_since = None,
                Standing::Waiting => {
                    p.waiting_since.get_or_insert(now);
                }
                Standing::No => {}
            }
        }
        match phase {
            Phase::BackingOff { .. } if turned => {
                out.push(DirectAction::Count {
                    token: WAKE_STANDING,
                });
                self.wait_until(peer, now);
            }
            Phase::Asking {
                link,
                retry,
                reask_at: _,
            } => {
                let ok = self.movable(link);
                match answer {
                    _ if !ok => self.set_phase(peer, Phase::Idle),
                    Standing::Yes => self.propose(peer, link, out),
                    Standing::No => {
                        out.push(DirectAction::Count {
                            token: if retry {
                                RETRY_DROPPED_NO_STANDING
                            } else {
                                SKIPPED_NO_STANDING
                            },
                        });
                        self.set_phase(peer, Phase::Idle);
                    }
                    Standing::Waiting => {
                        out.push(DirectAction::Count {
                            token: STANDING_WAITING,
                        });
                        let at = self.now.saturating_add(self.cfg.standing_recheck_ms);
                        self.set_phase(
                            peer,
                            Phase::Asking {
                                link,
                                retry,
                                reask_at: Some(at),
                            },
                        );
                    }
                }
            }
            Phase::Direct { link }
            | Phase::Proposing { link, .. }
            | Phase::Accepting { link, .. } => {
                self.reconcile(peer, link, phase, answer, out);
            }
            _ => {}
        }
        // Held requests of this peer take the answer too.
        let mut held: Vec<LinkHandle> = self
            .held
            .iter()
            .filter(|(_, h)| h.peer == *peer)
            .map(|(l, _)| *l)
            .collect();
        held.sort_by_key(|l| l.0);
        for link in held {
            if let Some(h) = self.held.get_mut(&link) {
                h.last = answer;
            }
            if answer == Standing::Yes {
                self.accept(peer, link, out);
            }
        }
    }

    /// D8: hand escalation only when it changes.
    fn escalate(&mut self, link: LinkHandle, allowed: bool, out: &mut Vec<DirectAction>) {
        if let Some(l) = self.links.get_mut(&link) {
            if l.escalation != allowed {
                l.escalation = allowed;
                out.push(DirectAction::SetEscalation { link, allowed });
            }
        }
    }

    fn guard_on_for(&mut self, link: LinkHandle, out: &mut Vec<DirectAction>) {
        let until = self.now.saturating_add(self.cfg.upgrade_guard_ms);
        if let Some(l) = self.links.get_mut(&link) {
            l.guard_until = Some(until);
        }
        out.push(DirectAction::Guard { link, on: true });
    }

    fn propose(&mut self, peer: &PeerRef, link: LinkHandle, out: &mut Vec<DirectAction>) {
        self.escalate(link, true, out);
        self.guard_on_for(link, out);
        let now = self.now;
        if let Some(l) = self.links.get_mut(&link) {
            l.proposed_at = Some(now);
        }
        out.push(DirectAction::Propose { link });
        self.set_phase(
            peer,
            Phase::Proposing {
                link,
                since: self.now,
            },
        );
    }

    fn accept(&mut self, peer: &PeerRef, link: LinkHandle, out: &mut Vec<DirectAction>) {
        self.held.remove(&link);
        self.escalate(link, true, out);
        self.guard_on_for(link, out);
        out.push(DirectAction::Answer {
            link,
            verdict: Verdict::Accept,
            why: None,
        });
        self.set_phase(
            peer,
            Phase::Accepting {
                link,
                since: self.now,
            },
        );
    }

    /// D9: a re-read answer for a peer with a path direct or in flight.
    fn reconcile(
        &mut self,
        peer: &PeerRef,
        link: LinkHandle,
        phase: Phase,
        answer: Standing,
        out: &mut Vec<DirectAction>,
    ) {
        match answer {
            Standing::Yes => {
                // A request still held is accepted by the held-request pass.
                if !self.held.contains_key(&link) {
                    self.escalate(link, true, out);
                }
            }
            // Never a yes and never a lasting no: the link stays for
            // `waiting_max_ms` (`pump_waiting`).
            Standing::Waiting => {}
            Standing::No => {
                // A held request waits out its window (the peer may be joining
                // a room); everything else loses the address now.
                if self.held.contains_key(&link) {
                    return;
                }
                self.escalate(link, false, out);
                if matches!(phase, Phase::Direct { .. }) {
                    out.push(DirectAction::Retire {
                        link,
                        token: RETIRED_NO_STANDING,
                    });
                    // Retired: nothing is retried until the predicate holds.
                    self.set_phase(peer, Phase::Idle);
                } else {
                    // The probe takes seconds: the address must not follow a
                    // yes that has ended.
                    out.push(DirectAction::Count {
                        token: ENDED_NO_STANDING,
                    });
                    out.push(DirectAction::End { link });
                    self.set_phase(peer, Phase::Idle);
                }
            }
        }
    }

    fn standing_changed(&mut self, peer: Option<PeerRef>, out: &mut Vec<DirectAction>) {
        let targets: Vec<PeerRef> = match peer {
            Some(p) => vec![p],
            None => self.peers.keys().cloned().collect(),
        };
        let mut asked: Vec<PeerRef> = Vec::new();
        for p in targets {
            let Some(phase) = self.phase_of(&p) else {
                continue;
            };
            match phase {
                Phase::Idle => {
                    // A `No` left it idle: read it again.
                    self.begin(&p, false, out);
                }
                Phase::Asking { .. }
                | Phase::Proposing { .. }
                | Phase::Direct { .. }
                | Phase::Accepting { .. }
                | Phase::BackingOff { .. } => {
                    if !asked.contains(&p) {
                        asked.push(p.clone());
                        out.push(DirectAction::AskStanding { peer: p.clone() });
                    }
                }
                // It asks by itself when the yield ends.
                Phase::Yielding { .. } => {}
            }
        }
    }

    fn arm_recheck(&mut self) {
        if self.next_recheck.is_none() {
            self.next_recheck = Some(self.now.saturating_add(self.cfg.standing_recheck_ms));
        }
    }

    // ---- timers

    fn pump(&mut self, out: &mut Vec<DirectAction>) {
        let now = self.now;
        // The guard is off by its bound, whatever happens.
        let mut links: Vec<LinkHandle> = self.links.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for link in links {
            if let Some(l) = self.links.get_mut(&link) {
                if l.guard_until.is_some_and(|t| t <= now) {
                    l.guard_until = None;
                    out.push(DirectAction::Guard { link, on: false });
                    out.push(DirectAction::Count {
                        token: GUARD_EXPIRED,
                    });
                }
            }
        }
        // Per-peer timers, in peer order.
        let due: Vec<PeerRef> = self
            .peers
            .iter()
            .filter(|(_, p)| match p.phase {
                Phase::Asking { reask_at, .. } => reask_at.is_some_and(|t| t <= now),
                Phase::Proposing { since, .. } | Phase::Accepting { since, .. } => {
                    since.saturating_add(self.cfg.proposal_stale_ms) <= now
                }
                Phase::Yielding { until, .. } | Phase::BackingOff { until } => until <= now,
                Phase::Idle | Phase::Direct { .. } => false,
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut asked: Vec<PeerRef> = Vec::new();
        for peer in due {
            let Some(phase) = self.phase_of(&peer) else {
                continue;
            };
            match phase {
                Phase::Yielding { link, .. } => {
                    // The initiator did not propose in time: this end does.
                    let ok = self.movable(link);
                    if ok {
                        let retry = self
                            .peers
                            .get(&peer)
                            .is_some_and(|p| p.last_failure.is_some());
                        self.set_phase(
                            &peer,
                            Phase::Asking {
                                link,
                                retry,
                                reask_at: None,
                            },
                        );
                        asked.push(peer.clone());
                        out.push(DirectAction::AskStanding { peer });
                    } else {
                        self.set_phase(&peer, Phase::Idle);
                    }
                }
                Phase::Asking { link, retry, .. } => {
                    self.set_phase(
                        &peer,
                        Phase::Asking {
                            link,
                            retry,
                            reask_at: None,
                        },
                    );
                    asked.push(peer.clone());
                    out.push(DirectAction::AskStanding { peer });
                }
                Phase::Proposing { link, .. } | Phase::Accepting { link, .. } => {
                    out.push(DirectAction::Count {
                        token: PROPOSAL_STALE,
                    });
                    if let Some(l) = self.links.get_mut(&link) {
                        if l.guard_until.take().is_some() {
                            out.push(DirectAction::Guard { link, on: false });
                        }
                    }
                    self.held.remove(&link);
                    self.back_off(&peer, DirectFailure::Timeout);
                }
                Phase::BackingOff { .. } => {
                    self.set_phase(&peer, Phase::Idle);
                    self.begin(&peer, true, out);
                }
                Phase::Idle | Phase::Direct { .. } => {}
            }
        }
        self.pump_held(&mut asked, out);
        self.pump_waiting(out);
        self.pump_recheck(&mut asked, out);
    }

    fn pump_held(&mut self, asked: &mut Vec<PeerRef>, out: &mut Vec<DirectAction>) {
        let now = self.now;
        let mut links: Vec<LinkHandle> = self.held.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for link in links {
            let Some(h) = self.held.get(&link) else {
                continue;
            };
            if h.deadline <= now {
                let (peer, last) = (h.peer.clone(), h.last);
                self.held.remove(&link);
                let token = if last == Standing::Waiting {
                    REQUEST_NOT_YET
                } else {
                    REQUEST_REFUSED_NO_STANDING
                };
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.said_not_yet = true;
                }
                out.push(DirectAction::Count { token });
                out.push(DirectAction::Answer {
                    link,
                    verdict: Verdict::NotYet,
                    why: Some(token),
                });
                if matches!(self.phase_of(&peer), Some(Phase::Accepting { link: pl, .. }) if pl == link)
                {
                    self.set_phase(&peer, Phase::Idle);
                    self.begin(&peer, false, out);
                }
            } else if h.next_poll <= now {
                let peer = h.peer.clone();
                let poll = self.cfg.standing_poll_ms.max(1);
                if let Some(h) = self.held.get_mut(&link) {
                    h.next_poll = now.saturating_add(poll);
                }
                if !asked.contains(&peer) {
                    asked.push(peer.clone());
                    out.push(DirectAction::AskStanding { peer });
                }
            }
        }
    }

    /// A direct link whose last Yes is too long ago goes back to its relay. The
    /// peer is asked about on, and proposed to again on a Yes.
    fn pump_waiting(&mut self, out: &mut Vec<DirectAction>) {
        let now = self.now;
        let over: Vec<(PeerRef, LinkHandle)> = self
            .peers
            .iter()
            .filter_map(|(k, p)| match p.phase {
                Phase::Direct { link }
                    if p.waiting_since
                        .is_some_and(|t| now.saturating_sub(t) >= self.cfg.waiting_max_ms) =>
                {
                    Some((k.clone(), link))
                }
                _ => None,
            })
            .collect();
        for (peer, link) in over {
            self.escalate(link, false, out);
            out.push(DirectAction::Retire {
                link,
                token: RETIRED_STANDING_WAITING,
            });
            // `Down` follows, and asks the store again.
            self.set_phase(&peer, Phase::Idle);
        }
    }

    fn pump_recheck(&mut self, asked: &mut [PeerRef], out: &mut Vec<DirectAction>) {
        let direct: Vec<PeerRef> = self
            .peers
            .iter()
            .filter(|(_, p)| matches!(p.phase, Phase::Direct { .. }))
            .map(|(k, _)| k.clone())
            .collect();
        if direct.is_empty() {
            self.next_recheck = None;
            return;
        }
        if self.next_recheck.is_some_and(|t| t <= self.now) {
            self.next_recheck = Some(self.now.saturating_add(self.cfg.standing_recheck_ms));
            for peer in direct {
                if !asked.contains(&peer) {
                    out.push(DirectAction::AskStanding { peer });
                }
            }
        }
    }

    fn earliest(&self) -> Option<u64> {
        let mut at: Option<u64> = None;
        let mut note = |t: u64| at = Some(at.map_or(t, |a| a.min(t)));
        for l in self.links.values() {
            if let Some(t) = l.guard_until {
                note(t);
            }
        }
        for p in self.peers.values() {
            if let (Phase::Direct { .. }, Some(t)) = (p.phase, p.waiting_since) {
                note(t.saturating_add(self.cfg.waiting_max_ms));
            }
            match p.phase {
                Phase::Asking { reask_at, .. } => {
                    if let Some(t) = reask_at {
                        note(t);
                    }
                }
                Phase::Proposing { since, .. } | Phase::Accepting { since, .. } => {
                    note(since.saturating_add(self.cfg.proposal_stale_ms));
                }
                Phase::Yielding { until, .. } | Phase::BackingOff { until } => note(until),
                Phase::Idle | Phase::Direct { .. } => {}
            }
        }
        for h in self.held.values() {
            note(h.deadline.min(h.next_poll));
        }
        if let Some(t) = self.next_recheck {
            note(t);
        }
        at
    }
}

#[cfg(test)]
#[path = "direct/tests.rs"]
mod tests;
