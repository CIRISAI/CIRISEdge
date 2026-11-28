//! CIRISEdge#805 item 8 — a direct path between two call members behind NAT
//! (leviculum v0.30 direct links, leviculum#70).
//!
//! # What a direct link is, and what it is not
//!
//! leviculum's direct link MIGRATES an existing link: two nodes whose link runs
//! through a transport node learn their reflexive addresses from a facilitator,
//! swap them as channel signals on that link, and punch. On success the link
//! moves onto a new point-to-point UDP interface; on failure nothing changes;
//! when the punched interface later dies, the link returns to the interface it
//! left.
//!
//! An A/V leg is never that link. A/V legs dial a member's DERIVED address,
//! which is announce-suppressed (CC 5.4) and so never pathed: the dial is a
//! broadcast only a directly attached neighbour answers. An A/V link is always
//! one hop and never crosses a transport node, so nothing on it can be
//! proposed. That is why two NAT'd phones cannot call each other directly today
//! (#805 item 8).
//!
//! The link that DOES cross the transport node is the members' IDENTITY-plane
//! link (federation address, pathed). Upgrading it leaves a punched interface
//! between the two nodes, which makes them one-hop neighbours; the A/V dial's
//! broadcast then goes out on that interface too, and the A/V leg is a direct
//! link from birth. The derived address is still never announced or pathed.
//!
//! # Proposing is ON by default (v44), with the bundle's canonical as facilitator
//!
//! CC 5.4.6 (CIRISConstitution#132): "Where the endpoints can bring the link
//! direct ... the link MUST be brought direct and the forwarder drops out."
//! Bringing a NAT'd link direct needs a facilitator (a reflector that tells
//! this node its public address). [`DirectLinksConfig::default`] has
//! [`Proposing::On`] and no facilitator named: the host's init resolves one
//! from the baked genesis bundle's serve nodes (the canonical this node
//! bootstraps from, `CIRIS_DIRECT_LINK_FACILITATOR=bootstrap`'s meaning;
//! [`DirectLinksConfig::resolve_bundle_facilitator`]), under the same
//! CIRISEdge#661 gate as the baked dials, so a test node never probes the
//! production canonical. [`Proposing::Off`] is the operator's switch; a
//! config with proposing on and no facilitator resolved proposes nothing and
//! says so. Preferring the direct path once it can be had is the CC's rule,
//! not a preference: there is no "prefer direct" boolean to set wrong.
//!
//! **History.** Proposing was held OFF from 2026-10-31: a punch that
//! succeeded on one side only (Eric's desktop ↔ Francesco's node, both on
//! edge v43.3.0) left links dead one way until leviculum closed them. Eric's
//! conditions to turn it back on were leviculum#89 (the two-sided commit:
//! the link moves only after both sides succeed; v0.33 tightened the rule
//! to an address proven both ways) and CIRISEdge#926 (the Channel stall
//! guard: a link whose sends land nothing is closed and re-dialled, and a
//! punched one moved back to its relayed path). Both ship in v44, and
//! proposing is ON from v44 (Eric, 2026-11-04).
//!
//! Accepting is separate: by default only from a peer this node shares a room
//! with ([`DirectAccept::RoomPeers`]); [`DirectAccept::Off`] is the operator
//! override.
//!
//! # Glare (v44, leviculum#96)
//!
//! Two peers that both want a link direct propose on it within a round trip
//! of each other, and leviculum refuses a REQUEST that crosses its own
//! proposal on that link `REJECT_BUSY` before the host sees it, so both fail
//! and, with the same backoff, both retry together. Edge breaks the tie with
//! the link's direction, which both ends hold: only the link's INITIATOR
//! proposes on it; the responder yields ([`glare_verdict`]) and proposes
//! itself only after [`GLARE_WAIT`] without the initiator's proposal, on a
//! timer, so a peer that replied once still brings the link direct. Every
//! retry is jittered ±25 % ([`RETRY_JITTER`]) so a pair never stays in
//! lockstep. The in-leviculum half (a glare reason, the responder's session
//! dropped) is asked in leviculum#96.
//!
//! Only a send can yield: its proposal may ride the peer's link to this node
//! (CIRISEdge#920), and it waits on nothing. A call's dial proposes on a link
//! this node dialled (the identity lane's pool), so it is that link's initiator
//! and never yields; two members dialling each other propose on two links.
//!
//! The jitter reaches what edge schedules: a `Rejected` proposal, which
//! leviculum drops from its own retries. leviculum's background re-proposal
//! after a timeout or a failed punch runs on its fixed `RETRY_BACKOFF_MS`,
//! unjittered and past the tie-break; only a node that proposed retries, so it
//! takes a responder's [`GLARE_WAIT`] fallback for both ends to be on it.
//!
//! # An upgrade in flight starts no Resource (v44)
//!
//! The two ends of an upgrade do not move at the same instant. A side moves
//! when it holds the peer's COMPLETE, and moving lowers the link's MTU. A
//! Resource advertised to a peer that already moved is sized by the peer from
//! its lowered MTU, while the sender, still on the relay, cuts parts for the
//! old one; every part is refused, the transfer cannot finish, and leviculum
//! holds the sender's own move on that transfer with no deadline (agent run
//! 42157633553, leviculum's issue is the proper fix). So from the moment an
//! upgrade starts until its outcome, this node starts no Resource on that
//! link ([`DirectPathTracker::upgrade_in_flight`]): the identity pool hands
//! out another lane, and a send that already holds the link gets `Busy`, whose
//! path is the Channel and then a bounded retry, which ships once the link has
//! moved. Past that retry a by-key send dials and a pinned answer fails, for
//! its round to send again. Nothing here waits, and the upgrade needs no
//! Resource, so the guard cannot deadlock it. It ends at
//! [`UPGRADE_GUARD_BOUND`] whatever happened to the outcome.
//!
//! What it does not see:
//!
//! - leviculum's background re-proposal, which tells edge nothing until its
//!   outcome. The peer's side of one is guarded as any request is, this
//!   side's is not.
//! - a Resource that started before the upgrade did. Its advertisement went
//!   first, so the peer sized it before moving and it finishes; a transfer
//!   split into segments advertises each one, so a later segment can still
//!   meet a moved peer.
//! - a peer without this guard, which can wedge itself against this node.
//!
//! # Scope of a proposal
//!
//! Proposing reveals this node's public address to the peer, so edge proposes
//! only to a peer it shares a room with or that the host named a consented
//! contact (Eric 2026-10-30: "anyone who has consented to a contact request",
//! so a new contact's consent exchange collapses to direct at once), and only
//! on the identity link to it:
//!
//! - when it dials an A/V leg to a member of the call's group
//!   ([`crate::transport::reticulum::ReticulumTransport::open_av_link`]),
//!   waiting up to [`DIRECT_PATH_BUDGET`] for the outcome;
//! - after a send to a room peer or consented contact ships over a link that
//!   crosses a transport node (CIRISEdge#915), without waiting: later traffic
//!   rides the direct link once it is up.
//!
//! Nothing else proposes.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use leviculum_core::direct_link::{Failure, ProbeProtocol};
use leviculum_core::node::DirectLinkPolicy;
use leviculum_core::LinkId;

/// The most [`crate::transport::reticulum::ReticulumTransport::open_av_link`]
/// spends on a direct path before dialling the leg the way it would without
/// one: getting the identity link, the proposal, and its outcome, together.
/// Covers a facilitator probe plus leviculum's punch window.
pub const DIRECT_PATH_BUDGET: Duration = Duration::from_secs(20);

/// A proposal with no outcome after this long is treated as gone (its dial
/// was cancelled before the proposal was dispatched, or its event was lost),
/// so a peer can never be wedged `InFlight`.
pub const DIRECT_PROPOSING_STALE: Duration = Duration::from_secs(40);

/// v44 — the longest a leviculum upgrade session can run: every phase of the
/// proposing side at its deadline, end to end. No session of its own reaches
/// a `Timeout` later than this after it started, which is how edge tells a
/// [`held_failure`], and an upgrade with no outcome by then has released
/// [`DirectPathTracker::upgrade_in_flight`].
pub const UPGRADE_GUARD_BOUND: Duration = Duration::from_millis(
    leviculum_core::direct_link::session::DISCOVER_TIMEOUT_MS
        + leviculum_core::direct_link::session::PROPOSE_TIMEOUT_MS
        + leviculum_core::direct_link::session::READY_TIMEOUT_MS
        + leviculum_core::direct_link::session::PUNCH_TIMEOUT_MS
        + leviculum_core::direct_link::session::COMMIT_TIMEOUT_MS,
);

/// How long a record of an upgrade outlives its guard, so a hold that ended
/// late is still named. Past it the record goes, on the next upgrade: a link
/// that closes mid-session reports no outcome.
const UPGRADE_RECORD_TTL: Duration = Duration::from_mins(10);

/// The first retry after a proposal that timed out, failed its probe, or lost
/// its direct path: leviculum's own per-link proposal cooldown
/// (`PROPOSAL_COOLDOWN_MS`), so a retry is never refused as `CoolingDown`.
pub const DIRECT_RETRY_BASE: Duration =
    Duration::from_millis(leviculum_core::node::PROPOSAL_COOLDOWN_MS);

/// The longest a retryable failure backs off (the base doubles per attempt).
pub const DIRECT_RETRY_CAP: Duration = Duration::from_mins(30);

/// v44 — every retry is jittered by up to this fraction either way, so two
/// peers that failed together never retry in lockstep (the CI baseline's
/// glare: both proposing within 200 ms on every retry, 2 min then 4 min,
/// identical on both sides, each refusing the other `Rejected(2)`).
pub const RETRY_JITTER: f64 = 0.25;

/// v44 — how long a link's RESPONDER waits for the initiator's proposal
/// before proposing on that link itself (leviculum#96). leviculum refuses a
/// proposal that crosses its own on a link `REJECT_BUSY` before the host sees
/// it, so the tie is broken here: only the link's initiator proposes on it.
/// A responder facing a peer that never proposes (proposing off, an older
/// edge, or one that only sent before this node joined the room: #920) proposes
/// after this wait, jittered, on a timer: the send that yielded may be its last.
pub const GLARE_WAIT: Duration = Duration::from_secs(30);

/// A punch that failed means a NAT that maps per destination (symmetric NAT,
/// common on cellular). It does not change between calls, so the peer is not
/// asked again for an hour; a network change shows up as a new link anyway.
pub const DIRECT_PUNCH_FAILED_BACKOFF: Duration = Duration::from_hours(1);

/// [`direct_leg_stalled`]: this many consecutive `Congested` refusals on a
/// direct A/V leg mean its path is gone, not busy.
pub const DIRECT_LEG_CONGESTED_STREAK: u32 = 8;

/// [`direct_leg_stalled`]: this long without Channel progress on a direct A/V
/// leg means its path is gone. leviculum declares the punched interface dead
/// only after 120 s of silence, and a link Stale after two keepalives (60 s on
/// edge's pin): a call cannot wait for either.
pub const DIRECT_LEG_NO_PROGRESS: Duration = Duration::from_secs(2);

/// Who this node accepts a direct-link upgrade from.
///
/// Accepting sends this node's reflexive (public) address to the requesting
/// peer. A direct path is the MORE private one for the call itself (no relay
/// member sees its traffic, timing or volume), so the default accepts, but
/// only from a peer this node shares a room with: the only party that learns
/// the address is someone this node is already in a call or a room with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectAccept {
    /// Accept only from a peer that shares a room with this node, or that the
    /// host named a consented contact
    /// ([`crate::transport::reticulum::ReticulumTransport::should_accept_direct`]).
    /// leviculum asks edge per request (`AskHost`, leviculum#82): it holds
    /// the request, probes nothing and reveals nothing until edge answers.
    #[default]
    RoomPeers,
    /// The operator override: refuse every peer's upgrade request
    /// (leviculum's REJECT, reason POLICY).
    Off,
    /// Kept for the API. Since v45.3 it follows the one address predicate,
    /// as [`Self::RoomPeers`] does: a known peer that shares a room with this
    /// node or that it names as a contact, never while anonymous.
    IdentifiedOnly,
}

/// Whether this node proposes direct links at all (v44: on by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Proposing {
    /// Propose, with the configured facilitator or the bundle's canonical.
    #[default]
    On,
    /// The operator's switch: never propose, resolve no facilitator, and
    /// turn leviculum's background re-proposal off too.
    Off,
}

impl Proposing {
    /// Parse an operator's setting: `on` or `off`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// v45.1.7 — where [`DirectLinksConfig::resolve_facilitator`] found the
/// facilitator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FacilitatorSource {
    /// Proposing is off: none.
    ProposingOff,
    /// The host named it.
    Host,
    /// The genesis bundle's first serve node.
    Bundle,
    /// The first bootstrap peer the operator named.
    Bootstrap,
    /// Nowhere: nothing proposes.
    None,
}

impl FacilitatorSource {
    /// The log token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProposingOff => "proposing_off",
            Self::Host => "host",
            Self::Bundle => "bundle",
            Self::Bootstrap => "bootstrap",
            Self::None => "none",
        }
    }
}

/// CIRISEdge#805 item 8 — direct links for this node. The default proposes
/// ([`Proposing::On`]) with the facilitator the host's init resolves from
/// the genesis bundle ([`Self::resolve_bundle_facilitator`]), serves no
/// facilitator, and accepts from room peers only ([`DirectAccept::RoomPeers`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectLinksConfig {
    /// Whether this node proposes at all (v44 default: on).
    pub proposing: Proposing,
    /// The facilitator this node probes when it proposes, as `host:port`.
    /// `None` with proposing on: unresolved; the host's init fills it from
    /// the bundle, and a config that reaches the transport unresolved
    /// proposes nothing. `Some`: every A/V dial to a call member that is not
    /// already a one-hop neighbour proposes on the identity link to it
    /// (CC 5.4.6), as does a send to a room peer over a transport node.
    pub facilitator: Option<String>,
    /// v45.3 — the SECOND observer this node probes, from the same session
    /// socket, to classify its NAT (`host:port`, leviculum's `facilitator2`).
    /// Without one leviculum classifies nothing: no predicted ports, and the
    /// birthday spray only on its own-evidence fallback. `None` here is
    /// filled by the resolvers ([`Self::resolve_bundle_facilitator`],
    /// [`Self::resolve_facilitator`]) for a first observer known to serve
    /// the second port, the bundle's canonical at its dial port + 1
    /// ([`second_observer_of`]); a host may name one itself.
    pub facilitator2: Option<String>,
    /// Run a facilitator on this UDP port (a reachable node: a canonical or
    /// any transport node with a public address). A node that serves one
    /// also answers on the next UDP port, the second observer a prober
    /// derives from its dial (v45.3; `facilitator_second_port`).
    pub serve_facilitator: Option<u16>,
    /// Who this node accepts an upgrade from ([`DirectAccept`]; default room
    /// peers only).
    pub accept: DirectAccept,
}

impl DirectAccept {
    /// Parse an operator's setting: `room_peers`, `identified_only` or `off`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "room_peers" => Some(Self::RoomPeers),
            "identified_only" => Some(Self::IdentifiedOnly),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

impl DirectLinksConfig {
    /// Whether this node proposes at all: proposing on AND a facilitator to
    /// probe.
    #[must_use]
    pub fn proposes(&self) -> bool {
        self.proposing == Proposing::On && self.facilitator.is_some()
    }

    /// Why [`Self::proposes`] says no, as a `direct_link` key.
    #[must_use]
    pub fn off_label(&self) -> &'static str {
        if self.proposing == Proposing::On {
            crate::observability::DIRECT_LINK_OFF_NO_FACILITATOR
        } else {
            crate::observability::DIRECT_LINK_OFF_PROPOSING_OFF
        }
    }

    /// The facilitator the genesis bundle implies: the `ip` transport hint of
    /// the first baked serve node that carries one (falling through the list
    /// past serve nodes with no dial hint), host AND port. A canonical answers
    /// as a facilitator on UDP at its dial's own port (measured: CI run
    /// 41869107100, `108.61.242.236:4242`), so there is no second port to
    /// drift. `None` when the bundle names none.
    #[must_use]
    pub fn bundle_facilitator() -> Option<String> {
        crate::edge::baked_canonical_ip_dials()
            .into_iter()
            .map(|(_, addr)| addr.to_string())
            .next()
    }

    /// Fill an unnamed facilitator from the bundle when proposing is on and
    /// `baked_dials_allowed` (the CIRISEdge#661 gate: a node under a test
    /// trust root never touches the production canonical). `Off` resolves
    /// nothing. Logged either way.
    #[must_use]
    pub fn resolve_bundle_facilitator(mut self, baked_dials_allowed: bool) -> Self {
        match self.proposing {
            Proposing::Off => {
                self.facilitator = None;
                self.facilitator2 = None;
                tracing::info!("direct links: proposing OFF by the operator's setting");
            }
            Proposing::On if self.facilitator.is_some() => {
                if baked_dials_allowed {
                    self = self.with_second_observer(Self::bundle_facilitator().as_deref());
                }
            }
            Proposing::On if !baked_dials_allowed => {
                tracing::warn!(
                    "direct links: proposing on but no facilitator resolved: the baked \
                     canonical is not dialled here (history: CIRISEdge#661), so nothing proposes"
                );
            }
            Proposing::On => {
                self.facilitator = Self::bundle_facilitator();
                self = self.with_second_observer(Self::bundle_facilitator().as_deref());
                // No address in a log line: the source is the whole story.
                if self.facilitator.is_some() {
                    tracing::info!(
                        source = FacilitatorSource::Bundle.as_str(),
                        "direct links: facilitator resolved from the genesis bundle's first \
                         serve node (v44: proposing on by default)"
                    );
                } else {
                    tracing::warn!(
                        "direct links: proposing on but the genesis bundle names no serve \
                         node with a dial hint: nothing proposes"
                    );
                }
            }
        }
        self
    }

    /// v45.1.7 — fill an unnamed facilitator in the order a host that runs
    /// no compose of its own needs: the host-named one, else the bundle's
    /// (under the CIRISEdge#661 gate), else the FIRST of `bootstrap` (the
    /// operator's own bootstrap peers, which serve a facilitator on UDP at
    /// their TCP dial's port, as the server's compose assumes). An
    /// operator-named peer is not the baked canonical, so the #661 gate still
    /// holds under a test trust root. `Off` resolves nothing. Logged once, at
    /// INFO, with the source.
    #[must_use]
    pub fn resolve_facilitator(
        self,
        baked_dials_allowed: bool,
        bootstrap: &[std::net::SocketAddr],
    ) -> Self {
        let (out, source) =
            self.resolve_facilitator_from(baked_dials_allowed, Self::bundle_facilitator, bootstrap);
        // No address in a log line: the source class is what an operator acts
        // on, and the address itself is the host's own config.
        if out.facilitator.is_some() {
            tracing::info!(
                source = source.as_str(),
                second_observer = out.facilitator2.is_some(),
                "direct links: first observer (facilitator) resolved"
            );
        } else {
            tracing::info!(
                source = source.as_str(),
                proposing = ?out.proposing,
                "direct links: no facilitator, so nothing proposes"
            );
        }
        out
    }

    /// [`Self::resolve_facilitator`] with the bundle's facilitator read
    /// through `bundle` (only when the gate allows it), and its source
    /// returned rather than logged.
    #[must_use]
    pub fn resolve_facilitator_from(
        mut self,
        baked_dials_allowed: bool,
        bundle: impl FnOnce() -> Option<String>,
        bootstrap: &[std::net::SocketAddr],
    ) -> (Self, FacilitatorSource) {
        if self.proposing == Proposing::Off {
            self.facilitator = None;
            self.facilitator2 = None;
            return (self, FacilitatorSource::ProposingOff);
        }
        if self.facilitator.is_some() {
            // A host-named first observer that IS the bundle's canonical
            // serves the second port too; any other is not known to.
            if baked_dials_allowed && self.facilitator2.is_none() {
                self = self.with_second_observer(bundle().as_deref());
            }
            return (self, FacilitatorSource::Host);
        }
        if baked_dials_allowed {
            if let Some(f) = bundle() {
                self.facilitator = Some(f);
                let first = self.facilitator.clone();
                self = self.with_second_observer(first.as_deref());
                return (self, FacilitatorSource::Bundle);
            }
        }
        // A bootstrap peer's facilitator gets no second observer: an older
        // peer answers on its dial port only, and on leviculum
        // v0.34.0+ciris.4 a second observer that resolves but never answers
        // turns off the own-evidence birthday fallback (direct_link.rs, the
        // N1d gate), which is worse than having none.
        if let Some(first) = bootstrap.first() {
            self.facilitator = Some(first.to_string());
            return (self, FacilitatorSource::Bootstrap);
        }
        (self, FacilitatorSource::None)
    }

    /// The settings handed to `ReticulumNodeBuilder::direct_link`, always,
    /// so the node never runs on a leviculum default edge did not choose.
    #[must_use]
    pub fn leviculum_settings(&self) -> leviculum_std::direct_link::DirectLinkSettings {
        // `DirectLinkSettings` is #[non_exhaustive]: start from its default and
        // set every field edge chooses.
        let mut settings = leviculum_std::direct_link::DirectLinkSettings::default();
        settings.policy = match self.accept {
            // Asked per request, answered by `should_accept_direct`. v45.3:
            // `identified_only` is asked too, under the same predicate.
            DirectAccept::RoomPeers | DirectAccept::IdentifiedOnly => DirectLinkPolicy::AskHost,
            DirectAccept::Off => DirectLinkPolicy::Reject,
        };
        // Named, whether or not this node proposes: since leviculum
        // v0.34.0+ciris.4 a node ANSWERS a proposal only by probing a
        // facilitator of its own (it no longer probes one a peer names), so
        // holding it back from a node that does not propose made that node
        // refuse every proposal as unsupported. Proposing is edge's to start
        // (`proposes`), and leviculum's own background retry is off for a
        // node that does not propose.
        settings.facilitator.clone_from(&self.facilitator);
        settings.protocol = ProbeProtocol::Rnsp;
        settings.facilitator_port = self.serve_facilitator;
        // v45.3 — the second observer, probed from the same session socket:
        // two mappings of one socket toward two observers classify the NAT
        // (no NAT / endpoint-independent / endpoint-dependent), which is what
        // lets leviculum predict ports and open the birthday spray on
        // two-observer evidence. Only alongside a first observer.
        settings.facilitator2 = if self.facilitator.is_some() {
            self.facilitator2.clone()
        } else {
            None
        };
        settings.protocol2 = ProbeProtocol::Rnsp;
        // A serve seat answers on its dial port + 1 as well: the second
        // observer every prober of it derives (UDP, probes only).
        settings.facilitator_second_port = self.serve_facilitator.is_some();
        settings
    }

    /// v45.3 — name the second observer from `known_second_port_host`, the
    /// one first observer known to answer on its dial port + 1 (the bundle's
    /// canonical): when this node's first observer is that host and no
    /// second observer is named yet, the second is its dial port + 1. Anything
    /// else is left as it is.
    #[must_use]
    pub fn with_second_observer(mut self, known_second_port_host: Option<&str>) -> Self {
        if self.facilitator2.is_some() {
            return self;
        }
        if let (Some(first), Some(known)) = (self.facilitator.as_deref(), known_second_port_host) {
            if first == known {
                self.facilitator2 = second_observer_of(first);
            }
        }
        self
    }

    /// v45.3 — whether this node probes a second observer.
    #[must_use]
    pub fn has_second_observer(&self) -> bool {
        self.facilitator.is_some() && self.facilitator2.is_some()
    }
}

/// v45.3 — the second observer a facilitator at `dial` (`host:port`) answers
/// as: the same host, the next UDP port. `None` for a `dial` with no port, or
/// at port 65535.
#[must_use]
pub fn second_observer_of(dial: &str) -> Option<String> {
    let (host, port) = dial.rsplit_once(':')?;
    let next = port.parse::<u16>().ok()?.checked_add(1)?;
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}:{next}"))
}

/// When a peer may be proposed to again, after a proposal ended without a
/// direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectRetry {
    /// After this long.
    After(Duration),
}

/// The retry policy for a failed proposal, `attempts` failures in a row so far
/// (0 for the first), with `jitter` in `[-RETRY_JITTER, RETRY_JITTER]` (clamped)
/// applied to the wait.
#[must_use]
pub fn retry_after(failure: Failure, attempts: u32, jitter: f64) -> DirectRetry {
    let DirectRetry::After(base) = retry_base(failure, attempts);
    let j = if jitter.is_finite() {
        jitter.clamp(-RETRY_JITTER, RETRY_JITTER)
    } else {
        0.0
    };
    DirectRetry::After(base.mul_f64(1.0 + j))
}

/// A jitter draw in `[-RETRY_JITTER, RETRY_JITTER]` from the OS RNG (0 if it
/// cannot be read).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn jitter_draw() -> f64 {
    let mut b = [0u8; 2];
    if ciris_crypto::random::fill(&mut b).is_err() {
        return 0.0;
    }
    let unit = f64::from(u16::from_le_bytes(b)) / f64::from(u16::MAX);
    2.0f64.mul_add(RETRY_JITTER * unit, -RETRY_JITTER)
}

/// v44 — who proposes on a link when both ends want it direct
/// (leviculum#96).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlareVerdict {
    /// Propose now.
    Propose,
    /// Leave it to the link's initiator; propose only after [`GLARE_WAIT`].
    Yield,
}

/// The tie-break: the link's initiator proposes; the responder yields until
/// it has waited [`GLARE_WAIT`] since `waiting_since` for the initiator's
/// proposal. Pure, so it is a unit test.
#[must_use]
pub fn glare_verdict(
    initiator: bool,
    waiting_since: Option<Instant>,
    now: Instant,
) -> GlareVerdict {
    if initiator
        || waiting_since.is_some_and(|since| now.saturating_duration_since(since) >= GLARE_WAIT)
    {
        GlareVerdict::Propose
    } else {
        GlareVerdict::Yield
    }
}

/// The unjittered retry policy.
#[must_use]
fn retry_base(failure: Failure, attempts: u32) -> DirectRetry {
    match failure {
        Failure::PunchFailed => DirectRetry::After(DIRECT_PUNCH_FAILED_BACKOFF),
        // The peer's proposal won the tie and is running: nothing failed, so
        // the next ask costs no doubling (leviculum#96).
        Failure::Glare => DirectRetry::After(DIRECT_RETRY_BASE),
        // A refusal is retried like a timeout (CIRISEdge#920). Under the
        // default `RoomPeers` a peer refuses until it shares a room with this
        // node, and room setup is exactly when the first sends to it go out:
        // pinning the refusal to the link left a pair room relayed for good.
        // The backoff doubles, so a peer that refuses by policy (`Off`) is
        // asked rarely, not never.
        //
        // A path that was lost, held past its deadline or left by the peer
        // (leviculum#98) is a failed attempt like any other.
        Failure::Rejected(_)
        | Failure::Timeout
        | Failure::ProbeFailed
        | Failure::InterfaceLost
        | Failure::HeldTooLong
        | Failure::PeerFellBack => {
            let factor = 1u32.checked_shl(attempts.min(16)).unwrap_or(u32::MAX);
            DirectRetry::After(
                DIRECT_RETRY_BASE
                    .saturating_mul(factor)
                    .min(DIRECT_RETRY_CAP),
            )
        }
    }
}

/// THE accept rule for a peer's direct-link request, given whether the peer
/// shares a room with this node. One function, so the transport's
/// `should_accept_direct` and the event loop's answer cannot drift.
#[must_use]
pub const fn accepts_direct(accept: DirectAccept, shares_room: bool) -> bool {
    match accept {
        // v45.3 — one address predicate on both sides: `identified_only`
        // follows the room/contact rule, as `room_peers` does.
        DirectAccept::RoomPeers | DirectAccept::IdentifiedOnly => shares_room,
        DirectAccept::Off => false,
    }
}

/// How long a peer's direct-link request from a known peer with no standing
/// yet is held for that standing to arrive before it is refused: leviculum's
/// own hold ([`leviculum_core::node::ASK_HOST_TIMEOUT_MS`]) less a second, so
/// the answer is edge's and not leviculum's timeout. Two members joining one
/// call never join at the same instant, and the first one's dial proposes to
/// the second before the second's call is installed.
pub const DIRECT_STANDING_WAIT: Duration =
    Duration::from_millis(leviculum_core::node::ASK_HOST_TIMEOUT_MS.saturating_sub(1_000));

/// How often a held request looks again for the peer's standing.
pub const DIRECT_STANDING_POLL: Duration = Duration::from_millis(50);

/// Whether a request is held for standing rather than answered now: only
/// under [`DirectAccept::RoomPeers`] (or `IdentifiedOnly`, which follows it),
/// only from a peer the link is attributed to, and only while that peer has
/// no standing. `Off` does not read standing; an unattributed link can never
/// earn it.
#[must_use]
pub const fn waits_for_standing(accept: DirectAccept, peer_known: bool, shares_room: bool) -> bool {
    matches!(
        accept,
        DirectAccept::RoomPeers | DirectAccept::IdentifiedOnly
    ) && peer_known
        && !shares_room
}

/// The `direct_link` metric label of a failure.
#[must_use]
pub const fn failure_label(failure: Failure) -> &'static str {
    match failure {
        Failure::Rejected(_) => crate::observability::DIRECT_LINK_FAILED_REJECTED,
        Failure::ProbeFailed => crate::observability::DIRECT_LINK_FAILED_PROBE,
        Failure::Timeout => crate::observability::DIRECT_LINK_FAILED_TIMEOUT,
        Failure::PunchFailed => crate::observability::DIRECT_LINK_FAILED_PUNCH,
        Failure::Glare => crate::observability::DIRECT_LINK_FAILED_GLARE,
        Failure::InterfaceLost => crate::observability::DIRECT_LINK_FAILED_INTERFACE_LOST,
        Failure::HeldTooLong => crate::observability::DIRECT_LINK_FAILED_HELD,
        Failure::PeerFellBack => crate::observability::DIRECT_LINK_FAILED_PEER_FELL_BACK,
    }
}

/// v45.1 — what a [`DirectPath::Unavailable`] reason that is not a
/// proposal's outcome says about the attempt
/// ([`crate::transport::media_path::DirectAttempt`]).
#[must_use]
pub fn attempt_of_skip(reason: &str) -> crate::transport::media_path::DirectAttempt {
    use crate::transport::media_path::{DirectAttempt, NotProposed};
    match reason {
        "backing_off" => DirectAttempt::NotProposed(NotProposed::BackingOff),
        "yield_to_initiator" => DirectAttempt::NotProposed(NotProposed::Yielded),
        "propose_refused" => DirectAttempt::NotProposed(NotProposed::ProposeRefused),
        "no_link" => DirectAttempt::NotProposed(NotProposed::NoLink),
        // `pending`: a proposal runs with no outcome yet.
        _ => DirectAttempt::NoOutcome,
    }
}

/// Whether `failure`, on an upgrade that started `age` ago, is leviculum giving
/// up a HOLD rather than a session. A link whose punch landed waits on the
/// relay for a transfer to finish, with no deadline; the session ended when it
/// started waiting, and when the unused punched interface dies the failure
/// reads `Timeout`. A session's own `Timeout` cannot be this late.
#[must_use]
pub fn held_failure(failure: Failure, age: Duration) -> bool {
    matches!(failure, Failure::Timeout) && age >= UPGRADE_GUARD_BOUND
}

/// CIRISEdge#805 item 8 — THE liveness decision for a direct A/V leg: is its
/// path gone? `congested_streak` is the leg's consecutive `Congested`
/// refusals; `since_progress` is how long its Channel has made no progress.
///
/// One function, so the action it triggers
/// ([`crate::transport::reticulum::ReticulumTransport::fall_back_from_direct`])
/// retires the member's identity link off the punched interface (leviculum#83)
/// and closes the leg.
#[must_use]
pub fn direct_leg_stalled(congested_streak: u32, since_progress: Duration) -> bool {
    congested_streak >= DIRECT_LEG_CONGESTED_STREAK || since_progress >= DIRECT_LEG_NO_PROGRESS
}

/// Where a peer's direct path stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectPathState {
    /// A proposal is running on `link`.
    Proposing { link: LinkId },
    /// `link` runs over the punched `interface`.
    Direct { link: LinkId, interface: usize },
    /// The last proposal ended without a direct path.
    BackingOff,
}

/// Why a peer was not proposed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposeSkip {
    /// A proposal to this peer is already running.
    InFlight,
    /// The peer already has a direct path.
    AlreadyDirect,
    /// The last proposal failed and its backoff has not run out.
    BackingOff,
}

impl ProposeSkip {
    /// Stable token for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InFlight => "in_flight",
            Self::AlreadyDirect => "already_direct",
            Self::BackingOff => "backing_off",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Entry {
    Proposing {
        link: LinkId,
        channel_limit_before: Option<usize>,
        since: Instant,
    },
    Direct {
        link: LinkId,
        interface: usize,
    },
    BackingOff {
        until: Instant,
    },
}

/// Which side of an upgrade this node is on, for the guard's line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeSide {
    /// This node proposed.
    Proposer,
    /// A peer proposed and this node accepted.
    Acceptor,
}

impl UpgradeSide {
    /// Stable token for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposer => "proposer",
            Self::Acceptor => "acceptor",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Upgrade {
    side: UpgradeSide,
    since: Instant,
}

#[derive(Debug, Clone, Copy)]
struct PeerDirect {
    entry: Entry,
    /// Retryable failures in a row; reset by a direct path.
    attempts: u32,
    /// v45.1 — the failure of the last proposal that ended without a path,
    /// kept across the backoff it set so a dial that cannot propose still
    /// knows why ([`crate::transport::media_path::DirectPathFacts`]); cleared
    /// by a direct path or its loss.
    last_failure: Option<Failure>,
}

/// CIRISEdge#805 item 8 — the per-peer direct-path state machine and its retry
/// policy. Pure: every transition takes `now`, and nothing here touches the
/// node or a clock.
#[derive(Debug, Default)]
pub struct DirectPathTracker {
    peers: HashMap<String, PeerDirect>,
    /// The peer each tracked link belongs to (events name links).
    link_peer: HashMap<LinkId, String>,
    /// Upgrades with no outcome yet, by link, either side. By link and apart
    /// from `peers`: a peer holds one [`Entry`], and accepting on one link must
    /// neither replace its `Direct` or `Proposing` on another nor back it off
    /// when it fails.
    upgrades: HashMap<LinkId, Upgrade>,
    /// G8 — when each peer's direct path was last released for free by its
    /// link closing ([`Self::link_closed`]): one free re-punch per
    /// [`DIRECT_RETRY_BASE`], so a peer whose links keep dying (or that is
    /// gone) is asked at the ordinary pace, never in a storm.
    released: HashMap<String, Instant>,
}

impl DirectPathTracker {
    /// Whether `peer` may be proposed to on `link` now.
    ///
    /// # Errors
    /// The [`ProposeSkip`] that applies.
    /// `link` is the link a proposal would ride; whether to propose is a
    /// property of the peer, not of one link to it.
    pub fn admit(&self, peer: &str, link: LinkId, now: Instant) -> Result<(), ProposeSkip> {
        // Except that a link this node is accepting on is busy, and leviculum
        // would refuse the proposal and back the peer off for nothing.
        if self.upgrade_side(&link, now) == Some(UpgradeSide::Acceptor) {
            return Err(ProposeSkip::InFlight);
        }
        let Some(p) = self.peers.get(peer) else {
            return Ok(());
        };
        match p.entry {
            Entry::Proposing { since, .. }
                if now.saturating_duration_since(since) < DIRECT_PROPOSING_STALE =>
            {
                Err(ProposeSkip::InFlight)
            }
            Entry::Direct { .. } => Err(ProposeSkip::AlreadyDirect),
            Entry::BackingOff { until } if until > now => Err(ProposeSkip::BackingOff),
            // A proposal gone stale, or a backoff that ran out.
            Entry::Proposing { .. } | Entry::BackingOff { .. } => Ok(()),
        }
    }

    /// A proposal to `peer` started on `link` at `now`, whose Channel carried
    /// `channel_limit_before` bytes per message.
    pub fn proposed(
        &mut self,
        peer: &str,
        link: LinkId,
        channel_limit_before: Option<usize>,
        now: Instant,
    ) {
        let (attempts, last_failure) = self
            .peers
            .get(peer)
            .map_or((0, None), |p| (p.attempts, p.last_failure));
        self.note_upgrade(link, UpgradeSide::Proposer, now);
        self.link_peer.insert(link, peer.to_owned());
        self.peers.insert(
            peer.to_owned(),
            PeerDirect {
                entry: Entry::Proposing {
                    link,
                    channel_limit_before,
                    since: now,
                },
                attempts,
                last_failure,
            },
        );
    }

    /// leviculum refused to start the proposal (`CoolingDown`,
    /// `AlreadyUpgrading`, `ChannelBusy`, …): back off one base period.
    pub fn propose_refused(&mut self, peer: &str, link: LinkId, now: Instant) {
        self.upgrades.remove(&link);
        self.link_peer.remove(&link);
        let (attempts, last_failure) = self
            .peers
            .get(peer)
            .map_or((0, None), |p| (p.attempts, p.last_failure));
        self.peers.insert(
            peer.to_owned(),
            PeerDirect {
                entry: Entry::BackingOff {
                    until: now + DIRECT_RETRY_BASE,
                },
                attempts,
                last_failure,
            },
        );
    }

    /// `link` runs over the punched `interface`. `peer` is the attribution
    /// for a link this node did not propose on (the accepting side). Returns
    /// the peer and the Channel limit recorded when the proposal started.
    pub fn established(
        &mut self,
        link: LinkId,
        interface: usize,
        peer: Option<&str>,
    ) -> Option<(String, Option<usize>)> {
        self.upgrades.remove(&link);
        let peer = self
            .link_peer
            .get(&link)
            .cloned()
            .or_else(|| peer.map(str::to_owned))?;
        let before = match self.peers.get(&peer).map(|p| p.entry) {
            Some(Entry::Proposing {
                link: l,
                channel_limit_before,
                ..
            }) if l == link => channel_limit_before,
            _ => None,
        };
        self.link_peer.insert(link, peer.clone());
        self.peers.insert(
            peer.clone(),
            PeerDirect {
                entry: Entry::Direct { link, interface },
                attempts: 0,
                last_failure: None,
            },
        );
        Some((peer, before))
    }

    /// A proposal on `link` ended without a direct path. Returns the peer.
    /// `jitter` is the retry's draw ([`jitter_draw`]; 0 in tests).
    pub fn failed(
        &mut self,
        link: LinkId,
        failure: Failure,
        now: Instant,
        jitter: f64,
    ) -> Option<String> {
        self.upgrades.remove(&link);
        let peer = self.link_peer.remove(&link)?;
        let attempts = self.peers.get(&peer).map_or(0, |p| p.attempts);
        let DirectRetry::After(wait) = retry_after(failure, attempts, jitter);
        let entry = Entry::BackingOff { until: now + wait };
        self.peers.insert(
            peer.clone(),
            PeerDirect {
                entry,
                attempts: attempts.saturating_add(1),
                last_failure: Some(failure),
            },
        );
        Some(peer)
    }

    /// G8 — `link` itself closed (a Channel exhausted, a timeout, the peer's
    /// close). leviculum retires the punched interface with it
    /// (`direct_link_link_removed`), so a `Direct` or `Proposing` entry on it
    /// names nothing. The peer is forgotten, with no backoff: a new identity
    /// link carries no proposal cooldown (leviculum's is per link), so the
    /// next dial to the peer proposes at once instead of waiting out
    /// [`DIRECT_RETRY_BASE`] (the 60 s gaps of the 45.1.9 relay matrix).
    ///
    /// Bounded: the free release happens once per peer per
    /// [`DIRECT_RETRY_BASE`]; a second link close inside it backs the peer
    /// off by that base, as a lost path does. Releasing proposes nothing by
    /// itself: a proposal is only ever made by a dial (an A/V leg, or a send
    /// to a room peer, #915), and only over a NEW identity link, which a gone
    /// peer never completes (the dial ends `no_link`). Returns the peer, when
    /// the link was its entry's.
    pub fn link_closed(&mut self, link: LinkId, now: Instant) -> Option<String> {
        self.upgrades.remove(&link);
        let peer = self.link_peer.remove(&link)?;
        let held = self.peers.get(&peer).is_some_and(|p| {
            matches!(
                p.entry,
                Entry::Direct { link: l, .. } | Entry::Proposing { link: l, .. } if l == link
            )
        });
        if !held {
            return None;
        }
        self.released
            .retain(|_, t| now.saturating_duration_since(*t) < DIRECT_RETRY_BASE);
        if self.released.contains_key(&peer) {
            self.peers.insert(
                peer.clone(),
                PeerDirect {
                    entry: Entry::BackingOff {
                        until: now + DIRECT_RETRY_BASE,
                    },
                    attempts: 0,
                    last_failure: None,
                },
            );
        } else {
            self.peers.remove(&peer);
            self.released.insert(peer.clone(), now);
        }
        Some(peer)
    }

    /// `link`'s punched interface went down; the link is back on its relayed
    /// path (or closed). The peer may be asked again after the base period.
    pub fn lost(&mut self, link: LinkId, now: Instant) -> Option<String> {
        self.upgrades.remove(&link);
        let peer = self.link_peer.remove(&link)?;
        self.peers.insert(
            peer.clone(),
            PeerDirect {
                entry: Entry::BackingOff {
                    until: now + DIRECT_RETRY_BASE,
                },
                attempts: 0,
                last_failure: None,
            },
        );
        Some(peer)
    }

    /// This node accepted a peer's upgrade on `link`. Its outcome ends the
    /// guard as a proposal's does; an answer leviculum no longer wanted leaves
    /// it to [`UPGRADE_GUARD_BOUND`].
    pub fn accepted(&mut self, link: LinkId, now: Instant) {
        self.note_upgrade(link, UpgradeSide::Acceptor, now);
    }

    fn note_upgrade(&mut self, link: LinkId, side: UpgradeSide, now: Instant) {
        self.upgrades
            .retain(|_, u| now.saturating_duration_since(u.since) < UPGRADE_RECORD_TTL);
        self.upgrades.insert(link, Upgrade { side, since: now });
    }

    /// The side of the upgrade guarding `link` at `now`, if one is.
    #[must_use]
    pub fn upgrade_side(&self, link: &LinkId, now: Instant) -> Option<UpgradeSide> {
        self.upgrades
            .get(link)
            .filter(|u| now.saturating_duration_since(u.since) < UPGRADE_GUARD_BOUND)
            .map(|u| u.side)
    }

    /// Whether `link` has an upgrade in flight at `now`, so no Resource may
    /// start on it. From the proposal or the accept until the outcome, and
    /// never past [`UPGRADE_GUARD_BOUND`].
    #[must_use]
    pub fn upgrade_in_flight(&self, link: &LinkId, now: Instant) -> bool {
        self.upgrade_side(link, now).is_some()
    }

    /// [`held_failure`] for `link`'s upgrade, while its record stands.
    #[must_use]
    pub fn failure_was_a_hold(&self, link: &LinkId, failure: Failure, now: Instant) -> bool {
        self.upgrades
            .get(link)
            .is_some_and(|u| held_failure(failure, now.saturating_duration_since(u.since)))
    }

    /// G8 C — the punched interface `link` (a peer's identity link) rides,
    /// while its peer's direct path is `Direct` on that link.
    #[must_use]
    pub fn interface_of_link(&self, link: LinkId) -> Option<usize> {
        let peer = self.link_peer.get(&link)?;
        match self.peers.get(peer)?.entry {
            Entry::Direct { link: l, interface } if l == link => Some(interface),
            _ => None,
        }
    }

    /// Where `peer`'s direct path stands, if it was ever proposed to.
    #[must_use]
    pub fn state(&self, peer: &str) -> Option<DirectPathState> {
        self.peers.get(peer).map(|p| match p.entry {
            Entry::Proposing { link, .. } => DirectPathState::Proposing { link },
            Entry::Direct { link, interface } => DirectPathState::Direct { link, interface },
            Entry::BackingOff { .. } => DirectPathState::BackingOff,
        })
    }

    /// v45.1.7 — every punched interface a direct path rides now. A link
    /// BORN on one (a call leg dialled after the identity link moved, its
    /// path learned through the punched interface) was never moved onto it,
    /// so leviculum's `direct_link_interface` does not name it; its
    /// interface index is one of these.
    #[must_use]
    pub fn punched_interfaces(&self) -> Vec<usize> {
        self.peers
            .values()
            .filter_map(|p| match p.entry {
                Entry::Direct { interface, .. } => Some(interface),
                _ => None,
            })
            .collect()
    }

    /// v45.1 — the failure of `peer`'s last proposal that ended without a
    /// path, while no path has come since.
    #[must_use]
    pub fn last_failure(&self, peer: &str) -> Option<Failure> {
        self.peers.get(peer).and_then(|p| p.last_failure)
    }

    /// v45.1 — how long until `peer` may be proposed to again, while a
    /// backoff runs.
    #[must_use]
    pub fn backoff_remaining(&self, peer: &str, now: Instant) -> Option<Duration> {
        match self.peers.get(peer)?.entry {
            Entry::BackingOff { until } if until > now => Some(until - now),
            _ => None,
        }
    }

    /// v45.1 — `peer`'s failed proposals in a row.
    #[must_use]
    pub fn attempts(&self, peer: &str) -> u32 {
        self.peers.get(peer).map_or(0, |p| p.attempts)
    }

    /// Test seam: forget `peer`'s backoff, so the next dial proposes. The
    /// failure on record stays.
    pub fn clear_backoff_for_test(&mut self, peer: &str) {
        if let Some(p) = self.peers.get_mut(peer) {
            if matches!(p.entry, Entry::BackingOff { .. }) {
                p.entry = Entry::BackingOff {
                    until: Instant::now(),
                };
            }
        }
    }

    /// Peers with a direct path now (the `direct_links_active` gauge).
    #[must_use]
    pub fn direct_count(&self) -> usize {
        self.peers
            .values()
            .filter(|p| matches!(p.entry, Entry::Direct { .. }))
            .count()
    }
}

/// What happened to a direct path, for a host (and, with CIRISEdge#805 item 5,
/// the `Call`) to react to. Broadcast by
/// [`crate::transport::reticulum::ReticulumTransport::subscribe_direct_path_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectPathEvent {
    /// A link moved onto a punched interface. leviculum lowers a link's MTU to
    /// 1400 on the move and never raises it, so `channel_limit_after` can be
    /// below `channel_limit_before` (CIRISEdge#720: a call's chunk budget is
    /// the minimum over its legs; item 5's `CallEvent::BudgetChanged` is
    /// computed from these limits).
    Established {
        peer: Option<String>,
        link_id: [u8; 16],
        interface: usize,
        proposed: bool,
        channel_limit_before: Option<usize>,
        channel_limit_after: Option<usize>,
    },
    /// A proposal ended without a direct path; the link is untouched.
    Failed {
        peer: Option<String>,
        link_id: [u8; 16],
        reason: &'static str,
        proposed: bool,
    },
    /// A peer asked this node to take a link direct, and this node answered.
    /// `peer` is `None` when the link is not attributed to a known peer
    /// (always refused).
    Requested {
        peer: Option<String>,
        link_id: [u8; 16],
        accepted: bool,
    },
    /// A punched interface went down; the link is back on its relayed path.
    Lost {
        peer: Option<String>,
        link_id: [u8; 16],
        interface: usize,
    },
}

/// What a proposal came to, for the dial waiting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectOutcome {
    Established { interface: usize },
    Failed(Failure),
    Lost,
}

/// CIRISEdge#805 item 8 — a hold on a direct path. The punched interface
/// lives exactly as long as the identity link it was punched for (leviculum
/// tears the interface down when that link closes), so while any guard is
/// held that link is exempt from the idle-pool reaper. Dropping the last
/// guard returns the link to the pool's ordinary idle rules.
#[derive(Debug)]
pub struct DirectPathGuard {
    anchors: std::sync::Arc<std::sync::Mutex<HashMap<LinkId, usize>>>,
    link: LinkId,
}

impl DirectPathGuard {
    /// The identity link the direct path was punched for.
    #[must_use]
    pub fn link_id(&self) -> [u8; 16] {
        self.link.into_bytes()
    }
}

impl Drop for DirectPathGuard {
    fn drop(&mut self) {
        let mut anchors = self
            .anchors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = anchors.get_mut(&self.link) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                anchors.remove(&self.link);
            }
        }
    }
}

/// What [`crate::transport::reticulum::ReticulumTransport::ensure_direct_path_facts`]
/// came to.
#[derive(Debug)]
pub enum DirectPath {
    /// No facilitator configured: this node cannot bring a NAT'd link direct
    /// (the conformant default under CC 5.4.6).
    NotConfigured,
    /// The member is already a one-hop neighbour: there is nothing to punch.
    AlreadyNeighbour,
    /// A direct path to the member exists over the punched `interface`; it
    /// lasts while `guard` (or any other guard on it) is held.
    Direct {
        interface: usize,
        guard: DirectPathGuard,
    },
    /// No direct path now: the dial proceeds as it would without one. `reason`
    /// is a stable token (`no_link`, `backing_off`, `propose_refused`,
    /// `pending`, or a `direct_link_failed_*` label).
    Unavailable { reason: &'static str },
}

/// v45.3 — the NAT mapping one probe saw (leviculum's `NatClass`, private
/// on v0.34.0+ciris.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMapping {
    /// The first observer saw the socket's own address.
    NoNat,
    /// Both observers saw the same mapping.
    EndpointIndependent,
    /// The two observers saw different mappings (two ports on one host: a
    /// port-dependent mapping).
    EndpointDependent,
    /// Not decidable: no second observer, or it did not answer.
    Unknown,
}

/// v45.3 — on what evidence the probe opened the birthday spray
/// (leviculum's `EdmEvidence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SprayEvidence {
    /// The mapping moved between the two observers.
    TwoObserver,
    /// No observer could tell; the node's own allocation probes look random.
    FallbackSilenceRandom,
    /// Nothing says the NAT is random: no spray.
    None,
}

/// v45.3 — **one probe's summary**, the shape of leviculum ciris.5's
/// `NodeEvent::DirectLinkProbed` (agreed with the fork; not on the
/// v0.34.0+ciris.4 pin). Adopting ciris.5 is a `From` for the event and one
/// event-loop arm calling [`DirectPaths::note_probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeSummary {
    /// The identity link the probe ran for.
    pub link: LinkId,
    /// The mapping it saw.
    pub mapping: ProbeMapping,
    /// The spray's evidence.
    pub evidence: SprayEvidence,
    /// Predicted ports advertised (the "q" signal).
    pub predicted: u8,
    /// The birthday spray was advertised (the "b" signal).
    pub birthday: bool,
    /// A second observer was probed AND answered on this probe.
    pub second_observer_answered: bool,
}

impl ProbeSummary {
    /// The `direct_link` keys one summary counts.
    #[must_use]
    pub fn labels(&self) -> Vec<&'static str> {
        use crate::observability as o;
        let mut out = vec![match self.mapping {
            ProbeMapping::NoNat => o::DIRECT_LINK_NAT_NO_NAT,
            ProbeMapping::EndpointIndependent => o::DIRECT_LINK_NAT_ENDPOINT_INDEPENDENT,
            ProbeMapping::EndpointDependent => o::DIRECT_LINK_NAT_ENDPOINT_DEPENDENT,
            ProbeMapping::Unknown => o::DIRECT_LINK_NAT_UNKNOWN,
        }];
        if self.predicted > 0 {
            out.push(o::DIRECT_LINK_PORTS_PREDICTED);
        }
        if self.birthday {
            out.push(match self.evidence {
                SprayEvidence::TwoObserver => o::DIRECT_LINK_SPRAY_TWO_OBSERVER,
                SprayEvidence::FallbackSilenceRandom | SprayEvidence::None => {
                    o::DIRECT_LINK_SPRAY_FALLBACK
                }
            });
        }
        if !self.second_observer_answered {
            out.push(o::DIRECT_LINK_SECOND_OBSERVER_SILENT);
        }
        out
    }

    /// The NAT this probe measured, as edge reports it; `None` when it
    /// measured nothing (`Unknown` mapping and no evidence).
    #[must_use]
    pub fn nat_report(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<crate::transport::media_path::NatReport> {
        use crate::transport::media_path::{
            AddressFamily, NatAllocation, NatEvidence, NatFiltering, NatMapping, NatReport,
            RouterMapping,
        };
        let mapping = match self.mapping {
            ProbeMapping::NoNat => NatMapping::None,
            ProbeMapping::EndpointIndependent => NatMapping::EndpointIndependent,
            ProbeMapping::EndpointDependent => NatMapping::AddressAndPortDependent,
            ProbeMapping::Unknown => NatMapping::Unknown,
        };
        let evidence = if self.second_observer_answered {
            NatEvidence::TwoObserver
        } else if self.evidence == SprayEvidence::FallbackSilenceRandom {
            NatEvidence::OwnEvidence
        } else {
            NatEvidence::None
        };
        if mapping == NatMapping::Unknown && evidence == NatEvidence::None {
            return None;
        }
        let allocation = if self.mapping == ProbeMapping::NoNat {
            NatAllocation::Preserving
        } else if self.predicted > 0 {
            NatAllocation::Sequential
        } else if self.birthday {
            NatAllocation::Random
        } else {
            NatAllocation::Unknown
        };
        Some(NatReport::new(
            mapping,
            allocation,
            // leviculum runs no filtering test.
            NatFiltering::Unknown,
            None,
            RouterMapping::NotTried,
            // The facilitator is probed over IPv4 first; the summary does
            // not name the family.
            AddressFamily::V4,
            evidence,
            now,
        ))
    }
}

/// CIRISEdge#805 item 8 — the transport's direct-path state: the knob, the
/// tracker, the dials waiting on a proposal, the event broadcast, and the
/// anchored identity links.
#[derive(Debug)]
pub(crate) struct DirectPaths {
    pub(crate) config: DirectLinksConfig,
    tracker: std::sync::Mutex<DirectPathTracker>,
    waiters: std::sync::Mutex<HashMap<LinkId, Vec<tokio::sync::oneshot::Sender<DirectOutcome>>>>,
    events: tokio::sync::broadcast::Sender<DirectPathEvent>,
    anchors: std::sync::Arc<std::sync::Mutex<HashMap<LinkId, usize>>>,
    /// Peers (node key ids) the host named as consented contacts
    /// ([`Self::allow_contact`]): direct with them like a room peer.
    contacts: std::sync::Mutex<std::collections::HashSet<String>>,
    /// v44 — peers this node is yielding to on a link it did not initiate,
    /// since when ([`glare_verdict`]).
    yielding: std::sync::Mutex<HashMap<String, Instant>>,
    /// v45.1 — this node's last NAT measurement
    /// ([`crate::transport::media_path::NatReport`]). Never written on the
    /// v0.34.0+ciris.3 pin: leviculum measures nothing yet. Its probe
    /// summary (`direct_link_diag` `event = "probe"`) will fill it.
    local_nat: std::sync::Mutex<Option<crate::transport::media_path::NatReport>>,
    /// v45.3 — this node's last probe summary ([`Self::note_probe`]).
    last_probe: std::sync::Mutex<Option<ProbeSummary>>,
    /// v45.3 — the escalation answer last handed leviculum per link
    /// (`set_direct_link_escalation`), so a change is seen as one.
    escalation: std::sync::Mutex<HashMap<LinkId, bool>>,
    /// v45.3 — a peer's standing may have changed (a room, a contact, the
    /// tier): the event loop re-reads the address predicate on every link.
    standing: tokio::sync::Notify,
    /// v45.3 — this node's proposals that ended without a direct path since
    /// the predicate was last re-read.
    failed: std::sync::Mutex<std::collections::HashSet<LinkId>>,
    /// Test seam: the predicate's cadence recheck is off.
    recheck_off_for_test: std::sync::atomic::AtomicBool,
    /// Test seam: refuse every peer's direct-link request (REJECT `POLICY`),
    /// whatever the accept rule says.
    refuse_for_test: std::sync::atomic::AtomicBool,
    /// Test seam: refuse these peers' direct-link requests (REJECT `POLICY`),
    /// whatever the accept rule says: a pair whose punch cannot succeed.
    refuse_peers_for_test: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// Most consented contacts remembered for direct links.
pub const DIRECT_CONTACTS_MAX: usize = 4096;

impl DirectPaths {
    pub(crate) fn new(config: DirectLinksConfig) -> Self {
        Self {
            config,
            tracker: std::sync::Mutex::new(DirectPathTracker::default()),
            waiters: std::sync::Mutex::new(HashMap::new()),
            events: tokio::sync::broadcast::channel(64).0,
            anchors: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            contacts: std::sync::Mutex::new(std::collections::HashSet::new()),
            yielding: std::sync::Mutex::new(HashMap::new()),
            local_nat: std::sync::Mutex::new(None),
            last_probe: std::sync::Mutex::new(None),
            escalation: std::sync::Mutex::new(HashMap::new()),
            standing: tokio::sync::Notify::new(),
            failed: std::sync::Mutex::new(std::collections::HashSet::new()),
            recheck_off_for_test: std::sync::atomic::AtomicBool::new(false),
            refuse_for_test: std::sync::atomic::AtomicBool::new(false),
            refuse_peers_for_test: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// v45.1 — this node's last NAT measurement, if any.
    pub(crate) fn local_nat(&self) -> Option<crate::transport::media_path::NatReport> {
        self.local_nat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// v45.1 — record this node's NAT measurement. The leviculum probe
    /// summary's consumer calls it; nothing does on this pin.
    #[allow(dead_code)] // the leviculum diagnostic that feeds it is not on the pin
    pub(crate) fn note_local_nat(&self, report: crate::transport::media_path::NatReport) {
        *self
            .local_nat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(report);
    }

    /// v45.3 — **the one reader of leviculum's probe summary**: count it by
    /// NAT class, predictions and spray evidence, keep it as this node's last
    /// probe, and record the NAT it measured ([`Self::note_local_nat`]).
    ///
    /// Nothing calls it on the leviculum v0.34.0+ciris.4 pin: the summary is
    /// a tracing line there, and a tracing line is not an input edge reads.
    /// ciris.5's `NodeEvent::DirectLinkProbed` feeds it through
    /// [`ProbeSummary`], one arm in the event loop; until then its counters
    /// stay registered at zero.
    #[allow(dead_code)] // fed by leviculum ciris.5's DirectLinkProbed
    pub(crate) fn note_probe(
        &self,
        summary: ProbeSummary,
        metrics: Option<&crate::observability::EdgeMetrics>,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        if let Some(m) = metrics {
            for label in summary.labels() {
                m.inc_direct_link(label);
            }
        }
        *self
            .last_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(summary);
        if let Some(report) = summary.nat_report(now) {
            self.note_local_nat(report);
        }
    }

    /// v45.3 — this node's last probe summary ([`Self::note_probe`]); `None`
    /// on the v0.34.0+ciris.4 pin, which hands edge none.
    pub(crate) fn last_probe(&self) -> Option<ProbeSummary> {
        *self
            .last_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// v45.3 — record the escalation answer handed leviculum for `link`;
    /// returns the one before it.
    pub(crate) fn note_escalation(&self, link: LinkId, allowed: bool) -> Option<bool> {
        self.escalation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(link, allowed)
    }

    /// v45.3 — forget a closed link's escalation answer.
    pub(crate) fn forget_escalation(&self, link: &LinkId) {
        self.escalation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(link);
    }

    /// v45.3 — the escalation answer last handed leviculum for `link`.
    pub(crate) fn escalation_of(&self, link: &LinkId) -> Option<bool> {
        self.escalation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(link)
            .copied()
    }

    /// v45.3 — this node's proposal on `link` ended without a direct path.
    pub(crate) fn note_failed(&self, link: LinkId) {
        self.failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(link);
    }

    /// v45.3 — the proposals that failed since the last call.
    pub(crate) fn take_failed(&self) -> std::collections::HashSet<LinkId> {
        std::mem::take(
            &mut *self
                .failed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Test seam: turn the predicate's cadence recheck off.
    pub(crate) fn set_recheck_off_for_test(&self, off: bool) {
        self.recheck_off_for_test
            .store(off, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the predicate's cadence recheck is off (a test seam).
    pub(crate) fn recheck_off_for_test(&self) -> bool {
        self.recheck_off_for_test
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// v45.3 — a peer's standing may have changed: wake the re-read.
    pub(crate) fn notify_standing(&self) {
        self.standing.notify_one();
    }

    /// v45.3 — resolves when [`Self::notify_standing`] was called.
    pub(crate) async fn standing_changed(&self) {
        self.standing.notified().await;
    }

    /// Test seam: refuse every direct-link request while set.
    pub(crate) fn set_refuse_for_test(&self, refuse: bool) {
        self.refuse_for_test
            .store(refuse, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test seam: refuse `peer`'s direct-link requests from now on.
    pub(crate) fn refuse_peer_for_test(&self, peer: &str) {
        self.refuse_peers_for_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer.to_owned());
    }

    /// Whether the test seam refuses `peer`'s direct-link requests.
    pub(crate) fn refuses_peer_for_test(&self, peer: &str) -> bool {
        self.refuse_peers_for_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(peer)
    }

    /// Whether the test seam refuses every direct-link request.
    pub(crate) fn refuses_for_test(&self) -> bool {
        self.refuse_for_test
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// v44 — since when this node has been yielding to `peer`'s proposal.
    pub(crate) fn yield_since(&self, peer: &str) -> Option<Instant> {
        self.yielding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .copied()
    }

    /// v44 — start yielding to `peer` at `now` (kept if already yielding).
    pub(crate) fn note_yield(&self, peer: &str, now: Instant) {
        self.yielding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(peer.to_owned())
            .or_insert(now);
    }

    /// v44 — stop yielding to `peer` (its proposal came, or this node's turn).
    pub(crate) fn clear_yield(&self, peer: &str) {
        self.yielding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer);
    }

    /// Eric 2026-10-30: a node goes direct with "anyone who has consented to a
    /// contact request", not only a room peer, so a new contact's consent
    /// exchange runs over a direct link at once. The host names each such
    /// peer by its NODE key id (on sending a request, and on accepting one).
    /// `false` when the set is full ([`DIRECT_CONTACTS_MAX`]).
    pub(crate) fn allow_contact(&self, node_key_id: &str) -> bool {
        {
            let mut contacts = self
                .contacts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if contacts.len() >= DIRECT_CONTACTS_MAX && !contacts.contains(node_key_id) {
                return false;
            }
            contacts.insert(node_key_id.to_owned());
        }
        self.notify_standing();
        true
    }

    /// Forget a contact (the request was declined or withdrawn).
    pub(crate) fn forget_contact(&self, node_key_id: &str) {
        self.contacts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(node_key_id);
        self.notify_standing();
    }

    /// Whether `peer` is a consented contact.
    pub(crate) fn is_contact(&self, peer: &str) -> bool {
        self.contacts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(peer)
    }

    /// The tracker, locked. Never held across an `.await`.
    pub(crate) fn upgrade_in_flight(&self, link: &LinkId) -> Option<UpgradeSide> {
        self.tracker().upgrade_side(link, Instant::now())
    }

    pub(crate) fn tracker(&self) -> std::sync::MutexGuard<'_, DirectPathTracker> {
        self.tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Register for `link`'s next outcome. Registered BEFORE the proposal is
    /// dispatched, so its outcome cannot precede the registration.
    pub(crate) fn wait_for(&self, link: LinkId) -> tokio::sync::oneshot::Receiver<DirectOutcome> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(link)
            .or_default()
            .push(tx);
        rx
    }

    /// Hand `outcome` to every dial waiting on `link`.
    pub(crate) fn resolve(&self, link: LinkId, outcome: DirectOutcome) {
        let waiting = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link)
            .unwrap_or_default();
        for tx in waiting {
            let _ = tx.send(outcome);
        }
    }

    /// Drop `link`'s waiters without an outcome (a proposal that never
    /// started).
    pub(crate) fn forget(&self, link: LinkId) {
        self.waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link);
    }

    pub(crate) fn emit(&self, event: DirectPathEvent) {
        let _ = self.events.send(event);
    }

    pub(crate) fn subscribe(&self) -> tokio::sync::broadcast::Receiver<DirectPathEvent> {
        self.events.subscribe()
    }

    /// A new hold on `link`'s direct path.
    pub(crate) fn anchor(&self, link: LinkId) -> DirectPathGuard {
        *self
            .anchors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(link)
            .or_insert(0) += 1;
        DirectPathGuard {
            anchors: std::sync::Arc::clone(&self.anchors),
            link,
        }
    }

    /// Whether `link` carries a held direct path (exempt from the idle reaper).
    pub(crate) fn is_anchored(&self, link: &LinkId) -> bool {
        self.anchors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(link)
    }
}

#[cfg(test)]
mod tests {
    /// No log line in this module carries an address: the facilitator is
    /// logged by its source class, never by the `host:port` it resolves to.
    /// A source scan over the module's own tracing calls (the field forms a
    /// formatted address would take).
    #[test]
    fn no_log_line_here_carries_an_address() {
        let src = include_str!("direct_path.rs");
        let forbidden = [
            concat!("facilitator", " = %"),
            concat!("facilitator", " = ?"),
            concat!("addr", " = %"),
            concat!("addr", " = ?"),
            concat!("bootstrap", " = ?"),
        ];
        for (i, line) in src.lines().enumerate() {
            for f in forbidden {
                assert!(
                    !line.contains(f),
                    "direct_path.rs:{}: `{}`",
                    i + 1,
                    line.trim()
                );
            }
        }
    }

    use super::*;

    /// G8 — a direct path whose LINK closed is forgotten with no backoff (the
    /// next dial proposes at once on a new link), unlike a punched interface
    /// lost under a live link, which waits the base period.
    #[test]
    fn a_closed_link_releases_its_direct_path_without_backoff() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.peers.insert(
            "b".into(),
            PeerDirect {
                entry: Entry::Direct {
                    link: link(1),
                    interface: 5,
                },
                attempts: 2,
                last_failure: None,
            },
        );
        t.link_peer.insert(link(1), "b".into());
        assert_eq!(t.link_closed(link(1), now).as_deref(), Some("b"));
        assert_eq!(t.admit("b", link(2), now), Ok(()), "asked again at once");
        assert_eq!(t.link_closed(link(1), now), None, "already forgotten");
        // A second close inside the base period is NOT free: no storm.
        t.peers.insert(
            "b".into(),
            PeerDirect {
                entry: Entry::Direct {
                    link: link(7),
                    interface: 5,
                },
                attempts: 0,
                last_failure: None,
            },
        );
        t.link_peer.insert(link(7), "b".into());
        let soon = now + Duration::from_secs(10);
        assert_eq!(t.link_closed(link(7), soon).as_deref(), Some("b"));
        assert!(t.admit("b", link(8), soon).is_err(), "backs off");
        assert_eq!(
            t.admit("b", link(8), soon + DIRECT_RETRY_BASE),
            Ok(()),
            "at the ordinary pace"
        );
        // A live link whose interface went down still backs off.
        t.peers.insert(
            "c".into(),
            PeerDirect {
                entry: Entry::Direct {
                    link: link(3),
                    interface: 6,
                },
                attempts: 0,
                last_failure: None,
            },
        );
        t.link_peer.insert(link(3), "c".into());
        assert_eq!(t.lost(link(3), now).as_deref(), Some("c"));
        assert!(t.admit("c", link(4), now).is_err());
    }

    fn link(b: u8) -> LinkId {
        LinkId::new([b; 16])
    }

    #[test]
    fn the_default_proposes_nothing_and_accepts_room_peers_only() {
        let c = DirectLinksConfig::default();
        assert!(!c.proposes());
        assert_eq!(c.accept, DirectAccept::RoomPeers);
        let s = c.leviculum_settings();
        assert_eq!(
            s.policy,
            DirectLinkPolicy::AskHost,
            "asked per request, never node-wide"
        );
        assert!(s.facilitator.is_none());
        assert!(s.facilitator_port.is_none());
    }

    #[test]
    fn every_accept_setting_parses_and_nothing_else_does() {
        for (s, want) in [
            ("room_peers", DirectAccept::RoomPeers),
            ("identified_only", DirectAccept::IdentifiedOnly),
            ("off", DirectAccept::Off),
        ] {
            assert_eq!(DirectAccept::parse(s), Some(want));
        }
        assert_eq!(DirectAccept::parse("on"), None);
        assert_eq!(DirectAccept::parse(""), None);
    }

    /// v44 — the default proposes: on, with the bundle's canonical as the
    /// facilitator once the host's init resolves it. `Off` resolves none and
    /// never proposes; an unresolved default proposes nothing. Mutation: a
    /// default of `Proposing::Off` fails this test.
    #[test]
    fn the_default_proposes_with_the_bundle_facilitator_and_off_never_does() {
        let bundle = DirectLinksConfig::bundle_facilitator()
            .expect("the baked genesis bundle names a serve node with an ip hint");
        let (_, dial) = crate::edge::baked_canonical_ip_dials()[0].clone();
        assert_eq!(
            bundle,
            dial.to_string(),
            "the facilitator is the ip hint itself, its port included"
        );
        let d = DirectLinksConfig::default();
        assert_eq!(d.proposing, Proposing::On);
        assert!(!d.proposes(), "unresolved: nothing to propose with");
        assert_eq!(d.leviculum_settings().facilitator, None);
        let on = d.clone().resolve_bundle_facilitator(true);
        assert_eq!(on.facilitator.as_deref(), Some(bundle.as_str()));
        assert!(on.proposes());
        assert_eq!(
            on.leviculum_settings().facilitator.as_deref(),
            Some(bundle.as_str())
        );
        let gated = d.resolve_bundle_facilitator(false);
        assert_eq!(gated.facilitator, None);
        assert!(!gated.proposes());
        let off = DirectLinksConfig {
            proposing: Proposing::Off,
            facilitator: Some("127.0.0.1:4242".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_bundle_facilitator(true);
        assert_eq!(off.facilitator, None);
        assert!(!off.proposes());
        assert_eq!(off.leviculum_settings().facilitator, None);
        let named = DirectLinksConfig {
            facilitator: Some("10.0.0.1:4242".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_bundle_facilitator(true);
        assert_eq!(
            named.facilitator.as_deref(),
            Some("10.0.0.1:4242"),
            "a named one stays"
        );
        assert_eq!(Proposing::parse("on"), Some(Proposing::On));
        assert_eq!(Proposing::parse("off"), Some(Proposing::Off));
        assert_eq!(Proposing::parse("yes"), None);
    }

    #[test]
    fn a_facilitator_does_not_imply_accepting() {
        let c = DirectLinksConfig {
            facilitator: Some("127.0.0.1:4243".to_owned()),
            ..DirectLinksConfig::default()
        };
        assert!(c.proposes());
        assert_eq!(c.leviculum_settings().policy, DirectLinkPolicy::AskHost);
        let off = DirectLinksConfig {
            accept: DirectAccept::Off,
            ..c.clone()
        };
        assert_eq!(off.leviculum_settings().policy, DirectLinkPolicy::Reject);
        let c = DirectLinksConfig {
            accept: DirectAccept::IdentifiedOnly,
            ..c
        };
        // v45.3 — asked per request, under the same predicate.
        assert_eq!(c.leviculum_settings().policy, DirectLinkPolicy::AskHost);
    }

    #[test]
    fn room_peers_accepts_only_a_room_peer() {
        assert!(accepts_direct(DirectAccept::RoomPeers, true));
        assert!(!accepts_direct(DirectAccept::RoomPeers, false));
        assert!(!accepts_direct(DirectAccept::Off, true));
        // v45.3 — `identified_only` follows the room/contact rule.
        assert!(!accepts_direct(DirectAccept::IdentifiedOnly, false));
        assert!(accepts_direct(DirectAccept::IdentifiedOnly, true));
    }

    /// Only a known peer with no standing yet, under `RoomPeers`, is held; the
    /// hold ends inside leviculum's, so the answer is always edge's.
    #[test]
    fn only_a_known_peer_without_standing_is_held_for_it() {
        assert!(waits_for_standing(DirectAccept::RoomPeers, true, false));
        assert!(!waits_for_standing(DirectAccept::RoomPeers, true, true));
        assert!(!waits_for_standing(DirectAccept::RoomPeers, false, false));
        assert!(!waits_for_standing(DirectAccept::Off, true, false));
        assert!(waits_for_standing(
            DirectAccept::IdentifiedOnly,
            true,
            false
        ));
        assert!(
            DIRECT_STANDING_WAIT + DIRECT_STANDING_POLL
                < Duration::from_millis(leviculum_core::node::ASK_HOST_TIMEOUT_MS)
        );
    }

    #[test]
    fn the_retry_policy_by_failure() {
        assert_eq!(
            retry_after(Failure::Rejected(1), 0, 0.0),
            DirectRetry::After(DIRECT_RETRY_BASE)
        );
        assert_eq!(
            retry_after(Failure::PunchFailed, 0, 0.0),
            DirectRetry::After(DIRECT_PUNCH_FAILED_BACKOFF)
        );
        assert_eq!(
            retry_after(Failure::Timeout, 0, 0.0),
            DirectRetry::After(DIRECT_RETRY_BASE)
        );
        assert_eq!(
            retry_after(Failure::ProbeFailed, 2, 0.0),
            DirectRetry::After(DIRECT_RETRY_BASE * 4)
        );
        assert_eq!(
            retry_after(Failure::Timeout, 40, 0.0),
            DirectRetry::After(DIRECT_RETRY_CAP)
        );
    }

    /// v44 — the retry is jittered ±25 % (clamped), so two peers that failed
    /// together do not retry in lockstep; the OS draw stays in range.
    #[test]
    fn the_retry_is_jittered_within_a_quarter() {
        let base = DIRECT_RETRY_BASE;
        assert_eq!(
            retry_after(Failure::Timeout, 0, 0.25),
            DirectRetry::After(base.mul_f64(1.25))
        );
        assert_eq!(
            retry_after(Failure::Timeout, 0, -0.25),
            DirectRetry::After(base.mul_f64(0.75))
        );
        assert_eq!(
            retry_after(Failure::Timeout, 0, 0.9),
            DirectRetry::After(base.mul_f64(1.25)),
            "clamped"
        );
        assert_eq!(
            retry_after(Failure::Timeout, 0, f64::NAN),
            DirectRetry::After(base)
        );
        let draws: Vec<f64> = (0..64).map(|_| jitter_draw()).collect();
        assert!(draws
            .iter()
            .all(|j| (-RETRY_JITTER..=RETRY_JITTER).contains(j)));
        assert!(
            draws.iter().any(|j| (*j - draws[0]).abs() > f64::EPSILON),
            "the draw is not a constant"
        );
    }

    /// v44 — the glare tie-break (leviculum#96): the link's initiator
    /// proposes; the responder yields until it has waited GLARE_WAIT.
    /// Mutation: a verdict that never yields fails this test.
    #[test]
    fn the_initiator_proposes_and_the_responder_yields_until_the_wait() {
        let t0 = Instant::now();
        assert_eq!(glare_verdict(true, None, t0), GlareVerdict::Propose);
        assert_eq!(glare_verdict(true, Some(t0), t0), GlareVerdict::Propose);
        assert_eq!(glare_verdict(false, None, t0), GlareVerdict::Yield);
        assert_eq!(
            glare_verdict(false, Some(t0), t0 + GLARE_WAIT / 2),
            GlareVerdict::Yield
        );
        assert_eq!(
            glare_verdict(false, Some(t0), t0 + GLARE_WAIT),
            GlareVerdict::Propose,
            "the initiator never proposed: the responder's turn"
        );
    }

    #[test]
    fn a_proposal_runs_once_per_peer_and_backs_off_after_a_timeout() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        assert_eq!(t.admit("b", link(1), now), Ok(()));
        t.proposed("b", link(1), Some(16_000), now);
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::InFlight));
        assert_eq!(
            t.failed(link(1), Failure::Timeout, now, 0.0).as_deref(),
            Some("b")
        );
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::BackingOff));
        assert_eq!(t.admit("b", link(1), now + DIRECT_RETRY_BASE), Ok(()));
        // A second timeout doubles the wait.
        t.proposed("b", link(1), None, now);
        t.failed(link(1), Failure::Timeout, now, 0.0);
        assert_eq!(
            t.admit("b", link(1), now + DIRECT_RETRY_BASE),
            Err(ProposeSkip::BackingOff)
        );
        assert_eq!(t.admit("b", link(1), now + DIRECT_RETRY_BASE * 2), Ok(()));
    }

    #[test]
    fn a_proposal_guards_its_link_until_the_outcome() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        assert!(!t.upgrade_in_flight(&link(1), now));
        t.proposed("b", link(1), Some(16_000), now);
        assert!(t.upgrade_in_flight(&link(1), now));
        assert!(!t.upgrade_in_flight(&link(2), now), "only that link");
        assert_eq!(t.upgrade_side(&link(1), now), Some(UpgradeSide::Proposer));
        t.established(link(1), 7, None);
        assert!(!t.upgrade_in_flight(&link(1), now));

        t.proposed("c", link(3), None, now);
        t.failed(link(3), Failure::Timeout, now, 0.0);
        assert!(!t.upgrade_in_flight(&link(3), now));

        t.proposed("d", link(4), None, now);
        t.propose_refused("d", link(4), now);
        assert!(!t.upgrade_in_flight(&link(4), now));
    }

    /// The accepting side is the one the trace's wedge also needs: it starts
    /// a Resource on a link it agreed to move, and only a Requested says so.
    #[test]
    fn an_acceptance_guards_its_link_and_leaves_the_peers_entry_alone() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        // B is direct with A on another link; A now proposes on this one.
        t.established(link(1), 7, Some("a"));
        t.accepted(link(2), now);
        assert_eq!(t.upgrade_side(&link(2), now), Some(UpgradeSide::Acceptor));
        assert!(
            matches!(t.state("a"), Some(DirectPathState::Direct { .. })),
            "the peer's direct path on the other link stands"
        );
        // A link being accepted is no link to propose on: leviculum would
        // refuse it `AlreadyUpgrading` and back the peer off.
        assert_eq!(t.admit("c", link(2), now), Err(ProposeSkip::InFlight));

        // The accepting side's failure names no peer and backs nobody off.
        assert_eq!(t.failed(link(2), Failure::PunchFailed, now, 0.0), None);
        assert!(!t.upgrade_in_flight(&link(2), now));
        assert_eq!(t.admit("c", link(2), now), Ok(()));
        assert!(matches!(t.state("a"), Some(DirectPathState::Direct { .. })));

        t.accepted(link(3), now);
        t.established(link(3), 8, Some("c"));
        assert!(!t.upgrade_in_flight(&link(3), now));
    }

    /// The bound: an upgrade that never reports must release the link, on
    /// both sides, or the guard is the wedge.
    #[test]
    fn an_upgrade_with_no_outcome_releases_the_guard_at_the_bound() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), None, now);
        t.accepted(link(2), now);
        let at = now + UPGRADE_GUARD_BOUND;
        let before = at
            .checked_sub(Duration::from_millis(1))
            .expect("an instant");
        assert!(t.upgrade_in_flight(&link(1), before));
        assert!(t.upgrade_in_flight(&link(2), before));
        assert!(!t.upgrade_in_flight(&link(1), at));
        assert!(!t.upgrade_in_flight(&link(2), at));
        assert_eq!(t.admit("c", link(2), at), Ok(()));
    }

    /// A link that closes mid-session reports no outcome, so a record must
    /// not stand for ever.
    #[test]
    fn a_record_with_no_outcome_goes_on_the_next_upgrade() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), None, now);
        t.accepted(link(2), now);
        t.proposed("c", link(3), None, now + UPGRADE_RECORD_TTL);
        assert_eq!(t.upgrades.len(), 1);
        assert!(t.upgrades.contains_key(&link(3)));
    }

    /// The trace's numbers: proposed at 03:40:40.9, `Timeout` at 03:43:36.3.
    #[test]
    fn a_timeout_later_than_any_session_was_a_hold() {
        let held = Duration::from_secs(175);
        assert!(held_failure(Failure::Timeout, held));
        assert_eq!(
            failure_label(Failure::HeldTooLong),
            crate::observability::DIRECT_LINK_FAILED_HELD,
            "leviculum's own word for what edge reads off a late Timeout"
        );
        assert!(held_failure(Failure::Timeout, UPGRADE_GUARD_BOUND));
        assert_eq!(
            retry_after(Failure::Glare, 9, 0.0),
            DirectRetry::After(DIRECT_RETRY_BASE),
            "a lost tie costs no doubling: the peer's proposal is running"
        );
        for failure in [
            Failure::InterfaceLost,
            Failure::HeldTooLong,
            Failure::PeerFellBack,
        ] {
            assert_eq!(
                retry_after(failure, 2, 0.0),
                retry_after(Failure::Timeout, 2, 0.0),
                "{failure:?} backs off as a failed attempt"
            );
        }
        let just_under = UPGRADE_GUARD_BOUND
            .checked_sub(Duration::from_millis(1))
            .expect("a bound");
        assert!(!held_failure(Failure::Timeout, just_under));
        assert!(!held_failure(Failure::PunchFailed, held));
        assert!(!held_failure(Failure::ProbeFailed, held));

        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), None, now);
        assert!(t.failure_was_a_hold(&link(1), Failure::Timeout, now + held));
        assert!(!t.failure_was_a_hold(&link(1), Failure::Timeout, now));
        // leviculum's own retry told edge nothing, so edge cannot say.
        assert!(!t.failure_was_a_hold(&link(9), Failure::Timeout, now + held));
    }

    #[test]
    fn a_proposal_with_no_outcome_goes_stale() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), None, now);
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::InFlight));
        assert_eq!(
            t.admit("b", link(1), now + DIRECT_PROPOSING_STALE),
            Ok(()),
            "a cancelled or unanswered proposal cannot wedge the peer"
        );
    }

    #[test]
    fn a_rejection_backs_the_peer_off_and_is_asked_again_920() {
        // CIRISEdge#920: B refused while it did not yet share the room; once it
        // joins, the next send after the backoff must propose again, on any
        // link, including the one B refused.
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), None, now);
        t.failed(link(1), Failure::Rejected(1), now, 0.0);
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::BackingOff));
        assert_eq!(
            t.admit("b", link(2), now),
            Err(ProposeSkip::BackingOff),
            "one refusal backs the PEER off, not one link of it"
        );
        assert_eq!(t.admit("b", link(1), now + DIRECT_RETRY_BASE), Ok(()));
    }

    #[test]
    fn established_records_the_limit_before_and_lost_backs_off_once() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        t.proposed("b", link(1), Some(16_000), now);
        assert_eq!(
            t.established(link(1), 7, None),
            Some(("b".to_owned(), Some(16_000)))
        );
        assert_eq!(t.direct_count(), 1);
        assert_eq!(
            t.state("b"),
            Some(DirectPathState::Direct {
                link: link(1),
                interface: 7
            })
        );
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::AlreadyDirect));
        assert_eq!(t.lost(link(1), now).as_deref(), Some("b"));
        assert_eq!(t.direct_count(), 0);
        assert_eq!(t.admit("b", link(1), now), Err(ProposeSkip::BackingOff));
        assert_eq!(t.admit("b", link(1), now + DIRECT_RETRY_BASE), Ok(()));
    }

    #[test]
    fn the_accepting_side_tracks_a_link_it_did_not_propose_on() {
        let mut t = DirectPathTracker::default();
        assert_eq!(
            t.established(link(3), 9, None),
            None,
            "no attribution, no entry"
        );
        assert_eq!(
            t.established(link(3), 9, Some("a")),
            Some(("a".to_owned(), None))
        );
        assert_eq!(t.direct_count(), 1);
    }

    #[test]
    fn an_unknown_link_event_changes_nothing() {
        let now = Instant::now();
        let mut t = DirectPathTracker::default();
        assert_eq!(t.failed(link(9), Failure::Timeout, now, 0.0), None);
        assert_eq!(t.lost(link(9), now), None);
        assert_eq!(t.direct_count(), 0);
    }

    #[test]
    fn a_direct_path_is_anchored_while_any_guard_is_held() {
        let paths = DirectPaths::new(DirectLinksConfig::default());
        let g1 = paths.anchor(link(4));
        let g2 = paths.anchor(link(4));
        assert!(paths.is_anchored(&link(4)));
        drop(g1);
        assert!(paths.is_anchored(&link(4)), "one guard still holds it");
        drop(g2);
        assert!(!paths.is_anchored(&link(4)));
    }

    #[tokio::test]
    async fn every_waiter_gets_the_outcome_and_a_forgotten_one_gets_none() {
        let paths = DirectPaths::new(DirectLinksConfig::default());
        let a = paths.wait_for(link(5));
        let b = paths.wait_for(link(5));
        paths.resolve(link(5), DirectOutcome::Established { interface: 3 });
        assert_eq!(a.await, Ok(DirectOutcome::Established { interface: 3 }));
        assert_eq!(b.await, Ok(DirectOutcome::Established { interface: 3 }));
        let c = paths.wait_for(link(6));
        paths.forget(link(6));
        assert!(c.await.is_err());
    }

    #[test]
    fn a_leg_is_stalled_by_streak_or_by_silence() {
        assert!(!direct_leg_stalled(0, Duration::ZERO));
        assert!(!direct_leg_stalled(
            DIRECT_LEG_CONGESTED_STREAK - 1,
            Duration::from_millis(1999)
        ));
        assert!(direct_leg_stalled(
            DIRECT_LEG_CONGESTED_STREAK,
            Duration::ZERO
        ));
        assert!(direct_leg_stalled(0, DIRECT_LEG_NO_PROGRESS));
    }

    /// v45.3 — the probe summary's reader: each summary counts its NAT class,
    /// its predictions, its spray by evidence and a silent second observer,
    /// is kept as the last probe, and records the NAT it measured. A probe
    /// that measured nothing records no NAT. Exact inputs: the fields of
    /// leviculum ciris.5's `DirectLinkProbed`.
    #[test]
    fn a_probe_summary_is_counted_kept_and_recorded() {
        use crate::observability as o;
        use crate::transport::media_path::{NatAllocation, NatEvidence, NatMapping};
        let now = chrono::DateTime::from_timestamp_millis(1_790_000_000_000).expect("instant");
        let paths = DirectPaths::new(DirectLinksConfig::default());
        let metrics = crate::observability::EdgeMetrics::default();
        assert_eq!(paths.last_probe(), None);
        // Endpoint-dependent, steady steps: ports predicted, no spray.
        let steady = ProbeSummary {
            link: link(1),
            mapping: ProbeMapping::EndpointDependent,
            evidence: SprayEvidence::None,
            predicted: 4,
            birthday: false,
            second_observer_answered: true,
        };
        paths.note_probe(steady, Some(&metrics), now);
        let dl = |l: &str| metrics.direct_link().get(l).copied().unwrap_or(0);
        assert_eq!(dl(o::DIRECT_LINK_NAT_ENDPOINT_DEPENDENT), 1);
        assert_eq!(dl(o::DIRECT_LINK_PORTS_PREDICTED), 1);
        assert_eq!(dl(o::DIRECT_LINK_SPRAY_TWO_OBSERVER), 0);
        assert_eq!(dl(o::DIRECT_LINK_SECOND_OBSERVER_SILENT), 0);
        assert_eq!(paths.last_probe(), Some(steady));
        let nat = paths.local_nat().expect("recorded");
        assert_eq!(nat.mapping, NatMapping::AddressAndPortDependent);
        assert_eq!(nat.allocation, NatAllocation::Sequential);
        assert_eq!(nat.evidence, NatEvidence::TwoObserver);
        // Endpoint-dependent at random: the spray on two-observer evidence.
        paths.note_probe(
            ProbeSummary {
                predicted: 0,
                birthday: true,
                evidence: SprayEvidence::TwoObserver,
                ..steady
            },
            Some(&metrics),
            now,
        );
        assert_eq!(dl(o::DIRECT_LINK_SPRAY_TWO_OBSERVER), 1);
        assert_eq!(
            paths.local_nat().expect("recorded").allocation,
            NatAllocation::Random
        );
        // A silent second observer, the fallback spray on own evidence.
        let fallback = ProbeSummary {
            link: link(2),
            mapping: ProbeMapping::Unknown,
            evidence: SprayEvidence::FallbackSilenceRandom,
            predicted: 0,
            birthday: true,
            second_observer_answered: false,
        };
        paths.note_probe(fallback, Some(&metrics), now);
        assert_eq!(dl(o::DIRECT_LINK_NAT_UNKNOWN), 1);
        assert_eq!(dl(o::DIRECT_LINK_SPRAY_FALLBACK), 1);
        assert_eq!(dl(o::DIRECT_LINK_SECOND_OBSERVER_SILENT), 1);
        assert_eq!(
            paths.local_nat().expect("recorded").evidence,
            NatEvidence::OwnEvidence
        );
        // Nothing measured: counted and kept, no NAT recorded over the last.
        let nothing = ProbeSummary {
            link: link(3),
            mapping: ProbeMapping::Unknown,
            evidence: SprayEvidence::None,
            predicted: 0,
            birthday: false,
            second_observer_answered: false,
        };
        assert_eq!(nothing.nat_report(now), None);
        paths.note_probe(nothing, Some(&metrics), now);
        assert_eq!(dl(o::DIRECT_LINK_NAT_UNKNOWN), 2);
        assert_eq!(paths.last_probe(), Some(nothing));
        assert_eq!(
            paths.local_nat().expect("the last measured").evidence,
            NatEvidence::OwnEvidence
        );
        // No NAT.
        let open = ProbeSummary {
            mapping: ProbeMapping::NoNat,
            ..nothing
        };
        let r = open.nat_report(now).expect("measured");
        assert_eq!(
            (r.mapping, r.allocation),
            (NatMapping::None, NatAllocation::Preserving)
        );
        for s in [steady, fallback, nothing, open] {
            for l in s.labels() {
                assert!(o::DIRECT_LINK_LABELS.contains(&l), "{l} registered");
            }
        }
    }

    /// v45.3 — the second observer: the bundle's canonical at the port after
    /// its dial port, named only for a first observer known to serve it (the bundle's,
    /// or a host-named one equal to it), never for a bootstrap peer's; handed
    /// to leviculum only beside a first observer; and a serve seat answers on
    /// the second port. Mutation: deriving it for the bootstrap source, or
    /// leaving `facilitator_second_port` false on a serve seat, fails here.
    #[test]
    fn the_second_observer_is_the_canonicals_next_port_and_a_serve_seat_answers_it() {
        assert_eq!(
            second_observer_of("192.0.2.7:4242").as_deref(),
            Some("192.0.2.7:4243")
        );
        assert_eq!(
            second_observer_of("[2001:db8::1]:4242").as_deref(),
            Some("[2001:db8::1]:4243")
        );
        assert_eq!(second_observer_of("192.0.2.7:65535"), None);
        assert_eq!(second_observer_of("no-port"), None);
        assert_eq!(second_observer_of(":4242"), None);

        let canonical = "192.0.2.7:4242";
        let boot: Vec<std::net::SocketAddr> = vec!["198.51.100.3:4242".parse().unwrap()];
        // The bundle's: both observers.
        let (d, src) = DirectLinksConfig::default().resolve_facilitator_from(
            true,
            || Some(canonical.to_owned()),
            &boot,
        );
        assert_eq!(src, FacilitatorSource::Bundle);
        assert_eq!(d.facilitator2.as_deref(), Some("192.0.2.7:4243"));
        assert!(d.has_second_observer());
        let s = d.leviculum_settings();
        assert_eq!(s.facilitator2.as_deref(), Some("192.0.2.7:4243"));
        assert_eq!(s.protocol2, ProbeProtocol::Rnsp);
        assert!(!s.facilitator_second_port, "a prober serves nothing");
        // A host-named first observer that is the canonical: both.
        let (d, src) = DirectLinksConfig {
            facilitator: Some(canonical.to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(true, || Some(canonical.to_owned()), &boot);
        assert_eq!(src, FacilitatorSource::Host);
        assert_eq!(d.facilitator2.as_deref(), Some("192.0.2.7:4243"));
        // A host-named one that is not: the first alone.
        let (d, _) = DirectLinksConfig {
            facilitator: Some("203.0.113.9:4242".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(true, || Some(canonical.to_owned()), &boot);
        assert_eq!(d.facilitator2, None);
        assert!(!d.has_second_observer());
        // A host-named second observer is kept.
        let (d, _) = DirectLinksConfig {
            facilitator: Some("203.0.113.9:4242".to_owned()),
            facilitator2: Some("203.0.113.9:5000".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(true, || Some(canonical.to_owned()), &boot);
        assert_eq!(d.facilitator2.as_deref(), Some("203.0.113.9:5000"));
        // A bootstrap peer's: the first alone (an older peer answers on its
        // dial port only).
        let (d, src) = DirectLinksConfig::default().resolve_facilitator_from(false, || None, &boot);
        assert_eq!(src, FacilitatorSource::Bootstrap);
        assert_eq!(d.facilitator2, None);
        assert_eq!(d.leviculum_settings().facilitator2, None);
        // Off: neither.
        let (d, _) = DirectLinksConfig {
            proposing: Proposing::Off,
            facilitator: Some(canonical.to_owned()),
            facilitator2: Some("192.0.2.7:4243".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(true, || Some(canonical.to_owned()), &boot);
        assert_eq!((d.facilitator, d.facilitator2), (None, None));
        // A second observer with no first is never handed to leviculum.
        let orphan = DirectLinksConfig {
            facilitator2: Some("192.0.2.7:4243".to_owned()),
            ..DirectLinksConfig::default()
        };
        assert!(!orphan.has_second_observer());
        assert_eq!(orphan.leviculum_settings().facilitator2, None);
        // A serve seat answers on its second port.
        let seat = DirectLinksConfig {
            serve_facilitator: Some(4242),
            ..DirectLinksConfig::default()
        }
        .leviculum_settings();
        assert_eq!(seat.facilitator_port, Some(4242));
        assert!(seat.facilitator_second_port);
        // The bundle resolver names it too.
        let on = DirectLinksConfig::default().resolve_bundle_facilitator(true);
        let bundle = DirectLinksConfig::bundle_facilitator().expect("a baked serve node");
        assert_eq!(on.facilitator2, second_observer_of(&bundle));
        assert!(on.has_second_observer());
        assert_eq!(
            DirectLinksConfig::default()
                .resolve_bundle_facilitator(false)
                .facilitator2,
            None,
            "the #661 gate names neither observer"
        );
    }

    /// v45.1.7 — an agent-style (PyO3) node under a test trust root, with
    /// bootstrap peers and no facilitator named, proposes through its first
    /// bootstrap peer (red at 45.1.6: it resolved none, and members two hops
    /// apart through the seat never got a leg). The host's and the bundle's
    /// still come first; `off` resolves nothing.
    #[test]
    fn an_unnamed_facilitator_falls_back_to_the_first_bootstrap_peer() {
        let boot: Vec<std::net::SocketAddr> = vec![
            "127.0.0.1:4242".parse().unwrap(),
            "10.0.0.9:4242".parse().unwrap(),
        ];
        let gated = crate::edge::baked_canonical_dials_allowed(None, true);
        assert!(!gated, "a test trust root gates the baked canonical");
        let bundle_read = std::cell::Cell::new(false);
        let (d, src) = DirectLinksConfig::default().resolve_facilitator_from(
            gated,
            || {
                bundle_read.set(true);
                Some("108.61.242.236:4242".to_owned())
            },
            &boot,
        );
        assert!(!bundle_read.get(), "the gate never reads the bundle");
        assert_eq!(src, FacilitatorSource::Bootstrap);
        assert_eq!(d.facilitator.as_deref(), Some("127.0.0.1:4242"));
        assert!(d.proposes());
        let (d, src) = DirectLinksConfig::default().resolve_facilitator_from(
            true,
            || Some("108.61.242.236:4242".to_owned()),
            &boot,
        );
        assert_eq!(
            (src, d.facilitator.as_deref()),
            (FacilitatorSource::Bundle, Some("108.61.242.236:4242"))
        );
        let (d, src) = DirectLinksConfig {
            facilitator: Some("10.1.1.1:4242".to_owned()),
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(true, || Some("x:1".to_owned()), &boot);
        assert_eq!(
            (src, d.facilitator.as_deref()),
            (FacilitatorSource::Host, Some("10.1.1.1:4242"))
        );
        let (d, src) = DirectLinksConfig {
            proposing: Proposing::Off,
            ..DirectLinksConfig::default()
        }
        .resolve_facilitator_from(false, || None, &boot);
        assert_eq!(
            (src, d.facilitator),
            (FacilitatorSource::ProposingOff, None)
        );
        let (d, src) = DirectLinksConfig::default().resolve_facilitator_from(false, || None, &[]);
        assert_eq!((src, d.facilitator), (FacilitatorSource::None, None));
    }
}
