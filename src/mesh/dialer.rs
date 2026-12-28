//! The dial policy: which links a node keeps.
//!
//! A pure core. It reads no clock, opens no socket and takes no lock: events
//! come in with their own `now_ms`, actions go out, and every table is
//! bounded. The caller runs the actions and feeds back what happened.
//!
//! # Rules
//!
//! 1. **One link per peer.** When two attributed links to one destination
//!    exist (both ends dialled at once), both ends close the same one without
//!    talking. If the two links have different diallers, the link whose
//!    dialler has the lower destination hash (compared as 16 bytes) is kept. If
//!    the same end dialled both (a second dial raced the first), the link with
//!    the lower `link_id` is kept; bring-up derives that id identically at
//!    both ends, so both agree. Equal ids keep the one attributed first.
//!    **Only the end that knows both ends finished the survivor closes.** The
//!    dialled end of a link attributes it on the dialler's confirmation, which
//!    the dialler sends after it attributed: a survivor this node was dialled
//!    on is finished at both ends, and the loser is closed at once. A survivor
//!    this node dialled is attributed here before the far end has the
//!    confirmation; if it never arrives the far end's handshake times out and
//!    the survivor dies. So this end closes nothing
//!    ([`DialAction::HoldDuplicate`], [`DUPLICATE_HELD`]): the far end, which
//!    attributes the survivor only after this end did, closes the loser, or
//!    the survivor dies and the loser carries on. The link attributed last
//!    waits for its verdict until one link to the peer is left
//!    ([`DialAction::Release`]); the other keeps whatever it runs. A fold
//!    never leaves the pair with no link. At most one link waits per peer
//!    beside its survivor: a second is ranked against the first by the same
//!    rule and the lower one closed ([`HELD_REPLACED`]), so a fold holds at
//!    most two links to a peer. **A restarted peer.** A survivor whose far end
//!    is gone (a power cut: no close reached this end) would keep every new
//!    dial of the restarted peer out until the transport's stale close. The
//!    node proves from frame order alone, with nothing new on the wire, that
//!    the far end no longer holds a link ([`DialEvent::FarEndLeft`]): its
//!    replication session ran there, and later it dialled this node again
//!    with both links its own dials (such an end holds and never closes, so
//!    this end decides), or its session started on a link keyed here after
//!    that (its own rule 1 would have refused that session had it still held
//!    the old link). That link is closed ([`STALE_LINK`]) and the new one is
//!    kept, or released if it was held.
//! 2. **No self-dials, no double dials.** A destination with a link or a dial
//!    in flight is not dialled. At most `max_dials_in_flight` run at once.
//!    Preferred destinations go first, then wanted ones, then announced ones,
//!    oldest request first within a class. Which announced destinations are
//!    dialled at all is the node's [`DialAnnounced`] rule: by default only
//!    one heard directly, never one heard through a transport node (a relay
//!    forwards every node's announce; dialling them all gave every node a
//!    relayed link and a replication session with up to `max_links`
//!    strangers, all carried by the relay). A preferred or wanted destination
//!    is dialled however far it is.
//! 3. **Backoff.** A failed dial, or a closed link, is retried after an
//!    exponential delay from `redial_min_ms` doubling to `redial_max_ms`, with
//!    jitter of plus or minus 20 percent from a seeded xorshift. Only a link
//!    that stayed attributed for `stable_ms` forgives the failure count; one
//!    that dies sooner counts as a failure and backs off further each time, so
//!    a flapping peer is not redialled about once a second. That delay runs
//!    from when the link was attributed, not from when it died: redials stay
//!    at least the delay apart, and a peer that restarts now and then (each
//!    link outlives the delay) is redialled after the base one. A preferred
//!    destination is retried forever, and one the host named itself
//!    ([`DialEvent::KeepPeer`]: a contact, a contact code) until the host
//!    unwants it. Any other is given up on after 8 consecutive failures until
//!    it is heard or wanted again (hearing it does not skip a pending delay).
//! 4. **Capacity.** At `max_links`, an announced destination is not dialled.
//!    A wanted or preferred one is, and when its link is attributed the link
//!    least recently wanted and not preferred is closed to make room, never
//!    the link just attributed. A stranger's inbound link at capacity is
//!    closed instead. A preferred link is never evicted, and may take the
//!    count above `max_links`.
//! 5. **Announce.** At start, then every `announce_every_ms`, and once after a
//!    route change or a link is attributed, never within `announce_min_gap_ms` of the last. Changes
//!    inside the gap coalesce into one announce at the gap's end. A
//!    [`DialEvent::NetworkChanged`] is its own event: it announces at once
//!    (inside the gap) and clears the backoff of every peer with no link, at
//!    most once per `network_min_gap_ms`. A connection that was lost and is
//!    back ([`DialEvent::CarrierBack`]) clears the backoff under the same gap.
//!    Hearing an announce never clears a pending delay.
//! 6. **Bounded memory.** At most `seen_cap` non-preferred destinations are
//!    remembered. The least recently touched, not wanted, entry with no link
//!    and no dial goes first. A flood from one destination is one entry.
//! 7. **One wake.** Every call returns a [`DialAction::WakeAt`] for the
//!    earliest pending timer, and none when nothing is pending.
//! 8. **Direct paths.** A peer may have a relayed link and a direct path that
//!    is the SAME link moved, so there is still one link per peer. A move
//!    ([`DialEvent::PathChanged`], including `DirectDown`) is not a close:
//!    nothing is redialled and no backoff starts. The ruled duplicate
//!    tie-breaks stay (different diallers: the lower dialler hash; the same
//!    dialler: the lower link id); a direct link wins only a tie they leave.
//!    At capacity an unwanted link is evicted before a wanted one, and a
//!    relayed link before a direct one of the same want class.
//!
//! 9. **No anchor (a DERIVED reading, recorded as a gap with the
//!    specification's authors).** A dialler that holds no anchor for a
//!    destination (the commitment of a code that named the key, a key-plane
//!    record it holds, a Rooted binding; CC 5.3.3.10 step 6) cannot complete a
//!    handshake with an unannounced far end, and CC 5.4.6 says a client that
//!    cannot reach a peer says so rather than retrying on a fixed beat. A
//!    dial that ended with the PROVEN cause `mesh_peer_handshake_timeout_no_route`
//!    ([`DialEvent::NoAnchor`]) holds that destination. The hold is long and
//!    growing, never permanent and never a beat: the destination may be
//!    dialled once more only when BOTH hold, it is heard announcing AFTER its
//!    hold delay has passed, and then once per announce. The delay starts at
//!    `no_anchor_hold_min_ms` and doubles on each consecutive no-anchor outcome
//!    up to `no_anchor_hold_max_ms`, with the jitter of rule 3. No timer dials
//!    on its own: without a fresh announce nothing is dialled. The retry is
//!    announce-triggered with a growing delay because an ANNOUNCED peer that
//!    was silent once (overloaded, restarting) must stay reachable by a client
//!    that has no other way to learn its route, while an unannounced stranger
//!    costs one dial and one deadline per ever-longer interval. These end the
//!    hold at once and reset the count: the host asks for it
//!    ([`DialEvent::WantPeer`]), a route or key record for it lands in the
//!    store ([`DialEvent::AnchorFound`], found by the node on a store change),
//!    or a link to it is attributed (it reached this node, or a contact code
//!    was used). [`DialEvent::NetworkChanged`] clears the delay (not the
//!    count), under its once-per-gap rule; an announce is still needed. An
//!    announced node's announce cannot be told from any node's (every node
//!    announces with no app data), so an announce is a prompt, not a proof. A
//!    preferred destination is never held. The hold is a flag on the entry
//!    already in the bounded table (`seen_cap`, held entries evicted last; an
//!    evicted one is forgotten). Entering the hold is counted ([`HELD_NO_ANCHOR`]);
//!    leaving it once ([`HELD_RELEASED`]).
//!
//! A dial whose result is `ok` leaves the destination `Raw`: a link exists but
//! is not attributed yet. A raw destination is never dialled, however long
//! bring-up takes (this is state, not a time window). It leaves that state when
//! its link is attributed, or on [`DialEvent::RawLinkClosed`], which counts as
//! a failed dial. Inbound raw links are unknown here until attributed.

use std::collections::HashMap;

use super::link::{LinkHandle, PathKind};

/// Two links to one peer: the loser is closed.
pub const DUPLICATE_LINK: &str = "mesh_dial_duplicate_link";
/// Two links to one peer, and the survivor is one this node dialled: the far
/// end may not have finished it yet, so nothing is closed here (rule 1).
pub const DUPLICATE_HELD: &str = "mesh_dial_duplicate_held";
/// A link the far end no longer holds (it restarted, or lost the link without
/// a close reaching this end), closed in favour of its newer link (rule 1).
pub const STALE_LINK: &str = "mesh_dial_stale_link";
/// A held link closed because a newer one to the same peer is held: at most
/// one link per peer waits beside its survivor (rule 1).
pub const HELD_REPLACED: &str = "mesh_dial_held_replaced";
/// A link closed to make room for a wanted one.
pub const EVICTED: &str = "mesh_dial_evicted";
/// An unwanted link closed because the node is full.
pub const FULL: &str = "mesh_dial_full";
/// A destination held: its dial ended with the proven cause "no route, no
/// plain Hello". Counted once per entry into the state.
pub const HELD_NO_ANCHOR: &str = "mesh_node_dial_held_no_anchor";
/// A held destination released by a change (a want, a record, a link).
pub const HELD_RELEASED: &str = "mesh_node_dial_held_released";
/// A destination given up on after repeated failures.
pub const GIVEN_UP: &str = "mesh_dial_given_up";
/// A remembered destination dropped to stay inside `seen_cap`.
pub const SEEN_EVICTED: &str = "mesh_dial_seen_evicted";
/// An announce not remembered: every entry was busy.
pub const SEEN_FULL: &str = "mesh_dial_seen_full";

/// How long after a lost connection is back a link's end is taken to be that
/// connection's.
const CARRIER_CLOSES_MS: u64 = 1_000;

/// Consecutive failures after which a non-preferred destination is dropped.
/// Count: an announce came due while the load ladder holds announcing off
/// (once per episode; it goes out when the hold lifts).
pub const HELD_ANNOUNCE: &str = "mesh_load_announce_held";
/// Count: a stranger (a destination heard in an announce, neither preferred
/// nor wanted) was due a dial while the load ladder holds strangers off (once
/// per episode; it is dialled when the hold lifts).
pub const HELD_STRANGER: &str = "mesh_load_stranger_dial_held";
/// An announced destination (neither preferred nor wanted) is not dialled
/// under the node's [`DialAnnounced`] rule: it was heard through a transport
/// node, or announced strangers are never dialled. Counted once per
/// destination.
pub const ANNOUNCED_NOT_DIALLED: &str = "mesh_dial_announced_not_dialled";

const GIVE_UP_AFTER: u32 = 8;

/// Which merely ANNOUNCED destinations (neither preferred nor wanted) a node
/// dials. A preferred or wanted destination is always dialled, however far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DialAnnounced {
    /// Every announced destination, up to `max_links`. Behind a transport
    /// node this is every node the relay forwards an announce of: each node
    /// then keeps a relayed link, and a replication session, with up to
    /// `max_links` strangers, all carried by the relay.
    All,
    /// Only a destination heard directly (one hop: a neighbour on a shared
    /// interface, which is how a node finds the seat it connects to). One
    /// heard through a transport node is dialled only when it is preferred or
    /// wanted. The default.
    #[default]
    DirectOnly,
    /// None: only preferred and wanted destinations are dialled.
    Never,
}

/// The dialler's limits.
#[derive(Debug, Clone)]
pub struct DialerConfig {
    /// Links this node keeps in total.
    pub max_links: usize,
    /// Dials running at once.
    pub max_dials_in_flight: usize,
    /// First redial delay, in milliseconds.
    pub redial_min_ms: u64,
    /// Longest redial delay, in milliseconds.
    pub redial_max_ms: u64,
    /// Announce this often.
    pub announce_every_ms: u64,
    /// A change-triggered announce is not sent more often than this.
    pub announce_min_gap_ms: u64,
    /// Destinations remembered from announces.
    pub seen_cap: usize,
    /// Which announced destinations are dialled (see [`DialAnnounced`]).
    pub dial_announced: DialAnnounced,
    /// Bootstrap and seat destinations: always wanted, dialled first, never
    /// evicted.
    pub prefer: Vec<[u8; 16]>,
    /// A link must stay attributed this long before its peer's failures are
    /// forgiven (rule 7).
    pub stable_ms: u64,
    /// A network change acts at most this often, so a flood of them cannot
    /// become a dial storm.
    pub network_min_gap_ms: u64,
    /// First hold delay after a no-anchor dial outcome (rule 9), in
    /// milliseconds. It doubles on each consecutive outcome.
    pub no_anchor_hold_min_ms: u64,
    /// Longest hold delay, in milliseconds.
    pub no_anchor_hold_max_ms: u64,
    /// Seed of the jitter.
    pub seed: u64,
}

impl Default for DialerConfig {
    fn default() -> Self {
        Self {
            max_links: 64,
            max_dials_in_flight: 4,
            redial_min_ms: 1_000,
            redial_max_ms: 300_000,
            announce_every_ms: 300_000,
            announce_min_gap_ms: 10_000,
            seen_cap: 4_096,
            dial_announced: DialAnnounced::default(),
            prefer: Vec::new(),
            stable_ms: 60_000,
            network_min_gap_ms: 10_000,
            no_anchor_hold_min_ms: 60_000,
            no_anchor_hold_max_ms: 3_600_000,
            seed: 0x9E37_79B9_7F4A_7C15,
        }
    }
}

/// What the dialler is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialEvent {
    /// The node started.
    Start {
        /// Now.
        now_ms: u64,
    },
    /// Another node announced, heard directly (one hop).
    Announce {
        /// Who.
        destination: [u8; 16],
        /// Now.
        now_ms: u64,
    },
    /// Another node announced, heard through a transport node (more than one
    /// hop away, or at a distance the layer cannot tell).
    AnnounceRelayed {
        /// Who.
        destination: [u8; 16],
        /// Now.
        now_ms: u64,
    },
    /// A dial to this destination timed out with the proven cause "no route
    /// held and no plain Hello offered": hold it (rule 9).
    NoAnchor {
        /// The dialled destination.
        destination: [u8; 16],
        /// Now.
        now_ms: u64,
    },
    /// The store now holds a usable route or key record for this destination:
    /// release it from the hold and dial at once.
    AnchorFound {
        /// The destination.
        destination: [u8; 16],
        /// Now.
        now_ms: u64,
    },
    /// The layer above wants a link to this node.
    WantPeer {
        /// Who.
        destination: [u8; 16],
    },
    /// [`Self::WantPeer`] by the host itself, for a node it named (a contact,
    /// a contact code): retried for as long as the host does not unwant it.
    KeepPeer {
        /// Who.
        destination: [u8; 16],
    },
    /// The layer above no longer wants a link to this node (a removed
    /// contact, a room left). A link it has stays until it closes or is
    /// evicted; it is then redialled only under the announced rule.
    UnwantPeer {
        /// Who.
        destination: [u8; 16],
    },
    /// A dial finished.
    DialResult {
        /// Who was dialled.
        destination: [u8; 16],
        /// Whether a raw link came up.
        ok: bool,
        /// Now.
        now_ms: u64,
    },
    /// A link was keyed and attributed to a destination.
    LinkAttributed {
        /// The peer.
        destination: [u8; 16],
        /// The link.
        link: LinkHandle,
        /// The id bring-up derived for the link, the same at both ends.
        link_id: [u8; 16],
        /// Whether this node dialled it.
        initiator: bool,
        /// Now.
        now_ms: u64,
    },
    /// The raw link of a successful dial closed, or bring-up timed out,
    /// before the link was attributed.
    RawLinkClosed {
        /// The dialled destination.
        destination: [u8; 16],
        /// Now.
        now_ms: u64,
    },
    /// The path of a link changed: it moved onto a punched path, or fell back
    /// onto its relayed one (`DirectDown`). This is NOT a close: the link is
    /// the same link, so nothing is redialled and no backoff starts. The
    /// dialler only keeps it for the order of eviction and the last tie-break.
    PathChanged {
        /// The link.
        link: LinkHandle,
        /// Its path now.
        path: PathKind,
        /// Now.
        now_ms: u64,
    },
    /// A link closed.
    LinkClosed {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// The far end no longer holds `link` (rule 1, a restarted peer): its
    /// replication session ran on `link`, and then it dialled this node again
    /// or its session started on a link keyed here after that. The node
    /// proves it from frame order, with no field on the wire. `link` is
    /// closed ([`STALE_LINK`]), so a held link to the same peer is released.
    FarEndLeft {
        /// The link the far end left.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// A link closed for a reason that is not the peer's or the path's
    /// failure: the layer's idle reaper, or this node's own close. Whatever
    /// its age it is not a failure and starts no backoff: the peer is
    /// redialled after the base delay, with its failure count cleared.
    LinkClosedClean {
        /// The link.
        link: LinkHandle,
        /// Now.
        now_ms: u64,
    },
    /// This node's own route changed: announce soon.
    OwnRouteChanged {
        /// Now.
        now_ms: u64,
    },
    /// The host's network changed, or the node resumed. Announces at once and
    /// clears the backoff of every peer with no link. It is its own event, not
    /// an announce, and acts at most once per `network_min_gap_ms`.
    NetworkChanged {
        /// Now.
        now_ms: u64,
    },
    /// A connection of this node to another had been lost and is back (a
    /// server that restarted). What could not be reached meanwhile may be now:
    /// the backoff of every peer with no link is cleared, under the same gap
    /// as [`Self::NetworkChanged`]. Nothing is announced here; the transport
    /// announces on the connection itself.
    CarrierBack {
        /// Now.
        now_ms: u64,
    },
    /// The links of the old network were closed, and the connections are made
    /// anew. As [`Self::NetworkChanged`], with no gap of its own: the node asks
    /// at most once per such gap, and a wake just before must not swallow it.
    NetworkMoved {
        /// Now.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// Now.
        now_ms: u64,
    },
    /// The host backgrounded the node: every link is being closed and nothing
    /// is dialled or announced until [`Self::Resume`]. The peer table stays;
    /// the peers that had a link, a dial, a preference or a want are
    /// remembered to be redialled.
    Suspend {
        /// Now.
        now_ms: u64,
    },
    /// The host foregrounded the node: announce, and redial at once every
    /// peer [`Self::Suspend`] remembered (preferred, wanted, or linked).
    Resume {
        /// Now.
        now_ms: u64,
    },
    /// The load ladder's levers for the dial policy: while `announce` is
    /// held nothing is announced; while `strangers` is held no destination
    /// that is neither preferred nor wanted is dialled. Lifting a hold acts
    /// at once on what it held.
    Shed {
        /// Hold announcing.
        announce: bool,
        /// Hold dialling of announced strangers.
        strangers: bool,
        /// Now.
        now_ms: u64,
    },
}

/// What the dialler asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialAction {
    /// Dial this destination.
    Dial {
        /// Who.
        destination: [u8; 16],
    },
    /// Close this link.
    CloseLink {
        /// The link.
        link: LinkHandle,
        /// Why, as a telemetry token.
        token: &'static str,
    },
    /// Rule 1, held: `link` (just attributed) and another link reach the same
    /// peer, and `kept` (the survivor) was dialled by this node. Nothing is
    /// closed here; `link` waits for its verdict until it is the peer's only
    /// link ([`DialAction::Release`]) or closes.
    HoldDuplicate {
        /// The link just attributed: its verdict waits.
        link: LinkHandle,
        /// The ruled survivor.
        kept: LinkHandle,
    },
    /// A link held by [`DialAction::HoldDuplicate`] is now its peer's only
    /// link: it is kept.
    Release {
        /// The link.
        link: LinkHandle,
    },
    /// Announce this node's destination.
    AnnounceNow,
    /// Call again with a `Tick` at this time.
    WakeAt {
        /// When.
        now_ms: u64,
    },
    /// Count this token.
    Count {
        /// The token.
        token: &'static str,
    },
}

// Five independent facts about one destination, not a state machine.
#[allow(clippy::struct_excessive_bools)]
struct Peer {
    prefer: bool,
    wanted: bool,
    /// The host named it: never given up on.
    keep: bool,
    touch: u64,
    req_seq: u64,
    fails: u32,
    next_try: u64,
    in_flight: bool,
    dropped: bool,
    raw: bool,
    linked: u32,
    /// Rule 9: not dialled until something changes.
    held: bool,
    /// Consecutive no-anchor outcomes (rule 9).
    holds: u32,
    /// The earliest time the hold may end, with an announce.
    hold_until: u64,
    /// Heard announcing after `hold_until`: one dial is allowed.
    heard_after_hold: bool,
    /// Suspend found it preferred, wanted or linked: resume redials it at
    /// once.
    redial: bool,
    /// Last heard through a transport node, not directly.
    relayed: bool,
    /// `ANNOUNCED_NOT_DIALLED` was counted for it.
    skip_counted: bool,
}

impl Peer {
    fn new(prefer: bool, seq: u64) -> Self {
        Self {
            prefer,
            wanted: false,
            keep: false,
            touch: seq,
            req_seq: seq,
            fails: 0,
            next_try: 0,
            in_flight: false,
            dropped: false,
            raw: false,
            linked: 0,
            held: false,
            holds: 0,
            hold_until: 0,
            heard_after_hold: false,
            redial: false,
            relayed: false,
            skip_counted: false,
        }
    }

    fn class(&self) -> u8 {
        if self.prefer {
            0
        } else if self.wanted {
            1
        } else {
            2
        }
    }
}

struct Link {
    dest: [u8; 16],
    initiator: bool,
    wire_id: [u8; 16],
    wanted_seq: u64,
    attributed_seq: u64,
    attributed_ms: u64,
    /// Where the link's packets travel now (rule 8).
    path: PathKind,
}

/// The dial policy.
#[allow(clippy::struct_excessive_bools)] // independent switches, not a state machine
pub struct Dialer {
    own: [u8; 16],
    cfg: DialerConfig,
    peers: HashMap<[u8; 16], Peer>,
    links: HashMap<LinkHandle, Link>,
    /// Links held by rule 1 (a duplicate whose survivor this node dialled),
    /// waiting for their verdict, with their peer. Bounded by `links`.
    held_dups: HashMap<LinkHandle, [u8; 16]>,
    rng: u64,
    seq: u64,
    now: u64,
    started: bool,
    next_periodic: Option<u64>,
    last_announce: Option<u64>,
    last_network: Option<u64>,
    /// When a lost connection was last back and cleared the backoffs. The
    /// links it ended may be told a moment later.
    carrier_at: Option<u64>,
    change_pending: bool,
    /// Suspended: no dial, no announce, no timer.
    parked: bool,
    /// The ladder holds announcing off.
    shed_announce: bool,
    /// The ladder holds stranger dials off.
    shed_strangers: bool,
    /// An announce came due and waits for the hold to lift (counted once).
    announce_held: bool,
    /// A stranger dial came due and waits for the hold to lift (counted once).
    strangers_held: bool,
}

impl Dialer {
    /// A dialler for the node at `own_destination`.
    #[must_use]
    pub fn new(own_destination: [u8; 16], cfg: DialerConfig) -> Self {
        let mut peers = HashMap::new();
        for (i, p) in cfg.prefer.iter().enumerate() {
            if *p != own_destination {
                peers.insert(*p, Peer::new(true, i as u64));
            }
        }
        let rng = if cfg.seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            cfg.seed
        };
        let seq = cfg.prefer.len() as u64;
        Self {
            own: own_destination,
            cfg,
            peers,
            links: HashMap::new(),
            held_dups: HashMap::new(),
            rng,
            seq,
            now: 0,
            started: false,
            next_periodic: None,
            last_announce: None,
            last_network: None,
            carrier_at: None,
            change_pending: false,
            parked: false,
            shed_announce: false,
            shed_strangers: false,
            announce_held: false,
            strangers_held: false,
        }
    }

    /// The links kept, as `(link, peer)`, in handle order.
    #[must_use]
    pub fn links(&self) -> Vec<(LinkHandle, [u8; 16])> {
        let mut v: Vec<_> = self.links.iter().map(|(h, l)| (*h, l.dest)).collect();
        v.sort_by_key(|(h, _)| h.0);
        v
    }

    /// Destinations remembered, preferred ones excluded.
    #[must_use]
    pub fn seen_len(&self) -> usize {
        self.peers.values().filter(|p| !p.prefer).count()
    }

    /// Whether this destination is remembered.
    #[must_use]
    pub fn knows(&self, destination: [u8; 16]) -> bool {
        self.peers.contains_key(&destination)
    }

    /// Dials running.
    #[must_use]
    pub fn dials_in_flight(&self) -> usize {
        self.peers.values().filter(|p| p.in_flight).count()
    }

    /// Feed one event and get the actions to run.
    #[allow(clippy::too_many_lines)] // one arm per event
    pub fn on(&mut self, ev: DialEvent) -> Vec<DialAction> {
        let mut out = Vec::new();
        self.seq += 1;
        match ev {
            DialEvent::Start { now_ms } => {
                self.now = now_ms;
                self.started = true;
                self.announce_gated(&mut out);
            }
            DialEvent::Announce {
                destination,
                now_ms,
            } => {
                self.now = now_ms;
                self.heard(destination, false, &mut out);
            }
            DialEvent::AnnounceRelayed {
                destination,
                now_ms,
            } => {
                self.now = now_ms;
                self.heard(destination, true, &mut out);
            }
            DialEvent::WantPeer { destination } => self.want(destination, &mut out),
            DialEvent::KeepPeer { destination } => {
                self.want(destination, &mut out);
                if let Some(p) = self.peers.get_mut(&destination) {
                    p.keep = true;
                }
            }
            DialEvent::UnwantPeer { destination } => {
                if let Some(p) = self.peers.get_mut(&destination) {
                    p.wanted = false;
                    p.keep = false;
                }
            }
            DialEvent::NoAnchor {
                destination,
                now_ms,
            } => {
                self.now = now_ms;
                self.hold(destination, &mut out);
            }
            DialEvent::AnchorFound {
                destination,
                now_ms,
            } => {
                self.now = now_ms;
                self.release(destination, true, &mut out);
            }
            DialEvent::DialResult {
                destination,
                ok,
                now_ms,
            } => {
                self.now = now_ms;
                self.dial_result(destination, ok, &mut out);
            }
            DialEvent::LinkAttributed {
                destination,
                link,
                link_id,
                initiator,
                now_ms,
            } => {
                self.now = now_ms;
                self.attributed(destination, link, link_id, initiator, &mut out);
            }
            DialEvent::PathChanged { link, path, now_ms } => {
                self.now = now_ms;
                if let Some(l) = self.links.get_mut(&link) {
                    l.path = path;
                }
            }
            DialEvent::RawLinkClosed {
                destination,
                now_ms,
            } => {
                self.now = now_ms;
                if self.peers.get(&destination).is_some_and(|p| p.raw) {
                    if let Some(p) = self.peers.get_mut(&destination) {
                        p.raw = false;
                    }
                    self.failed(destination, self.now, &mut out);
                }
            }
            DialEvent::LinkClosed { link, now_ms } => {
                self.now = now_ms;
                self.closed(link, false, &mut out);
            }
            DialEvent::LinkClosedClean { link, now_ms } => {
                self.now = now_ms;
                self.closed(link, true, &mut out);
            }
            DialEvent::FarEndLeft { link, now_ms } => {
                self.now = now_ms;
                // Its close comes back as this node's own (clean): the table
                // has already forgotten it, so no backoff starts.
                if self.links.contains_key(&link) {
                    self.remove_link(link);
                    out.push(DialAction::CloseLink {
                        link,
                        token: STALE_LINK,
                    });
                }
            }
            DialEvent::OwnRouteChanged { now_ms } => {
                self.now = now_ms;
                self.change_pending = true;
            }
            DialEvent::NetworkChanged { now_ms } => {
                self.now = now_ms;
                let gap = self.cfg.network_min_gap_ms;
                if self
                    .last_network
                    .is_none_or(|l| now_ms >= l.saturating_add(gap))
                {
                    self.network_changed(&mut out);
                }
            }
            DialEvent::CarrierBack { now_ms } => {
                self.now = now_ms;
                let gap = self.cfg.network_min_gap_ms;
                if !self.parked
                    && self
                        .last_network
                        .is_none_or(|l| now_ms >= l.saturating_add(gap))
                {
                    self.last_network = Some(now_ms);
                    self.carrier_at = Some(now_ms);
                    self.try_all_now();
                }
            }
            DialEvent::NetworkMoved { now_ms } => {
                self.now = now_ms;
                self.network_changed(&mut out);
            }
            DialEvent::Tick { now_ms } => self.now = now_ms,
            DialEvent::Suspend { now_ms } => {
                self.now = now_ms;
                self.suspend();
            }
            DialEvent::Resume { now_ms } => {
                self.now = now_ms;
                self.resume(&mut out);
            }
            DialEvent::Shed {
                announce,
                strangers,
                now_ms,
            } => {
                self.now = now_ms;
                self.shed(announce, strangers, &mut out);
            }
        }
        self.release_held(&mut out);
        self.pump(&mut out);
        if let Some(at) = self.earliest_timer() {
            out.push(DialAction::WakeAt { now_ms: at });
        }
        out
    }

    fn jitter(&mut self, delay: u64) -> u64 {
        // xorshift64
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        let permille = 800 + x % 401;
        delay.saturating_mul(permille) / 1000
    }

    fn backoff(&mut self, fails: u32) -> u64 {
        let shifted = self
            .cfg
            .redial_min_ms
            .saturating_mul(1u64.checked_shl(fails.min(40)).unwrap_or(u64::MAX));
        let d = shifted.min(self.cfg.redial_max_ms);
        self.jitter(d)
    }

    /// [`Self::announce`], unless the ladder holds announcing off: then the
    /// announce is remembered (and counted once) and goes out when the hold
    /// lifts.
    fn announce_gated(&mut self, out: &mut Vec<DialAction>) {
        if self.shed_announce {
            if !self.announce_held {
                self.announce_held = true;
                out.push(DialAction::Count {
                    token: HELD_ANNOUNCE,
                });
            }
            return;
        }
        self.announce(out);
    }

    /// The host backgrounded the node. Every link is closing, so the table of
    /// links empties here and no dial is in flight: what the peers were is
    /// kept as `redial` for [`Self::resume`].
    fn suspend(&mut self) {
        self.parked = true;
        for p in self.peers.values_mut() {
            p.redial = p.prefer || p.wanted || p.linked > 0 || p.raw || p.in_flight;
            p.linked = 0;
            p.raw = false;
            p.in_flight = false;
        }
        self.links.clear();
    }

    /// The host foregrounded the node: announce, and redial at once what was
    /// remembered. Peers with no such history keep their own timers (a
    /// stranger is not redialled just because the app came back).
    fn resume(&mut self, out: &mut Vec<DialAction>) {
        if !self.parked {
            return;
        }
        self.parked = false;
        self.last_network = Some(self.now);
        if self.started {
            self.announce_gated(out);
        }
        let now = self.now;
        for (d, p) in &mut self.peers {
            if *d == self.own || !p.redial {
                continue;
            }
            p.redial = false;
            p.fails = 0;
            p.next_try = now;
            p.dropped = false;
            if p.held {
                p.hold_until = now;
            }
        }
    }

    /// Set the ladder's holds. Lifting the announce hold sends the announce it
    /// held.
    fn shed(&mut self, announce: bool, strangers: bool, out: &mut Vec<DialAction>) {
        self.shed_announce = announce;
        self.shed_strangers = strangers;
        if !announce && self.announce_held {
            self.announce_held = false;
            if self.started && !self.parked {
                self.announce(out);
            }
        }
        if !strangers {
            self.strangers_held = false;
        }
    }

    fn announce(&mut self, out: &mut Vec<DialAction>) {
        out.push(DialAction::AnnounceNow);
        self.last_announce = Some(self.now);
        self.next_periodic = Some(self.now.saturating_add(self.cfg.announce_every_ms));
        self.change_pending = false;
    }

    fn peer_is_wanted(&self, dest: &[u8; 16]) -> bool {
        self.peers.get(dest).is_some_and(|p| p.prefer || p.wanted)
    }

    /// Make room for one more non-preferred entry. False if none can go.
    fn make_room(&mut self, out: &mut Vec<DialAction>) -> bool {
        if self.seen_len() < self.cfg.seen_cap {
            return true;
        }
        let victim = self
            .peers
            .iter()
            .filter(|(_, p)| !p.prefer && !p.in_flight && !p.raw && p.linked == 0)
            .min_by_key(|(_, p)| (p.keep, p.held, p.wanted, p.touch))
            .map(|(d, _)| *d);
        match victim {
            Some(d) => {
                self.peers.remove(&d);
                out.push(DialAction::Count {
                    token: SEEN_EVICTED,
                });
                true
            }
            None => false,
        }
    }

    fn heard(&mut self, dest: [u8; 16], relayed: bool, out: &mut Vec<DialAction>) {
        if dest == self.own {
            return;
        }
        if let Some(p) = self.peers.get_mut(&dest) {
            p.touch = self.seq;
            p.relayed = relayed;
            // Rule 9: an announce heard once the hold delay has passed.
            if p.held && self.now >= p.hold_until {
                p.heard_after_hold = true;
            }
            // Hearing a peer never clears a pending delay. It only brings
            // back one given up on.
            if p.dropped {
                p.dropped = false;
                p.fails = 0;
            }
            return;
        }
        if !self.make_room(out) {
            out.push(DialAction::Count { token: SEEN_FULL });
            return;
        }
        let mut p = Peer::new(false, self.seq);
        p.relayed = relayed;
        self.peers.insert(dest, p);
    }

    /// Whether a merely announced destination may be dialled under the node's
    /// rule (a preferred or wanted one always may).
    fn may_dial_announced(&self, p: &Peer) -> bool {
        match self.cfg.dial_announced {
            DialAnnounced::All => true,
            DialAnnounced::DirectOnly => !p.relayed,
            DialAnnounced::Never => false,
        }
    }

    /// Rule 9: hold `dest` (never a preferred one).
    fn hold(&mut self, dest: [u8; 16], out: &mut Vec<DialAction>) {
        let Some(p) = self.peers.get(&dest) else {
            return;
        };
        if p.prefer {
            return;
        }
        // The delay doubles on each consecutive outcome, up to the longest.
        let shifted = self
            .cfg
            .no_anchor_hold_min_ms
            .saturating_mul(1u64.checked_shl(p.holds.min(40)).unwrap_or(u64::MAX));
        let delay = self.jitter(shifted.min(self.cfg.no_anchor_hold_max_ms));
        let until = self.now.saturating_add(delay);
        if let Some(p) = self.peers.get_mut(&dest) {
            p.held = true;
            p.holds = p.holds.saturating_add(1);
            p.hold_until = until;
            p.heard_after_hold = false;
            out.push(DialAction::Count {
                token: HELD_NO_ANCHOR,
            });
        }
    }

    /// Leave the hold, counted once. With `dial_now` the destination is tried
    /// at once (a record for it landed); otherwise the caller's own rule says
    /// when.
    fn release(&mut self, dest: [u8; 16], dial_now: bool, out: &mut Vec<DialAction>) {
        let now = self.now;
        if let Some(p) = self.peers.get_mut(&dest) {
            p.holds = 0;
            p.heard_after_hold = false;
            if p.held {
                p.held = false;
                if dial_now {
                    p.fails = 0;
                    p.next_try = now;
                }
                out.push(DialAction::Count {
                    token: HELD_RELEASED,
                });
            }
        }
    }

    /// The held destinations (at most `seen_cap`): what the node checks the
    /// store for after a change.
    #[must_use]
    pub fn held(&self) -> Vec<[u8; 16]> {
        self.peers
            .iter()
            .filter(|(_, p)| p.held)
            .map(|(d, _)| *d)
            .collect()
    }

    fn want(&mut self, dest: [u8; 16], out: &mut Vec<DialAction>) {
        if dest == self.own {
            return;
        }
        if !self.peers.contains_key(&dest) {
            if !self.make_room(out) {
                out.push(DialAction::Count { token: SEEN_FULL });
                return;
            }
            self.peers.insert(dest, Peer::new(false, self.seq));
        }
        let seq = self.seq;
        if let Some(p) = self.peers.get_mut(&dest) {
            if !p.wanted {
                p.wanted = true;
                p.req_seq = seq;
            }
            p.touch = seq;
            if p.dropped {
                p.dropped = false;
                p.fails = 0;
            }
        }
        // The host asked: the hold ends, and the dial is tried at once.
        self.release(dest, true, out);
        for l in self.links.values_mut().filter(|l| l.dest == dest) {
            l.wanted_seq = seq;
        }
    }

    fn dial_result(&mut self, dest: [u8; 16], ok: bool, out: &mut Vec<DialAction>) {
        let Some(p) = self.peers.get_mut(&dest) else {
            return;
        };
        p.in_flight = false;
        if ok {
            // A raw link exists: no new dial until it is attributed or closed.
            p.raw = true;
            return;
        }
        self.failed(dest, self.now, out);
    }

    /// One more consecutive failure for `dest`: back off, or give up. The
    /// delay runs from `from` (the failed dial, or when the link that died
    /// young was attributed), and is never shorter than the base delay from
    /// now.
    fn failed(&mut self, dest: [u8; 16], from: u64, out: &mut Vec<DialAction>) {
        let Some(fails) = self.peers.get(&dest).map(|p| p.fails + 1) else {
            return;
        };
        let delay = self.backoff(fails - 1);
        let soonest = if from < self.now {
            self.now.saturating_add(self.backoff(0))
        } else {
            self.now
        };
        let at = from.saturating_add(delay).max(soonest);
        if let Some(p) = self.peers.get_mut(&dest) {
            p.fails = fails;
            if !p.prefer && !p.keep && fails >= GIVE_UP_AFTER {
                p.dropped = true;
                out.push(DialAction::Count { token: GIVEN_UP });
            } else {
                p.next_try = at;
            }
        }
    }

    /// The end that dialled `link`.
    fn dialler(&self, l: &Link) -> [u8; 16] {
        if l.initiator {
            self.own
        } else {
            l.dest
        }
    }

    /// A held link that is now its peer's only link is kept (rule 1).
    fn release_held(&mut self, out: &mut Vec<DialAction>) {
        if self.held_dups.is_empty() {
            return;
        }
        let alone: Vec<LinkHandle> = self
            .held_dups
            .iter()
            .filter(|(h, dest)| {
                self.links
                    .iter()
                    .filter(|(_, l)| l.dest == **dest)
                    .all(|(o, _)| o == *h)
            })
            .map(|(h, _)| *h)
            .collect();
        for link in alone {
            self.held_dups.remove(&link);
            out.push(DialAction::Release { link });
        }
    }

    fn remove_link(&mut self, h: LinkHandle) {
        self.held_dups.remove(&h);
        if let Some(l) = self.links.remove(&h) {
            if let Some(p) = self.peers.get_mut(&l.dest) {
                p.linked = p.linked.saturating_sub(1);
            }
        }
    }

    /// Rule 1: whether the new link beats the old one to the same peer.
    fn new_link_wins(&self, old: &Link, new: &Link) -> bool {
        let (d_old, d_new) = (self.dialler(old), self.dialler(new));
        if d_new == d_old {
            // The same end dialled both: the lower link id, which both ends
            // know. Only where that ties does the path decide: a direct link
            // beats one that is not. Otherwise the first stays.
            if new.wire_id == old.wire_id {
                new.path == PathKind::Direct && old.path != PathKind::Direct
            } else {
                new.wire_id < old.wire_id
            }
        } else {
            d_new < d_old
        }
    }

    /// Rule 1, held: when the survivor among `existing` and `new` is a link
    /// this node dialled, the far end may not have finished it, so nothing is
    /// closed (none of `existing` is returned for the fold) and `link` waits.
    /// At most one link waits per peer: of a held link and the new one, the
    /// one rule 1 ranks lower is closed ([`HELD_REPLACED`]), so a fold never
    /// holds more than two links to a peer. `None` when that is the new link.
    fn hold_unfinished(
        &mut self,
        link: LinkHandle,
        new: &Link,
        existing: Vec<LinkHandle>,
        out: &mut Vec<DialAction>,
    ) -> Option<Vec<LinkHandle>> {
        if existing.is_empty() {
            return Some(existing);
        }
        let (kept, dialled_here) = self.survivor(link, new, &existing);
        if !dialled_here {
            return Some(existing);
        }
        let waiting: Vec<LinkHandle> = self
            .held_dups
            .iter()
            .filter(|(_, d)| **d == new.dest)
            .map(|(h, _)| *h)
            .collect();
        for h in waiting {
            let Some(old) = self.links.get(&h) else {
                continue;
            };
            if self.new_link_wins(old, new) {
                self.remove_link(h);
                out.push(DialAction::CloseLink {
                    link: h,
                    token: HELD_REPLACED,
                });
            } else {
                out.push(DialAction::CloseLink {
                    link,
                    token: HELD_REPLACED,
                });
                return None;
            }
        }
        self.held_dups.insert(link, new.dest);
        out.push(DialAction::Count {
            token: DUPLICATE_HELD,
        });
        out.push(DialAction::HoldDuplicate { link, kept });
        Some(Vec::new())
    }

    /// Rule 1's survivor among `existing` and `new` (handle `link`, not yet in
    /// the table), and whether this node dialled it.
    fn survivor(
        &self,
        link: LinkHandle,
        new: &Link,
        existing: &[LinkHandle],
    ) -> (LinkHandle, bool) {
        let (mut kept, mut best) = (link, new);
        for h in existing {
            let Some(old) = self.links.get(h) else {
                continue;
            };
            // `best` is the newer of the two when it is the new link, or was
            // attributed later.
            let best_newer = kept == link || best.attributed_seq > old.attributed_seq;
            let old_wins = if best_newer {
                !self.new_link_wins(old, best)
            } else {
                self.new_link_wins(best, old)
            };
            if old_wins {
                kept = *h;
                best = old;
            }
        }
        (kept, best.initiator)
    }

    fn attributed(
        &mut self,
        dest: [u8; 16],
        link: LinkHandle,
        link_id: [u8; 16],
        initiator: bool,
        out: &mut Vec<DialAction>,
    ) {
        if self.links.contains_key(&link) || dest == self.own {
            return;
        }
        // A link to it exists: whatever held it back no longer applies.
        self.release(dest, false, out);
        let new = Link {
            dest,
            initiator,
            wire_id: link_id,
            wanted_seq: self.seq,
            attributed_seq: self.seq,
            attributed_ms: self.now,
            path: PathKind::Unknown,
        };
        // Rule 1: one link per peer.
        let existing: Vec<LinkHandle> = self
            .links
            .iter()
            .filter(|(_, l)| l.dest == dest)
            .map(|(h, _)| *h)
            .collect();
        let Some(existing) = self.hold_unfinished(link, &new, existing, out) else {
            return;
        };
        for h in existing {
            let Some(old) = self.links.get(&h) else {
                continue;
            };
            let new_wins = self.new_link_wins(old, &new);
            if new_wins {
                self.remove_link(h);
                out.push(DialAction::CloseLink {
                    link: h,
                    token: DUPLICATE_LINK,
                });
            } else {
                out.push(DialAction::CloseLink {
                    link,
                    token: DUPLICATE_LINK,
                });
                return;
            }
        }
        // The peer's record.
        if !self.peers.contains_key(&dest) && self.make_room(out) {
            self.peers.insert(dest, Peer::new(false, self.seq));
        }
        let wanted = self.peer_is_wanted(&dest);
        let preferred = self.peers.get(&dest).is_some_and(|p| p.prefer);
        if let Some(p) = self.peers.get_mut(&dest) {
            // Failures are NOT forgiven here: only a link that stays
            // attributed for `stable_ms` forgives (rule 7).
            p.dropped = false;
            p.in_flight = false;
            p.raw = false;
            p.linked += 1;
        }
        // A new link is news: announce, coalesced by the gap (rule 5).
        self.change_pending = true;
        self.links.insert(link, new);
        // Rule 4: capacity.
        if self.links.len() > self.cfg.max_links {
            if !wanted {
                self.remove_link(link);
                out.push(DialAction::CloseLink { link, token: FULL });
                return;
            }
            while self.links.len() > self.cfg.max_links {
                let victim = self
                    .links
                    .iter()
                    .filter(|(h, l)| {
                        **h != link && !self.peers.get(&l.dest).is_some_and(|p| p.prefer)
                    })
                    .min_by_key(|(_, l)| {
                        // An unwanted link goes before a wanted one, a
                        // relayed link before a direct one of the same want
                        // class, then the least recently wanted.
                        let wanted = self.peers.get(&l.dest).is_some_and(|p| p.wanted);
                        (
                            wanted,
                            l.path == PathKind::Direct,
                            l.wanted_seq,
                            l.attributed_seq,
                        )
                    })
                    .map(|(h, l)| (*h, l.dest));
                let Some((h, d)) = victim else {
                    if !preferred {
                        self.remove_link(link);
                        out.push(DialAction::CloseLink { link, token: FULL });
                    }
                    break;
                };
                self.remove_link(h);
                if let Some(p) = self.peers.get_mut(&d) {
                    // Evicted for room: not redialled until heard or wanted.
                    p.wanted = false;
                    p.dropped = true;
                }
                out.push(DialAction::CloseLink {
                    link: h,
                    token: EVICTED,
                });
            }
        }
    }

    fn closed(&mut self, link: LinkHandle, clean: bool, out: &mut Vec<DialAction>) {
        let Some((dest, since)) = self.links.get(&link).map(|l| (l.dest, l.attributed_ms)) else {
            return;
        };
        self.remove_link(link);
        if self
            .peers
            .get(&dest)
            .is_none_or(|p| p.linked > 0 || p.dropped)
        {
            return;
        }
        let now = self.now;
        if self
            .carrier_at
            .is_some_and(|at| now.saturating_sub(at) < CARRIER_CLOSES_MS)
        {
            // It ended with its connection, which is back: dialled at once.
            if let Some(p) = self.peers.get_mut(&dest) {
                p.fails = 0;
                p.next_try = now;
            }
        } else if clean || now.saturating_sub(since) >= self.cfg.stable_ms {
            // It stayed up: forgive, and redial after the base delay.
            let delay = self.backoff(0);
            if let Some(p) = self.peers.get_mut(&dest) {
                p.fails = 0;
                p.next_try = now.saturating_add(delay);
            }
        } else {
            // It died young: a failure, with the backoff to match, counted
            // from when the link came up.
            self.failed(dest, since, out);
        }
    }

    fn network_changed(&mut self, out: &mut Vec<DialAction>) {
        if self.parked {
            return;
        }
        self.last_network = Some(self.now);
        if self.started {
            self.announce_gated(out);
        }
        self.try_all_now();
    }

    /// Clear the backoff of every peer with no link and no dial.
    fn try_all_now(&mut self) {
        let now = self.now;
        for (d, p) in &mut self.peers {
            if *d == self.own || p.linked > 0 || p.raw || p.in_flight {
                continue;
            }
            p.fails = 0;
            p.next_try = now;
            // Rule 9: the delay is cleared, the count is not; an announce is
            // still needed.
            if p.held {
                p.hold_until = now;
            }
            if p.prefer {
                p.dropped = false;
            }
        }
    }

    fn pump(&mut self, out: &mut Vec<DialAction>) {
        // Suspended: nothing is announced or dialled.
        if self.parked {
            return;
        }
        // Announces.
        if self.started {
            if let Some(at) = self.next_periodic {
                if self.now >= at {
                    self.announce_gated(out);
                }
            }
            if self.change_pending {
                let ready = self
                    .last_announce
                    .is_none_or(|l| self.now >= l.saturating_add(self.cfg.announce_min_gap_ms));
                if ready {
                    self.announce_gated(out);
                }
            }
        }
        // Dials.
        loop {
            let in_flight = self.dials_in_flight();
            if in_flight >= self.cfg.max_dials_in_flight {
                break;
            }
            let room = self.links.len() + in_flight < self.cfg.max_links;
            let now = self.now;
            let shed_strangers = self.shed_strangers;
            let ready = |d: &[u8; 16], p: &Peer| {
                *d != self.own
                    && !p.in_flight
                    && !p.raw
                    && !p.dropped
                    && (!p.held || p.heard_after_hold)
                    && p.linked == 0
                    && p.next_try <= now
            };
            // An announced destination the node's rule does not dial is
            // counted once and left alone until it is wanted or heard
            // directly.
            let skipped: Vec<[u8; 16]> = self
                .peers
                .iter()
                .filter(|(d, p)| {
                    p.class() == 2 && !p.skip_counted && ready(d, p) && !self.may_dial_announced(p)
                })
                .map(|(d, _)| *d)
                .collect();
            for d in skipped {
                if let Some(p) = self.peers.get_mut(&d) {
                    p.skip_counted = true;
                }
                out.push(DialAction::Count {
                    token: ANNOUNCED_NOT_DIALLED,
                });
            }
            let ready = |d: &[u8; 16], p: &Peer| {
                *d != self.own
                    && !p.in_flight
                    && !p.raw
                    && !p.dropped
                    && (!p.held || p.heard_after_hold)
                    && p.linked == 0
                    && p.next_try <= now
                    && (p.class() < 2 || self.may_dial_announced(p))
            };
            let pick = self
                .peers
                .iter()
                .filter(|(d, p)| ready(d, p) && (p.class() < 2 || (room && !shed_strangers)))
                .min_by_key(|(d, p)| (p.class(), p.req_seq, **d))
                .map(|(d, _)| *d);
            let stranger_due = pick.is_none()
                && shed_strangers
                && room
                && self
                    .peers
                    .iter()
                    .any(|(d, p)| ready(d, p) && p.class() == 2);
            let Some(d) = pick else {
                // A stranger was due and only the ladder's hold kept it back:
                // counted once per episode.
                if stranger_due && !self.strangers_held {
                    self.strangers_held = true;
                    out.push(DialAction::Count {
                        token: HELD_STRANGER,
                    });
                }
                break;
            };
            if let Some(p) = self.peers.get_mut(&d) {
                p.in_flight = true;
                // One dial per announce heard after the delay.
                p.heard_after_hold = false;
            }
            out.push(DialAction::Dial { destination: d });
        }
    }

    /// Why a dial to `dest` starts, as a name with no address in it: the
    /// class that put it first (`preferred`, `wanted`, `heard_announce`) and
    /// whether earlier tries failed (`redial`). For a debug line.
    #[must_use]
    pub fn dial_reason(&self, dest: &[u8; 16]) -> (&'static str, bool, u32) {
        match self.peers.get(dest) {
            Some(p) => (
                match p.class() {
                    0 => "preferred",
                    1 => "wanted",
                    _ => "heard_announce",
                },
                p.fails > 0,
                p.fails,
            ),
            None => ("unknown", false, 0),
        }
    }

    fn earliest_timer(&self) -> Option<u64> {
        if self.parked {
            return None;
        }
        let mut at: Option<u64> = None;
        let mut note = |t: u64| at = Some(at.map_or(t, |a| a.min(t)));
        if self.started {
            if let Some(t) = self.next_periodic {
                note(t);
            }
            if self.change_pending {
                note(
                    self.last_announce
                        .map_or(self.now, |l| l.saturating_add(self.cfg.announce_min_gap_ms)),
                );
            }
        }
        for (d, p) in &self.peers {
            if *d != self.own
                && !p.in_flight
                && !p.raw
                && !p.dropped
                && p.linked == 0
                && p.next_try > self.now
            {
                note(p.next_try);
            }
        }
        at
    }
}

#[cfg(test)]
#[path = "dialer/tests.rs"]
mod tests;
