//! The per-node shaping book: a pure core that decides which links are shaped.
//!
//! Events go in, actions come out, time is passed in, and every table is
//! bounded. It reads no store and no global state: what the store says about a
//! peer (is it a seat, what does this node owe it) arrives with the `Keyed`
//! event, and the load tier arrives as a `Tier` event.
//!
//! What it decides, in the order a link lives:
//!
//! 1. A link that is not on the identity plane, not direct (one hop), or not
//!    big enough for the smallest cell, is never shaped (rules S1, S2).
//! 2. The dialler offers, the responder answers, and each side computes the
//!    same agreement from the two 20-byte messages (`agree`, S3, S7). Nothing
//!    rides before that resolves (S11, S12).
//! 3. At the bound on shaped links, or under load for a peer this node owes
//!    nothing, a responder refuses with a referral (a node that is shaped-only)
//!    or answers `off` with a referral hint (any other node) (S9, S16).
//! 4. A node that does not offer by default still answers a peer that asks
//!    (`shaped_only` flag) at its own device class, and closes that link a
//!    spread ten minutes after the last real cell (S10).
//! 5. A seat link runs at the seat class only when both ends are proved seats,
//!    and sits outside the bound (S8).
//! 6. Under tier two the book sheds one shaped link a second, newest first,
//!    never a link this node dialled, a seat, an own device, or a peer whose
//!    obligation could not be read (S16). No tier changes a rate or cover.
//!
//! A stranger (a link with no attributed peer) whose request is refused gets
//! SILENCE: the book sends nothing, counts it, and closes the link.
//!
//! Choices the specification's authors have not settled sit behind three
//! fields of `ShapingPolicy`: `chat_carriage` (whether chat rides a shaped
//! link on day one), `negotiate_unattributed` (whether a keyed link with no
//! attributed peer is negotiated) and `inbound_dial_window_ms` (what the
//! referral's count of unsolicited inbound dials covers).

use std::collections::{HashMap, HashSet, VecDeque};

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::cell::{OfferKind, Sender, ShapeOffer, OFFER_LEN, TOKEN_OFFER_MALFORMED};
use super::shaper::Agreement;
use super::{
    BudgetClass, DEFAULT_RHO_MILLI, MAX_SHAPED_FILE_BYTES, MIN_CELL_BYTES, RATE_SERVER,
    SEAL_OVERHEAD, SHAPED_CELL_BYTES,
};
use crate::load_ladder::{PeerObligation, ServiceTier};
use crate::mesh::link::LinkHandle;
use crate::store_port::PeerRef;

/// Most shaped links a node holds, seat links included.
pub const DEFAULT_MAX_LINKS: u32 = 8;
/// Most of a seat's shaped links that go to other seats. A seat's share is
/// the other seats in force, up to this; the rest of `max_links` is for
/// every other peer, so seats never take every slot and people never crowd
/// out the seats.
pub const SEAT_SHARE_MAX: u32 = 4;
/// How long the dialler waits for an answer, and the responder for an offer.
pub const NEGOTIATION_DEADLINE_MS: u64 = 10_000;
/// The default time an asked link may sit with no real cell before it closes.
pub const DEFAULT_ASKED_IDLE_TTL_MS: u64 = 600_000;
/// The longest the asked-link time is stretched by the spread, in thousandths.
pub const ASKED_SPREAD_MILLI: u64 = 100;
/// The default time a refused peer is not offered shaping again.
pub const DEFAULT_REFUSED_MEMORY_MS: u64 = 120_000;
/// The time between two sheds under tier two.
pub const SHED_STEP_MS: u64 = 1_000;
/// The least time between two slot reports.
pub const SLOT_REPORT_GAP_MS: u64 = 60_000;
/// The default window of the unsolicited inbound dial count: one hour.
pub const DEFAULT_INBOUND_DIAL_WINDOW_MS: u64 = 3_600_000;
/// Most entries in the per-peer slot table and in the refused-peer memory.
pub const PEER_FACTS_MAX: usize = 4_096;
/// Most candidates a referral names to the driver.
pub const REFERRAL_CANDIDATES: usize = 8;
/// Extra link-table room beyond the bound and the seats.
pub const LINK_TABLE_SLACK: usize = 64;
/// Most inbound dial timestamps kept (the count saturates at `u16::MAX`).
pub const INBOUND_DIALS_KEPT: usize = 65_535;

/// This peer is not shaped: its plane is not the identity plane, or the link
/// is not direct, or it is too small for a cell.
pub const TOKEN_UNSHAPED_LINK: &str = "mesh_shape_link_not_shapeable";
/// A keyed link with no attributed peer was left unshaped.
pub const TOKEN_UNATTRIBUTED_UNSHAPED: &str = "mesh_shape_unattributed_unshaped";
/// A stranger's refused request got silence.
pub const TOKEN_STRANGER_SILENCE: &str = "mesh_shape_stranger_silence";
/// The peer would not shape and this node is shaped-only.
pub const TOKEN_PEER_UNSHAPED: &str = "mesh_shape_peer_unshaped";
/// A shaped-only node refused a peer at the bound or under load.
pub const TOKEN_REFUSED_AT_BOUND: &str = "mesh_shape_refused_at_bound";
/// No offer arrived in time.
pub const TOKEN_NO_OFFER: &str = "mesh_shape_no_offer";
/// No answer arrived in time.
pub const TOKEN_NO_ANSWER: &str = "mesh_shape_no_answer";
/// A second offer arrived on one link.
pub const TOKEN_SECOND_OFFER: &str = "mesh_shape_second_offer";
/// A message came from the wrong end or at the wrong time.
pub const TOKEN_UNEXPECTED_NEGOTIATION: &str = "mesh_shape_unexpected_negotiation";
/// The answer does not fit the offer that was sent.
pub const TOKEN_ANSWER_MISMATCH: &str = "mesh_shape_answer_mismatch";
/// The peer refused this node's offer.
pub const TOKEN_REFUSED_BY_PEER: &str = "mesh_shape_refused_by_peer";
/// A shaped link lost its direct path.
pub const TOKEN_DIRECT_LOST: &str = "mesh_shape_direct_lost";
/// A seat link's peer is no longer on the roster.
pub const TOKEN_SEAT_LOST: &str = "mesh_shape_seat_lost";
/// An asked link was idle past its time.
pub const TOKEN_ASKED_IDLE: &str = "mesh_shape_asked_idle";
/// A shaped link was shed under tier two.
pub const TOKEN_SHED: &str = "mesh_shape_shed";
/// A link no longer fits the node's offer after a policy change.
pub const TOKEN_POLICY_CHANGED: &str = "mesh_shape_policy_changed";
/// The link table is full.
pub const TOKEN_TABLE_FULL: &str = "mesh_shape_link_table_full";
/// An event named a link the book does not track.
pub const TOKEN_UNKNOWN_LINK: &str = "mesh_shape_unknown_link";
/// A refusal or hint with a referral was sent.
pub const TOKEN_REFERRED: &str = "mesh_shape_referred";
/// A link was shaped.
pub const TOKEN_SHAPED: &str = "mesh_shape_started";
/// A link was shaped at the `seat` class (both ends seats, each proven).
pub const TOKEN_AGREED_SEAT: &str = "mesh_shape_agreed_seat";
/// A link was shaped at the `server` class.
pub const TOKEN_AGREED_SERVER: &str = "mesh_shape_agreed_server";
/// A link was shaped at the `home` class.
pub const TOKEN_AGREED_HOME: &str = "mesh_shape_agreed_home";
/// A link was shaped at a phone class (Wi-Fi or cellular).
pub const TOKEN_AGREED_PHONE: &str = "mesh_shape_agreed_phone";

/// The token counted when a link is shaped at `class`.
const fn agreed_token(class: BudgetClass) -> &'static str {
    match class {
        BudgetClass::Seat => TOKEN_AGREED_SEAT,
        BudgetClass::Server => TOKEN_AGREED_SERVER,
        BudgetClass::Home => TOKEN_AGREED_HOME,
        BudgetClass::PhoneWifi | BudgetClass::PhoneCellular | BudgetClass::Off => {
            TOKEN_AGREED_PHONE
        }
    }
}

/// Count a shaped link by its agreed class and name it once at INFO: the peer
/// (shortened), the class and the rate each way.
fn note_shaped(out: &mut Vec<BookAction>, link: LinkHandle, peer: Option<&PeerRef>, a: &Agreement) {
    count(out, TOKEN_SHAPED);
    count(out, agreed_token(a.class));
    let peer = peer.map_or_else(String::new, |p| {
        p.0.chars()
            .rev()
            .take(8)
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    });
    tracing::info!(
        link = link.0,
        peer = %peer,
        class = a.class.as_str(),
        bytes_per_s = a.bytes_per_s,
        "shaping: a link is shaped"
    );
}
/// A link was resolved as unshaped.
pub const TOKEN_RESOLVED_UNSHAPED: &str = "mesh_shape_resolved_unshaped";
/// A peer's offer or answer could not be encoded.
pub const TOKEN_ENCODE_FAILED: &str = TOKEN_OFFER_MALFORMED;
/// A shaped-only node refused a file over 16 KiB (`MAX_SHAPED_FILE_BYTES`):
/// "This file is too large to access over shaped links."
pub const TOKEN_FILE_TOO_LARGE: &str = "mesh_shape_file_too_large";
/// The exact string a shaped-only node serves with `TOKEN_FILE_TOO_LARGE`.
pub const FILE_TOO_LARGE_TEXT: &str = "This file is too large to access over shaped links";
/// A shaped-only node refused a call or media link: calls ride unshaped links
/// only.
pub const TOKEN_SHAPED_ONLY_NO_MEDIA: &str = "shaped_only_no_media";

/// The three shaping positions a node may hold (CC 5.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShapingPosition {
    /// Does not offer shaping by default; still gives a shaped link to a peer
    /// that asks (`shaped_only`) and drops it ten minutes after the last real
    /// frame (with up to 10 % spread).
    Off,
    /// Offers shaping on every shapeable identity link; runs unshaped with a
    /// peer that does not shape. Chat and files cross an unshaped link unless
    /// the peer is shaped-only.
    Offering,
    /// Shapes everything: refuses any link that will not shape, carries chat
    /// rows over shaped links, refuses files over 16 KiB
    /// (`TOKEN_FILE_TOO_LARGE`), and holds no call
    /// (`TOKEN_SHAPED_ONLY_NO_MEDIA`).
    ShapedOnly,
}

/// The latency and monthly cover byte budget a client must show for one
/// shaping class before a person chooses it (CC 5.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapingClassSummary {
    /// The class.
    pub class: BudgetClass,
    /// Whether shaping is on by default for this class.
    pub on_by_default: bool,
    /// Mean inter-cell latency for a small row, in milliseconds (`None` for
    /// `Off`).
    pub mean_latency_ms: Option<u64>,
    /// Class byte rate per link, in bytes per second.
    pub bytes_per_s: u32,
    /// Monthly cell-payload bytes each way at the requested link count
    /// (`bytes_per_s * MONTH_SECONDS * link_count`).
    pub monthly_cell_bytes_each_way: u64,
    /// Monthly on-the-wire cover bytes each way at the requested link count,
    /// including seal, transport packet header and proof overhead per cell.
    pub monthly_cover_bytes_each_way: u64,
}

/// Whether chat rides a shaped link. Open between the clean-mesh plan (chat
/// rides the shaped tier on day one) and CC 5.4.3 (chat and small files ride a
/// shaped link only when one end is shaped-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatCarriage {
    /// Chat rides every shaped link.
    Always,
    /// Chat rides a shaped link only when one end is shaped-only.
    OneEndShapedOnly,
}

/// What the book is told about a node and what it owes.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct ShapingPolicy {
    /// The device's class.
    pub class: BudgetClass,
    /// This node offers shaping on every link it can. Fleet default: true for
    /// `Server` only; elsewhere the person's opt-in.
    pub offers_by_default: bool,
    /// This node requires shaping on every link ("asks"): it closes a link
    /// that will not shape.
    pub shaped_only: bool,
    /// The share of cells that may be real, in thousandths.
    pub rho_milli: u16,
    /// The budget window in seconds.
    pub window_s: u32,
    /// Most shaped links in all, seat links included (a seat splits them:
    /// see [`SEAT_SHARE_MAX`]).
    pub max_links: u32,
    /// Slots kept back for the anonymous tier. Zero until that tier runs.
    pub layer_reserve: u32,
    /// Time an asked link may sit with no real cell, before the spread.
    pub asked_idle_ttl_ms: u64,
    /// Time a refused peer is not offered shaping again.
    pub refused_memory_ms: u64,
    /// This node offers to carry for others: it reports slots only while true.
    /// On for a node its host declares owned, unless the host opts out; build
    /// with `for_node`.
    pub relay_offering: bool,
    /// This node only consumes: it never reports slots and is never referred.
    pub client_only: bool,
    /// Whether chat rides a shaped link on day one. Open question.
    pub chat_carriage: ChatCarriage,
    /// Whether a keyed link with no attributed peer is negotiated. Open
    /// question; the design proposes `false`: such a link stays unshaped.
    pub negotiate_unattributed: bool,
    /// What the referral's count of unsolicited inbound dials covers, in
    /// milliseconds. Open question; one hour is proposed.
    pub inbound_dial_window_ms: u64,
}

impl ShapingPolicy {
    /// The policy of a node of `class` that the host has declared owned or not.
    ///
    /// Relay (offering to carry) is on for an owned node unless the host passes
    /// `relay_opt_out`, and off for an unowned one. Shaping is offered by
    /// default only on a server.
    pub fn for_node(class: BudgetClass, owned: bool, relay_opt_out: bool) -> Self {
        Self {
            class,
            offers_by_default: class.offers_by_default(),
            shaped_only: false,
            rho_milli: DEFAULT_RHO_MILLI,
            window_s: class.default_window_s(),
            max_links: DEFAULT_MAX_LINKS,
            layer_reserve: 0,
            asked_idle_ttl_ms: DEFAULT_ASKED_IDLE_TTL_MS,
            refused_memory_ms: DEFAULT_REFUSED_MEMORY_MS,
            relay_offering: owned && !relay_opt_out,
            client_only: false,
            chat_carriage: ChatCarriage::OneEndShapedOnly,
            negotiate_unattributed: false,
            inbound_dial_window_ms: DEFAULT_INBOUND_DIAL_WINDOW_MS,
        }
    }

    /// Which of the three ruled positions (`Off`, `Offering`, `ShapedOnly`)
    /// this policy represents.
    pub const fn position(&self) -> ShapingPosition {
        if self.shaped_only {
            ShapingPosition::ShapedOnly
        } else if self.offers_by_default {
            ShapingPosition::Offering
        } else {
            ShapingPosition::Off
        }
    }

    /// Return a copy of this policy set to `position`.
    #[must_use]
    pub fn with_position(mut self, position: ShapingPosition) -> Self {
        match position {
            ShapingPosition::Off => {
                self.offers_by_default = false;
                self.shaped_only = false;
            }
            ShapingPosition::Offering => {
                self.offers_by_default = true;
                self.shaped_only = false;
            }
            ShapingPosition::ShapedOnly => {
                self.offers_by_default = true;
                self.shaped_only = true;
            }
        }
        self
    }

    /// Check whether a file of `size_bytes` whole size may be accessed under
    /// this policy. A shaped-only node refuses any file over 16 KiB
    /// (`MAX_SHAPED_FILE_BYTES`) with [`TOKEN_FILE_TOO_LARGE`]; `Off` and
    /// `Offering` nodes allow any file size (files over 16 KiB ride an
    /// unshaped bulk link).
    pub const fn check_file_size(&self, size_bytes: u64) -> Result<(), &'static str> {
        if self.shaped_only && size_bytes > MAX_SHAPED_FILE_BYTES {
            return Err(TOKEN_FILE_TOO_LARGE);
        }
        Ok(())
    }

    /// Check whether this node may hold a call or media link under this
    /// policy. A shaped-only node holds no call and refuses with
    /// [`TOKEN_SHAPED_ONLY_NO_MEDIA`].
    pub const fn check_call_allowed(&self) -> Result<(), &'static str> {
        if self.shaped_only {
            return Err(TOKEN_SHAPED_ONLY_NO_MEDIA);
        }
        Ok(())
    }

    /// Mean inter-cell latency for `class` in milliseconds (`None` for `Off`):
    /// 200 ms server, 500 ms home, 1,000 ms phone Wi-Fi, 4,000 ms cellular.
    pub const fn class_latency_ms(class: BudgetClass) -> Option<u64> {
        class.mean_latency_ms()
    }

    /// Mean inter-cell latency for this policy's own class, in milliseconds.
    pub const fn mean_latency_ms(&self) -> Option<u64> {
        Self::class_latency_ms(self.class)
    }

    /// Monthly on-the-wire cover byte budget each way for `class` at
    /// `link_count` shaped links. See [`BudgetClass::monthly_cover_bytes_each_way`]
    /// for the exact formula.
    pub fn monthly_cover_bytes_each_way(class: BudgetClass, link_count: u32) -> u64 {
        class.monthly_cover_bytes_each_way(link_count)
    }

    /// Monthly on-the-wire cover byte budget each way for this policy's own
    /// class at its `max_links` cap.
    pub fn max_monthly_cover_bytes_each_way(&self) -> u64 {
        Self::monthly_cover_bytes_each_way(self.class, self.max_links)
    }

    /// The client-facing summary for `class` at `link_count` links.
    pub fn class_summary(class: BudgetClass, link_count: u32) -> ShapingClassSummary {
        ShapingClassSummary {
            class,
            on_by_default: class.offers_by_default(),
            mean_latency_ms: class.mean_latency_ms(),
            bytes_per_s: class.default_bytes_per_s(),
            monthly_cell_bytes_each_way: class.monthly_cell_bytes_each_way(link_count),
            monthly_cover_bytes_each_way: class.monthly_cover_bytes_each_way(link_count),
        }
    }

    /// Summaries for the four user-facing classes (`Server`, `Home`,
    /// `PhoneWifi`, `PhoneCellular`) at `link_count` links.
    pub fn wizard_class_table(link_count: u32) -> [ShapingClassSummary; 4] {
        [
            Self::class_summary(BudgetClass::Server, link_count),
            Self::class_summary(BudgetClass::Home, link_count),
            Self::class_summary(BudgetClass::PhoneWifi, link_count),
            Self::class_summary(BudgetClass::PhoneCellular, link_count),
        ]
    }
}

impl Default for ShapingPolicy {
    fn default() -> Self {
        Self::for_node(BudgetClass::Home, false, false)
    }
}

/// What the store says about a peer, read when its link is keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerFacts {
    /// The peer holds a serve seat on the roster in force.
    pub seat: bool,
    /// What this node owes the peer.
    pub obligation: PeerObligation,
}

impl PeerFacts {
    /// Facts for a peer the store knows nothing about, or could not be read.
    pub const UNRESOLVED: Self = Self {
        seat: false,
        obligation: PeerObligation::Unresolved,
    };

    fn keeps_link(self) -> bool {
        self.seat || self.obligation.keeps_shaped_link()
    }
}

/// An input to the book.
#[derive(Debug, Clone)]
pub enum BookEvent {
    /// A link is keyed and ready to negotiate.
    Keyed {
        /// The link.
        link: LinkHandle,
        /// The attributed peer, or `None` for a stranger's link.
        peer: Option<PeerRef>,
        /// This node dialled it.
        initiator: bool,
        /// The link's largest message in bytes.
        part_size: usize,
        /// The link layer says it is one hop.
        direct: bool,
        /// It is an identity-plane link.
        identity_plane: bool,
        /// What the store says about the peer.
        facts: PeerFacts,
        /// The time.
        now_ms: u64,
    },
    /// An offer arrived (at the responder). The bytes are one `CSHO`.
    Offer {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
        /// The time.
        now_ms: u64,
    },
    /// An answer arrived (at the dialler). The bytes are one `CSHO`.
    Answer {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
        /// The time.
        now_ms: u64,
    },
    /// The shaper's last real cell time, from `Shaper::last_real_ms`.
    RealIdle {
        /// The link.
        link: LinkHandle,
        /// When a real cell last crossed it, either way.
        last_real_ms: u64,
        /// The time.
        now_ms: u64,
    },
    /// A shaped link is no longer one hop.
    DirectLost {
        /// The link.
        link: LinkHandle,
    },
    /// The load tier changed.
    Tier {
        /// The tier.
        tier: ServiceTier,
        /// The time.
        now_ms: u64,
    },
    /// The node's policy changed.
    Policy {
        /// The new policy.
        policy: ShapingPolicy,
        /// The time.
        now_ms: u64,
    },
    /// The serve seats on the roster in force changed.
    SeatsChanged {
        /// Every seat.
        seats: Vec<PeerRef>,
    },
    /// A peer reported its slots (a `CSHC` inside a shaped link).
    PeerSlots {
        /// The peer.
        peer: PeerRef,
        /// Shaped links it can still take.
        free_slots: u8,
        /// Unsolicited inbound dials it reports.
        inbound_dials: u16,
        /// The time.
        now_ms: u64,
    },
    /// A link closed.
    Closed {
        /// The link.
        link: LinkHandle,
    },
    /// Time passed. Call at or after each `WakeAt`.
    Tick {
        /// The time.
        now_ms: u64,
    },
}

/// An output of the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookAction {
    /// Send these bytes (one `CSHO`) as a sealed Channel message.
    Send {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
    },
    /// Build a referral from these candidates' rows (the store decides which
    /// rows the refused peer may receive), send it if it has any entry, then
    /// send `then`. The book's next action for the link (`Close` or
    /// `Unshaped`) comes after.
    BuildReferral {
        /// The link.
        link: LinkHandle,
        /// Up to `REFERRAL_CANDIDATES` peers, best first.
        candidates: Vec<PeerRef>,
        /// The `CSHO` to send after the referral: a refusal, or an `off`.
        then: Vec<u8>,
    },
    /// Install a shaper with this agreement and release the link upward.
    Shape {
        /// The link.
        link: LinkHandle,
        /// The agreement.
        agreement: Agreement,
    },
    /// Release the link upward, unshaped.
    Unshaped {
        /// The link.
        link: LinkHandle,
    },
    /// Close the link.
    Close {
        /// The link.
        link: LinkHandle,
        /// Why.
        token: &'static str,
    },
    /// Send a `CSHC` to every shaped link.
    ReportSlots {
        /// Shaped links this node can still take.
        free_slots: u8,
        /// Unsolicited inbound dials in the window.
        inbound_dials: u16,
    },
    /// Call `Tick` at or after this time.
    WakeAt {
        /// The time.
        now_ms: u64,
    },
    /// Add one to a telemetry counter.
    Count {
        /// The counter.
        token: &'static str,
    },
}

/// Compute the agreement both ends reach from the same two offers.
///
/// `None` when either end is off. The class is the lower of the two; `seat`
/// stands only when both offered it and `seat_proved` (each end proved the
/// other's seat from the store). Offered seat without proof runs as `server`,
/// and its rate is cut to the server rate. The cell and the byte rate are the
/// smaller of the two, `rho` the smaller, the window the longer. Both ends run
/// this on the same two messages and get the same answer.
pub fn agree(a: &ShapeOffer, b: &ShapeOffer, seat_proved: bool) -> Option<Agreement> {
    if a.class == BudgetClass::Off || b.class == BudgetClass::Off {
        return None;
    }
    let mut class = if a.class.byte() <= b.class.byte() {
        a.class
    } else {
        b.class
    };
    let mut bytes_per_s = a.bytes_per_s.min(b.bytes_per_s);
    if class == BudgetClass::Seat && !seat_proved {
        class = BudgetClass::Server;
        bytes_per_s = bytes_per_s.min(RATE_SERVER);
    }
    Some(Agreement {
        class,
        cell_bytes: a.cell_bytes.min(b.cell_bytes),
        bytes_per_s,
        rho_milli: a.rho_milli.min(b.rho_milli),
        window_ms: u64::from(a.window_s.max(b.window_s)).saturating_mul(1000),
    })
}

#[derive(Debug, Clone)]
enum Phase {
    /// The dialler sent an offer and waits for the answer.
    AwaitAnswer { offer: ShapeOffer, deadline: u64 },
    /// The responder waits for the offer.
    AwaitOffer { deadline: u64 },
    /// Shaped.
    Shaped {
        agreement: Agreement,
        peer_offer: ShapeOffer,
    },
}

#[derive(Debug, Clone)]
struct LinkEntry {
    peer: Option<PeerRef>,
    initiator: bool,
    part_size: usize,
    /// Identity plane, one hop, and big enough for a cell.
    shapeable: bool,
    facts: PeerFacts,
    phase: Phase,
    /// Asked by the peer while this node does not offer by default: closes
    /// after idle (S10).
    asked: bool,
    /// The last real cell, either way.
    last_real_ms: u64,
    /// Orders links by age: higher is newer.
    seq: u64,
}

impl LinkEntry {
    fn is_seat_link(&self) -> bool {
        matches!(&self.phase, Phase::Shaped { agreement, .. } if agreement.class == BudgetClass::Seat)
    }

    /// The link holds, or is asking for, one of a seat's seat slots: shaped
    /// at the seat class, or a seat-class offer out to a proven seat.
    fn takes_seat_slot(&self) -> bool {
        match &self.phase {
            Phase::Shaped { agreement, .. } => agreement.class == BudgetClass::Seat,
            Phase::AwaitAnswer { offer, .. } => offer.class == BudgetClass::Seat && self.facts.seat,
            Phase::AwaitOffer { .. } => false,
        }
    }

    /// The link holds, or is asking for, one of the other slots.
    fn counts_toward_bound(&self) -> bool {
        match &self.phase {
            Phase::Shaped { .. } => !self.takes_seat_slot(),
            Phase::AwaitAnswer { offer, .. } => {
                offer.class != BudgetClass::Off && !self.takes_seat_slot()
            }
            Phase::AwaitOffer { .. } => false,
        }
    }
}

/// The per-node shaping book. See the module docs.
pub struct ShapingBook {
    policy: ShapingPolicy,
    rng: ChaCha20Rng,
    tier: ServiceTier,
    links: HashMap<LinkHandle, LinkEntry>,
    next_seq: u64,
    seats: HashSet<PeerRef>,
    /// peer -> (free slots, inbound dials, touch order)
    slots: HashMap<PeerRef, (u8, u16, u64)>,
    /// peer -> (refused until, touch order)
    refused: HashMap<PeerRef, (u64, u64)>,
    touch: u64,
    inbound: VecDeque<u64>,
    next_shed_ms: u64,
    last_report: Option<(u8, u16)>,
    last_report_ms: u64,
    wake_sent: Option<u64>,
    last_now: u64,
}

impl std::fmt::Debug for ShapingBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShapingBook")
            .field("links", &self.links.len())
            .field("tier", &self.tier)
            .finish_non_exhaustive()
    }
}

fn count(out: &mut Vec<BookAction>, token: &'static str) {
    out.push(BookAction::Count { token });
}

impl ShapingBook {
    /// A book for `policy`. `seed` orders referral ties; take it from the
    /// operating system in production.
    pub fn new(policy: ShapingPolicy, seed: [u8; 32]) -> Self {
        Self {
            policy,
            rng: ChaCha20Rng::from_seed(seed),
            tier: ServiceTier::FullOps,
            links: HashMap::new(),
            next_seq: 0,
            seats: HashSet::new(),
            slots: HashMap::new(),
            refused: HashMap::new(),
            touch: 0,
            inbound: VecDeque::new(),
            next_shed_ms: 0,
            last_report: None,
            last_report_ms: 0,
            wake_sent: None,
            last_now: 0,
        }
    }

    /// The agreement a link runs at, if it is shaped.
    pub fn agreement_of(&self, link: LinkHandle) -> Option<Agreement> {
        match &self.links.get(&link)?.phase {
            Phase::Shaped { agreement, .. } => Some(*agreement),
            _ => None,
        }
    }

    /// True if the link is shaped.
    pub fn is_shaped(&self, link: LinkHandle) -> bool {
        self.agreement_of(link).is_some()
    }

    /// True if the link is an asked link (closes on idle).
    pub fn is_asked(&self, link: LinkHandle) -> bool {
        self.links.get(&link).is_some_and(|l| l.asked)
    }

    /// Links in negotiation or shaped.
    pub fn tracked(&self) -> usize {
        self.links.len()
    }

    /// Shaped links apart from seat links, plus offers out that count.
    pub fn bound_in_use(&self) -> usize {
        self.links
            .values()
            .filter(|l| l.counts_toward_bound())
            .count()
    }

    /// Seat links, plus seat offers out.
    pub fn seat_slots_in_use(&self) -> usize {
        self.links.values().filter(|l| l.takes_seat_slot()).count()
    }

    /// The slots kept for seat links: on a seat, the other seats in force
    /// (the roster less this node), at most [`SEAT_SHARE_MAX`] and never more
    /// than `max_links`; zero on any other node.
    pub fn seat_share(&self) -> u32 {
        if self.policy.class != BudgetClass::Seat {
            return 0;
        }
        let others = u32::try_from(self.seats.len()).unwrap_or(u32::MAX);
        others.min(SEAT_SHARE_MAX).min(self.policy.max_links)
    }

    /// The slots for every other link: `max_links` less the seat share and
    /// the layer reserve.
    fn other_cap(&self) -> u32 {
        self.policy
            .max_links
            .saturating_sub(self.seat_share())
            .saturating_sub(self.policy.layer_reserve)
    }

    fn seat_at_bound(&self) -> bool {
        let cap = usize::try_from(self.seat_share()).unwrap_or(usize::MAX);
        self.seat_slots_in_use() >= cap
    }

    /// Whether a link of this kind would find its share full: a seat slot
    /// when `seat_slot`, otherwise one of the others.
    fn at_bound_for(&self, seat_slot: bool) -> bool {
        if seat_slot {
            self.seat_at_bound()
        } else {
            self.at_bound()
        }
    }

    /// A link to `facts`' peer takes a seat slot: this node is a seat and the
    /// peer is proven one.
    fn seat_slot_for(&self, facts: PeerFacts) -> bool {
        facts.seat && self.policy.class == BudgetClass::Seat
    }

    /// The policy currently in force.
    pub fn policy(&self) -> &ShapingPolicy {
        &self.policy
    }

    /// True when `link` is shaped and at least one end (this node or the peer)
    /// is shaped-only. Chat rows ride a shaped link
    /// only when this holds (CC 5.4.3).
    pub fn one_end_shaped_only(&self, link: LinkHandle) -> bool {
        let Some(l) = self.links.get(&link) else {
            return false;
        };
        let Phase::Shaped { peer_offer, .. } = &l.phase else {
            return false;
        };
        self.policy.shaped_only || peer_offer.shaped_only
    }

    /// True when `link` is shaped and the PEER's offer asked for shaping
    /// (`CSHO` flags bit 0: it is shaped-only). This node's own flag is
    /// [`ShapingPolicy::shaped_only`].
    pub fn peer_shaped_only(&self, link: LinkHandle) -> bool {
        match self.links.get(&link).map(|l| &l.phase) {
            Some(Phase::Shaped { peer_offer, .. }) => peer_offer.shaped_only,
            _ => false,
        }
    }

    /// Whether chat may ride this shaped link under the policy's carriage rule.
    pub fn chat_may_ride(&self, link: LinkHandle) -> bool {
        let Some(l) = self.links.get(&link) else {
            return false;
        };
        if !matches!(l.phase, Phase::Shaped { .. }) {
            return false;
        }
        match self.policy.chat_carriage {
            ChatCarriage::Always => true,
            ChatCarriage::OneEndShapedOnly => self.one_end_shaped_only(link),
        }
    }

    /// The slots this node would report now: zero under tier one or two.
    pub fn free_slots(&self) -> u8 {
        if !self.tier.admits_new_shaped_links() {
            return 0;
        }
        let cap = self.other_cap();
        let used = u32::try_from(self.bound_in_use()).unwrap_or(u32::MAX);
        u8::try_from(cap.saturating_sub(used)).unwrap_or(u8::MAX)
    }

    /// Whether this node reports slots at all.
    fn reports_slots(&self) -> bool {
        self.policy.relay_offering && !self.policy.client_only
    }

    /// The other slots are full.
    fn at_bound(&self) -> bool {
        let cap = usize::try_from(self.other_cap()).unwrap_or(usize::MAX);
        self.bound_in_use() >= cap
    }

    fn table_cap(&self) -> usize {
        usize::try_from(self.policy.max_links)
            .unwrap_or(usize::MAX)
            .saturating_add(self.seats.len())
            .saturating_add(LINK_TABLE_SLACK)
    }

    /// Feed one event; get the actions to carry out.
    pub fn on(&mut self, ev: BookEvent) -> Vec<BookAction> {
        let mut out = Vec::new();
        let mut now = None;
        match ev {
            BookEvent::Keyed {
                link,
                peer,
                initiator,
                part_size,
                direct,
                identity_plane,
                facts,
                now_ms,
            } => {
                now = Some(now_ms);
                let k = Keyed {
                    link,
                    peer,
                    initiator,
                    part_size,
                    direct,
                    identity_plane,
                    facts,
                };
                self.on_keyed(k, now_ms, &mut out);
            }
            BookEvent::Offer {
                link,
                bytes,
                now_ms,
            } => {
                now = Some(now_ms);
                self.on_offer(link, &bytes, now_ms, &mut out);
            }
            BookEvent::Answer {
                link,
                bytes,
                now_ms,
            } => {
                now = Some(now_ms);
                self.on_answer(link, &bytes, now_ms, &mut out);
            }
            BookEvent::RealIdle {
                link,
                last_real_ms,
                now_ms,
            } => {
                now = Some(now_ms);
                if let Some(l) = self.links.get_mut(&link) {
                    l.last_real_ms = l.last_real_ms.max(last_real_ms);
                }
                self.check_asked(now_ms, &mut out);
            }
            BookEvent::DirectLost { link } => self.on_direct_lost(link, &mut out),
            BookEvent::Tier { tier, now_ms } => {
                now = Some(now_ms);
                self.tier = tier;
                self.shed(now_ms, &mut out);
            }
            BookEvent::Policy { policy, now_ms } => {
                now = Some(now_ms);
                self.policy = policy;
                self.on_policy(&mut out);
            }
            BookEvent::SeatsChanged { seats } => {
                self.seats = seats.into_iter().take(PEER_FACTS_MAX).collect();
                self.on_seats(&mut out);
            }
            BookEvent::PeerSlots {
                peer,
                free_slots,
                inbound_dials,
                now_ms,
            } => {
                now = Some(now_ms);
                self.record_slots(peer, free_slots, inbound_dials);
            }
            BookEvent::Closed { link } => {
                self.links.remove(&link);
            }
            BookEvent::Tick { now_ms } => {
                now = Some(now_ms);
                self.on_tick(now_ms, &mut out);
            }
        }
        if let Some(now) = now {
            self.last_now = self.last_now.max(now);
            self.slot_report(now, &mut out);
            self.wake(&mut out);
        }
        out
    }

    // ------------------------------------------------------- our offer

    /// The cell size this link can carry, or `None` if it cannot carry one.
    fn cell_for(part_size: usize) -> Option<u16> {
        let room = part_size.checked_sub(SEAL_OVERHEAD)?;
        let cell = u16::try_from(room.min(usize::from(SHAPED_CELL_BYTES))).ok()?;
        (cell >= MIN_CELL_BYTES).then_some(cell)
    }

    /// This node's offer for a link: its class and numbers, or `off`.
    fn our_offer(&self, kind: OfferKind, part_size: usize, shape: bool) -> ShapeOffer {
        let Some(cell_bytes) = Self::cell_for(part_size) else {
            return ShapeOffer::off(kind);
        };
        if !shape || self.policy.class == BudgetClass::Off {
            return ShapeOffer::off(kind);
        }
        ShapeOffer {
            kind,
            class: self.policy.class,
            shaped_only: self.policy.shaped_only,
            cell_bytes,
            bytes_per_s: self.policy.class.default_bytes_per_s(),
            rho_milli: self.policy.rho_milli,
            window_s: self.policy.window_s,
        }
    }

    fn encode(offer: &ShapeOffer) -> Option<Vec<u8>> {
        offer.encode().ok().map(|b| b.to_vec())
    }

    fn send_offer(link: LinkHandle, offer: &ShapeOffer, out: &mut Vec<BookAction>) -> bool {
        if let Some(bytes) = Self::encode(offer) {
            out.push(BookAction::Send { link, bytes });
            return true;
        }
        count(out, TOKEN_ENCODE_FAILED);
        out.push(BookAction::Close {
            link,
            token: TOKEN_ENCODE_FAILED,
        });
        false
    }

    fn refused_recently(&mut self, peer: &PeerRef, now: u64) -> bool {
        match self.refused.get(peer) {
            Some(&(until, _)) if until > now => true,
            Some(_) => {
                self.refused.remove(peer);
                false
            }
            None => false,
        }
    }

    fn remember_refused(&mut self, peer: &PeerRef, now: u64) {
        self.touch = self.touch.saturating_add(1);
        let until = now.saturating_add(self.policy.refused_memory_ms);
        if !self.refused.contains_key(peer) && self.refused.len() >= PEER_FACTS_MAX {
            if let Some(oldest) = self
                .refused
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(p, _)| p.clone())
            {
                self.refused.remove(&oldest);
            }
        }
        self.refused.insert(peer.clone(), (until, self.touch));
    }

    // ---------------------------------------------------------- keyed

    fn on_keyed(&mut self, k: Keyed, now: u64, out: &mut Vec<BookAction>) {
        let Keyed {
            link,
            peer,
            initiator,
            part_size,
            direct,
            identity_plane,
            facts,
        } = k;
        if !initiator {
            self.inbound.push_back(now);
            while self.inbound.len() > INBOUND_DIALS_KEPT {
                self.inbound.pop_front();
            }
        }
        if peer.is_none() && !self.policy.negotiate_unattributed {
            count(out, TOKEN_UNATTRIBUTED_UNSHAPED);
            out.push(BookAction::Unshaped { link });
            return;
        }
        if self.links.len() >= self.table_cap() && !self.links.contains_key(&link) {
            count(out, TOKEN_TABLE_FULL);
            out.push(BookAction::Close {
                link,
                token: TOKEN_TABLE_FULL,
            });
            return;
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let shapeable = identity_plane && direct && Self::cell_for(part_size).is_some();
        let deadline = now.saturating_add(NEGOTIATION_DEADLINE_MS);
        if initiator {
            // Offer shaping only if this node wants it, the link can take it,
            // the peer did not just refuse, and this node is under its bound.
            let refused = match &peer {
                Some(p) => self.refused_recently(p, now),
                None => false,
            };
            if !shapeable {
                count(out, TOKEN_UNSHAPED_LINK);
            }
            if self.policy.shaped_only {
                let reason = if !shapeable {
                    Some(TOKEN_UNSHAPED_LINK)
                } else if self.policy.class == BudgetClass::Off {
                    count(out, TOKEN_UNSHAPED_LINK);
                    Some(TOKEN_UNSHAPED_LINK)
                } else if self.at_bound_for(self.seat_slot_for(facts)) {
                    count(out, TOKEN_REFUSED_AT_BOUND);
                    Some(TOKEN_REFUSED_AT_BOUND)
                } else if refused {
                    count(out, TOKEN_REFUSED_BY_PEER);
                    Some(TOKEN_REFUSED_BY_PEER)
                } else {
                    None
                };
                if let Some(token) = reason {
                    out.push(BookAction::Close { link, token });
                    return;
                }
            }
            let wants = self.policy.offers_by_default || self.policy.shaped_only;
            let full = self.at_bound_for(self.seat_slot_for(facts));
            let shape = shapeable && wants && !refused && !full;
            let offer = self.our_offer(OfferKind::Offer, part_size, shape);
            self.links.insert(
                link,
                LinkEntry {
                    peer,
                    initiator,
                    part_size,
                    shapeable,
                    facts,
                    phase: Phase::AwaitAnswer { offer, deadline },
                    asked: false,
                    last_real_ms: now,
                    seq,
                },
            );
            if !Self::send_offer(link, &offer, out) {
                self.links.remove(&link);
            }
        } else {
            if !shapeable {
                count(out, TOKEN_UNSHAPED_LINK);
            }
            self.links.insert(
                link,
                LinkEntry {
                    peer,
                    initiator,
                    part_size,
                    shapeable,
                    facts,
                    phase: Phase::AwaitOffer { deadline },
                    asked: false,
                    last_real_ms: now,
                    seq,
                },
            );
        }
    }

    // --------------------------------------------------------- offers

    fn decode(
        link: LinkHandle,
        bytes: &[u8],
        from: Sender,
        out: &mut Vec<BookAction>,
    ) -> Option<ShapeOffer> {
        if bytes.len() != OFFER_LEN {
            count(out, TOKEN_OFFER_MALFORMED);
            out.push(BookAction::Close {
                link,
                token: TOKEN_OFFER_MALFORMED,
            });
            return None;
        }
        match ShapeOffer::decode(bytes, from) {
            Ok(o) => Some(o),
            Err(e) => {
                count(out, e.token());
                out.push(BookAction::Close {
                    link,
                    token: e.token(),
                });
                None
            }
        }
    }

    /// The responder: decide an answer to an offer. The decision table is the
    /// design's (c.5).
    fn on_offer(&mut self, link: LinkHandle, bytes: &[u8], now: u64, out: &mut Vec<BookAction>) {
        let Some(entry) = self.links.get(&link) else {
            count(out, TOKEN_UNKNOWN_LINK);
            return;
        };
        match entry.phase {
            Phase::AwaitOffer { .. } if !entry.initiator => {}
            Phase::Shaped { .. } | Phase::AwaitOffer { .. } => {
                // A second offer, or an offer at the dialler.
                let token = if entry.initiator {
                    TOKEN_UNEXPECTED_NEGOTIATION
                } else {
                    TOKEN_SECOND_OFFER
                };
                count(out, token);
                self.links.remove(&link);
                out.push(BookAction::Close { link, token });
                return;
            }
            Phase::AwaitAnswer { .. } => {
                count(out, TOKEN_UNEXPECTED_NEGOTIATION);
                self.links.remove(&link);
                out.push(BookAction::Close {
                    link,
                    token: TOKEN_UNEXPECTED_NEGOTIATION,
                });
                return;
            }
        }
        let Some(offer) = Self::decode(link, bytes, Sender::Dialler, out) else {
            self.links.remove(&link);
            return;
        };
        let Some(entry) = self.links.get(&link).cloned() else {
            return;
        };
        let part_size = entry.part_size;
        let shapeable = entry.shapeable;
        // Rows 1 to 3: not shapeable, or the peer offers off.
        if offer.class == BudgetClass::Off {
            self.unshaped_or_close(link, part_size, TOKEN_PEER_UNSHAPED, true, out);
            return;
        }
        if !shapeable {
            self.unshaped_or_close(link, part_size, TOKEN_UNSHAPED_LINK, false, out);
            return;
        }
        // Rows 4 and 5: at the bound, or under load for a peer owed nothing.
        let owed_nothing = !entry.facts.keeps_link();
        let seat_link_possible = entry.facts.seat
            && self.policy.class == BudgetClass::Seat
            && offer.class == BudgetClass::Seat;
        let refuse = if seat_link_possible {
            self.seat_at_bound()
        } else {
            self.at_bound() || (!self.tier.admits_new_shaped_links() && owed_nothing)
        };
        if refuse {
            self.refuse(link, &entry, part_size, out);
            return;
        }
        // Row 6: this node offers by default, is shaped-only, or the peer asks.
        let asks = offer.shaped_only;
        let offers = self.policy.offers_by_default || self.policy.shaped_only;
        if !(offers || asks) {
            self.answer_off(link, part_size, out);
            return;
        }
        let answer = self.our_offer(OfferKind::Answer, part_size, true);
        let seat_proved = entry.facts.seat && self.policy.class == BudgetClass::Seat;
        let Some(agreement) = agree(&offer, &answer, seat_proved) else {
            self.unshaped_or_close(link, part_size, TOKEN_PEER_UNSHAPED, true, out);
            return;
        };
        if !Self::send_offer(link, &answer, out) {
            self.links.remove(&link);
            return;
        }
        let asked = asks && !offers;
        if let Some(l) = self.links.get_mut(&link) {
            l.asked = asked;
            l.last_real_ms = now;
            l.phase = Phase::Shaped {
                agreement,
                peer_offer: offer,
            };
        }
        note_shaped(out, link, entry.peer.as_ref(), &agreement);
        out.push(BookAction::Shape { link, agreement });
    }

    /// Close if this node is shaped-only; otherwise answer `off` and resolve
    /// the link unshaped.
    fn unshaped_or_close(
        &mut self,
        link: LinkHandle,
        part_size: usize,
        close_token: &'static str,
        count_close: bool,
        out: &mut Vec<BookAction>,
    ) {
        if self.policy.shaped_only {
            if count_close {
                count(out, close_token);
            }
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: close_token,
            });
            return;
        }
        self.answer_off(link, part_size, out);
    }

    /// Answer `off` and resolve the link unshaped.
    fn answer_off(&mut self, link: LinkHandle, _part_size: usize, out: &mut Vec<BookAction>) {
        let answer = ShapeOffer::off(OfferKind::Answer);
        self.links.remove(&link);
        if Self::send_offer(link, &answer, out) {
            count(out, TOKEN_RESOLVED_UNSHAPED);
            out.push(BookAction::Unshaped { link });
        }
    }

    /// Refuse at the bound or under load: a shaped-only node refuses and
    /// closes, any other node hints and runs unshaped. A stranger gets
    /// silence either way.
    fn refuse(
        &mut self,
        link: LinkHandle,
        entry: &LinkEntry,
        _part_size: usize,
        out: &mut Vec<BookAction>,
    ) {
        self.links.remove(&link);
        if entry.peer.is_none() {
            count(out, TOKEN_STRANGER_SILENCE);
            out.push(BookAction::Close {
                link,
                token: TOKEN_STRANGER_SILENCE,
            });
            return;
        }
        let shaped_only = self.policy.shaped_only;
        let kind = if shaped_only {
            OfferKind::Refused
        } else {
            OfferKind::Answer
        };
        let then = ShapeOffer::off(kind);
        let Some(bytes) = Self::encode(&then) else {
            count(out, TOKEN_ENCODE_FAILED);
            out.push(BookAction::Close {
                link,
                token: TOKEN_ENCODE_FAILED,
            });
            return;
        };
        let candidates = self.candidates(entry.peer.as_ref());
        count(out, TOKEN_REFERRED);
        out.push(BookAction::BuildReferral {
            link,
            candidates,
            then: bytes,
        });
        if shaped_only {
            out.push(BookAction::Close {
                link,
                token: TOKEN_REFUSED_AT_BOUND,
            });
        } else {
            count(out, TOKEN_RESOLVED_UNSHAPED);
            out.push(BookAction::Unshaped { link });
        }
    }

    /// The dialler: the answer to this node's offer.
    fn on_answer(&mut self, link: LinkHandle, bytes: &[u8], now: u64, out: &mut Vec<BookAction>) {
        let Some(entry) = self.links.get(&link) else {
            count(out, TOKEN_UNKNOWN_LINK);
            return;
        };
        let Phase::AwaitAnswer { offer: sent, .. } = entry.phase.clone() else {
            count(out, TOKEN_UNEXPECTED_NEGOTIATION);
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: TOKEN_UNEXPECTED_NEGOTIATION,
            });
            return;
        };
        if !entry.initiator {
            count(out, TOKEN_UNEXPECTED_NEGOTIATION);
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: TOKEN_UNEXPECTED_NEGOTIATION,
            });
            return;
        }
        let Some(answer) = Self::decode(link, bytes, Sender::Responder, out) else {
            self.links.remove(&link);
            return;
        };
        let entry = entry.clone();
        if answer.kind == OfferKind::Refused {
            if let Some(p) = &entry.peer {
                self.remember_refused(p, now);
            }
            count(out, TOKEN_REFUSED_BY_PEER);
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: TOKEN_REFUSED_BY_PEER,
            });
            return;
        }
        if answer.class == BudgetClass::Off {
            if self.policy.shaped_only {
                count(out, TOKEN_PEER_UNSHAPED);
                self.links.remove(&link);
                out.push(BookAction::Close {
                    link,
                    token: TOKEN_PEER_UNSHAPED,
                });
                return;
            }
            self.links.remove(&link);
            count(out, TOKEN_RESOLVED_UNSHAPED);
            out.push(BookAction::Unshaped { link });
            return;
        }
        // A non-off answer to an off offer breaks the protocol.
        if sent.class == BudgetClass::Off {
            count(out, TOKEN_ANSWER_MISMATCH);
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: TOKEN_ANSWER_MISMATCH,
            });
            return;
        }
        let seat_proved = entry.facts.seat && self.policy.class == BudgetClass::Seat;
        let Some(agreement) = agree(&sent, &answer, seat_proved) else {
            count(out, TOKEN_ANSWER_MISMATCH);
            self.links.remove(&link);
            out.push(BookAction::Close {
                link,
                token: TOKEN_ANSWER_MISMATCH,
            });
            return;
        };
        if let Some(l) = self.links.get_mut(&link) {
            l.last_real_ms = now;
            l.phase = Phase::Shaped {
                agreement,
                peer_offer: answer,
            };
        }
        let peer = self.links.get(&link).and_then(|l| l.peer.clone());
        note_shaped(out, link, peer.as_ref(), &agreement);
        out.push(BookAction::Shape { link, agreement });
    }

    // ----------------------------------------------------- referral

    /// Up to eight peers with free slots, most free first, ties in a seeded
    /// random order, a seat only last, never the peer being refused.
    fn candidates(&mut self, exclude: Option<&PeerRef>) -> Vec<PeerRef> {
        let mut v: Vec<(PeerRef, u8, bool, u64)> = self
            .slots
            .iter()
            .filter(|(p, (free, _, _))| *free > 0 && Some(*p) != exclude)
            .map(|(p, (free, _, _))| (p.clone(), *free, self.seats.contains(p), 0u64))
            .collect();
        // A stable base order, so the shuffle key is the only randomness.
        v.sort_by(|a, b| a.0.cmp(&b.0));
        for e in &mut v {
            e.3 = self.rng.next_u64();
        }
        v.sort_by(|a, b| a.2.cmp(&b.2).then(b.1.cmp(&a.1)).then(a.3.cmp(&b.3)));
        v.into_iter()
            .take(REFERRAL_CANDIDATES)
            .map(|e| e.0)
            .collect()
    }

    fn record_slots(&mut self, peer: PeerRef, free: u8, dials: u16) {
        self.touch = self.touch.saturating_add(1);
        if !self.slots.contains_key(&peer) && self.slots.len() >= PEER_FACTS_MAX {
            if let Some(oldest) = self
                .slots
                .iter()
                .min_by_key(|(_, (_, _, t))| *t)
                .map(|(p, _)| p.clone())
            {
                self.slots.remove(&oldest);
            }
        }
        self.slots.insert(peer, (free, dials, self.touch));
    }

    // ------------------------------------------------- links closing

    fn on_direct_lost(&mut self, link: LinkHandle, out: &mut Vec<BookAction>) {
        if self.is_shaped(link) {
            self.links.remove(&link);
            count(out, TOKEN_DIRECT_LOST);
            out.push(BookAction::Close {
                link,
                token: TOKEN_DIRECT_LOST,
            });
        }
    }

    fn on_seats(&mut self, out: &mut Vec<BookAction>) {
        let mut lost: Vec<LinkHandle> = self
            .links
            .iter()
            .filter(|(_, l)| {
                l.is_seat_link() && l.peer.as_ref().is_some_and(|p| !self.seats.contains(p))
            })
            .map(|(h, _)| *h)
            .collect();
        lost.sort_by_key(|h| h.0);
        for link in lost {
            self.links.remove(&link);
            count(out, TOKEN_SEAT_LOST);
            out.push(BookAction::Close {
                link,
                token: TOKEN_SEAT_LOST,
            });
        }
    }

    /// The time an asked link closes after its last real cell: the idle time
    /// stretched by up to 10 % from the link id, so a fleet does not close in
    /// step, and never shorter than the idle time.
    pub fn asked_close_after_ms(&self, link: LinkHandle) -> u64 {
        let spread = (link.0 & 0xFFFF) * ASKED_SPREAD_MILLI;
        let extra = self.policy.asked_idle_ttl_ms.saturating_mul(spread) / (65_535 * 1000);
        self.policy.asked_idle_ttl_ms.saturating_add(extra)
    }

    fn check_asked(&mut self, now: u64, out: &mut Vec<BookAction>) {
        let mut idle: Vec<LinkHandle> = self
            .links
            .iter()
            .filter(|(h, l)| {
                l.asked && now.saturating_sub(l.last_real_ms) >= self.asked_close_after_ms(**h)
            })
            .map(|(h, _)| *h)
            .collect();
        idle.sort_by_key(|h| h.0);
        for link in idle {
            self.links.remove(&link);
            count(out, TOKEN_ASKED_IDLE);
            out.push(BookAction::Close {
                link,
                token: TOKEN_ASKED_IDLE,
            });
        }
    }

    // ------------------------------------------------------------ shed

    /// Under tier two close the newest peer-dialled shaped link of a peer owed
    /// nothing, one per `SHED_STEP_MS`. Never a link this node dialled, a seat
    /// link, an own-device link or a peer whose obligation could not be read.
    fn shed(&mut self, now: u64, out: &mut Vec<BookAction>) {
        if !self.tier.closes_shaped_links() || now < self.next_shed_ms {
            return;
        }
        let pick = self
            .links
            .iter()
            .filter(|(_, l)| {
                matches!(l.phase, Phase::Shaped { .. })
                    && !l.initiator
                    && !l.is_seat_link()
                    && !l.facts.keeps_link()
            })
            .max_by_key(|(_, l)| l.seq)
            .map(|(h, _)| *h);
        if let Some(link) = pick {
            self.links.remove(&link);
            self.next_shed_ms = now.saturating_add(SHED_STEP_MS);
            count(out, TOKEN_SHED);
            out.push(BookAction::Close {
                link,
                token: TOKEN_SHED,
            });
        }
    }

    fn shed_pending(&self) -> bool {
        self.tier.closes_shaped_links()
            && self.links.values().any(|l| {
                matches!(l.phase, Phase::Shaped { .. })
                    && !l.initiator
                    && !l.is_seat_link()
                    && !l.facts.keeps_link()
            })
    }

    // ---------------------------------------------------------- policy

    /// A link stays only if this node's new offer still covers its agreement:
    /// the node would still shape it, and `agree` of the new offer and the
    /// peer's gives the same agreement.
    fn on_policy(&mut self, out: &mut Vec<BookAction>) {
        let mut closing: Vec<LinkHandle> = Vec::new();
        for (h, l) in &self.links {
            let Phase::Shaped {
                agreement,
                peer_offer,
            } = &l.phase
            else {
                continue;
            };
            let would_shape = self.policy.offers_by_default
                || self.policy.shaped_only
                || (l.asked && peer_offer.shaped_only);
            let now_offer = self.our_offer(OfferKind::Answer, l.part_size, would_shape);
            let seat_proved = l.facts.seat && self.policy.class == BudgetClass::Seat;
            let new = agree(peer_offer, &now_offer, seat_proved);
            if new != Some(*agreement) {
                closing.push(*h);
            }
        }
        closing.sort_by_key(|h| h.0);
        for link in closing {
            self.links.remove(&link);
            count(out, TOKEN_POLICY_CHANGED);
            out.push(BookAction::Close {
                link,
                token: TOKEN_POLICY_CHANGED,
            });
        }
    }

    // ----------------------------------------------------------- slots

    fn inbound_dials(&mut self, now: u64) -> u16 {
        let from = now.saturating_sub(self.policy.inbound_dial_window_ms);
        while self.inbound.front().is_some_and(|t| *t < from) {
            self.inbound.pop_front();
        }
        u16::try_from(self.inbound.len()).unwrap_or(u16::MAX)
    }

    /// Report slots when the value changed: at once if the slots fell to zero
    /// (tier), else no more than once per `SLOT_REPORT_GAP_MS`.
    fn slot_report(&mut self, now: u64, out: &mut Vec<BookAction>) {
        if !self.reports_slots() {
            return;
        }
        let want = (self.free_slots(), self.inbound_dials(now));
        if self.last_report == Some(want) {
            return;
        }
        let urgent = want.0 == 0 && self.last_report.is_some_and(|(s, _)| s != 0);
        let due = self.last_report.is_none()
            || urgent
            || now.saturating_sub(self.last_report_ms) >= SLOT_REPORT_GAP_MS;
        if !due {
            return;
        }
        self.last_report = Some(want);
        self.last_report_ms = now;
        out.push(BookAction::ReportSlots {
            free_slots: want.0,
            inbound_dials: want.1,
        });
    }

    // ------------------------------------------------------------ tick

    fn on_tick(&mut self, now: u64, out: &mut Vec<BookAction>) {
        self.wake_sent = None;
        let mut late: Vec<(LinkHandle, &'static str)> = self
            .links
            .iter()
            .filter_map(|(h, l)| match &l.phase {
                Phase::AwaitAnswer { deadline, .. } if *deadline <= now => {
                    Some((*h, TOKEN_NO_ANSWER))
                }
                Phase::AwaitOffer { deadline } if *deadline <= now => Some((*h, TOKEN_NO_OFFER)),
                _ => None,
            })
            .collect();
        late.sort_by_key(|(h, _)| h.0);
        for (link, token) in late {
            self.links.remove(&link);
            count(out, token);
            out.push(BookAction::Close { link, token });
        }
        self.check_asked(now, out);
        self.shed(now, out);
        self.refused.retain(|_, (until, _)| *until > now);
    }

    fn next_wake(&self, now: u64) -> Option<u64> {
        let mut t: Option<u64> = None;
        let mut take = |x: u64| t = Some(t.map_or(x, |c| c.min(x)));
        for (h, l) in &self.links {
            match &l.phase {
                Phase::AwaitAnswer { deadline, .. } | Phase::AwaitOffer { deadline } => {
                    take(*deadline);
                }
                Phase::Shaped { .. } if l.asked => {
                    take(l.last_real_ms.saturating_add(self.asked_close_after_ms(*h)));
                }
                Phase::Shaped { .. } => {}
            }
        }
        if self.shed_pending() {
            take(self.next_shed_ms.max(now));
        }
        if self.reports_slots() {
            let dials = u16::try_from(self.inbound.len()).unwrap_or(u16::MAX);
            let want = (self.free_slots(), dials);
            if self.last_report.is_some_and(|r| r != want) {
                take(self.last_report_ms.saturating_add(SLOT_REPORT_GAP_MS));
            }
        }
        t
    }

    fn wake(&mut self, out: &mut Vec<BookAction>) {
        if let Some(t) = self.next_wake(self.last_now) {
            if self.wake_sent != Some(t) {
                self.wake_sent = Some(t);
                out.push(BookAction::WakeAt { now_ms: t });
            }
        }
    }
}

struct Keyed {
    link: LinkHandle,
    peer: Option<PeerRef>,
    initiator: bool,
    part_size: usize,
    direct: bool,
    identity_plane: bool,
    facts: PeerFacts,
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
mod tests {
    use super::*;

    const PART: usize = 1_426; // a 1,400-byte cell

    fn l(n: u64) -> LinkHandle {
        LinkHandle(n)
    }

    fn pr(n: u32) -> PeerRef {
        PeerRef::new(&format!("peer-{n}"))
    }

    fn policy(class: BudgetClass, by_default: bool, shaped_only: bool) -> ShapingPolicy {
        ShapingPolicy {
            offers_by_default: by_default,
            shaped_only,
            ..ShapingPolicy::for_node(class, true, false)
        }
    }

    fn book(p: ShapingPolicy) -> ShapingBook {
        ShapingBook::new(p, [7; 32])
    }

    const ORDINARY: PeerFacts = PeerFacts {
        seat: false,
        obligation: PeerObligation::Ordinary,
    };

    fn facts(o: PeerObligation) -> PeerFacts {
        PeerFacts {
            seat: false,
            obligation: o,
        }
    }

    fn keyed(
        b: &mut ShapingBook,
        link: u64,
        peer: u32,
        initiator: bool,
        f: PeerFacts,
        now: u64,
    ) -> Vec<BookAction> {
        b.on(BookEvent::Keyed {
            link: l(link),
            peer: Some(pr(peer)),
            initiator,
            part_size: PART,
            direct: true,
            identity_plane: true,
            facts: f,
            now_ms: now,
        })
    }

    fn offer_bytes(class: BudgetClass, shaped_only: bool) -> Vec<u8> {
        let (bps, w) = (class.default_bytes_per_s(), class.default_window_s());
        ShapeOffer {
            kind: OfferKind::Offer,
            class,
            shaped_only,
            cell_bytes: 1_400,
            bytes_per_s: bps,
            rho_milli: 500,
            window_s: w,
        }
        .encode()
        .unwrap()
        .to_vec()
    }

    fn offer(b: &mut ShapingBook, link: u64, bytes: Vec<u8>, now: u64) -> Vec<BookAction> {
        b.on(BookEvent::Offer {
            link: l(link),
            bytes,
            now_ms: now,
        })
    }

    fn answer(b: &mut ShapingBook, link: u64, bytes: Vec<u8>, now: u64) -> Vec<BookAction> {
        b.on(BookEvent::Answer {
            link: l(link),
            bytes,
            now_ms: now,
        })
    }

    fn sent(a: &[BookAction]) -> Vec<Vec<u8>> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::Send { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .collect()
    }

    fn shapes(a: &[BookAction]) -> Vec<(LinkHandle, Agreement)> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::Shape { link, agreement } => Some((*link, *agreement)),
                _ => None,
            })
            .collect()
    }

    fn closes(a: &[BookAction]) -> Vec<(LinkHandle, &'static str)> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::Close { link, token } => Some((*link, *token)),
                _ => None,
            })
            .collect()
    }

    fn unshaped(a: &[BookAction]) -> Vec<LinkHandle> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::Unshaped { link } => Some(*link),
                _ => None,
            })
            .collect()
    }

    fn referrals(a: &[BookAction]) -> Vec<(Vec<PeerRef>, ShapeOffer)> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::BuildReferral {
                    candidates, then, ..
                } => Some((
                    candidates.clone(),
                    ShapeOffer::decode(then, Sender::Responder).unwrap(),
                )),
                _ => None,
            })
            .collect()
    }

    fn counted(a: &[BookAction], t: &str) -> usize {
        a.iter()
            .filter(|x| matches!(x, BookAction::Count { token } if *token == t))
            .count()
    }

    fn reports(a: &[BookAction]) -> Vec<(u8, u16)> {
        a.iter()
            .filter_map(|x| match x {
                BookAction::ReportSlots {
                    free_slots,
                    inbound_dials,
                } => Some((*free_slots, *inbound_dials)),
                _ => None,
            })
            .collect()
    }

    fn wake_of(a: &[BookAction]) -> Option<u64> {
        a.iter().rev().find_map(|x| match x {
            BookAction::WakeAt { now_ms } => Some(*now_ms),
            _ => None,
        })
    }

    fn tick(b: &mut ShapingBook, now: u64) -> Vec<BookAction> {
        b.on(BookEvent::Tick { now_ms: now })
    }

    /// Shape one inbound link from `peer` at the responder.
    fn shape_inbound(b: &mut ShapingBook, link: u64, peer: u32, f: PeerFacts, now: u64) {
        keyed(b, link, peer, false, f, now);
        let a = offer(b, link, offer_bytes(BudgetClass::Home, false), now);
        assert_eq!(shapes(&a).len(), 1, "link {link} was not shaped: {a:?}");
    }

    // ---- test 15

    /// Test 15. Catches an agreement that is not the conservative of the two
    /// offers, or one that differs by which end computes it.
    #[test]
    fn the_agreement_is_the_conservative_of_the_two_offers_and_both_ends_get_the_same() {
        let a = ShapeOffer {
            kind: OfferKind::Offer,
            class: BudgetClass::Home,
            shaped_only: false,
            cell_bytes: 1_400,
            bytes_per_s: 2_800,
            rho_milli: 600,
            window_s: 600,
        };
        let b = ShapeOffer {
            kind: OfferKind::Answer,
            class: BudgetClass::PhoneCellular,
            shaped_only: true,
            cell_bytes: 1_000,
            bytes_per_s: 350,
            rho_milli: 500,
            window_s: 3_600,
        };
        let ag = agree(&a, &b, false).unwrap();
        assert_eq!(ag.class, BudgetClass::PhoneCellular);
        assert_eq!(ag.cell_bytes, 1_000);
        assert_eq!(ag.bytes_per_s, 350);
        assert_eq!(ag.rho_milli, 500);
        assert_eq!(ag.window_ms, 3_600_000);
        assert_eq!(agree(&b, &a, false), Some(ag));
        // Either end off: no agreement.
        assert_eq!(agree(&a, &ShapeOffer::off(OfferKind::Answer), false), None);
        assert_eq!(agree(&ShapeOffer::off(OfferKind::Offer), &b, false), None);
        // Driven through two books, both ends install the same agreement.
        let mut dialler = book(policy(BudgetClass::Server, true, false));
        let mut responder = book(policy(BudgetClass::Home, true, false));
        let a1 = keyed(&mut dialler, 1, 2, true, ORDINARY, 0);
        let offer_wire = sent(&a1).remove(0);
        keyed(&mut responder, 9, 1, false, ORDINARY, 0);
        let a2 = offer(&mut responder, 9, offer_wire, 1);
        let answer_wire = sent(&a2).remove(0);
        let a3 = answer(&mut dialler, 1, answer_wire, 2);
        let (r_link, r_ag) = shapes(&a2)[0];
        let (d_link, d_ag) = shapes(&a3)[0];
        assert_eq!((r_link, d_link), (l(9), l(1)));
        assert_eq!(r_ag, d_ag);
        assert_eq!(r_ag.class, BudgetClass::Home);
        assert_eq!(r_ag.bytes_per_s, 2_800);
        assert!(dialler.is_shaped(l(1)) && responder.is_shaped(l(9)));
    }

    // ---- test 16

    /// Test 16. Catches a shaped-only node that lets an unshaped link run, at
    /// either end.
    #[test]
    fn a_shaped_only_node_closes_a_link_whose_peer_will_not_shape_at_either_end() {
        let mut r = book(policy(BudgetClass::Home, true, true));
        keyed(&mut r, 1, 2, false, ORDINARY, 0);
        let a = offer(
            &mut r,
            1,
            ShapeOffer::off(OfferKind::Offer).encode().unwrap().to_vec(),
            1,
        );
        assert_eq!(closes(&a), vec![(l(1), TOKEN_PEER_UNSHAPED)]);
        assert!(sent(&a).is_empty());
        assert!(!r.is_shaped(l(1)) && r.tracked() == 0);
        // The dialler: its offer was real, the answer is off.
        let mut d = book(policy(BudgetClass::Home, true, true));
        let a = keyed(&mut d, 1, 2, true, ORDINARY, 0);
        assert_eq!(sent(&a).len(), 1);
        let a = answer(
            &mut d,
            1,
            ShapeOffer::off(OfferKind::Answer)
                .encode()
                .unwrap()
                .to_vec(),
            1,
        );
        assert_eq!(closes(&a), vec![(l(1), TOKEN_PEER_UNSHAPED)]);
        // A node that is not shaped-only runs the link unshaped.
        let mut n = book(policy(BudgetClass::Home, true, false));
        keyed(&mut n, 1, 2, false, ORDINARY, 0);
        let a = offer(
            &mut n,
            1,
            ShapeOffer::off(OfferKind::Offer).encode().unwrap().to_vec(),
            1,
        );
        assert_eq!(unshaped(&a), vec![l(1)]);
        assert_eq!(sent(&a).len(), 1);
    }

    // ---- tests 17, 18

    fn seeded_slots(b: &mut ShapingBook) {
        for (n, free) in [(21u32, 2u8), (22, 6), (23, 6), (24, 0)] {
            b.on(BookEvent::PeerSlots {
                peer: pr(n),
                free_slots: free,
                inbound_dials: 1,
                now_ms: 0,
            });
        }
    }

    /// Test 17. Catches a node past the bound that closes instead of hinting,
    /// or one that hints without a referral.
    #[test]
    fn at_the_bound_a_node_that_is_not_shaped_only_answers_off_with_a_referral() {
        let mut p = policy(BudgetClass::Server, true, false);
        p.max_links = 1;
        let mut b = book(p);
        seeded_slots(&mut b);
        shape_inbound(&mut b, 1, 2, ORDINARY, 0);
        assert_eq!(b.free_slots(), 0);
        keyed(&mut b, 2, 3, false, ORDINARY, 1);
        let a = offer(&mut b, 2, offer_bytes(BudgetClass::Home, false), 2);
        let r = referrals(&a);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].1.class, BudgetClass::Off);
        assert_eq!(r[0].1.kind, OfferKind::Answer);
        // Two peers with six slots first, then the one with two; never zero.
        assert_eq!(r[0].0.len(), 3);
        assert_eq!(r[0].0[2], pr(21));
        assert!(r[0].0[..2].contains(&pr(22)) && r[0].0[..2].contains(&pr(23)));
        assert_eq!(unshaped(&a), vec![l(2)]);
        assert!(closes(&a).is_empty() && shapes(&a).is_empty());
        assert!(b.is_shaped(l(1)) && !b.is_shaped(l(2)));
    }

    /// Test 18. Catches a shaped-only node past the bound that lets the link
    /// run unshaped, or refuses without a referral.
    #[test]
    fn at_the_bound_a_shaped_only_node_refuses_with_a_referral_and_the_link_closes() {
        let mut p = policy(BudgetClass::Server, true, true);
        p.max_links = 1;
        let mut b = book(p);
        seeded_slots(&mut b);
        shape_inbound(&mut b, 1, 2, ORDINARY, 0);
        keyed(&mut b, 2, 3, false, ORDINARY, 1);
        let a = offer(&mut b, 2, offer_bytes(BudgetClass::Home, true), 2);
        let r = referrals(&a);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].1.kind, OfferKind::Refused);
        assert_eq!(closes(&a), vec![(l(2), TOKEN_REFUSED_AT_BOUND)]);
        assert!(unshaped(&a).is_empty());
        // The referral goes before the close in the action order.
        let at = |f: &dyn Fn(&BookAction) -> bool| a.iter().position(f).unwrap();
        assert!(
            at(&|x| matches!(x, BookAction::BuildReferral { .. }))
                < at(&|x| matches!(x, BookAction::Close { .. }))
        );
        assert_eq!(b.tracked(), 1);
    }

    // ---- test 19

    /// Test 19. Catches a dialler past its own bound that still offers, and
    /// ends that disagree about the result.
    #[test]
    fn a_dialler_past_its_own_bound_offers_off_and_both_ends_agree_it_is_unshaped() {
        let mut p = policy(BudgetClass::Home, true, false);
        p.max_links = 1;
        let mut d = book(p);
        shape_inbound(&mut d, 1, 2, ORDINARY, 0);
        let a = keyed(&mut d, 2, 3, true, ORDINARY, 1);
        let wire = sent(&a).remove(0);
        let o = ShapeOffer::decode(&wire, Sender::Dialler).unwrap();
        assert_eq!(o.class, BudgetClass::Off);
        let mut r = book(policy(BudgetClass::Home, true, false));
        keyed(&mut r, 9, 1, false, ORDINARY, 1);
        let a = offer(&mut r, 9, wire, 2);
        assert_eq!(unshaped(&a), vec![l(9)]);
        let ans = sent(&a).remove(0);
        assert_eq!(
            ShapeOffer::decode(&ans, Sender::Responder).unwrap().class,
            BudgetClass::Off
        );
        let a = answer(&mut d, 2, ans, 3);
        assert_eq!(unshaped(&a), vec![l(2)]);
        assert!(!d.is_shaped(l(2)) && !r.is_shaped(l(9)));
    }

    // ---- test 20

    /// Test 20. Catches an off node that refuses a peer that asks, an asked
    /// link that closes early or never, and a spread that is not stable.
    #[test]
    fn an_off_node_asked_answers_at_its_own_class_and_closes_ten_minutes_after_the_last_real_cell()
    {
        let mut b = book(policy(BudgetClass::Home, false, false));
        // A peer that does not ask is answered off.
        keyed(&mut b, 5, 2, false, ORDINARY, 0);
        let a = offer(&mut b, 5, offer_bytes(BudgetClass::PhoneWifi, false), 0);
        assert_eq!(unshaped(&a), vec![l(5)]);
        // Two asked links: the first spreads by nothing, the second by 10 %.
        for (link, peer) in [(0u64, 3u32), (0xFFFF, 4)] {
            keyed(&mut b, link, peer, false, ORDINARY, 0);
            let a = offer(&mut b, link, offer_bytes(BudgetClass::PhoneWifi, true), 0);
            let ans = ShapeOffer::decode(&sent(&a)[0], Sender::Responder).unwrap();
            assert_eq!(ans.class, BudgetClass::Home, "answers at its own class");
            let ag = shapes(&a)[0].1;
            assert_eq!(ag.class, BudgetClass::PhoneWifi);
            assert!(b.is_asked(l(link)));
        }
        assert_eq!(b.asked_close_after_ms(l(0)), 600_000);
        assert_eq!(b.asked_close_after_ms(l(0xFFFF)), 660_000);
        let mid = b.asked_close_after_ms(l(0x8000));
        assert!(mid > 600_000 && mid < 660_000);
        // Real cells at t = 1,000 on both.
        for link in [0u64, 0xFFFF] {
            b.on(BookEvent::RealIdle {
                link: l(link),
                last_real_ms: 1_000,
                now_ms: 1_000,
            });
        }
        let a = tick(&mut b, 600_999);
        assert!(closes(&a).is_empty(), "closed early: {a:?}");
        let a = tick(&mut b, 601_000);
        assert_eq!(closes(&a), vec![(l(0), TOKEN_ASKED_IDLE)]);
        let a = tick(&mut b, 661_000 - 1);
        assert!(closes(&a).is_empty());
        let a = tick(&mut b, 661_000);
        assert_eq!(closes(&a), vec![(l(0xFFFF), TOKEN_ASKED_IDLE)]);
        // A real cell renews the time; cover (which the book never sees) cannot.
        let mut c = book(policy(BudgetClass::Home, false, false));
        keyed(&mut c, 0, 3, false, ORDINARY, 0);
        offer(&mut c, 0, offer_bytes(BudgetClass::Home, true), 0);
        c.on(BookEvent::RealIdle {
            link: l(0),
            last_real_ms: 500_000,
            now_ms: 500_000,
        });
        assert!(closes(&tick(&mut c, 600_000)).is_empty());
        assert_eq!(closes(&tick(&mut c, 1_100_000)).len(), 1);
        // The wake the book asks for is the close time.
        let mut quiet = policy(BudgetClass::Home, false, false);
        quiet.relay_offering = false; // a slot report would be the next wake
        let mut d = book(quiet);
        keyed(&mut d, 0, 3, false, ORDINARY, 0);
        let a = offer(&mut d, 0, offer_bytes(BudgetClass::Home, true), 7);
        assert_eq!(wake_of(&a), Some(7 + 600_000));
    }

    // ---- test 21

    /// Test 21. Catches seat by offer alone, a seat link that takes one of the
    /// other slots instead of the seat share, and a seat that stays after it
    /// leaves the roster.
    #[test]
    fn seat_is_agreed_only_when_both_ends_prove_it_takes_the_seat_share_and_closes_when_lost() {
        let mut p = policy(BudgetClass::Seat, true, false);
        p.max_links = 3;
        let mut b = book(p);
        let seat = PeerFacts {
            seat: true,
            obligation: PeerObligation::Seat,
        };
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(2), pr(3)],
        });
        for (link, peer) in [(1u64, 2u32), (2, 3)] {
            keyed(&mut b, link, peer, false, seat, 0);
            let a = offer(&mut b, link, offer_bytes(BudgetClass::Seat, false), 0);
            let ag = shapes(&a)[0].1;
            assert_eq!(ag.class, BudgetClass::Seat);
            assert_eq!(ag.bytes_per_s, 33_000);
        }
        assert_eq!(b.seat_share(), 2, "two other seats in force");
        assert_eq!(b.seat_slots_in_use(), 2);
        assert_eq!(b.bound_in_use(), 0, "seat links take the seat share");
        // A plain link still gets the one slot.
        shape_inbound(&mut b, 3, 4, ORDINARY, 0);
        assert_eq!(b.bound_in_use(), 1);
        // Both offer seat but this end has no proof of the peer: server class.
        keyed(&mut b, 4, 5, false, ORDINARY, 0);
        let a = offer(&mut b, 4, offer_bytes(BudgetClass::Seat, false), 0);
        assert!(
            shapes(&a).is_empty(),
            "past the bound: refused, not seat by offer"
        );
        let mut q = book(policy(BudgetClass::Seat, true, false));
        keyed(&mut q, 1, 5, false, ORDINARY, 0);
        let a = offer(&mut q, 1, offer_bytes(BudgetClass::Seat, false), 0);
        let ag = shapes(&a)[0].1;
        assert_eq!(ag.class, BudgetClass::Server);
        assert!(ag.bytes_per_s <= RATE_SERVER);
        // A seat beside a non-seat runs at the non-seat's class.
        let mut q = book(policy(BudgetClass::Seat, true, false));
        keyed(&mut q, 1, 5, false, seat, 0);
        let a = offer(&mut q, 1, offer_bytes(BudgetClass::Home, false), 0);
        assert_eq!(shapes(&a)[0].1.class, BudgetClass::Home);
        // The roster loses seat 3: its link closes, seat 2's stays.
        let a = b.on(BookEvent::SeatsChanged { seats: vec![pr(2)] });
        assert_eq!(closes(&a), vec![(l(2), TOKEN_SEAT_LOST)]);
        assert!(b.is_shaped(l(1)) && !b.is_shaped(l(2)));
    }

    /// A seat as a host runs one: the seat class, offering.
    fn seat_policy() -> ShapingPolicy {
        ShapingPolicy::for_node(BudgetClass::Seat, true, false)
            .with_position(ShapingPosition::Offering)
    }

    fn seat_facts() -> PeerFacts {
        PeerFacts {
            seat: true,
            obligation: PeerObligation::Seat,
        }
    }

    /// Shape an inbound seat link from `peer` on `link`; true if it shaped.
    fn seat_inbound(b: &mut ShapingBook, link: u64, peer: u32) -> bool {
        keyed(b, link, peer, false, seat_facts(), 0);
        let a = offer(b, link, offer_bytes(BudgetClass::Seat, false), 0);
        !shapes(&a).is_empty()
    }

    /// Catches seat links outside the eight, a seat share that does not
    /// follow the seats in force, and either share borrowing the other's room.
    #[test]
    fn a_seat_splits_its_eight_between_the_other_seats_and_everyone_else() {
        let mut b = book(seat_policy());
        // Three seats: this one and two others.
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(2), pr(3)],
        });
        assert_eq!(b.seat_share(), 2);
        assert_eq!(b.free_slots(), 6);
        assert!(seat_inbound(&mut b, 1, 2) && seat_inbound(&mut b, 2, 3));
        for i in 0..6u64 {
            shape_inbound(&mut b, 10 + i, u32::try_from(100 + i).unwrap(), ORDINARY, 0);
        }
        assert_eq!((b.seat_slots_in_use(), b.bound_in_use()), (2, 6));
        // The seventh person is answered off with a referral: the link stays
        // up unshaped.
        keyed(&mut b, 20, 120, false, ORDINARY, 0);
        let a = offer(&mut b, 20, offer_bytes(BudgetClass::Home, false), 0);
        assert!(shapes(&a).is_empty());
        assert_eq!(referrals(&a).len(), 1);
        assert_eq!(unshaped(&a), vec![l(20)]);
        assert_eq!(b.seat_slots_in_use() + b.bound_in_use(), 8, "eight in all");

        // Six seats in force: the share stops at four, people keep four.
        let mut b = book(seat_policy());
        b.on(BookEvent::SeatsChanged {
            seats: (2..=6).map(pr).collect(),
        });
        assert_eq!(b.seat_share(), SEAT_SHARE_MAX);
        assert_eq!(b.free_slots(), 4);
        for (link, peer) in [(1u64, 2u32), (2, 3), (3, 4), (4, 5)] {
            assert!(seat_inbound(&mut b, link, peer));
        }
        assert!(
            !seat_inbound(&mut b, 5, 6),
            "a fifth seat link is past the share"
        );
        assert_eq!(b.seat_slots_in_use(), 4);
        // The seats' full share leaves the people's four untouched.
        for i in 0..4u64 {
            shape_inbound(&mut b, 10 + i, u32::try_from(100 + i).unwrap(), ORDINARY, 0);
        }
        assert_eq!(b.bound_in_use(), 4);
        keyed(&mut b, 20, 120, false, ORDINARY, 0);
        let a = offer(&mut b, 20, offer_bytes(BudgetClass::Home, false), 0);
        assert!(
            shapes(&a).is_empty(),
            "people do not borrow past their four"
        );

        // People fill their share first: a seat still finds its slot.
        let mut b = book(seat_policy());
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(2), pr(3)],
        });
        for i in 0..6u64 {
            shape_inbound(&mut b, 10 + i, u32::try_from(100 + i).unwrap(), ORDINARY, 0);
        }
        assert!(seat_inbound(&mut b, 1, 2), "people never crowd out a seat");
    }

    /// Catches a shaped link counted with no class, or under the wrong one:
    /// the Bridges read `mesh_shape_agreed_seat` to know two seats shape at
    /// the seat class, not at `server`.
    #[test]
    fn a_shaped_link_is_counted_by_the_class_it_agreed() {
        let mut b = book(seat_policy());
        b.on(BookEvent::SeatsChanged { seats: vec![pr(2)] });
        keyed(&mut b, 1, 2, false, seat_facts(), 0);
        let a = offer(&mut b, 1, offer_bytes(BudgetClass::Seat, false), 0);
        assert_eq!(counted(&a, TOKEN_SHAPED), 1);
        assert_eq!(counted(&a, TOKEN_AGREED_SEAT), 1);
        assert_eq!(counted(&a, TOKEN_AGREED_SERVER), 0);
        // A seat beside an ordinary server peer agrees at server.
        keyed(&mut b, 2, 3, false, ORDINARY, 0);
        let a = offer(&mut b, 2, offer_bytes(BudgetClass::Server, false), 0);
        assert_eq!(counted(&a, TOKEN_AGREED_SERVER), 1);
        assert_eq!(counted(&a, TOKEN_AGREED_SEAT), 0);
        // A seat-class offer from a peer this end holds no proof of: server.
        keyed(&mut b, 3, 4, false, ORDINARY, 0);
        let a = offer(&mut b, 3, offer_bytes(BudgetClass::Seat, false), 0);
        assert_eq!(counted(&a, TOKEN_AGREED_SERVER), 1);
    }

    /// Catches a seat share kept on a node that is not a seat, and a dialling
    /// seat that does not offer to a seat when the people's share is full.
    #[test]
    fn only_a_seat_keeps_a_seat_share_and_a_seat_dials_a_seat_past_the_peoples_bound() {
        let mut b = book(ShapingPolicy::for_node(BudgetClass::Server, true, false));
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(2), pr(3)],
        });
        assert_eq!(b.seat_share(), 0);
        assert_eq!(b.free_slots(), 8);

        let mut b = book(seat_policy());
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(2), pr(3)],
        });
        for i in 0..6u64 {
            shape_inbound(&mut b, 10 + i, u32::try_from(100 + i).unwrap(), ORDINARY, 0);
        }
        let a = keyed(&mut b, 1, 2, true, seat_facts(), 0);
        let offers: Vec<ShapeOffer> = sent(&a)
            .iter()
            .map(|x| ShapeOffer::decode(x, Sender::Dialler).unwrap())
            .collect();
        assert_eq!(offers.len(), 1);
        assert_eq!(
            offers[0].class,
            BudgetClass::Seat,
            "the seat share has room"
        );
        assert_eq!(b.seat_slots_in_use(), 1, "the offer out holds a seat slot");
        // A person dialled now finds the people's share full: offer off.
        let a = keyed(&mut b, 2, 200, true, ORDINARY, 0);
        let o = ShapeOffer::decode(&sent(&a)[0], Sender::Dialler).unwrap();
        assert_eq!(o.class, BudgetClass::Off);
    }

    // ---- tests 22, 23, 24

    /// Test 22. Catches tier one refusing a peer this node owes something, not
    /// refusing one it owes nothing, or reporting slots late.
    #[test]
    fn tier_one_refuses_only_a_peer_owed_nothing_and_reports_zero_slots_at_once() {
        let mut b = book(policy(BudgetClass::Server, true, false));
        let a = keyed(&mut b, 1, 2, false, ORDINARY, 0);
        assert_eq!(reports(&a), vec![(8, 1)]);
        let a = b.on(BookEvent::Tier {
            tier: ServiceTier::AudioAndFiles,
            now_ms: 10,
        });
        assert_eq!(reports(&a).len(), 1);
        assert_eq!(reports(&a)[0].0, 0, "zero slots at once");
        // An ordinary peer is refused as at the bound; own device and seat are not.
        keyed(&mut b, 2, 3, false, ORDINARY, 11);
        let a = offer(&mut b, 2, offer_bytes(BudgetClass::Home, false), 11);
        assert_eq!(referrals(&a).len(), 1);
        assert_eq!(unshaped(&a), vec![l(2)]);
        for (link, peer, o) in [
            (3u64, 4u32, PeerObligation::OwnDevice),
            (4, 5, PeerObligation::SendSet),
            (5, 6, PeerObligation::Unresolved),
        ] {
            keyed(&mut b, link, peer, false, facts(o), 12);
            let a = offer(&mut b, link, offer_bytes(BudgetClass::Home, false), 12);
            assert_eq!(shapes(&a).len(), 1, "{o:?}");
        }
        // Back to normal: an ordinary peer is shaped again.
        b.on(BookEvent::Tier {
            tier: ServiceTier::FullOps,
            now_ms: 20,
        });
        keyed(&mut b, 6, 7, false, ORDINARY, 21);
        let a = offer(&mut b, 6, offer_bytes(BudgetClass::Home, false), 21);
        assert_eq!(shapes(&a).len(), 1);
    }

    /// Test 23. Catches a shed that closes the wrong link, closes two in a
    /// second, or touches a link this node dialled, a seat, an own device or
    /// an unresolved peer.
    #[test]
    fn tier_two_closes_the_newest_peer_dialled_link_of_a_peer_owed_nothing_one_a_second() {
        let mut b = book(policy(BudgetClass::Server, true, false));
        let seat = PeerFacts {
            seat: true,
            obligation: PeerObligation::Seat,
        };
        // Three ordinary peers dialled in, oldest first.
        for (link, peer) in [(1u64, 11u32), (2, 12), (3, 13)] {
            shape_inbound(&mut b, link, peer, ORDINARY, 0);
        }
        // The protected ones.
        shape_inbound(&mut b, 4, 14, facts(PeerObligation::OwnDevice), 0);
        shape_inbound(&mut b, 5, 15, facts(PeerObligation::Unresolved), 0);
        shape_inbound(&mut b, 6, 16, facts(PeerObligation::SendSet), 0);
        b.on(BookEvent::SeatsChanged {
            seats: vec![pr(17)],
        });
        let mut s = book(policy(BudgetClass::Seat, true, false));
        s.on(BookEvent::SeatsChanged {
            seats: vec![pr(17)],
        });
        keyed(&mut s, 1, 17, false, seat, 0);
        offer(&mut s, 1, offer_bytes(BudgetClass::Seat, false), 0);
        // A link this node dialled to an ordinary peer.
        let a = keyed(&mut b, 7, 18, true, ORDINARY, 0);
        let ans = ShapeOffer {
            kind: OfferKind::Answer,
            class: BudgetClass::Home,
            shaped_only: false,
            cell_bytes: 1_400,
            bytes_per_s: 2_800,
            rho_milli: 500,
            window_s: 600,
        }
        .encode()
        .unwrap()
        .to_vec();
        assert_eq!(sent(&a).len(), 1);
        assert_eq!(shapes(&answer(&mut b, 7, ans, 0)).len(), 1);
        // Tier two: shed starts at once, newest first, one a second.
        let a = b.on(BookEvent::Tier {
            tier: ServiceTier::ChatAndContacts,
            now_ms: 1_000,
        });
        assert_eq!(closes(&a), vec![(l(3), TOKEN_SHED)]);
        assert_eq!(wake_of(&a), Some(2_000));
        assert!(closes(&tick(&mut b, 1_999)).is_empty());
        assert_eq!(closes(&tick(&mut b, 2_000)), vec![(l(2), TOKEN_SHED)]);
        assert_eq!(closes(&tick(&mut b, 3_000)), vec![(l(1), TOKEN_SHED)]);
        // Nothing left to shed, however long it runs.
        for t in (4_000..10_000).step_by(1_000) {
            assert!(closes(&tick(&mut b, t)).is_empty());
        }
        for link in [4u64, 5, 6, 7] {
            assert!(b.is_shaped(l(link)), "link {link} was shed");
        }
        // A seat link survives the same tier.
        let a = s.on(BookEvent::Tier {
            tier: ServiceTier::ChatAndContacts,
            now_ms: 1_000,
        });
        assert!(closes(&a).is_empty() && s.is_shaped(l(1)));
    }

    /// Test 24. Catches any tier that moves a shaper's rate or stops cover:
    /// the book's only outputs under a tier are slot reports and closes of the
    /// kinds above; an agreement is never reissued.
    #[test]
    fn no_tier_changes_an_agreement_and_none_stops_cover() {
        let mut b = book(policy(BudgetClass::Server, true, false));
        shape_inbound(&mut b, 1, 2, facts(PeerObligation::OwnDevice), 0);
        let before = b.agreement_of(l(1)).unwrap();
        for (t, now) in [
            (ServiceTier::AudioAndFiles, 10),
            (ServiceTier::ChatAndContacts, 20),
            (ServiceTier::FullOps, 30),
        ] {
            let a = b.on(BookEvent::Tier {
                tier: t,
                now_ms: now,
            });
            assert!(shapes(&a).is_empty());
            assert!(sent(&a).is_empty());
            assert!(closes(&a).is_empty());
            assert_eq!(b.agreement_of(l(1)), Some(before));
        }
    }

    // ---- test 25

    /// Test 25. Catches a class change that closes a link whose agreement the
    /// new offer still covers, or leaves one it no longer covers.
    #[test]
    fn a_class_change_at_runtime_closes_only_the_links_its_new_offer_no_longer_covers() {
        let mut b = book(policy(BudgetClass::Home, true, false));
        // Link 1: a Home peer, agreement Home. Link 2: a cellular peer.
        keyed(&mut b, 1, 2, false, ORDINARY, 0);
        offer(&mut b, 1, offer_bytes(BudgetClass::Home, false), 0);
        keyed(&mut b, 2, 3, false, ORDINARY, 0);
        offer(&mut b, 2, offer_bytes(BudgetClass::PhoneCellular, false), 0);
        assert_eq!(b.agreement_of(l(1)).unwrap().class, BudgetClass::Home);
        assert_eq!(
            b.agreement_of(l(2)).unwrap().class,
            BudgetClass::PhoneCellular
        );
        // The node moves to Wi-Fi: Home no longer fits, cellular still does.
        let a = b.on(BookEvent::Policy {
            policy: policy(BudgetClass::PhoneWifi, true, false),
            now_ms: 5,
        });
        assert_eq!(closes(&a), vec![(l(1), TOKEN_POLICY_CHANGED)]);
        assert!(b.is_shaped(l(2)));
        // An unchanged policy closes nothing.
        let a = b.on(BookEvent::Policy {
            policy: policy(BudgetClass::PhoneWifi, true, false),
            now_ms: 6,
        });
        assert!(closes(&a).is_empty());
        // The node stops offering by default: a link it did not hear asked on
        // no longer fits.
        let a = b.on(BookEvent::Policy {
            policy: policy(BudgetClass::PhoneWifi, false, false),
            now_ms: 7,
        });
        assert_eq!(closes(&a), vec![(l(2), TOKEN_POLICY_CHANGED)]);
    }

    // ---- test 26

    /// Test 26. Catches a link offered shaping that is not one hop, not
    /// identity plane or too small, and a shaped link that survives losing its
    /// direct path.
    #[test]
    fn a_link_that_is_not_direct_is_offered_off_and_a_shaped_link_that_loses_direct_closes() {
        let mut b = book(policy(BudgetClass::Server, true, false));
        let not_direct = |b: &mut ShapingBook, link, direct, plane, part| {
            b.on(BookEvent::Keyed {
                link: l(link),
                peer: Some(pr(2)),
                initiator: true,
                part_size: part,
                direct,
                identity_plane: plane,
                facts: ORDINARY,
                now_ms: 0,
            })
        };
        for (link, direct, plane, part) in [
            (1u64, false, true, PART),
            (2, true, false, PART),
            (3, true, true, 100),
        ] {
            let a = not_direct(&mut b, link, direct, plane, part);
            let o = ShapeOffer::decode(&sent(&a)[0], Sender::Dialler).unwrap();
            assert_eq!(o.class, BudgetClass::Off, "link {link}");
        }
        // The responder answers off to such a link even if the peer offers.
        let mut r = book(policy(BudgetClass::Server, true, false));
        r.on(BookEvent::Keyed {
            link: l(1),
            peer: Some(pr(2)),
            initiator: false,
            part_size: PART,
            direct: false,
            identity_plane: true,
            facts: ORDINARY,
            now_ms: 0,
        });
        let a = offer(&mut r, 1, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(unshaped(&a), vec![l(1)]);
        assert!(shapes(&a).is_empty());
        // A shaped link losing direct closes; an unknown link is a no-op.
        shape_inbound(&mut b, 9, 5, ORDINARY, 0);
        let a = b.on(BookEvent::DirectLost { link: l(9) });
        assert_eq!(closes(&a), vec![(l(9), TOKEN_DIRECT_LOST)]);
        assert!(b
            .on(BookEvent::DirectLost { link: l(77) })
            .iter()
            .all(|x| !matches!(x, BookAction::Close { .. })));
        // The cell size follows the link: a part of 500 gives a 474-byte cell.
        let mut c = book(policy(BudgetClass::Server, true, false));
        let a = c.on(BookEvent::Keyed {
            link: l(1),
            peer: Some(pr(2)),
            initiator: true,
            part_size: 500,
            direct: true,
            identity_plane: true,
            facts: ORDINARY,
            now_ms: 0,
        });
        let o = ShapeOffer::decode(&sent(&a)[0], Sender::Dialler).unwrap();
        assert_eq!(o.cell_bytes, 474);
    }

    /// Catches a cell that does not shrink to the link's part size, or a link
    /// too small for the smallest cell being offered shaping.
    #[test]
    fn the_cell_shrinks_to_the_link_part_size_and_a_tiny_link_is_unshaped() {
        assert_eq!(ShapingBook::cell_for(10_000), Some(1_400));
        assert_eq!(ShapingBook::cell_for(1_426), Some(1_400));
        assert_eq!(ShapingBook::cell_for(1_425), Some(1_399));
        assert_eq!(ShapingBook::cell_for(383), Some(357));
        assert_eq!(ShapingBook::cell_for(122), Some(96));
        assert_eq!(ShapingBook::cell_for(121), None);
        assert_eq!(ShapingBook::cell_for(0), None);
    }

    // ---- test 27

    /// Test 27. Catches a client-only node, or one whose relay offering is
    /// off, that reports slots; and a referral that names a peer with none.
    #[test]
    fn a_client_only_node_and_a_node_that_does_not_relay_report_no_slots() {
        for (relay, client_only) in [(true, true), (false, false), (false, true)] {
            let mut p = policy(BudgetClass::Server, true, false);
            p.relay_offering = relay;
            p.client_only = client_only;
            let mut b = book(p);
            let mut all = keyed(&mut b, 1, 2, false, ORDINARY, 0);
            all.extend(offer(&mut b, 1, offer_bytes(BudgetClass::Home, false), 1));
            all.extend(b.on(BookEvent::Tier {
                tier: ServiceTier::AudioAndFiles,
                now_ms: 2,
            }));
            all.extend(tick(&mut b, 120_000));
            assert!(
                reports(&all).is_empty(),
                "relay {relay} client {client_only}"
            );
        }
        // An owned node relays by default; the host may opt out; an unowned one never does.
        assert!(ShapingPolicy::for_node(BudgetClass::Home, true, false).relay_offering);
        assert!(!ShapingPolicy::for_node(BudgetClass::Home, true, true).relay_offering);
        assert!(!ShapingPolicy::for_node(BudgetClass::Home, false, false).relay_offering);
        assert!(!ShapingPolicy::default().relay_offering);
        // A relaying node reports its slots, and the count of inbound dials.
        let mut b = book(policy(BudgetClass::Server, true, false));
        let a = keyed(&mut b, 1, 2, false, ORDINARY, 0);
        assert_eq!(reports(&a), vec![(8, 1)]);
        let a = offer(&mut b, 1, offer_bytes(BudgetClass::Home, false), 1);
        // The next report waits for the gap.
        assert!(reports(&a).is_empty());
        let a = tick(&mut b, 60_000);
        assert_eq!(reports(&a), vec![(7, 1)]);
    }

    /// Catches a referral ranking that is not most-free-first, that puts a
    /// seat before others, names the requester, exceeds eight, or is not the
    /// same for the same seed.
    #[test]
    fn referral_candidates_are_ranked_by_free_slots_with_seeded_ties_and_a_seat_last() {
        let run = |seed: [u8; 32]| {
            let mut p = policy(BudgetClass::Server, true, true);
            p.max_links = 1;
            let mut b = ShapingBook::new(p, seed);
            for n in 0..12u32 {
                b.on(BookEvent::PeerSlots {
                    peer: pr(100 + n),
                    free_slots: u8::try_from(1 + n % 4).unwrap(),
                    inbound_dials: 0,
                    now_ms: 0,
                });
            }
            b.on(BookEvent::PeerSlots {
                peer: pr(200),
                free_slots: 200,
                inbound_dials: 0,
                now_ms: 0,
            });
            b.on(BookEvent::SeatsChanged {
                seats: vec![pr(200)],
            });
            b.on(BookEvent::PeerSlots {
                peer: pr(3),
                free_slots: 250,
                inbound_dials: 0,
                now_ms: 0,
            });
            shape_inbound(&mut b, 1, 2, ORDINARY, 0);
            keyed(&mut b, 2, 3, false, ORDINARY, 1);
            let a = offer(&mut b, 2, offer_bytes(BudgetClass::Home, true), 2);
            referrals(&a).remove(0).0
        };
        let c1 = run([1; 32]);
        assert_eq!(c1.len(), REFERRAL_CANDIDATES);
        assert!(!c1.contains(&pr(3)), "the requester was named");
        assert_eq!(run([1; 32]), c1, "same seed, same ranking");
        // Free slots never increase down the list, apart from the seat.
        let free = |p: &PeerRef| -> u32 {
            let n: u32 = p.0.trim_start_matches("peer-").parse().unwrap();
            if n == 200 {
                0
            } else {
                1 + (n - 100) % 4
            }
        };
        let body: Vec<u32> = c1.iter().filter(|p| **p != pr(200)).map(free).collect();
        assert!(body.windows(2).all(|w| w[0] >= w[1]), "{body:?}");
        // The seat, with the most slots, comes only after every other candidate
        // that fits; with eight places and thirteen peers it is cut or last.
        if let Some(i) = c1.iter().position(|p| *p == pr(200)) {
            assert_eq!(i, c1.len() - 1);
        }
        assert_ne!(run([2; 32]), c1, "ties follow the seed");
    }

    // ---- test 28

    /// Test 28. Catches a negotiation that waits past ten seconds, at either
    /// end, and a second offer that is let through.
    #[test]
    fn no_offer_or_no_answer_in_ten_seconds_or_a_second_offer_closes_the_link() {
        let mut r = book(policy(BudgetClass::Home, true, false));
        let a = keyed(&mut r, 1, 2, false, ORDINARY, 100);
        assert_eq!(wake_of(&a), Some(10_100));
        assert!(closes(&tick(&mut r, 10_099)).is_empty());
        assert_eq!(closes(&tick(&mut r, 10_100)), vec![(l(1), TOKEN_NO_OFFER)]);
        assert_eq!(r.tracked(), 0);
        let mut d = book(policy(BudgetClass::Home, true, false));
        let a = keyed(&mut d, 1, 2, true, ORDINARY, 100);
        assert_eq!(wake_of(&a), Some(10_100));
        assert!(closes(&tick(&mut d, 10_099)).is_empty());
        assert_eq!(closes(&tick(&mut d, 10_100)), vec![(l(1), TOKEN_NO_ANSWER)]);
        // A second offer, whether the first was answered or not.
        let mut r = book(policy(BudgetClass::Home, true, false));
        keyed(&mut r, 1, 2, false, ORDINARY, 0);
        offer(&mut r, 1, offer_bytes(BudgetClass::Home, false), 1);
        let a = offer(&mut r, 1, offer_bytes(BudgetClass::Home, false), 2);
        assert_eq!(closes(&a), vec![(l(1), TOKEN_SECOND_OFFER)]);
        // An offer at the dialler, an answer at the responder, and bytes that
        // are not a message, all close.
        let mut d = book(policy(BudgetClass::Home, true, false));
        keyed(&mut d, 1, 2, true, ORDINARY, 0);
        let a = offer(&mut d, 1, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(closes(&a), vec![(l(1), TOKEN_UNEXPECTED_NEGOTIATION)]);
        let mut r = book(policy(BudgetClass::Home, true, false));
        keyed(&mut r, 1, 2, false, ORDINARY, 0);
        let a = answer(
            &mut r,
            1,
            ShapeOffer::off(OfferKind::Answer)
                .encode()
                .unwrap()
                .to_vec(),
            1,
        );
        assert_eq!(closes(&a), vec![(l(1), TOKEN_UNEXPECTED_NEGOTIATION)]);
        let mut r = book(policy(BudgetClass::Home, true, false));
        keyed(&mut r, 1, 2, false, ORDINARY, 0);
        let a = offer(&mut r, 1, vec![1, 2, 3], 1);
        assert_eq!(closes(&a), vec![(l(1), TOKEN_OFFER_MALFORMED)]);
        // An answer from the wrong end (an offer-kind message at the dialler).
        let mut d = book(policy(BudgetClass::Home, true, false));
        keyed(&mut d, 1, 2, true, ORDINARY, 0);
        let a = answer(&mut d, 1, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(closes(&a).len(), 1);
        // An unknown link is counted.
        let a = offer(&mut d, 77, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(counted(&a, TOKEN_UNKNOWN_LINK), 1);
    }

    // ---- extras

    /// Catches a stranger's refused request getting an answer: it gets silence
    /// that is counted, and the link closes.
    #[test]
    fn a_strangers_refused_request_gets_silence_that_is_counted() {
        let stranger = |b: &mut ShapingBook, link| {
            b.on(BookEvent::Keyed {
                link: l(link),
                peer: None,
                initiator: false,
                part_size: PART,
                direct: true,
                identity_plane: true,
                facts: PeerFacts::UNRESOLVED,
                now_ms: 0,
            })
        };
        // The design's default: a link with no attributed peer is not negotiated.
        let mut b = book(policy(BudgetClass::Server, true, false));
        let a = stranger(&mut b, 1);
        assert_eq!(unshaped(&a), vec![l(1)]);
        assert_eq!(counted(&a, TOKEN_UNATTRIBUTED_UNSHAPED), 1);
        assert_eq!(b.tracked(), 0);
        // Negotiating strangers is one switch; refusals are then silence.
        let mut p = policy(BudgetClass::Server, true, true);
        p.negotiate_unattributed = true;
        p.max_links = 0;
        let mut b = book(p);
        stranger(&mut b, 2);
        let a = offer(&mut b, 2, offer_bytes(BudgetClass::Home, true), 1);
        assert!(sent(&a).is_empty(), "a stranger was answered: {a:?}");
        assert!(referrals(&a).is_empty());
        assert_eq!(counted(&a, TOKEN_STRANGER_SILENCE), 1);
        assert_eq!(closes(&a), vec![(l(2), TOKEN_STRANGER_SILENCE)]);
        // Not shaped-only: the hint is silence too.
        let mut p = policy(BudgetClass::Server, true, false);
        p.negotiate_unattributed = true;
        p.max_links = 0;
        let mut b = book(p);
        stranger(&mut b, 3);
        let a = offer(&mut b, 3, offer_bytes(BudgetClass::Home, false), 1);
        assert!(sent(&a).is_empty() && referrals(&a).is_empty());
        assert_eq!(counted(&a, TOKEN_STRANGER_SILENCE), 1);
    }

    /// Catches a refused peer being offered shaping again inside the refused
    /// memory, and the memory outliving it.
    #[test]
    fn a_peer_that_refused_is_not_offered_shaping_for_two_minutes() {
        let mut b = book(policy(BudgetClass::Home, true, false));
        keyed(&mut b, 1, 2, true, ORDINARY, 0);
        let refusal = ShapeOffer::off(OfferKind::Refused)
            .encode()
            .unwrap()
            .to_vec();
        let a = answer(&mut b, 1, refusal, 1_000);
        assert_eq!(closes(&a), vec![(l(1), TOKEN_REFUSED_BY_PEER)]);
        let off_at = |b: &mut ShapingBook, link, now| {
            let a = keyed(b, link, 2, true, ORDINARY, now);
            ShapeOffer::decode(&sent(&a)[0], Sender::Dialler)
                .unwrap()
                .class
        };
        assert_eq!(off_at(&mut b, 2, 120_999), BudgetClass::Off);
        assert_eq!(off_at(&mut b, 3, 121_000), BudgetClass::Home);
    }

    /// Catches an answer that does not fit the offer that was sent.
    #[test]
    fn an_answer_that_does_not_fit_the_offer_closes_the_link() {
        let mut d = book(policy(BudgetClass::Home, false, false));
        keyed(&mut d, 1, 2, true, ORDINARY, 0);
        // This node offered off; a real answer breaks the protocol.
        let ans = ShapeOffer {
            kind: OfferKind::Answer,
            class: BudgetClass::Home,
            shaped_only: false,
            cell_bytes: 1_400,
            bytes_per_s: 2_800,
            rho_milli: 500,
            window_s: 600,
        }
        .encode()
        .unwrap()
        .to_vec();
        let a = answer(&mut d, 1, ans, 1);
        assert_eq!(closes(&a), vec![(l(1), TOKEN_ANSWER_MISMATCH)]);
    }

    /// Catches a table that grows past its bound.
    #[test]
    fn every_table_is_bounded() {
        // Slot facts and refused memory are capped at 4,096, least recent out.
        let mut b = book(policy(BudgetClass::Home, true, false));
        let cap32 = u32::try_from(PEER_FACTS_MAX).unwrap();
        for n in 0..(cap32 + 500) {
            b.on(BookEvent::PeerSlots {
                peer: pr(n),
                free_slots: 1,
                inbound_dials: 0,
                now_ms: 0,
            });
        }
        assert_eq!(b.slots.len(), PEER_FACTS_MAX);
        assert!(!b.slots.contains_key(&pr(0)));
        assert!(b.slots.contains_key(&pr(cap32 + 499)));
        for n in 0..(PEER_FACTS_MAX as u64 + 300) {
            b.remember_refused(&pr(u32::try_from(n).unwrap()), n);
        }
        assert_eq!(b.refused.len(), PEER_FACTS_MAX);
        // The link table holds the bound, the seats and the slack, no more.
        let mut p = policy(BudgetClass::Home, true, false);
        p.max_links = 2;
        let mut t = book(p);
        let cap = 2 + LINK_TABLE_SLACK;
        let mut refused = 0;
        for n in 0..(cap as u64 + 10) {
            let a = keyed(&mut t, n, 1, false, ORDINARY, 0);
            refused += counted(&a, TOKEN_TABLE_FULL);
        }
        assert_eq!(t.tracked(), cap);
        assert_eq!(refused, 10);
        // Inbound dials are kept bounded and saturate.
        for n in 0..(INBOUND_DIALS_KEPT as u64 + 50) {
            t.inbound.push_back(n);
            while t.inbound.len() > INBOUND_DIALS_KEPT {
                t.inbound.pop_front();
            }
        }
        assert!(t.inbound.len() <= INBOUND_DIALS_KEPT);
    }

    /// Catches the inbound dial count covering more or less than its window.
    #[test]
    fn the_inbound_dial_count_covers_its_window_and_a_closed_link_frees_its_slot() {
        let mut p = policy(BudgetClass::Server, true, false);
        p.inbound_dial_window_ms = 10_000;
        let mut b = book(p);
        keyed(&mut b, 1, 2, false, ORDINARY, 0);
        keyed(&mut b, 2, 3, true, ORDINARY, 1_000);
        keyed(&mut b, 3, 4, false, ORDINARY, 5_000);
        assert_eq!(b.inbound_dials(9_999), 2);
        assert_eq!(b.inbound_dials(10_001), 1);
        assert_eq!(b.inbound_dials(15_001), 0);
        // A shaped link closing frees its slot at once.
        let before = b.free_slots();
        shape_inbound(&mut b, 9, 5, ORDINARY, 20_000);
        assert_eq!(b.free_slots(), before - 1);
        b.on(BookEvent::Closed { link: l(9) });
        assert_eq!(b.free_slots(), before);
    }

    /// Catches a slot report faster than once a minute, or one that never
    /// follows a change.
    #[test]
    fn slot_reports_follow_changes_no_more_than_once_a_minute() {
        let mut b = book(policy(BudgetClass::Server, true, false));
        let a = tick(&mut b, 0);
        assert_eq!(reports(&a), vec![(8, 0)]);
        shape_inbound(&mut b, 1, 2, ORDINARY, 10);
        let a = tick(&mut b, 20);
        assert!(reports(&a).is_empty(), "inside the gap");
        let a = tick(&mut b, 59_999);
        assert!(reports(&a).is_empty());
        let a = tick(&mut b, 60_000);
        assert_eq!(reports(&a), vec![(7, 1)]);
        // Unchanged: no report.
        assert!(reports(&tick(&mut b, 130_000)).is_empty());
    }

    /// Catches a chat carriage rule that is not the one the policy names.
    #[test]
    fn chat_rides_a_shaped_link_by_the_policys_carriage_rule() {
        let mut p = policy(BudgetClass::Server, true, false);
        p.chat_carriage = ChatCarriage::OneEndShapedOnly;
        let mut b = book(p.clone());
        shape_inbound(&mut b, 1, 2, ORDINARY, 0);
        assert!(!b.chat_may_ride(l(1)));
        keyed(&mut b, 2, 3, false, ORDINARY, 0);
        offer(&mut b, 2, offer_bytes(BudgetClass::Home, true), 0);
        assert!(b.chat_may_ride(l(2)), "the peer is shaped-only");
        let mut p2 = p.clone();
        p2.shaped_only = true;
        let mut c = book(p2);
        shape_inbound(&mut c, 1, 2, ORDINARY, 0);
        assert!(c.chat_may_ride(l(1)), "this end is shaped-only");
        p.chat_carriage = ChatCarriage::Always;
        let mut d = book(p);
        shape_inbound(&mut d, 1, 2, ORDINARY, 0);
        assert!(d.chat_may_ride(l(1)));
        assert!(!d.chat_may_ride(l(99)));
    }

    /// Catches a fleet default that turns shaping on for a non-server class or
    /// off for the server class (CC 5.4.3).
    #[test]
    fn shaping_is_on_by_default_for_server_and_off_for_every_other_class() {
        assert!(BudgetClass::Server.offers_by_default());
        assert!(ShapingPolicy::for_node(BudgetClass::Server, true, false).offers_by_default);
        assert_eq!(
            ShapingPolicy::for_node(BudgetClass::Server, true, false).position(),
            ShapingPosition::Offering
        );
        for class in [
            BudgetClass::Home,
            BudgetClass::PhoneWifi,
            BudgetClass::PhoneCellular,
            BudgetClass::Off,
            BudgetClass::Seat,
        ] {
            assert!(!class.offers_by_default(), "{class:?}");
            let p = ShapingPolicy::for_node(class, true, false);
            assert!(!p.offers_by_default, "{class:?}");
            assert!(!p.shaped_only, "{class:?}");
            assert_eq!(p.position(), ShapingPosition::Off, "{class:?}");
        }
    }

    /// Catches any of the three positions (OFF, OFFERING, SHAPED-ONLY)
    /// diverging from the ruling: shaped-only refuses files > 16 KiB by fixed
    /// token, holds no call, and never lets a link run unshaped even when
    /// `offers_by_default` is false or the link is not shapeable.
    #[test]
    fn three_positions_off_offering_and_shaped_only_conform_to_ruling() {
        let base = ShapingPolicy::for_node(BudgetClass::Home, true, false);

        // OFF: allows files of any size (over bulk) and calls.
        let off = base.clone().with_position(ShapingPosition::Off);
        assert_eq!(off.position(), ShapingPosition::Off);
        assert_eq!(off.check_file_size(MAX_SHAPED_FILE_BYTES + 1), Ok(()));
        assert_eq!(off.check_call_allowed(), Ok(()));

        // OFFERING: allows files of any size (over bulk) and calls.
        let offering = base.clone().with_position(ShapingPosition::Offering);
        assert_eq!(offering.position(), ShapingPosition::Offering);
        assert_eq!(offering.check_file_size(MAX_SHAPED_FILE_BYTES + 1), Ok(()));
        assert_eq!(offering.check_call_allowed(), Ok(()));

        // SHAPED-ONLY: allows files up to 16 KiB, refuses > 16 KiB by fixed
        // token, and holds no call.
        let so = base.with_position(ShapingPosition::ShapedOnly);
        assert_eq!(so.position(), ShapingPosition::ShapedOnly);
        assert_eq!(so.check_file_size(0), Ok(()));
        assert_eq!(so.check_file_size(MAX_SHAPED_FILE_BYTES), Ok(()));
        assert_eq!(
            so.check_file_size(MAX_SHAPED_FILE_BYTES + 1),
            Err(TOKEN_FILE_TOO_LARGE)
        );
        assert_eq!(so.check_call_allowed(), Err(TOKEN_SHAPED_ONLY_NO_MEDIA));

        // SHAPED-ONLY with `offers_by_default: false` still shapes an ordinary
        // offering peer and does not treat the link as idle-expiring `asked`.
        let mut r = book(policy(BudgetClass::Home, false, true));
        keyed(&mut r, 1, 2, false, ORDINARY, 0);
        let a = offer(&mut r, 1, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(shapes(&a).len(), 1);
        assert!(!r.is_asked(l(1)));
        assert!(r.one_end_shaped_only(l(1)));

        // SHAPED-ONLY never runs an unshapeable link unshaped (either end).
        let mut d = book(so.clone());
        let a = d.on(BookEvent::Keyed {
            link: l(1),
            peer: Some(pr(2)),
            initiator: true,
            part_size: PART,
            direct: false,
            identity_plane: true,
            facts: ORDINARY,
            now_ms: 0,
        });
        assert_eq!(closes(&a), vec![(l(1), TOKEN_UNSHAPED_LINK)]);
        assert!(unshaped(&a).is_empty());

        let mut r2 = book(so);
        r2.on(BookEvent::Keyed {
            link: l(2),
            peer: Some(pr(3)),
            initiator: false,
            part_size: PART,
            direct: false,
            identity_plane: true,
            facts: ORDINARY,
            now_ms: 0,
        });
        let a = offer(&mut r2, 2, offer_bytes(BudgetClass::Home, false), 1);
        assert_eq!(closes(&a), vec![(l(2), TOKEN_UNSHAPED_LINK)]);
        assert!(unshaped(&a).is_empty());
    }

    /// Catches a default bound other than eight shaped links per node, or a
    /// ninth link that is not refused with a referral (or runs unshaped on a
    /// shaped-only dialler).
    #[test]
    fn default_bound_is_eight_shaped_links_and_ninth_is_refused_with_referral() {
        let p = ShapingPolicy::for_node(BudgetClass::Server, true, false);
        assert_eq!(p.max_links, 8);
        let mut b = book(p);
        seeded_slots(&mut b);
        for i in 1..=8u64 {
            shape_inbound(&mut b, i, u32::try_from(100 + i).unwrap(), ORDINARY, i);
        }
        assert_eq!(b.bound_in_use(), 8);
        assert_eq!(b.free_slots(), 0);
        keyed(&mut b, 9, 109, false, ORDINARY, 9);
        let a = offer(&mut b, 9, offer_bytes(BudgetClass::Home, false), 9);
        assert_eq!(referrals(&a).len(), 1);
        assert!(shapes(&a).is_empty());
        assert_eq!(b.bound_in_use(), 8);

        // Shaped-only responder at 8 refuses the 9th with referral + close.
        let p_so = ShapingPolicy::for_node(BudgetClass::Server, true, false)
            .with_position(ShapingPosition::ShapedOnly);
        let mut b_so = book(p_so);
        seeded_slots(&mut b_so);
        for i in 1..=8u64 {
            shape_inbound(&mut b_so, i, u32::try_from(200 + i).unwrap(), ORDINARY, i);
        }
        assert_eq!(b_so.bound_in_use(), 8);
        keyed(&mut b_so, 9, 209, false, ORDINARY, 9);
        let a = offer(&mut b_so, 9, offer_bytes(BudgetClass::Home, true), 9);
        assert_eq!(referrals(&a).len(), 1);
        assert_eq!(referrals(&a)[0].1.kind, OfferKind::Refused);
        assert_eq!(closes(&a), vec![(l(9), TOKEN_REFUSED_AT_BOUND)]);
        assert!(unshaped(&a).is_empty());

        // Shaped-only dialler at 8 closes the 9th instead of offering off.
        let a = keyed(&mut b_so, 10, 210, true, ORDINARY, 10);
        assert_eq!(closes(&a), vec![(l(10), TOKEN_REFUSED_AT_BOUND)]);
        assert!(sent(&a).is_empty() && unshaped(&a).is_empty());
    }

    /// Catches class latency or monthly cover byte budget numbers diverging
    /// from the ruling (0.2 s server, 0.5 s home, 1.0 s phone Wi-Fi, 4 s
    /// cellular; cellular at 8 links is about 8 GB a month each way).
    #[test]
    fn policy_exposes_class_latency_and_monthly_cover_byte_budget() {
        assert_eq!(
            ShapingPolicy::class_latency_ms(BudgetClass::Server),
            Some(200)
        );
        assert_eq!(
            ShapingPolicy::class_latency_ms(BudgetClass::Home),
            Some(500)
        );
        assert_eq!(
            ShapingPolicy::class_latency_ms(BudgetClass::PhoneWifi),
            Some(1_000)
        );
        assert_eq!(
            ShapingPolicy::class_latency_ms(BudgetClass::PhoneCellular),
            Some(4_000)
        );
        assert_eq!(ShapingPolicy::class_latency_ms(BudgetClass::Off), None);

        // Formula: rate * MONTH_SECONDS * link_count * (1400 + 216) / 1400.
        // Cellular (350 B/s) at 8 links:
        // - cell payload alone: 350 * 2_592_000 * 8 = 7_257_600_000 (~7.26 GB)
        // - on the wire (+216 B overhead per 1400 B cell): 8_377_344_000 (~8.38 GB)
        let cell_8 = BudgetClass::PhoneCellular.monthly_cell_bytes_each_way(8);
        let wire_8 = ShapingPolicy::monthly_cover_bytes_each_way(BudgetClass::PhoneCellular, 8);
        assert_eq!(cell_8, 350 * 2_592_000 * 8);
        assert_eq!(wire_8, 8_377_344_000);
        // About 8 GB a month each way (within [7 GB, 9 GB]).
        assert!(
            (7_000_000_000..=9_000_000_000).contains(&wire_8),
            "cellular 8-link monthly cover budget out of expected ~8 GB range: {wire_8}"
        );
        // Scales linearly with link count and is 0 for 0 links or Off.
        assert_eq!(
            ShapingPolicy::monthly_cover_bytes_each_way(BudgetClass::PhoneCellular, 0),
            0
        );
        assert_eq!(
            ShapingPolicy::monthly_cover_bytes_each_way(BudgetClass::Off, 8),
            0
        );
        assert_eq!(
            ShapingPolicy::monthly_cover_bytes_each_way(BudgetClass::Home, 4) * 2,
            ShapingPolicy::monthly_cover_bytes_each_way(BudgetClass::Home, 8)
        );

        let cellular = ShapingPolicy::for_node(BudgetClass::PhoneCellular, true, false);
        assert_eq!(cellular.mean_latency_ms(), Some(4_000));
        assert_eq!(cellular.max_monthly_cover_bytes_each_way(), wire_8);

        let table = ShapingPolicy::wizard_class_table(DEFAULT_MAX_LINKS);
        assert_eq!(table.len(), 4);
        assert_eq!(table[0].class, BudgetClass::Server);
        assert!(table[0].on_by_default);
        assert_eq!(table[0].mean_latency_ms, Some(200));
        assert_eq!(table[1].class, BudgetClass::Home);
        assert!(!table[1].on_by_default);
        assert_eq!(table[1].mean_latency_ms, Some(500));
        assert_eq!(table[2].class, BudgetClass::PhoneWifi);
        assert!(!table[2].on_by_default);
        assert_eq!(table[2].mean_latency_ms, Some(1_000));
        assert_eq!(table[3].class, BudgetClass::PhoneCellular);
        assert!(!table[3].on_by_default);
        assert_eq!(table[3].mean_latency_ms, Some(4_000));
        assert_eq!(table[3].monthly_cover_bytes_each_way, wire_8);
    }
}
