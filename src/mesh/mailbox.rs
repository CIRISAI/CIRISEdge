//! The sealed envelope and the mailbox: a pure core.
//!
//! A sealed envelope is ciphertext from one party to one recipient key: a
//! contact request or its acceptance, an invitation or its answer, a key
//! wrap. Nobody signs it and nobody on the way can read it. The host seals
//! it before it reaches this module, which sees only `(recipient, bytes)` and
//! never looks inside `bytes`.
//!
//! A stranger may carry an envelope. For a recipient that is asleep, a
//! forwarding node holds it in a mailbox, as ciphertext throughout, for at
//! most `max_hold_ms`. Past that the sender sends again.
//!
//! The core does no I/O and reads no clock. A driver feeds it `MailEvent`s,
//! with the time as `now_ms`, and carries out the `MailAction`s it returns.
//!
//! What a driver must do:
//! * feed `LinkAttributed` when a link's peer is attributed, and `LinkClosed`
//!   when it goes; never feed a frame for a link that is not attributed;
//! * feed `Frame` for each decoded `Sealed`, `SealedAck` and
//!   `SealedRecipients` that arrives on an attributed link (any other frame
//!   kind may be fed and is counted and ignored);
//! * feed `LocalRecipients` when the host registers the recipient ids this
//!   node answers for, and `Send` for the host's `send_sealed`;
//! * feed `Tick` at or after each `WakeAt` time;
//! * encode and send each `Send` action on its link, hand each `Deliver` to
//!   the host's `on_sealed` handler, hand each `Outcome` to the host, and add
//!   each `Count` token to telemetry.
//!
//! The final `Delivered` is not relayed back. When a forwarder passes an
//! envelope on to a peer that answers for the recipient, it acknowledges
//! `Held` to the sender at once, and the peer's own `Delivered` goes to the
//! forwarder only. So a sender learns `Held` at best from a forwarder; only a
//! direct link to the recipient gives `Delivered`.
//!
//! `Held` is a promise, for whoever hears it sends the envelope no more. A
//! forwarder that holds mail keeps a copy of each one it passes on until that
//! `Delivered` comes, and sends it again where it doesn't: a recipient refuses
//! what is over its rate, and a link may be dead before anybody knows.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use crate::mesh::frame::{
    Frame, SealedScope, SealedStatus, MAX_RECIPIENTS_PER_FRAME, MAX_SEALED_HOPS, MAX_SEALED_LEN,
    MAX_SEALED_TTL_S, RECIPIENT_LEN,
};
use crate::mesh::link::LinkHandle;

/// An envelope was refused: this link sent too many in one window.
pub const TOKEN_RATE_LIMITED: &str = "mesh_mail_rate_limited";
/// Count: a recipient had no room for an envelope this node holds for it now; it
/// goes out again.
pub const TOKEN_HELD_BACK: &str = "mesh_mail_recipient_busy";
/// An envelope was refused: its recipient's mailbox is at its count or byte bound.
pub const TOKEN_RECIPIENT_FULL: &str = "mesh_mail_recipient_full";
/// An envelope was refused: the mailbox is at its total byte or tracked-recipient bound.
pub const TOKEN_FULL: &str = "mesh_mail_full";
/// A held envelope reached its end of life and was dropped.
pub const TOKEN_EXPIRED: &str = "mesh_mail_expired";
/// Two attributed links both claim the same recipient.
pub const TOKEN_RECIPIENT_TWO_LINKS: &str = "mesh_mail_recipient_two_links";
/// A frame kind this core does not handle arrived.
pub const TOKEN_UNEXPECTED_FRAME: &str = "mesh_mail_unexpected_frame";
/// A send was refused: too many envelopes are awaiting an ack.
pub const TOKEN_OUTSTANDING_FULL: &str = "mesh_mail_outstanding_full";
/// A frame arrived on a link that is not attributed.
pub const TOKEN_UNATTRIBUTED_LINK: &str = "mesh_mail_unattributed_link";
/// An envelope with an id already seen arrived.
pub const TOKEN_DUPLICATE: &str = "mesh_mail_duplicate";
/// An envelope was handed to the host.
pub const TOKEN_DELIVERED: &str = "mesh_mail_delivered";
/// An envelope was put in the mailbox.
pub const TOKEN_HELD: &str = "mesh_mail_held";
/// An envelope was passed on to a peer that answers for its recipient.
pub const TOKEN_FORWARDED: &str = "mesh_mail_forwarded";
/// An envelope was refused: no route and this node does not hold.
pub const TOKEN_REFUSED: &str = "mesh_mail_refused";
/// An envelope was refused: it is at the hop limit and its recipient is not local.
pub const TOKEN_HOPS_EXHAUSTED: &str = "mesh_mail_hops_exhausted";
/// A held envelope was removed because a peer acknowledged it `Delivered`.
pub const TOKEN_DRAINED: &str = "mesh_mail_drained";
/// A `SealedAck` named an id nobody here is waiting on.
pub const TOKEN_ACK_UNKNOWN: &str = "mesh_mail_ack_unknown";
/// A send was refused: its ttl or bytes are out of range.
pub const TOKEN_SEND_INVALID: &str = "mesh_mail_send_invalid";
/// A send was ignored: its id is already awaiting an ack.
pub const TOKEN_SEND_DUPLICATE: &str = "mesh_mail_send_duplicate";
/// A list of recipient ids was cut to `MAX_RECIPIENTS_PER_FRAME`.
pub const TOKEN_RECIPIENTS_TRUNCATED: &str = "mesh_mail_recipients_truncated";

/// A stranger's link sent too many envelopes, on its own or with the others.
pub const TOKEN_STRANGER_RATE: &str = "mesh_mail_stranger_rate";
/// A `RoomBody` arrived from a stranger link and was refused.
pub const TOKEN_ROOM_BODY_FROM_STRANGER: &str = "mesh_mail_room_body_from_stranger";
/// A stranger link sent a `SealedRecipients`, which is ignored.
pub const TOKEN_STRANGER_RECIPIENTS: &str = "mesh_mail_stranger_recipients";
/// A stranger link sent an envelope that had already taken a hop.
pub const TOKEN_STRANGER_HOPS: &str = "mesh_mail_stranger_hops";
/// A `RoomBody` had no peer to go to, and is never held.
pub const TOKEN_ROOM_BODY_NO_ROUTE: &str = "mesh_mail_room_body_no_route";
/// An envelope this node sent was parked: no link answers for its recipient
/// and no forwarder is up. Counted once per envelope, with the host told
/// `SendOutcome::Waiting`.
pub const TOKEN_OUT_WAITING: &str = "mesh_mail_out_waiting";

/// An envelope was refused: every duplicate-suppression slot holds a live id.
pub const TOKEN_SEEN_FULL: &str = "mesh_mail_seen_full";
/// A membership answer named a room this node does not answer for, or a link
/// that is not attributed.
pub const TOKEN_MEMBERSHIP_IGNORED: &str = "mesh_mail_membership_ignored";

/// What became of an envelope this node sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// The recipient's node took it.
    Delivered,
    /// A forwarder holds it or passed it on. Final for this core: the host
    /// decides whether to send again later.
    Held,
    /// Its lifetime ended with no answer.
    Expired,
    /// No link would take it, or the core is full.
    NoRoute,
    /// The links that answer for the recipient refused it for their rate:
    /// the recipient is there. Sending again after the rate window
    /// (`MailboxConfig::window_ms`, at most) may be taken.
    RateLimited,
    /// The send itself is out of range (empty, over `MAX_SEALED_LEN`, or a
    /// lifetime of zero or over `MAX_SEALED_TTL_S`). Sending it again unchanged
    /// gets the same answer.
    Invalid,
    /// NOT FINAL. No link answers for the recipient yet and no forwarder is
    /// up, so the envelope is kept and goes when one appears; told once, when
    /// it is first parked. A final outcome follows (`Delivered`, `Held`,
    /// `NoRoute`, `Expired`), at the latest when its lifetime ends.
    Waiting,
}

/// The bounds and timings of a `Mailbox`.
#[derive(Debug, Clone)]
pub struct MailboxConfig {
    /// Whether this node holds envelopes for others. `Default` is false; build
    /// the configuration with `for_node`, which turns it on for an owned node.
    pub hold: bool,
    /// Most envelope bytes held in all. Default 16 MiB.
    pub max_held_total_bytes: usize,
    /// Most envelopes held for one recipient, those on their way to it
    /// included. Default 128: a link hands in 60 at once.
    pub max_held_per_recipient: usize,
    /// Most envelope bytes held for one recipient. Default 1 MiB.
    pub max_held_per_recipient_bytes: usize,
    /// Most recipients with a mailbox at once. Default 8192.
    pub max_recipients_tracked: usize,
    /// Longest hold, in milliseconds. An envelope's own ttl may shorten it,
    /// never lengthen it. Default two hours, the longest an envelope lives.
    pub max_hold_ms: u64,
    /// Most envelopes accepted at once from one attributed link. Default 60: the
    /// invitations, answers and keys of a new group, with their rows, come in one
    /// go, and one link may carry the mail of everybody behind a relay.
    pub per_link_at_once: u32,
    /// After that, how long until one more is (ms). Default 1000. So whoever is
    /// refused for the rate has room again after this long, not when some window
    /// ends.
    pub per_link_every_ms: u64,
    /// Most `RoomBody` envelopes accepted from one attributed link per window,
    /// counted apart from the others. A room body is never held, and
    /// a call's words (rings, asks, answers) travel in it: they must not wait
    /// behind a link's other mail. Default 240.
    pub room_body_per_link_per_window: u32,
    /// The rate window, in milliseconds. Default 60 000.
    pub window_ms: u64,
    /// How many envelope ids are remembered for duplicate suppression. An id
    /// is kept until the longest envelope lifetime has passed since it was
    /// first seen, and never dropped earlier to make room. When every slot
    /// holds a live id a NEW envelope is refused (`mesh_mail_seen_full`).
    /// Default 32,768: a node-wide stranger budget of 200 a minute fills 24,000
    /// slots in one lifetime, so strangers alone cannot fill the table.
    pub seen_ids: usize,
    /// Most envelopes this node is sending and awaiting an ack for. Default 64.
    pub max_outstanding: usize,
    /// How long to wait for an ack on a live link before resending, and the
    /// least gap between two drains of one envelope to one link. Default 5000.
    pub resend_after_ms: u64,
    /// Most envelopes accepted from one stranger link per window. Default 4.
    pub stranger_per_link_per_window: u32,
    /// Most envelopes accepted from all stranger links together per window.
    /// Default 200.
    pub stranger_per_window: u32,
    /// Most carrier links one `RoomBody` this node sends goes to. Default 4.
    pub max_carriers: usize,
}

impl MailboxConfig {
    /// The configuration for a node the host has declared owned or not.
    ///
    /// An owned node holds mail for others by default; the host passes
    /// `hold_opt_out` to turn that off. An unowned node never holds: it serves
    /// the pairing plane only, whatever the opt-out says.
    pub fn for_node(owned: bool, hold_opt_out: bool) -> Self {
        Self {
            hold: owned && !hold_opt_out,
            ..Self::default()
        }
    }
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            hold: false,
            max_held_total_bytes: 16 * 1024 * 1024,
            max_held_per_recipient: 128,
            max_held_per_recipient_bytes: 1024 * 1024,
            max_recipients_tracked: 8_192,
            max_hold_ms: 7_200_000,
            per_link_at_once: 60,
            per_link_every_ms: 1_000,
            room_body_per_link_per_window: 240,
            window_ms: 60_000,
            seen_ids: 32_768,
            max_outstanding: 64,
            resend_after_ms: 5_000,
            stranger_per_link_per_window: 4,
            stranger_per_window: 200,
            max_carriers: 4,
        }
    }
}

/// Whether a link's peer is a member of a room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Membership {
    /// The store says the peer is a member.
    Member,
    /// The store says the peer is not a member.
    NotMember,
    /// The store could not say. Treated as not a member.
    Unknown,
}

/// An input to the core.
pub enum MailEvent<'a> {
    /// The host: the identity-key recipient ids this node answers for.
    /// Replaces the previous set. At most `MAX_RECIPIENTS_PER_FRAME` are kept.
    /// They are announced to every attributed link.
    LocalRecipients {
        /// The ids.
        recipients: Vec<[u8; RECIPIENT_LEN]>,
    },
    /// The host: the room-key recipient ids this node answers for. Replaces
    /// the previous set. A room id is announced ONLY to a link whose peer the
    /// host has said is a member (`LinkMembership`); a stranger's or a
    /// non-member's link never sees it.
    LocalRooms {
        /// The room ids.
        rooms: Vec<[u8; RECIPIENT_LEN]>,
    },
    /// The host's answer, from the store's `room_member`, to "is the peer on
    /// this link a member of this room?". Until an answer arrives the answer
    /// is `Unknown`, and `Unknown` means do not announce.
    LinkMembership {
        /// The link.
        link: LinkHandle,
        /// The room id.
        room: [u8; RECIPIENT_LEN],
        /// The answer.
        member: Membership,
    },
    /// A link is keyed but its peer is not attributed: a stranger. It may
    /// send `Sealed` (under the tighter stranger budgets) and receive
    /// `SealedAck`, nothing else. It is never a forwarder or a carrier, never
    /// receives held mail, and its `SealedRecipients` is ignored and counted.
    LinkKeyed {
        /// The link.
        link: LinkHandle,
        /// The time.
        now_ms: u64,
    },
    /// A link's peer is attributed. Calling it again for a keyed link
    /// promotes it.
    LinkAttributed {
        /// The link.
        link: LinkHandle,
        /// The peer is one this node may hand envelopes to hold (a seat or a
        /// preferred peer).
        forwarder: bool,
        /// The host's word that this peer has agreed to carry this node's
        /// `RoomBody` envelopes.
        carrier: bool,
        /// The time.
        now_ms: u64,
    },
    /// A link is gone.
    LinkClosed {
        /// The link.
        link: LinkHandle,
        /// The time.
        now_ms: u64,
    },
    /// A frame arrived on an attributed link.
    Frame {
        /// The link.
        link: LinkHandle,
        /// The frame. Only `Sealed`, `SealedAck` and `SealedRecipients` are
        /// handled.
        frame: &'a Frame,
        /// The time.
        now_ms: u64,
    },
    /// The host's `send_sealed`.
    Send {
        /// Names the envelope.
        id: [u8; 16],
        /// The thumbprint of the recipient's key.
        recipient: [u8; RECIPIENT_LEN],
        /// The lifetime in seconds.
        ttl_s: u32,
        /// What the envelope is for.
        scope: SealedScope,
        /// The sealed bytes.
        bytes: Arc<[u8]>,
        /// The time.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// The time.
        now_ms: u64,
    },
}

impl fmt::Debug for MailEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MailEvent::LocalRecipients { recipients } => f
                .debug_struct("LocalRecipients")
                .field("recipients", recipients)
                .finish(),
            MailEvent::LocalRooms { rooms } => {
                f.debug_struct("LocalRooms").field("rooms", rooms).finish()
            }
            MailEvent::LinkMembership { link, room, member } => f
                .debug_struct("LinkMembership")
                .field("link", link)
                .field("room", room)
                .field("member", member)
                .finish(),
            MailEvent::LinkKeyed { link, now_ms } => f
                .debug_struct("LinkKeyed")
                .field("link", link)
                .field("now_ms", now_ms)
                .finish(),
            MailEvent::LinkAttributed {
                link,
                forwarder,
                carrier,
                now_ms,
            } => f
                .debug_struct("LinkAttributed")
                .field("link", link)
                .field("forwarder", forwarder)
                .field("carrier", carrier)
                .field("now_ms", now_ms)
                .finish(),
            MailEvent::LinkClosed { link, now_ms } => f
                .debug_struct("LinkClosed")
                .field("link", link)
                .field("now_ms", now_ms)
                .finish(),
            MailEvent::Frame {
                link,
                frame,
                now_ms,
            } => f
                .debug_struct("Frame")
                .field("link", link)
                .field("frame", frame)
                .field("now_ms", now_ms)
                .finish(),
            MailEvent::Send {
                id,
                recipient,
                ttl_s,
                scope,
                bytes,
                now_ms,
            } => f
                .debug_struct("Send")
                .field("id", id)
                .field("recipient", recipient)
                .field("ttl_s", ttl_s)
                .field("scope", scope)
                .field("bytes_len", &bytes.len())
                .field("now_ms", now_ms)
                .finish(),
            MailEvent::Tick { now_ms } => f.debug_struct("Tick").field("now_ms", now_ms).finish(),
        }
    }
}

/// An output of the core, for the driver to carry out.
#[derive(Clone, PartialEq, Eq)]
pub enum MailAction {
    /// Encode `frame` and send it on `link`.
    Send {
        /// The link.
        link: LinkHandle,
        /// The frame.
        frame: Frame,
    },
    /// Hand an envelope to the host's `on_sealed` handler.
    Deliver {
        /// The envelope id.
        id: [u8; 16],
        /// The recipient it was for.
        recipient: [u8; RECIPIENT_LEN],
        /// The sealed bytes.
        bytes: Arc<[u8]>,
    },
    /// Tell the host what became of an envelope it sent.
    Outcome {
        /// The envelope id.
        id: [u8; 16],
        /// What became of it.
        outcome: SendOutcome,
    },
    /// Add one to the telemetry counter named `token`.
    Count {
        /// The counter.
        token: &'static str,
    },
    /// Call `Tick` at or after this time.
    WakeAt {
        /// The time.
        now_ms: u64,
    },
}

impl fmt::Debug for MailAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MailAction::Send { link, frame } => f
                .debug_struct("Send")
                .field("link", link)
                .field("frame", frame)
                .finish(),
            MailAction::Deliver {
                id,
                recipient,
                bytes,
            } => f
                .debug_struct("Deliver")
                .field("id", id)
                .field("recipient", recipient)
                .field("bytes_len", &bytes.len())
                .finish(),
            MailAction::Outcome { id, outcome } => f
                .debug_struct("Outcome")
                .field("id", id)
                .field("outcome", outcome)
                .finish(),
            MailAction::Count { token } => f.debug_struct("Count").field("token", token).finish(),
            MailAction::WakeAt { now_ms } => {
                f.debug_struct("WakeAt").field("now_ms", now_ms).finish()
            }
        }
    }
}

struct LinkState {
    /// Keyed but not attributed.
    stranger: bool,
    forwarder: bool,
    carrier: bool,
    /// Higher is more recently attributed.
    seq: u64,
    recipients: HashSet<[u8; RECIPIENT_LEN]>,
    /// The list last announced to this peer, so a change is sent and a
    /// repeat is not.
    announced: Vec<[u8; RECIPIENT_LEN]>,
    /// What the host said about this peer and each local room.
    member_of: HashMap<[u8; RECIPIENT_LEN], Membership>,
    window_start: u64,
    window_count: u32,
    /// When all that `per_link_at_once` allows is free again.
    free_at: u64,
    /// Room bodies charged in this window (`room_body_per_link_per_window`).
    room_window_count: u32,
}

struct Held {
    id: [u8; 16],
    bytes: Arc<[u8]>,
    /// The hops the envelope had when it arrived.
    hops: u8,
    expires_ms: u64,
    last_sent: Option<(LinkHandle, u64)>,
    /// How often it was sent on that link and not taken.
    tries: u32,
}

impl Held {
    /// When it goes out on the same link again: after `gap`, and twice as long
    /// after each time, up to sixteen times as long. A node up to 47.8.0 takes
    /// twenty a minute.
    fn again_at(&self, gap: u64) -> u64 {
        self.last_sent.map_or(0, |(_, at)| {
            at.saturating_add(gap.saturating_mul(1 << self.tries.min(4)))
        })
    }
}

#[derive(Default)]
struct Box_ {
    items: VecDeque<Held>,
    bytes: usize,
}

struct Current {
    link: LinkHandle,
    sent_ms: u64,
    resent: bool,
}

struct Out {
    id: [u8; 16],
    recipient: [u8; RECIPIENT_LEN],
    bytes: Arc<[u8]>,
    expires_ms: u64,
    scope: SealedScope,
    tried: Vec<LinkHandle>,
    /// The links this envelope is out on, awaiting an ack. Empty when it is
    /// waiting for a link. Holds more than one only for a `RoomBody`.
    currents: Vec<Current>,
    /// A link refused it for its rate: with no other link, the outcome is
    /// `RateLimited`, not `NoRoute`.
    limited: bool,
    /// The host was told it waits (`SendOutcome::Waiting`).
    told_waiting: bool,
}

/// The fields of an arriving `Sealed` other than its bytes.
#[derive(Clone, Copy)]
struct Head {
    id: [u8; 16],
    recipient: [u8; RECIPIENT_LEN],
    ttl_s: u32,
    hops: u8,
    scope: SealedScope,
}

/// The sealed-envelope core. See the module docs.
pub struct Mailbox {
    cfg: MailboxConfig,
    /// Identity ids and room ids together: everything this node delivers.
    local: HashSet<[u8; RECIPIENT_LEN]>,
    local_ids: HashSet<[u8; RECIPIENT_LEN]>,
    local_rooms: HashSet<[u8; RECIPIENT_LEN]>,
    links: HashMap<LinkHandle, LinkState>,
    next_seq: u64,
    /// id -> (delivered locally, time first seen).
    seen: HashMap<[u8; 16], (bool, u64)>,
    seen_order: VecDeque<[u8; 16]>,
    boxes: HashMap<[u8; RECIPIENT_LEN], Box_>,
    held_index: HashMap<[u8; 16], [u8; RECIPIENT_LEN]>,
    held_bytes: usize,
    next_expiry: Option<u64>,
    /// When the first of the held envelopes that were sent goes out again.
    next_again: Option<u64>,
    node_window_start: u64,
    node_window_count: u32,
    outs: Vec<Out>,
    last_now: u64,
    last_wake: Option<u64>,
}

impl fmt::Debug for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mailbox")
            .field("links", &self.links.len())
            .field("recipients_held_for", &self.boxes.len())
            .field("held_bytes", &self.held_bytes)
            .field("outstanding", &self.outs.len())
            .finish_non_exhaustive()
    }
}

fn count(out: &mut Vec<MailAction>, token: &'static str) {
    out.push(MailAction::Count { token });
}

/// Refuse an envelope. An attributed peer is told `Refused`; a stranger gets
/// silence, so a refusal never confirms to a stranger that anything is here.
fn refuse(out: &mut Vec<MailAction>, link: LinkHandle, id: [u8; 16], stranger: bool) {
    if !stranger {
        ack(out, link, id, SealedStatus::Refused);
    }
}

fn ack(out: &mut Vec<MailAction>, link: LinkHandle, id: [u8; 16], status: SealedStatus) {
    out.push(MailAction::Send {
        link,
        frame: Frame::SealedAck { id, status },
    });
}

/// Seconds left until `expires_ms`, rounded up, at least 1 and at most the
/// frame maximum.
fn remaining_s(expires_ms: u64, now_ms: u64) -> u32 {
    let left_ms = expires_ms.saturating_sub(now_ms);
    let s = left_ms.div_ceil(1000).clamp(1, u64::from(MAX_SEALED_TTL_S));
    u32::try_from(s).unwrap_or(MAX_SEALED_TTL_S)
}

impl Mailbox {
    /// A core with these bounds.
    pub fn new(cfg: MailboxConfig) -> Self {
        Self {
            cfg,
            local: HashSet::new(),
            local_ids: HashSet::new(),
            local_rooms: HashSet::new(),
            links: HashMap::new(),
            next_seq: 0,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            boxes: HashMap::new(),
            held_index: HashMap::new(),
            held_bytes: 0,
            next_expiry: None,
            next_again: None,
            node_window_start: 0,
            node_window_count: 0,
            outs: Vec::new(),
            last_now: 0,
            last_wake: None,
        }
    }

    /// Bytes held in all mailboxes.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// The ids held for `recipient`, oldest first.
    pub fn held_for(&self, recipient: &[u8; RECIPIENT_LEN]) -> Vec<[u8; 16]> {
        self.boxes
            .get(recipient)
            .map(|b| b.items.iter().map(|h| h.id).collect())
            .unwrap_or_default()
    }

    /// How many recipients have a mailbox.
    pub fn recipients_held_for(&self) -> usize {
        self.boxes.len()
    }

    /// How many envelopes this node is sending and awaiting an ack for.
    pub fn outstanding(&self) -> usize {
        self.outs.len()
    }

    /// Feed one event; get the actions to carry out.
    pub fn on(&mut self, ev: MailEvent<'_>) -> Vec<MailAction> {
        let mut out = Vec::new();
        let now = match &ev {
            MailEvent::LocalRecipients { .. }
            | MailEvent::LocalRooms { .. }
            | MailEvent::LinkMembership { .. } => self.last_now,
            MailEvent::LinkAttributed { now_ms, .. }
            | MailEvent::LinkKeyed { now_ms, .. }
            | MailEvent::LinkClosed { now_ms, .. }
            | MailEvent::Frame { now_ms, .. }
            | MailEvent::Send { now_ms, .. }
            | MailEvent::Tick { now_ms } => *now_ms,
        };
        let now = now.max(self.last_now);
        self.last_now = now;
        self.sweep(now, &mut out);
        self.prune_seen(now);
        let is_tick = matches!(ev, MailEvent::Tick { .. });
        match ev {
            MailEvent::LocalRecipients { recipients } => self.on_local(recipients, now, &mut out),
            MailEvent::LocalRooms { rooms } => self.on_local_rooms(rooms, now, &mut out),
            MailEvent::LinkMembership { link, room, member } => {
                self.on_membership(link, room, member, &mut out);
            }
            MailEvent::LinkKeyed { link, .. } => self.on_keyed(link, now),
            MailEvent::LinkAttributed {
                link,
                forwarder,
                carrier,
                ..
            } => self.on_attributed(link, (forwarder, carrier), now, &mut out),
            MailEvent::LinkClosed { link, .. } => self.on_closed(link, now, &mut out),
            MailEvent::Frame { link, frame, .. } => self.on_frame(link, frame, now, &mut out),
            MailEvent::Send {
                id,
                recipient,
                ttl_s,
                scope,
                bytes,
                ..
            } => self.on_send((id, recipient, ttl_s, scope), bytes, now, &mut out),
            MailEvent::Tick { .. } => self.on_tick(now, &mut out),
        }
        if is_tick {
            self.last_wake = None;
        }
        self.wake(&mut out);
        out
    }

    // ------------------------------------------------------------ wake

    fn wake(&mut self, out: &mut Vec<MailAction>) {
        let mut next = [self.next_expiry, self.next_again]
            .into_iter()
            .flatten()
            .min();
        for o in &self.outs {
            let mut t = o.expires_ms;
            for c in &o.currents {
                t = t.min(c.sent_ms.saturating_add(self.cfg.resend_after_ms));
            }
            next = Some(next.map_or(t, |n| n.min(t)));
        }
        if let Some(t) = next {
            if self.last_wake != Some(t) {
                self.last_wake = Some(t);
                out.push(MailAction::WakeAt { now_ms: t });
            }
        }
    }

    // --------------------------------------------------------- expiry

    /// Drop every held envelope whose time is up. Runs only when something
    /// is due, so an idle core pays nothing.
    fn sweep(&mut self, now: u64, out: &mut Vec<MailAction>) {
        if self.next_expiry.is_none_or(|t| now < t) {
            return;
        }
        let mut next: Option<u64> = None;
        let mut dropped_bytes = 0usize;
        let mut expired = 0usize;
        for b in self.boxes.values_mut() {
            let mut kept = VecDeque::with_capacity(b.items.len());
            for h in b.items.drain(..) {
                if h.expires_ms <= now {
                    dropped_bytes = dropped_bytes.saturating_add(h.bytes.len());
                    b.bytes = b.bytes.saturating_sub(h.bytes.len());
                    self.held_index.remove(&h.id);
                    expired += 1;
                } else {
                    next = Some(next.map_or(h.expires_ms, |n| n.min(h.expires_ms)));
                    kept.push_back(h);
                }
            }
            b.items = kept;
        }
        self.boxes.retain(|_, b| !b.items.is_empty());
        self.held_bytes = self.held_bytes.saturating_sub(dropped_bytes);
        self.next_expiry = next;
        for _ in 0..expired {
            count(out, TOKEN_EXPIRED);
        }
    }

    fn on_tick(&mut self, now: u64, out: &mut Vec<MailAction>) {
        if self.next_again.is_some_and(|t| t <= now) {
            self.send_held_again(now, out);
        }
        let due = self.cfg.resend_after_ms;
        let ids: Vec<[u8; 16]> = self.outs.iter().map(|o| o.id).collect();
        for id in ids {
            let Some(pos) = self.outs.iter().position(|o| o.id == id) else {
                continue;
            };
            let Some(o) = self.outs.get_mut(pos) else {
                continue;
            };
            if o.expires_ms <= now {
                self.outs.remove(pos);
                out.push(MailAction::Outcome {
                    id,
                    outcome: SendOutcome::Expired,
                });
                continue;
            }
            let had = o.currents.len();
            let mut resend: Vec<LinkHandle> = Vec::new();
            o.currents.retain_mut(|c| {
                if now < c.sent_ms.saturating_add(due) {
                    true
                } else if c.resent {
                    // A second silence counts as that link refusing.
                    false
                } else {
                    c.sent_ms = now;
                    c.resent = true;
                    resend.push(c.link);
                    true
                }
            });
            let emptied = had > 0 && o.currents.is_empty();
            if !resend.is_empty() {
                let frame = Self::out_frame(o, now);
                for link in resend {
                    out.push(MailAction::Send {
                        link,
                        frame: frame.clone(),
                    });
                }
            }
            if emptied {
                self.route_out(id, now, out);
            }
        }
    }

    // ---------------------------------------------------------- links

    /// What this node tells `link` it answers for: every identity id, and the
    /// room ids whose membership the host has confirmed for that peer. Sorted,
    /// identities first, at most `MAX_RECIPIENTS_PER_FRAME`. A stranger's link
    /// is told nothing.
    fn list_for(&self, link: LinkHandle) -> Vec<[u8; RECIPIENT_LEN]> {
        let Some(ls) = self.links.get(&link) else {
            return Vec::new();
        };
        if ls.stranger {
            return Vec::new();
        }
        let mut ids: Vec<_> = self.local_ids.iter().copied().collect();
        ids.sort_unstable();
        let mut rooms: Vec<_> = self
            .local_rooms
            .iter()
            .filter(|r| ls.member_of.get(*r) == Some(&Membership::Member))
            .copied()
            .collect();
        rooms.sort_unstable();
        ids.extend(rooms);
        ids.truncate(MAX_RECIPIENTS_PER_FRAME);
        ids
    }

    /// Send `link` its list if it differs from the last one sent. An empty
    /// list is sent only to retract a non-empty one.
    fn sync_link(&mut self, link: LinkHandle, out: &mut Vec<MailAction>) {
        let want = self.list_for(link);
        let Some(ls) = self.links.get_mut(&link) else {
            return;
        };
        if ls.announced == want {
            return;
        }
        ls.announced.clone_from(&want);
        out.push(MailAction::Send {
            link,
            frame: Frame::SealedRecipients { recipients: want },
        });
    }

    fn sync_all(&mut self, out: &mut Vec<MailAction>) {
        let mut links: Vec<LinkHandle> = self.links.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for l in links {
            self.sync_link(l, out);
        }
    }

    fn rebuild_local(&mut self) {
        self.local = self.local_ids.union(&self.local_rooms).copied().collect();
    }

    /// Hand to the host any mail held for a recipient that is now local.
    fn release_local_mail(&mut self, now: u64, out: &mut Vec<MailAction>) {
        let mut mine: Vec<[u8; RECIPIENT_LEN]> = self
            .boxes
            .keys()
            .filter(|r| self.local.contains(*r))
            .copied()
            .collect();
        mine.sort_unstable();
        for r in mine {
            if let Some(b) = self.boxes.remove(&r) {
                self.held_bytes = self.held_bytes.saturating_sub(b.bytes);
                for h in b.items {
                    self.held_index.remove(&h.id);
                    if h.expires_ms > now {
                        self.remember(h.id, true, now);
                        count(out, TOKEN_DELIVERED);
                        out.push(MailAction::Deliver {
                            id: h.id,
                            recipient: r,
                            bytes: h.bytes,
                        });
                    }
                }
            }
        }
    }

    fn on_local(
        &mut self,
        mut recipients: Vec<[u8; RECIPIENT_LEN]>,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        if recipients.len() > MAX_RECIPIENTS_PER_FRAME {
            recipients.truncate(MAX_RECIPIENTS_PER_FRAME);
            count(out, TOKEN_RECIPIENTS_TRUNCATED);
        }
        self.local_ids = recipients.into_iter().collect();
        self.rebuild_local();
        self.sync_all(out);
        self.release_local_mail(now, out);
    }

    fn on_local_rooms(
        &mut self,
        mut rooms: Vec<[u8; RECIPIENT_LEN]>,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        if rooms.len() > MAX_RECIPIENTS_PER_FRAME {
            rooms.truncate(MAX_RECIPIENTS_PER_FRAME);
            count(out, TOKEN_RECIPIENTS_TRUNCATED);
        }
        self.local_rooms = rooms.into_iter().collect();
        // Answers about a room this node no longer answers for are dropped,
        // which keeps the table at links times 64.
        let keep = self.local_rooms.clone();
        for ls in self.links.values_mut() {
            ls.member_of.retain(|r, _| keep.contains(r));
        }
        self.rebuild_local();
        self.sync_all(out);
        self.release_local_mail(now, out);
    }

    /// The host's answer for one link and room. Only an attributed link and a
    /// room this node answers for are recorded.
    fn on_membership(
        &mut self,
        link: LinkHandle,
        room: [u8; RECIPIENT_LEN],
        member: Membership,
        out: &mut Vec<MailAction>,
    ) {
        let known = self.local_rooms.contains(&room);
        match self.links.get_mut(&link) {
            Some(ls) if !ls.stranger && known => {
                ls.member_of.insert(room, member);
            }
            _ => {
                count(out, TOKEN_MEMBERSHIP_IGNORED);
                return;
            }
        }
        self.sync_link(link, out);
    }

    fn on_keyed(&mut self, link: LinkHandle, now: u64) {
        if self.links.contains_key(&link) {
            return;
        }
        self.links.insert(
            link,
            LinkState {
                stranger: true,
                forwarder: false,
                carrier: false,
                seq: 0,
                recipients: HashSet::new(),
                announced: Vec::new(),
                member_of: HashMap::new(),
                window_start: now,
                window_count: 0,
                free_at: 0,
                room_window_count: 0,
            },
        );
    }

    fn on_attributed(
        &mut self,
        link: LinkHandle,
        (forwarder, carrier): (bool, bool),
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.links.insert(
            link,
            LinkState {
                stranger: false,
                forwarder,
                carrier,
                seq,
                recipients: HashSet::new(),
                announced: Vec::new(),
                member_of: HashMap::new(),
                window_start: now,
                window_count: 0,
                free_at: 0,
                room_window_count: 0,
            },
        );
        self.sync_link(link, out);
        self.pump(now, out);
    }

    fn on_closed(&mut self, link: LinkHandle, now: u64, out: &mut Vec<MailAction>) {
        if self.links.remove(&link).is_none() {
            return;
        }
        // An envelope in flight on that link goes back to choosing a route.
        let ids: Vec<[u8; 16]> = self
            .outs
            .iter()
            .filter(|o| o.tried.contains(&link))
            .map(|o| o.id)
            .collect();
        for id in ids {
            let Some(o) = self.outs.iter_mut().find(|o| o.id == id) else {
                continue;
            };
            o.tried.retain(|l| *l != link);
            let had = o.currents.len();
            o.currents.retain(|c| c.link != link);
            if had > 0 && o.currents.is_empty() {
                self.route_out(id, now, out);
            }
        }
    }

    /// The most recently attributed link whose peer answers for `recipient`,
    /// leaving out `exclude` and `skip`.
    fn link_for(
        &self,
        recipient: &[u8; RECIPIENT_LEN],
        exclude: Option<LinkHandle>,
        skip: &[LinkHandle],
    ) -> Option<LinkHandle> {
        self.links
            .iter()
            .filter(|(l, s)| {
                Some(**l) != exclude && !skip.contains(l) && s.recipients.contains(recipient)
            })
            .max_by_key(|(_, s)| s.seq)
            .map(|(l, _)| *l)
    }

    /// Every link whose peer answers for `recipient`, newest first, leaving
    /// out `skip`, at most `max`.
    fn links_for(
        &self,
        recipient: &[u8; RECIPIENT_LEN],
        skip: &[LinkHandle],
        max: usize,
    ) -> Vec<LinkHandle> {
        let mut found: Vec<(&LinkHandle, &LinkState)> = self
            .links
            .iter()
            .filter(|(l, s)| !skip.contains(l) && s.recipients.contains(recipient))
            .collect();
        found.sort_by_key(|(_, s)| std::cmp::Reverse(s.seq));
        found.into_iter().take(max).map(|(l, _)| *l).collect()
    }

    // --------------------------------------------------------- frames

    fn on_frame(&mut self, link: LinkHandle, frame: &Frame, now: u64, out: &mut Vec<MailAction>) {
        let Some(stranger) = self.links.get(&link).map(|l| l.stranger) else {
            if matches!(
                frame,
                Frame::Sealed { .. } | Frame::SealedAck { .. } | Frame::SealedRecipients { .. }
            ) {
                count(out, TOKEN_UNATTRIBUTED_LINK);
            } else {
                count(out, TOKEN_UNEXPECTED_FRAME);
            }
            return;
        };
        match frame {
            Frame::Sealed {
                id,
                recipient,
                ttl_s,
                hops,
                scope,
                bytes,
            } => {
                let head = Head {
                    id: *id,
                    recipient: *recipient,
                    ttl_s: *ttl_s,
                    hops: *hops,
                    scope: *scope,
                };
                self.on_sealed(link, stranger, head, bytes, now, out);
            }
            Frame::SealedAck { id, status } => {
                if stranger {
                    count(out, TOKEN_UNEXPECTED_FRAME);
                } else {
                    self.on_ack(link, *id, *status, now, out);
                }
            }
            Frame::SealedRecipients { recipients } => {
                if stranger {
                    count(out, TOKEN_STRANGER_RECIPIENTS);
                } else {
                    self.on_recipients(link, recipients, now, out);
                }
            }
            _ => count(out, TOKEN_UNEXPECTED_FRAME),
        }
    }

    /// Forget the ids first seen more than one envelope lifetime ago. An
    /// envelope cannot outlive that, so forgetting it then is safe; nothing is
    /// forgotten sooner (`DeliveredAtMostOnce`).
    fn prune_seen(&mut self, now: u64) {
        let life = u64::from(MAX_SEALED_TTL_S).saturating_mul(1000);
        while let Some(id) = self.seen_order.front().copied() {
            let expired = self
                .seen
                .get(&id)
                .is_none_or(|(_, t)| t.saturating_add(life) <= now);
            if !expired {
                break;
            }
            self.seen_order.pop_front();
            self.seen.remove(&id);
        }
    }

    /// True when a new id has a slot.
    fn seen_has_room(&self) -> bool {
        self.seen.len() < self.cfg.seen_ids
    }

    /// Remember an id. A known id keeps its first-seen time and only gains
    /// "delivered". A new id is stored only if there is room; the caller has
    /// checked (`FloodNeverEvictsOthers`: a flood is refused, it never pushes
    /// out an older id).
    fn remember(&mut self, id: [u8; 16], delivered: bool, now: u64) {
        if let Some(e) = self.seen.get_mut(&id) {
            e.0 = e.0 || delivered;
            return;
        }
        if !self.seen_has_room() {
            return;
        }
        self.seen.insert(id, (delivered, now));
        self.seen_order.push_back(id);
    }

    /// Charge one envelope to a link's budget and the node's. Returns the
    /// token of the refusal when a budget is spent.
    fn charge(
        &mut self,
        link: LinkHandle,
        stranger: bool,
        scope: SealedScope,
        now: u64,
    ) -> Option<&'static str> {
        let window_ms = self.cfg.window_ms;
        let Some(ls) = self.links.get_mut(&link) else {
            return Some(TOKEN_UNATTRIBUTED_LINK);
        };
        if now.saturating_sub(ls.window_start) >= window_ms {
            ls.window_start = now;
            ls.window_count = 0;
            ls.room_window_count = 0;
        }
        if !stranger && scope == SealedScope::RoomBody {
            if ls.room_window_count >= self.cfg.room_body_per_link_per_window {
                return Some(TOKEN_RATE_LIMITED);
            }
            ls.room_window_count = ls.room_window_count.saturating_add(1);
            return None;
        }
        if stranger {
            if now.saturating_sub(self.node_window_start) >= window_ms {
                self.node_window_start = now;
                self.node_window_count = 0;
            }
            if self.node_window_count >= self.cfg.stranger_per_window
                || ls.window_count >= self.cfg.stranger_per_link_per_window
            {
                return Some(TOKEN_STRANGER_RATE);
            }
            self.node_window_count = self.node_window_count.saturating_add(1);
            ls.window_count = ls.window_count.saturating_add(1);
            return None;
        }
        // Each one takes `every` of the time ahead, and gives it back as it goes
        // by. A refused one takes none.
        let every = self.cfg.per_link_every_ms;
        let free_at = ls.free_at.max(now);
        let most = every.saturating_mul(u64::from(self.cfg.per_link_at_once.saturating_sub(1)));
        if free_at - now > most {
            return Some(TOKEN_RATE_LIMITED);
        }
        ls.free_at = free_at.saturating_add(every);
        None
    }

    fn on_sealed(
        &mut self,
        link: LinkHandle,
        stranger: bool,
        head: Head,
        bytes: &Arc<[u8]>,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        let Head {
            id,
            recipient,
            ttl_s,
            hops,
            scope,
        } = head;
        // 1. The rate, charged before anything else.
        if let Some(token) = self.charge(link, stranger, scope, now) {
            count(out, token);
            match token {
                TOKEN_RATE_LIMITED => ack(out, link, id, SealedStatus::RateLimited),
                _ => refuse(out, link, id, stranger),
            }
            return;
        }
        // 2. A stranger may hand in only a fresh `Stranger` envelope.
        if stranger {
            if scope == SealedScope::RoomBody {
                count(out, TOKEN_ROOM_BODY_FROM_STRANGER);
                refuse(out, link, id, stranger);
                return;
            }
            if hops != 0 {
                count(out, TOKEN_STRANGER_HOPS);
                refuse(out, link, id, stranger);
                return;
            }
        }
        // 3. A duplicate is answered as before and never stored twice.
        if let Some(&(delivered, _)) = self.seen.get(&id) {
            count(out, TOKEN_DUPLICATE);
            let status = if delivered {
                SealedStatus::Delivered
            } else {
                SealedStatus::Held
            };
            ack(out, link, id, status);
            return;
        }
        // 4. A new envelope needs a slot in the seen table. When every slot
        // holds a live id it is refused; no older id is forgotten for it.
        if !self.seen_has_room() {
            count(out, TOKEN_SEEN_FULL);
            refuse(out, link, id, stranger);
            return;
        }
        // 5. Route.
        if self.local.contains(&recipient) {
            self.remember(id, true, now);
            count(out, TOKEN_DELIVERED);
            out.push(MailAction::Deliver {
                id,
                recipient,
                bytes: Arc::clone(bytes),
            });
            ack(out, link, id, SealedStatus::Delivered);
            return;
        }
        if hops >= MAX_SEALED_HOPS {
            count(out, TOKEN_HOPS_EXHAUSTED);
            refuse(out, link, id, stranger);
            return;
        }
        if let Some(to) = self.link_for(&recipient, Some(link), &[]) {
            if !self.keep_a_copy(head, bytes, to, now, out) {
                ack(out, link, id, SealedStatus::RateLimited);
                return;
            }
            self.remember(id, false, now);
            count(out, TOKEN_FORWARDED);
            out.push(MailAction::Send {
                link: to,
                frame: Frame::Sealed {
                    id,
                    recipient,
                    ttl_s,
                    hops: hops.saturating_add(1),
                    scope,
                    bytes: Arc::clone(bytes),
                },
            });
            ack(out, link, id, SealedStatus::Held);
            return;
        }
        if scope == SealedScope::RoomBody {
            // A room body is never held, and a receiver never hands it to a
            // carrier: only its sender does.
            count(out, TOKEN_ROOM_BODY_NO_ROUTE);
            refuse(out, link, id, stranger);
            return;
        }
        if self.cfg.hold {
            match self.hold(id, recipient, ttl_s, hops, bytes, now) {
                Ok(()) => {
                    self.remember(id, false, now);
                    count(out, TOKEN_HELD);
                    ack(out, link, id, SealedStatus::Held);
                }
                Err(token) => {
                    count(out, token);
                    refuse(out, link, id, stranger);
                }
            }
            return;
        }
        count(out, TOKEN_REFUSED);
        refuse(out, link, id, stranger);
    }

    /// Hold an envelope that is about to go out on `to`. Whoever is told "held" sends
    /// it no more. So it is held, until the recipient has it: it may refuse it, for
    /// its rate or because it does not know this node yet, and the link may be dead
    /// already. Only a room body is not.
    ///
    /// `false` where more is on its way to this recipient than it takes in: the
    /// sender keeps this one for now.
    fn keep_a_copy(
        &mut self,
        head: Head,
        bytes: &Arc<[u8]>,
        to: LinkHandle,
        now: u64,
        out: &mut Vec<MailAction>,
    ) -> bool {
        if !self.cfg.hold || head.scope == SealedScope::RoomBody {
            return true;
        }
        match self.hold(head.id, head.recipient, head.ttl_s, head.hops, bytes, now) {
            Ok(()) => self.sent_held(&head.recipient, head.id, to, now),
            Err(token) => {
                count(out, token);
                // Full of others' mail is no reason to stop what can go: it goes
                // without a copy.
                return token != TOKEN_RECIPIENT_FULL;
            }
        }
        true
    }

    /// Put an envelope in the mailbox, or say which bound stops it. Never
    /// evicts anything.
    fn hold(
        &mut self,
        id: [u8; 16],
        recipient: [u8; RECIPIENT_LEN],
        ttl_s: u32,
        hops: u8,
        bytes: &Arc<[u8]>,
        now: u64,
    ) -> Result<(), &'static str> {
        let len = bytes.len();
        let (cnt, sum) = self
            .boxes
            .get(&recipient)
            .map_or((0, 0), |b| (b.items.len(), b.bytes));
        if cnt >= self.cfg.max_held_per_recipient
            || sum.saturating_add(len) > self.cfg.max_held_per_recipient_bytes
        {
            return Err(TOKEN_RECIPIENT_FULL);
        }
        if self.held_bytes.saturating_add(len) > self.cfg.max_held_total_bytes {
            return Err(TOKEN_FULL);
        }
        if cnt == 0 && self.boxes.len() >= self.cfg.max_recipients_tracked {
            return Err(TOKEN_FULL);
        }
        let life = u64::from(ttl_s)
            .saturating_mul(1000)
            .min(self.cfg.max_hold_ms);
        let expires_ms = now.saturating_add(life);
        let b = self.boxes.entry(recipient).or_default();
        b.bytes = b.bytes.saturating_add(len);
        b.items.push_back(Held {
            id,
            bytes: Arc::clone(bytes),
            hops,
            expires_ms,
            last_sent: None,
            tries: 0,
        });
        self.held_index.insert(id, recipient);
        self.held_bytes = self.held_bytes.saturating_add(len);
        self.next_expiry = Some(self.next_expiry.map_or(expires_ms, |n| n.min(expires_ms)));
        Ok(())
    }

    /// Whether this node holds mail for recipients that are away. Set when
    /// the host learns the node is owned (or no longer is) after the start.
    /// Mail already held stays until it is delivered or its time runs out.
    pub fn set_hold(&mut self, hold: bool) {
        self.cfg.hold = hold;
    }

    /// Whether this node holds mail for recipients that are away.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.cfg.hold
    }

    fn on_recipients(
        &mut self,
        link: LinkHandle,
        list: &[[u8; RECIPIENT_LEN]],
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        let mut set: HashSet<[u8; RECIPIENT_LEN]> = HashSet::new();
        for r in list.iter().take(MAX_RECIPIENTS_PER_FRAME) {
            set.insert(*r);
        }
        if list.len() > MAX_RECIPIENTS_PER_FRAME {
            count(out, TOKEN_RECIPIENTS_TRUNCATED);
        }
        let two = self
            .links
            .iter()
            .any(|(l, s)| *l != link && set.iter().any(|r| s.recipients.contains(r)));
        if two {
            count(out, TOKEN_RECIPIENT_TWO_LINKS);
        }
        if let Some(ls) = self.links.get_mut(&link) {
            ls.recipients = set;
        }
        self.drain(link, now, out);
        self.pump(now, out);
    }

    /// Send the held mail for a link's recipients on that link, oldest first.
    /// An envelope already sent on this link is not sent again until
    /// `resend_after_ms` has passed, so a peer that repeats its list cannot
    /// make this node repeat its traffic.
    fn drain(&mut self, link: LinkHandle, now: u64, out: &mut Vec<MailAction>) {
        let Some(ls) = self.links.get(&link) else {
            return;
        };
        let mut wanted: Vec<[u8; RECIPIENT_LEN]> = ls
            .recipients
            .iter()
            .filter(|r| self.boxes.contains_key(*r))
            .copied()
            .collect();
        wanted.sort_unstable();
        for r in wanted {
            if self.link_for(&r, None, &[]) == Some(link) {
                self.send_held(&r, link, now, out);
            }
        }
    }

    /// Send again what was held, went out and was not taken: a recipient that
    /// had no room for all of it says nothing more once it has.
    fn send_held_again(&mut self, now: u64, out: &mut Vec<MailAction>) {
        self.next_again = None;
        let mut all: Vec<[u8; RECIPIENT_LEN]> = self.boxes.keys().copied().collect();
        all.sort_unstable();
        for r in all {
            // With no link it waits for one: `drain`.
            if let Some(link) = self.link_for(&r, None, &[]) {
                self.send_held(&r, link, now, out);
            }
        }
    }

    /// Send what is held for `r` and due on `link`.
    fn send_held(
        &mut self,
        r: &[u8; RECIPIENT_LEN],
        link: LinkHandle,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        let gap = self.cfg.resend_after_ms;
        let Some(b) = self.boxes.get_mut(r) else {
            return;
        };
        let mut next = self.next_again;
        for h in &mut b.items {
            if h.expires_ms <= now || h.hops >= MAX_SEALED_HOPS {
                continue;
            }
            let on = h.last_sent.is_some_and(|(l, _)| l == link);
            if !on || h.again_at(gap) <= now {
                h.tries = if on { h.tries.saturating_add(1) } else { 0 };
                h.last_sent = Some((link, now));
                out.push(MailAction::Send {
                    link,
                    frame: Frame::Sealed {
                        id: h.id,
                        recipient: *r,
                        ttl_s: remaining_s(h.expires_ms, now),
                        hops: h.hops.saturating_add(1),
                        scope: SealedScope::Stranger,
                        bytes: Arc::clone(&h.bytes),
                    },
                });
            }
            let at = h.again_at(gap);
            next = Some(next.map_or(at, |n| n.min(at)));
        }
        self.next_again = next;
    }

    /// The held envelope `id` just went out on `link`.
    fn sent_held(&mut self, r: &[u8; RECIPIENT_LEN], id: [u8; 16], link: LinkHandle, now: u64) {
        let gap = self.cfg.resend_after_ms;
        let b = self.boxes.get_mut(r);
        if let Some(h) = b.and_then(|b| b.items.iter_mut().rev().find(|h| h.id == id)) {
            h.last_sent = Some((link, now));
            let at = h.again_at(gap);
            self.next_again = Some(self.next_again.map_or(at, |n| n.min(at)));
        }
    }

    fn on_ack(
        &mut self,
        link: LinkHandle,
        id: [u8; 16],
        status: SealedStatus,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        if self.outs.iter().any(|o| o.id == id) {
            let on_link = self
                .outs
                .iter()
                .any(|o| o.id == id && o.currents.iter().any(|c| c.link == link));
            if on_link {
                match status {
                    SealedStatus::Delivered => self.finish_out(id, SendOutcome::Delivered, out),
                    SealedStatus::Held => self.finish_out(id, SendOutcome::Held, out),
                    SealedStatus::Refused | SealedStatus::RateLimited => {
                        let emptied = self.outs.iter_mut().find(|o| o.id == id).is_some_and(|o| {
                            o.currents.retain(|c| c.link != link);
                            o.limited |= status == SealedStatus::RateLimited;
                            o.currents.is_empty()
                        });
                        if emptied {
                            self.route_out(id, now, out);
                        }
                    }
                }
            }
            return;
        }
        if let Some(&recipient) = self.held_index.get(&id) {
            // Only a link that answers for the recipient can say it was delivered.
            let answers = self
                .links
                .get(&link)
                .is_some_and(|l| l.recipients.contains(&recipient));
            // Any other answer leaves it here, and it goes out again.
            match status {
                SealedStatus::Delivered if answers => {
                    self.remove_held(&recipient, id);
                    count(out, TOKEN_DRAINED);
                }
                SealedStatus::RateLimited => count(out, TOKEN_HELD_BACK),
                _ => {}
            }
            return;
        }
        count(out, TOKEN_ACK_UNKNOWN);
    }

    fn remove_held(&mut self, recipient: &[u8; RECIPIENT_LEN], id: [u8; 16]) {
        self.held_index.remove(&id);
        let mut empty = false;
        if let Some(b) = self.boxes.get_mut(recipient) {
            if let Some(pos) = b.items.iter().position(|h| h.id == id) {
                if let Some(h) = b.items.remove(pos) {
                    b.bytes = b.bytes.saturating_sub(h.bytes.len());
                    self.held_bytes = self.held_bytes.saturating_sub(h.bytes.len());
                }
            }
            empty = b.items.is_empty();
        }
        if empty {
            self.boxes.remove(recipient);
        }
    }

    // ----------------------------------------------------------- send

    fn on_send(
        &mut self,
        (id, recipient, ttl_s, scope): ([u8; 16], [u8; RECIPIENT_LEN], u32, SealedScope),
        bytes: Arc<[u8]>,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        if bytes.is_empty()
            || bytes.len() > MAX_SEALED_LEN
            || ttl_s == 0
            || ttl_s > MAX_SEALED_TTL_S
        {
            count(out, TOKEN_SEND_INVALID);
            out.push(MailAction::Outcome {
                id,
                outcome: SendOutcome::Invalid,
            });
            return;
        }
        if self.local.contains(&recipient) {
            count(out, TOKEN_DELIVERED);
            out.push(MailAction::Deliver {
                id,
                recipient,
                bytes,
            });
            out.push(MailAction::Outcome {
                id,
                outcome: SendOutcome::Delivered,
            });
            return;
        }
        if self.outs.iter().any(|o| o.id == id) {
            count(out, TOKEN_SEND_DUPLICATE);
            return;
        }
        if self.outs.len() >= self.cfg.max_outstanding {
            count(out, TOKEN_OUTSTANDING_FULL);
            out.push(MailAction::Outcome {
                id,
                outcome: SendOutcome::NoRoute,
            });
            return;
        }
        self.outs.push(Out {
            id,
            recipient,
            bytes,
            expires_ms: now.saturating_add(u64::from(ttl_s).saturating_mul(1000)),
            scope,
            tried: Vec::new(),
            currents: Vec::new(),
            limited: false,
            told_waiting: false,
        });
        self.route_out(id, now, out);
    }

    fn out_frame(o: &Out, now: u64) -> Frame {
        Frame::Sealed {
            id: o.id,
            recipient: o.recipient,
            ttl_s: remaining_s(o.expires_ms, now),
            hops: 0,
            scope: o.scope,
            bytes: Arc::clone(&o.bytes),
        }
    }

    /// Choose the next links for an outstanding envelope and send on them.
    ///
    /// A `Stranger` envelope goes first to a link whose peer answers for the
    /// recipient, else to the forwarder attributed longest, one link at a
    /// time. With none left it waits if nothing was tried yet, else `NoRoute`.
    ///
    /// A `RoomBody` goes once: to every link whose peer answers for the
    /// recipient if there is one, else to all carrier links, at most
    /// `max_carriers` either way. It never waits.
    fn route_out(&mut self, id: [u8; 16], now: u64, out: &mut Vec<MailAction>) {
        let Some(o) = self.outs.iter().find(|o| o.id == id) else {
            return;
        };
        let room = o.scope == SealedScope::RoomBody;
        let mut targets: Vec<LinkHandle> = Vec::new();
        if !room || o.tried.is_empty() {
            let answering = if room {
                // Every peer that answers for the recipient, newest first: the
                // devices of one person share its room key, and only the one
                // the envelope is sealed to opens it. One link alone could be
                // the device it is not for (a ring to the first device landing
                // on the second).
                self.links_for(&o.recipient, &o.tried, self.cfg.max_carriers)
            } else {
                self.link_for(&o.recipient, None, &o.tried)
                    .into_iter()
                    .collect()
            };
            if !answering.is_empty() {
                targets.extend(answering);
            } else if room {
                let mut c: Vec<(&LinkHandle, &LinkState)> =
                    self.links.iter().filter(|(_, s)| s.carrier).collect();
                c.sort_by_key(|(_, s)| s.seq);
                targets.extend(c.into_iter().take(self.cfg.max_carriers).map(|(l, _)| *l));
            } else if let Some((l, _)) = self
                .links
                .iter()
                .filter(|(l, s)| s.forwarder && !o.tried.contains(l))
                .min_by_key(|(_, s)| s.seq)
            {
                targets.push(*l);
            }
        }
        if targets.is_empty() {
            let ended = if o.limited {
                SendOutcome::RateLimited
            } else {
                SendOutcome::NoRoute
            };
            if room {
                if !o.limited {
                    count(out, TOKEN_ROOM_BODY_NO_ROUTE);
                }
                self.finish_out(id, ended, out);
            } else if !o.tried.is_empty() {
                self.finish_out(id, ended, out);
            } else if !o.told_waiting {
                // It waits for a link or a forwarder to appear: the host is
                // told so once, not left to hear only at `Expired`.
                if let Some(o) = self.outs.iter_mut().find(|o| o.id == id) {
                    o.told_waiting = true;
                }
                count(out, TOKEN_OUT_WAITING);
                out.push(MailAction::Outcome {
                    id,
                    outcome: SendOutcome::Waiting,
                });
            }
            return;
        }
        let frame = Self::out_frame(o, now);
        if let Some(o) = self.outs.iter_mut().find(|o| o.id == id) {
            for &link in &targets {
                o.tried.push(link);
                o.currents.push(Current {
                    link,
                    sent_ms: now,
                    resent: false,
                });
            }
        }
        for link in targets {
            out.push(MailAction::Send {
                link,
                frame: frame.clone(),
            });
        }
    }

    fn finish_out(&mut self, id: [u8; 16], outcome: SendOutcome, out: &mut Vec<MailAction>) {
        self.outs.retain(|o| o.id != id);
        out.push(MailAction::Outcome { id, outcome });
    }

    /// Try again every envelope that was waiting for a link.
    fn pump(&mut self, now: u64, out: &mut Vec<MailAction>) {
        let waiting: Vec<[u8; 16]> = self
            .outs
            .iter()
            .filter(|o| o.currents.is_empty())
            .map(|o| o.id)
            .collect();
        for id in waiting {
            self.route_out(id, now, out);
        }
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const L1: LinkHandle = LinkHandle(1);
    const L2: LinkHandle = LinkHandle(2);
    const L3: LinkHandle = LinkHandle(3);

    fn rid(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn eid(n: u16) -> [u8; 16] {
        let mut v = [0u8; 16];
        v[..2].copy_from_slice(&n.to_be_bytes());
        v[15] = 0xE0;
        v
    }

    fn env(len: usize) -> Arc<[u8]> {
        Arc::from(vec![0xC5u8; len])
    }

    fn sealed(id: u16, rcpt: u8, ttl_s: u32, hops: u8, len: usize) -> Frame {
        Frame::Sealed {
            id: eid(id),
            recipient: rid(rcpt),
            ttl_s,
            hops,
            scope: SealedScope::Stranger,
            bytes: env(len),
        }
    }

    fn holder() -> Mailbox {
        Mailbox::new(MailboxConfig {
            hold: true,
            ..MailboxConfig::default()
        })
    }

    fn attr(m: &mut Mailbox, link: LinkHandle, forwarder: bool, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::LinkAttributed {
            link,
            forwarder,
            carrier: false,
            now_ms: now,
        })
    }

    fn feed(m: &mut Mailbox, link: LinkHandle, frame: &Frame, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::Frame {
            link,
            frame,
            now_ms: now,
        })
    }

    fn recips(m: &mut Mailbox, link: LinkHandle, ids: &[u8], now: u64) -> Vec<MailAction> {
        let f = Frame::SealedRecipients {
            recipients: ids.iter().map(|n| rid(*n)).collect(),
        };
        feed(m, link, &f, now)
    }

    fn tick(m: &mut Mailbox, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::Tick { now_ms: now })
    }

    fn send_ev(m: &mut Mailbox, id: u16, rcpt: u8, ttl_s: u32, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::Send {
            id: eid(id),
            recipient: rid(rcpt),
            ttl_s,
            scope: SealedScope::Stranger,
            bytes: env(10),
            now_ms: now,
        })
    }

    fn acks(a: &[MailAction]) -> Vec<(LinkHandle, SealedStatus)> {
        a.iter()
            .filter_map(|x| match x {
                MailAction::Send {
                    link,
                    frame: Frame::SealedAck { status, .. },
                } => Some((*link, *status)),
                _ => None,
            })
            .collect()
    }

    fn sealed_sends(a: &[MailAction]) -> Vec<(LinkHandle, Frame)> {
        a.iter()
            .filter_map(|x| match x {
                MailAction::Send {
                    link,
                    frame: f @ Frame::Sealed { .. },
                } => Some((*link, f.clone())),
                _ => None,
            })
            .collect()
    }

    fn counts(a: &[MailAction], token: &str) -> usize {
        a.iter()
            .filter(|x| matches!(x, MailAction::Count { token: t } if *t == token))
            .count()
    }

    fn delivers(a: &[MailAction]) -> usize {
        a.iter()
            .filter(|x| matches!(x, MailAction::Deliver { .. }))
            .count()
    }

    fn outcomes(a: &[MailAction]) -> Vec<SendOutcome> {
        a.iter()
            .filter_map(|x| match x {
                MailAction::Outcome { outcome, .. } => Some(*outcome),
                _ => None,
            })
            .collect()
    }

    fn ack_frame(id: u16, status: SealedStatus) -> Frame {
        Frame::SealedAck {
            id: eid(id),
            status,
        }
    }

    // ---- receive

    /// Catches a core that holds or forwards an envelope for one of its own
    /// recipients instead of handing it to the host.
    #[test]
    fn an_envelope_for_a_local_recipient_is_delivered_and_acked_delivered() {
        let mut m = holder();
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 10);
        assert_eq!(delivers(&a), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
        assert_eq!(m.held_bytes(), 0);
    }

    /// Catches a core that holds for others by default.
    #[test]
    fn a_node_that_does_not_hold_refuses_an_envelope_it_cannot_route() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 10);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(m.held_bytes(), 0);
        assert_eq!(counts(&a, TOKEN_REFUSED), 1);
    }

    /// Catches a hold that does not store, or an ack that is not `Held`.
    #[test]
    fn a_holding_node_stores_an_envelope_for_an_unreachable_recipient() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 10);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_bytes(), 5);
        assert_eq!(m.held_for(&rid(7)), vec![eid(1)]);
    }

    /// Catches a rate check that runs after the store, so a flood still
    /// fills the mailbox.
    #[test]
    fn the_per_link_rate_is_charged_first_and_comes_back_one_at_a_time() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            per_link_at_once: 3,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        for i in 0..3 {
            let a = feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 10);
            assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        }
        let a = feed(&mut m, L1, &sealed(3, 7, 60, 0, 5), 20);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::RateLimited)]);
        assert_eq!(counts(&a, TOKEN_RATE_LIMITED), 1);
        assert_eq!(m.held_for(&rid(7)).len(), 3);
        // A duplicate of a known id is charged too.
        let a = feed(&mut m, L1, &sealed(0, 7, 60, 0, 5), 30);
        assert_eq!(counts(&a, TOKEN_RATE_LIMITED), 1);
        // One second after the first of them there is room for one more, and what
        // was refused took none of it.
        for (id, at, status) in [
            (4, 1_009, SealedStatus::RateLimited),
            (5, 1_010, SealedStatus::Held),
            (6, 1_011, SealedStatus::RateLimited),
            (7, 2_010, SealedStatus::Held),
        ] {
            let a = feed(&mut m, L1, &sealed(id, 7, 60, 0, 5), at);
            assert_eq!(acks(&a), vec![(L1, status)], "{id} at {at}");
        }
    }

    /// Catches a budget a new group doesn't fit in: six in a row took up to 75 s
    /// (CIRISServer#1121).
    #[test]
    fn the_letters_of_a_new_group_fit_and_the_next_group_soon_does() {
        let mut m = Mailbox::new(MailboxConfig::default());
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        // Thirty letters every ten seconds, each time in one go.
        let mut id = 0;
        for (group, most_ms) in [(0, 0), (1, 0), (2, 10_000)] {
            let mut now = group * 10_000;
            for _ in 0..30 {
                while acks(&feed(&mut m, L1, &sealed(id, 7, 60, 0, 5), now))
                    != [(L1, SealedStatus::Delivered)]
                {
                    now += 1_000;
                }
                id += 1;
            }
            let waited = now - group * 10_000;
            assert!(waited <= most_ms, "group {group}: {waited} ms");
        }
    }

    /// A new mail node between a new sender and a node of 47.8.0, which takes
    /// twenty letters a minute (CIRISServer#1121): what that one refuses for its
    /// rate was told to be held and was kept by nobody. Catches a letter that is
    /// lost so, one that goes out again only on a new link, and a copy that stays
    /// after the recipient has it.
    #[test]
    fn a_letter_the_recipient_has_no_room_for_goes_out_again_until_it_has_it() {
        let mut m = holder();
        let mut old = Mailbox::new(MailboxConfig {
            per_link_at_once: 20,
            per_link_every_ms: 3_000,
            ..MailboxConfig::default()
        });
        old.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut old, L1, false, 0);
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 0);
        let mut got = Vec::new();
        // What the mail node sends the recipient, and the answers back.
        let mut carry = |m: &mut Mailbox, mut acts: Vec<MailAction>, now: u64| {
            while let Some(a) = acts.pop() {
                let MailAction::Send { link: L2, frame } = &a else {
                    continue;
                };
                for r in feed(&mut old, L1, frame, now) {
                    match r {
                        MailAction::Deliver { id, .. } => got.push(id),
                        MailAction::Send { frame, .. } => acts.extend(feed(m, L2, &frame, now)),
                        _ => {}
                    }
                }
            }
            got.len()
        };
        for i in 0..60 {
            let a = feed(&mut m, L1, &sealed(i, 7, 600, 0, 5), 1_000);
            assert_eq!(acks(&a), [(L1, SealedStatus::Held)], "letter {i}");
            carry(&mut m, a, 1_000);
        }
        assert_eq!(m.held_for(&rid(7)).len(), 40, "the rest is kept");
        let mut last = 0;
        for now in (2_000..300_000).step_by(1_000) {
            let a = tick(&mut m, now);
            if carry(&mut m, a, now) == 60 {
                last = now;
                break;
            }
        }
        assert!(
            (1..=180_000).contains(&last),
            "all are there after {last} ms"
        );
        assert_eq!((m.held_bytes(), m.held_for(&rid(7)).len()), (0, 0));
        // And nothing goes out twice for ever.
        assert!(tick(&mut m, 900_000)
            .iter()
            .all(|a| !matches!(a, MailAction::Send { .. })));
    }

    /// Catches a letter that is gone with the link it was handed to: that node
    /// had stopped a moment before.
    #[test]
    fn a_letter_handed_to_a_link_that_dies_goes_out_on_the_next() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 10);
        assert_eq!(acks(&a), [(L1, SealedStatus::Held)]);
        m.on(MailEvent::LinkClosed {
            link: L2,
            now_ms: 20,
        });
        attr(&mut m, L3, false, 30);
        let a = recips(&mut m, L3, &[7], 40);
        let sent = |a: &[MailAction]| {
            let to = |a: &MailAction| {
                matches!(
                    a,
                    MailAction::Send {
                        link: L3,
                        frame: Frame::Sealed { .. }
                    }
                )
            };
            a.iter().filter(|a| to(a)).count()
        };
        assert_eq!(sent(&a), 1);
        feed(&mut m, L3, &ack_frame(1, SealedStatus::Delivered), 50);
        assert_eq!(m.held_bytes(), 0);
    }

    /// Catches a mail node that is full of what others wait for and so stops
    /// what could go, and one that lets a recipient's own mail pile up unseen.
    #[test]
    fn a_full_mail_node_passes_on_and_a_full_recipient_is_said_so() {
        let full = |total: usize, each: usize| {
            let mut m = Mailbox::new(MailboxConfig {
                hold: true,
                max_held_total_bytes: total,
                max_held_per_recipient: each,
                ..MailboxConfig::default()
            });
            attr(&mut m, L1, false, 0);
            attr(&mut m, L2, false, 0);
            recips(&mut m, L2, &[7], 0);
            m
        };
        let mut m = full(5, 128);
        feed(&mut m, L1, &sealed(1, 8, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), [(L1, SealedStatus::Held)]);
        assert_eq!(
            (counts(&a, TOKEN_FORWARDED), counts(&a, TOKEN_FULL)),
            (1, 1)
        );
        let mut m = full(1_000, 1);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), [(L1, SealedStatus::RateLimited)]);
        // The sender's next try is no repeat of one that was taken.
        feed(&mut m, L2, &ack_frame(1, SealedStatus::Delivered), 3);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 4);
        assert_eq!(acks(&a), [(L1, SealedStatus::Held)]);
        assert_eq!(counts(&a, TOKEN_FORWARDED), 1);
    }

    /// Catches a link that can dodge the rate by being a different link
    /// than the one that filled its window.
    #[test]
    fn the_rate_is_kept_per_link() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            per_link_at_once: 1,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::RateLimited)]);
        let a = feed(&mut m, L2, &sealed(3, 7, 60, 0, 5), 3);
        assert_eq!(acks(&a), vec![(L2, SealedStatus::Held)]);
    }

    /// Catches a duplicate that is stored twice, or answered with a status
    /// the first answer did not give.
    #[test]
    fn a_duplicate_id_is_held_once_and_answered_as_before() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_for(&rid(7)).len(), 1);
        assert_eq!(m.held_bytes(), 5);

        let mut m = holder();
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        let first = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(delivers(&first), 1);
        let again = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        assert_eq!(delivers(&again), 0);
        assert_eq!(acks(&again), vec![(L1, SealedStatus::Delivered)]);
    }

    /// Catches a forward that keeps the hop count, sends the envelope back
    /// where it came from, or tells the sender it was delivered.
    #[test]
    fn an_envelope_is_forwarded_to_a_peer_that_answers_for_it_with_one_more_hop() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 1);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        let sends = sealed_sends(&a);
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].0, L2);
        assert!(matches!(
            &sends[0].1,
            Frame::Sealed {
                hops: 1,
                ttl_s: 60,
                ..
            }
        ));
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_bytes(), 5, "held, until the recipient has it");
        feed(&mut m, L2, &ack_frame(1, SealedStatus::Delivered), 2);
        assert_eq!(m.held_bytes(), 0);
        // The same envelope from the answering link is not sent back to it.
        let a = feed(&mut m, L2, &sealed(2, 7, 60, 0, 5), 3);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.held_for(&rid(7)), vec![eid(2)]);
    }

    /// Catches two forwarders bouncing an envelope without end, and a hold
    /// that could never be drained.
    #[test]
    fn an_envelope_at_the_hop_limit_is_never_passed_on_or_held() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 1);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, MAX_SEALED_HOPS, 5), 2);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(counts(&a, TOKEN_HOPS_EXHAUSTED), 1);
        assert_eq!(m.held_bytes(), 0);
        // Delivered locally, it is still taken.
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(8)],
        });
        let a = feed(&mut m, L1, &sealed(2, 8, 60, MAX_SEALED_HOPS, 5), 3);
        assert_eq!(delivers(&a), 1);
    }

    // ---- bounds

    /// Catches an eviction of older mail for a recipient, or a count bound
    /// that is not enforced.
    #[test]
    fn a_full_recipient_refuses_the_new_envelope_and_keeps_the_old() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            max_held_per_recipient: 2,
            per_link_at_once: u32::MAX,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(3, 7, 60, 0, 5), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(counts(&a, TOKEN_RECIPIENT_FULL), 1);
        assert_eq!(m.held_for(&rid(7)), vec![eid(1), eid(2)]);
        // A refused envelope can be sent again later: its id was not kept.
        assert!(!m.seen.contains_key(&eid(3)));
    }

    /// Catches a per-recipient byte bound that is not enforced.
    #[test]
    fn a_recipient_over_its_byte_bound_is_refused() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            max_held_per_recipient_bytes: 100,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 60), 1);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 41), 1);
        assert_eq!(counts(&a, TOKEN_RECIPIENT_FULL), 1);
        let a = feed(&mut m, L1, &sealed(3, 7, 60, 0, 40), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_bytes(), 100);
    }

    /// Catches one recipient's flood pushing out another recipient's mail.
    #[test]
    fn one_recipients_flood_does_not_displace_another_recipients_mail() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            per_link_at_once: u32::MAX,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1000, 9, 60, 0, 5), 1);
        for i in 0..200 {
            feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 1);
        }
        assert_eq!(m.held_for(&rid(7)).len(), 128);
        assert_eq!(m.held_for(&rid(9)), vec![eid(1000)]);
    }

    /// Catches a total byte bound that is not enforced.
    #[test]
    fn the_total_byte_bound_refuses_a_new_envelope() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            max_held_total_bytes: 50,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 1, 60, 0, 30), 1);
        let a = feed(&mut m, L1, &sealed(2, 2, 60, 0, 21), 1);
        assert_eq!(counts(&a, TOKEN_FULL), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        let a = feed(&mut m, L1, &sealed(3, 3, 60, 0, 20), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_bytes(), 50);
    }

    /// Catches a tracked-recipient table that grows with invented recipients.
    #[test]
    fn the_tracked_recipient_bound_refuses_a_new_recipient_but_not_a_known_one() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            max_recipients_tracked: 2,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 1, 60, 0, 5), 1);
        feed(&mut m, L1, &sealed(2, 2, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(3, 3, 60, 0, 5), 1);
        assert_eq!(counts(&a, TOKEN_FULL), 1);
        let a = feed(&mut m, L1, &sealed(4, 1, 60, 0, 5), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.recipients_held_for(), 2);
    }

    /// Catches a mailbox that grows past its bound under a flood of invented
    /// recipients.
    #[test]
    fn ten_thousand_envelopes_for_invented_recipients_stay_within_the_bounds() {
        let cfg = MailboxConfig {
            hold: true,
            per_link_at_once: u32::MAX,
            max_held_total_bytes: 4_000,
            max_recipients_tracked: 300,
            ..MailboxConfig::default()
        };
        let mut m = Mailbox::new(cfg.clone());
        attr(&mut m, L1, false, 0);
        for i in 0u16..10_000 {
            let mut r = [0u8; 32];
            r[..2].copy_from_slice(&i.to_be_bytes());
            let f = Frame::Sealed {
                id: eid(i),
                recipient: r,
                ttl_s: 3600,
                hops: 0,
                scope: SealedScope::Stranger,
                bytes: env(20),
            };
            feed(&mut m, L1, &f, 1);
            assert!(m.held_bytes() <= cfg.max_held_total_bytes);
            assert!(m.recipients_held_for() <= cfg.max_recipients_tracked);
        }
        assert_eq!(m.held_bytes(), 4_000);
        assert_eq!(m.recipients_held_for(), 200);
        assert!(m.seen.len() <= cfg.seen_ids);
    }

    // ---- expiry

    /// Catches a hold that outlives `max_hold_ms` or the envelope's own ttl,
    /// or an expiry that leaves bytes counted.
    #[test]
    fn a_held_envelope_is_dropped_at_the_shorter_of_its_ttl_and_the_hold_bound() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            max_hold_ms: 30_000,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 10, 0, 5), 1_000); // ttl shortens: 11_000
        feed(&mut m, L1, &sealed(2, 8, 3600, 0, 5), 1_000); // bound shortens: 31_000
        let a = tick(&mut m, 10_999);
        assert_eq!(counts(&a, TOKEN_EXPIRED), 0);
        let a = tick(&mut m, 11_000);
        assert_eq!(counts(&a, TOKEN_EXPIRED), 1);
        assert!(m.held_for(&rid(7)).is_empty());
        assert_eq!(m.held_bytes(), 5);
        assert!(acks(&a).is_empty());
        let a = tick(&mut m, 31_000);
        assert_eq!(counts(&a, TOKEN_EXPIRED), 1);
        assert_eq!(m.held_bytes(), 0);
        assert_eq!(m.recipients_held_for(), 0);
    }

    /// Catches a core that never asks to be woken for an expiry.
    #[test]
    fn the_core_asks_to_be_woken_at_the_next_expiry() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 10, 0, 5), 1_000);
        assert!(a.contains(&MailAction::WakeAt { now_ms: 11_000 }));
    }

    // ---- drain

    /// Catches a drain that skips a recipient's mail, reverses the order,
    /// keeps the hop count, or does not shorten the ttl by the time held.
    #[test]
    fn mail_drains_oldest_first_with_one_more_hop_and_the_time_held_taken_off() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 100, 0, 5), 0);
        feed(&mut m, L1, &sealed(2, 7, 100, 1, 6), 0);
        attr(&mut m, L2, false, 10_000);
        let a = recips(&mut m, L2, &[7], 40_000);
        let sends = sealed_sends(&a);
        assert_eq!(sends.len(), 2);
        assert!(
            matches!(&sends[0].1, Frame::Sealed { id, hops: 1, ttl_s: 60, .. } if *id == eid(1))
        );
        assert!(
            matches!(&sends[1].1, Frame::Sealed { id, hops: 2, ttl_s: 60, .. } if *id == eid(2))
        );
        assert!(sends.iter().all(|(l, _)| *l == L2));
    }

    /// Catches a drain that removes mail on anything but a `Delivered` ack.
    #[test]
    fn mail_leaves_the_mailbox_only_on_a_delivered_ack() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 100, 0, 5), 0);
        attr(&mut m, L2, false, 1);
        recips(&mut m, L2, &[7], 2);
        feed(&mut m, L2, &ack_frame(1, SealedStatus::Held), 3);
        feed(&mut m, L2, &ack_frame(1, SealedStatus::Refused), 3);
        assert_eq!(m.held_for(&rid(7)).len(), 1);
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Delivered), 4);
        assert_eq!(counts(&a, TOKEN_DRAINED), 1);
        assert!(m.held_for(&rid(7)).is_empty());
        assert_eq!(m.held_bytes(), 0);
    }

    /// Catches a link that can empty someone else's mailbox by acking an id
    /// it does not answer for.
    #[test]
    fn a_delivered_ack_from_a_link_that_does_not_answer_for_the_recipient_is_ignored() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L3, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 100, 0, 5), 0);
        feed(&mut m, L3, &ack_frame(1, SealedStatus::Delivered), 1);
        assert_eq!(m.held_for(&rid(7)).len(), 1);
    }

    /// Catches a link closing that drops mail, and a drain that repeats in a
    /// tight loop when the peer repeats its list.
    #[test]
    fn mail_survives_a_link_closing_and_is_not_resent_in_a_tight_loop() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 100, 0, 5), 0);
        attr(&mut m, L2, false, 1);
        let a = recips(&mut m, L2, &[7], 2);
        assert_eq!(sealed_sends(&a).len(), 1);
        let a = recips(&mut m, L2, &[7], 3);
        assert!(sealed_sends(&a).is_empty());
        let a = recips(&mut m, L2, &[7], 5_002);
        assert_eq!(sealed_sends(&a).len(), 1);
        m.on(MailEvent::LinkClosed {
            link: L2,
            now_ms: 5_003,
        });
        assert_eq!(m.held_for(&rid(7)).len(), 1);
        // A fresh link sends at once.
        attr(&mut m, L3, false, 5_004);
        let a = recips(&mut m, L3, &[7], 5_005);
        assert_eq!(sealed_sends(&a).len(), 1);
    }

    /// Catches mail held for a recipient that later becomes local never
    /// reaching the host.
    #[test]
    fn mail_held_for_a_recipient_that_becomes_local_goes_to_the_host() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 100, 0, 5), 0);
        let a = m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        assert_eq!(delivers(&a), 1);
        assert_eq!(m.held_bytes(), 0);
    }

    // ---- recipients

    /// Catches a recipients frame that adds to the old set instead of
    /// replacing it, and a set that survives its link.
    #[test]
    fn a_recipients_frame_replaces_the_links_set_and_closing_forgets_it() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 1);
        recips(&mut m, L2, &[8], 2);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 3);
        assert!(sealed_sends(&a).is_empty());
        let a = feed(&mut m, L1, &sealed(2, 8, 60, 0, 5), 3);
        assert_eq!(sealed_sends(&a).len(), 1);
        m.on(MailEvent::LinkClosed {
            link: L2,
            now_ms: 4,
        });
        let a = feed(&mut m, L1, &sealed(3, 8, 60, 0, 5), 5);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.held_for(&rid(8)), vec![eid(2), eid(3)]);
    }

    /// Catches a core that picks the older link when two claim a recipient,
    /// or says nothing about it.
    #[test]
    fn two_links_for_one_recipient_deliver_to_the_most_recently_attributed() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 1);
        attr(&mut m, L3, false, 2);
        recips(&mut m, L2, &[7], 3);
        let a = recips(&mut m, L3, &[7], 4);
        assert_eq!(counts(&a, TOKEN_RECIPIENT_TWO_LINKS), 1);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 5);
        assert_eq!(sealed_sends(&a)[0].0, L3);
    }

    // ---- unexpected

    /// Catches a core that acts on a frame kind it does not own.
    #[test]
    fn an_unexpected_frame_kind_is_counted_and_ignored_and_an_unknown_ack_too() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &Frame::Have { entries: vec![] }, 1);
        assert_eq!(counts(&a, TOKEN_UNEXPECTED_FRAME), 1);
        assert!(acks(&a).is_empty());
        let a = feed(&mut m, L1, &ack_frame(9, SealedStatus::Delivered), 1);
        assert_eq!(counts(&a, TOKEN_ACK_UNKNOWN), 1);
        let a = feed(&mut m, L2, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(counts(&a, TOKEN_UNATTRIBUTED_LINK), 1);
        assert_eq!(m.held_bytes(), 0);
    }

    // ---- send

    /// Catches a local send that goes out on a link.
    #[test]
    fn a_send_to_a_local_recipient_delivers_at_once() {
        let mut m = holder();
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, true, 0);
        let a = send_ev(&mut m, 1, 7, 60, 1);
        assert_eq!(delivers(&a), 1);
        assert_eq!(outcomes(&a), vec![SendOutcome::Delivered]);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a send that picks a forwarder when a link answers for the
    /// recipient, and a direct `Delivered` that is lost.
    #[test]
    fn a_send_goes_to_the_peer_that_answers_for_the_recipient_first() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        attr(&mut m, L2, false, 1);
        recips(&mut m, L2, &[7], 2);
        let a = send_ev(&mut m, 1, 7, 60, 3);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        assert!(matches!(
            &s[0].1,
            Frame::Sealed {
                hops: 0,
                ttl_s: 60,
                ..
            }
        ));
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Delivered), 4);
        assert_eq!(outcomes(&a), vec![SendOutcome::Delivered]);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a send that picks the newest forwarder, or sends to several.
    #[test]
    fn a_send_goes_to_the_forwarder_attributed_longest_and_a_held_ack_is_final() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L2, true, 0);
        attr(&mut m, L1, true, 1);
        attr(&mut m, L3, false, 2);
        let a = send_ev(&mut m, 1, 7, 60, 3);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Held), 4);
        assert_eq!(outcomes(&a), vec![SendOutcome::Held]);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a send with no forwarder that fails at once instead of
    /// waiting for one, and a parked envelope the host hears nothing about
    /// until it expires (#1114): it is told `Waiting` once, not again while
    /// it waits.
    #[test]
    fn a_send_with_no_forwarder_waits_and_goes_out_when_one_appears() {
        let mut m = Mailbox::new(MailboxConfig::default());
        let a = send_ev(&mut m, 1, 7, 60, 0);
        assert_eq!(outcomes(&a), vec![SendOutcome::Waiting]);
        assert_eq!(counts(&a, TOKEN_OUT_WAITING), 1);
        assert_eq!(m.outstanding(), 1);
        // A link that does not answer for it comes up: still waiting, not
        // told again.
        let a = attr(&mut m, L2, false, 1_000);
        assert!(outcomes(&a).is_empty());
        assert_eq!(m.outstanding(), 1);
        let a = attr(&mut m, L1, true, 5_000);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        // The ttl left is the lifetime minus the wait.
        assert!(matches!(&s[0].1, Frame::Sealed { ttl_s: 55, .. }));
    }

    /// Catches a refusal that is final while another forwarder is left, and
    /// no `NoRoute` when none is.
    #[test]
    fn a_refused_send_tries_the_next_forwarder_then_gives_up() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        attr(&mut m, L2, true, 1);
        send_ev(&mut m, 1, 7, 60, 2);
        let a = feed(&mut m, L1, &ack_frame(1, SealedStatus::Refused), 3);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Refused), 4);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches an ack from a link the envelope is not on being believed.
    #[test]
    fn an_ack_from_a_link_the_envelope_was_not_sent_on_is_ignored() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        attr(&mut m, L2, true, 1);
        send_ev(&mut m, 1, 7, 60, 2);
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Delivered), 3);
        assert!(outcomes(&a).is_empty());
        assert_eq!(m.outstanding(), 1);
    }

    /// Catches a silent link that is waited on forever, or resent to more
    /// than once.
    #[test]
    fn silence_resends_once_on_the_same_link_then_counts_as_a_refusal() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        attr(&mut m, L2, true, 1);
        send_ev(&mut m, 1, 7, 600, 2);
        let a = tick(&mut m, 4_999);
        assert!(sealed_sends(&a).is_empty());
        let a = tick(&mut m, 5_002);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L1);
        let a = tick(&mut m, 10_002);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        let a = tick(&mut m, 15_002);
        assert_eq!(sealed_sends(&a)[0].0, L2);
        let a = tick(&mut m, 20_002);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
    }

    /// Catches a send that outlives its lifetime.
    #[test]
    fn a_send_whose_lifetime_ends_reports_expired() {
        let mut m = Mailbox::new(MailboxConfig::default());
        send_ev(&mut m, 1, 7, 10, 0);
        let a = tick(&mut m, 10_000);
        assert_eq!(outcomes(&a), vec![SendOutcome::Expired]);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches an outstanding table that grows past its bound.
    #[test]
    fn sends_past_the_outstanding_bound_get_no_route_at_once() {
        let mut m = Mailbox::new(MailboxConfig {
            max_outstanding: 2,
            ..MailboxConfig::default()
        });
        send_ev(&mut m, 1, 7, 60, 0);
        send_ev(&mut m, 2, 7, 60, 0);
        let a = send_ev(&mut m, 3, 7, 60, 0);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        assert_eq!(counts(&a, TOKEN_OUTSTANDING_FULL), 1);
        assert_eq!(m.outstanding(), 2);
    }

    /// Catches a send with an out-of-range ttl or empty bytes reaching the wire.
    #[test]
    fn an_invalid_send_is_refused_before_it_is_stored() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        for ttl in [0, MAX_SEALED_TTL_S + 1] {
            let a = send_ev(&mut m, 1, 7, ttl, 0);
            assert_eq!(outcomes(&a), vec![SendOutcome::Invalid]);
        }
        for (n, len) in [(2u16, 0usize), (3, MAX_SEALED_LEN + 1)] {
            let a = m.on(MailEvent::Send {
                id: eid(n),
                recipient: rid(7),
                ttl_s: 60,
                scope: SealedScope::Stranger,
                bytes: env(len),
                now_ms: 0,
            });
            assert_eq!(counts(&a, TOKEN_SEND_INVALID), 1);
            assert_eq!(outcomes(&a), vec![SendOutcome::Invalid]);
        }
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a link closing under a sent envelope leaving it stuck.
    #[test]
    fn a_link_closing_under_a_send_moves_it_to_the_next_forwarder() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, true, 0);
        attr(&mut m, L2, true, 1);
        send_ev(&mut m, 1, 7, 60, 2);
        let a = m.on(MailEvent::LinkClosed {
            link: L1,
            now_ms: 3,
        });
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
    }

    // ---- strangers and scopes

    fn keyed(m: &mut Mailbox, link: LinkHandle, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::LinkKeyed { link, now_ms: now })
    }

    fn attr_c(
        m: &mut Mailbox,
        link: LinkHandle,
        forwarder: bool,
        carrier: bool,
        now: u64,
    ) -> Vec<MailAction> {
        m.on(MailEvent::LinkAttributed {
            link,
            forwarder,
            carrier,
            now_ms: now,
        })
    }

    fn room(id: u16, rcpt: u8, hops: u8) -> Frame {
        Frame::Sealed {
            id: eid(id),
            recipient: rid(rcpt),
            ttl_s: 60,
            hops,
            scope: SealedScope::RoomBody,
            bytes: env(8),
        }
    }

    fn send_room(m: &mut Mailbox, id: u16, rcpt: u8, now: u64) -> Vec<MailAction> {
        m.on(MailEvent::Send {
            id: eid(id),
            recipient: rid(rcpt),
            ttl_s: 60,
            scope: SealedScope::RoomBody,
            bytes: env(10),
            now_ms: now,
        })
    }

    /// Catches a stranger's envelope being refused when it should be held,
    /// or being given a hop it does not have.
    #[test]
    fn a_stranger_may_hand_in_an_envelope_and_a_holding_node_holds_it() {
        let mut m = holder();
        keyed(&mut m, L1, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.held_for(&rid(7)), vec![eid(1)]);
        let mut n = Mailbox::new(MailboxConfig::default());
        keyed(&mut n, L1, 0);
        let a = feed(&mut n, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert!(acks(&a).is_empty(), "a stranger's refusal is silent");
        assert_eq!(counts(&a, TOKEN_REFUSED), 1);
    }

    /// Catches a stranger's envelope not reaching a local recipient.
    #[test]
    fn a_stranger_envelope_for_a_local_recipient_is_delivered() {
        let mut m = Mailbox::new(MailboxConfig::default());
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        keyed(&mut m, L1, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(delivers(&a), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
    }

    /// Catches a stranger's envelope not being forwarded to an attributed
    /// peer that answers for it, or being forwarded with the wrong hops.
    #[test]
    fn a_stranger_envelope_goes_on_to_an_attributed_peer_that_answers_for_it() {
        let mut m = Mailbox::new(MailboxConfig::default());
        keyed(&mut m, L1, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 1);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        assert!(matches!(&s[0].1, Frame::Sealed { hops: 1, .. }));
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
    }

    /// Catches a stranger's envelope being handed to a forwarder that does
    /// not answer for the recipient: a stranger never reaches another
    /// forwarder, so a node that does not hold refuses it.
    #[test]
    fn a_stranger_envelope_is_never_passed_to_another_forwarder() {
        let mut m = Mailbox::new(MailboxConfig::default());
        keyed(&mut m, L1, 0);
        attr(&mut m, L2, true, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        assert!(sealed_sends(&a).is_empty());
        assert!(acks(&a).is_empty(), "a stranger's refusal is silent");
        assert_eq!(counts(&a, TOKEN_REFUSED), 1);
    }

    /// Catches a stranger that can claim an envelope has already travelled,
    /// to skip the budget a hop would cost.
    #[test]
    fn a_stranger_envelope_that_claims_a_hop_is_refused() {
        let mut m = holder();
        keyed(&mut m, L1, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 1, 5), 1);
        assert!(acks(&a).is_empty(), "a stranger's refusal is silent");
        assert_eq!(counts(&a, TOKEN_STRANGER_HOPS), 1);
        assert_eq!(m.held_bytes(), 0);
    }

    /// Catches a stranger link that gets the attributed budget, or a budget
    /// that is charged after the store.
    #[test]
    fn a_stranger_link_has_its_own_tighter_budget() {
        let mut m = holder();
        keyed(&mut m, L1, 0);
        for i in 0..4 {
            let a = feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 1);
            assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        }
        let a = feed(&mut m, L1, &sealed(4, 7, 60, 0, 5), 2);
        assert!(acks(&a).is_empty(), "a stranger's refusal is silent");
        assert_eq!(counts(&a, TOKEN_STRANGER_RATE), 1);
        assert_eq!(m.held_for(&rid(7)).len(), 4);
        let a = feed(&mut m, L1, &sealed(5, 7, 60, 0, 5), 60_001);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
    }

    /// Catches many stranger links each staying under its own budget while
    /// together they fill the node.
    #[test]
    fn all_stranger_links_together_share_a_node_wide_budget() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            stranger_per_window: 5,
            ..MailboxConfig::default()
        });
        for l in 1..=4u64 {
            keyed(&mut m, LinkHandle(l), 0);
        }
        let mut held = 0;
        let mut refused = 0;
        for i in 0..8u16 {
            let link = LinkHandle(u64::from(i % 4) + 1);
            let a = feed(&mut m, link, &sealed(i, 7, 60, 0, 5), 1);
            match acks(&a).first().map(|x| x.1) {
                Some(SealedStatus::Held) => held += 1,
                None => {
                    refused += 1;
                    assert_eq!(counts(&a, TOKEN_STRANGER_RATE), 1);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((held, refused), (5, 3));
        // An attributed link is not charged to the stranger budget.
        attr(&mut m, L3, false, 2);
        let a = feed(&mut m, L3, &sealed(100, 7, 60, 0, 5), 3);
        assert_eq!(acks(&a), vec![(L3, SealedStatus::Held)]);
    }

    /// Catches a stranger that can tell this node which recipients it answers
    /// for, and so pull held mail or become a route.
    #[test]
    fn a_strangers_recipients_frame_is_ignored_and_counted() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        keyed(&mut m, L2, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        let a = recips(&mut m, L2, &[7], 2);
        assert_eq!(counts(&a, TOKEN_STRANGER_RECIPIENTS), 1);
        assert!(sealed_sends(&a).is_empty());
        // And it is no route for a later envelope.
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 3);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.held_for(&rid(7)).len(), 2);
    }

    /// Catches a stranger link that is announced to, sent held mail, treated
    /// as a forwarder for this node's own sends, or believed when it acks.
    #[test]
    fn a_stranger_link_receives_acks_only() {
        let mut m = Mailbox::new(MailboxConfig::default());
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(9)],
        });
        let a = keyed(&mut m, L1, 0);
        assert!(a.iter().all(|x| !matches!(x, MailAction::Send { .. })));
        let a = send_ev(&mut m, 1, 7, 60, 1);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.outstanding(), 1);
        let a = feed(&mut m, L1, &ack_frame(1, SealedStatus::Delivered), 2);
        assert_eq!(counts(&a, TOKEN_UNEXPECTED_FRAME), 1);
        assert_eq!(m.outstanding(), 1);
    }

    /// Catches a keyed link that is not promoted when it is attributed.
    #[test]
    fn a_keyed_link_becomes_a_peer_when_it_is_attributed() {
        let mut m = Mailbox::new(MailboxConfig::default());
        keyed(&mut m, L1, 0);
        attr(&mut m, L1, true, 1);
        let a = recips(&mut m, L1, &[7], 2);
        assert_eq!(counts(&a, TOKEN_STRANGER_RECIPIENTS), 0);
        let a = send_ev(&mut m, 1, 7, 60, 3);
        assert_eq!(sealed_sends(&a)[0].0, L1);
        // Keying an attributed link does not demote it.
        keyed(&mut m, L1, 4);
        let a = recips(&mut m, L1, &[8], 5);
        assert_eq!(counts(&a, TOKEN_STRANGER_RECIPIENTS), 0);
    }

    /// Catches a room body accepted from a stranger.
    #[test]
    fn a_room_body_from_a_stranger_link_is_refused() {
        let mut m = holder();
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        keyed(&mut m, L1, 0);
        let a = feed(&mut m, L1, &room(1, 7, 0), 1);
        assert!(acks(&a).is_empty(), "a stranger's refusal is silent");
        assert_eq!(counts(&a, TOKEN_ROOM_BODY_FROM_STRANGER), 1);
        assert_eq!(delivers(&a), 0);
    }

    /// Catches a room body that is held, even by a node that holds.
    #[test]
    fn a_room_body_with_no_route_is_refused_and_never_held() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &room(1, 7, 0), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(m.held_bytes(), 0);
        assert_eq!(m.recipients_held_for(), 0);
        // And a later answering peer is not sent it from a mailbox.
        attr(&mut m, L2, false, 2);
        let a = recips(&mut m, L2, &[7], 3);
        assert!(sealed_sends(&a).is_empty());
    }

    /// Catches a room body a node answers for not being delivered, or being
    /// forwarded to a peer that answers for it with the wrong scope or hops.
    #[test]
    fn a_room_body_is_delivered_locally_or_forwarded_to_an_answering_peer() {
        let mut m = Mailbox::new(MailboxConfig::default());
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[8], 1);
        let a = feed(&mut m, L1, &room(1, 7, 0), 2);
        assert_eq!(delivers(&a), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
        let a = feed(&mut m, L1, &room(2, 8, 0), 3);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
        assert!(matches!(
            &s[0].1,
            Frame::Sealed {
                hops: 1,
                scope: SealedScope::RoomBody,
                ..
            }
        ));
    }

    /// Catches a carrier that hands a room body on to another carrier.
    #[test]
    fn a_carrier_does_not_pass_a_room_body_to_another_carrier() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr_c(&mut m, L1, false, true, 0);
        attr_c(&mut m, L2, false, true, 0);
        attr_c(&mut m, L3, true, true, 0);
        let a = feed(&mut m, L1, &room(1, 7, 0), 1);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
    }

    /// Catches a room body that waits for a link, or goes to a forwarder
    /// that is not a carrier.
    #[test]
    fn a_room_body_send_with_no_peer_or_carrier_is_no_route_at_once() {
        let mut m = holder();
        let a = send_room(&mut m, 1, 7, 0);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        assert_eq!(counts(&a, TOKEN_ROOM_BODY_NO_ROUTE), 1);
        attr_c(&mut m, L1, true, false, 1);
        let a = send_room(&mut m, 2, 7, 2);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        assert!(sealed_sends(&a).is_empty());
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a room body sent to carriers when a peer answers for it, or to
    /// more than the carrier bound.
    #[test]
    fn a_room_body_goes_to_an_answering_peer_else_to_at_most_four_carriers() {
        let mut m = Mailbox::new(MailboxConfig::default());
        for l in 1..=6u64 {
            attr_c(&mut m, LinkHandle(l), false, true, 0);
        }
        let a = send_room(&mut m, 1, 7, 1);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 4);
        assert!(s.iter().all(|(_, f)| matches!(
            f,
            Frame::Sealed {
                hops: 0,
                scope: SealedScope::RoomBody,
                ..
            }
        )));
        let mut links: Vec<u64> = s.iter().map(|(l, _)| l.0).collect();
        links.sort_unstable();
        assert_eq!(links, vec![1, 2, 3, 4]);
        // With an answering peer, only that peer.
        let mut m = Mailbox::new(MailboxConfig::default());
        attr_c(&mut m, L1, false, true, 0);
        attr(&mut m, L2, false, 0);
        recips(&mut m, L2, &[7], 1);
        let a = send_room(&mut m, 1, 7, 2);
        let s = sealed_sends(&a);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, L2);
    }

    /// Catches a ring to one device of a person that lands only on another:
    /// both devices answer for the person's room key, and a room body goes to
    /// each, newest first. Only the one it is sealed to opens it; the send ends
    /// on that one's ack.
    #[test]
    fn a_room_body_goes_to_every_peer_that_answers_for_the_recipient() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 1);
        attr_c(&mut m, L3, false, true, 2);
        recips(&mut m, L1, &[7], 3);
        recips(&mut m, L2, &[7], 4);
        let a = send_room(&mut m, 1, 7, 5);
        let links: Vec<LinkHandle> = sealed_sends(&a).iter().map(|(l, _)| *l).collect();
        assert_eq!(links, vec![L2, L1], "both devices, no carrier");
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Refused), 6);
        assert!(
            outcomes(&a).is_empty(),
            "the other device still may open it"
        );
        let a = feed(&mut m, L1, &ack_frame(1, SealedStatus::Delivered), 7);
        assert_eq!(outcomes(&a), vec![SendOutcome::Delivered]);
    }

    /// Catches a call's words refused behind a link's other mail: a node that
    /// founds a room or adds a contact spends a link's envelope budget, and the
    /// rings, asks and answers of the calls that follow must still arrive. Room
    /// bodies from an attributed link are counted apart, and are bounded too.
    #[test]
    fn room_bodies_have_their_own_budget_on_an_attributed_link() {
        let mut m = Mailbox::new(MailboxConfig {
            per_link_at_once: 2,
            room_body_per_link_per_window: 3,
            ..MailboxConfig::default()
        });
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        for i in 0..2 {
            let a = feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 1);
            assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
        }
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::RateLimited)]);
        for i in 10..13 {
            let a = feed(&mut m, L1, &room(i, 7, 0), 3);
            assert_eq!(
                acks(&a),
                vec![(L1, SealedStatus::Delivered)],
                "room body {i}"
            );
        }
        let a = feed(&mut m, L1, &room(13, 7, 0), 4);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::RateLimited)]);
        assert_eq!(counts(&a, TOKEN_RATE_LIMITED), 1);
        // The room bodies' budget opens again with the window.
        let a = feed(&mut m, L1, &room(14, 7, 0), 60_004);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
    }

    /// Catches a send refused for the receiver's rate reported as `NoRoute`,
    /// which reads as "nobody is there" and is sent again at once.
    #[test]
    fn a_room_body_refused_for_the_rate_ends_rate_limited_not_no_route() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, false, 0);
        recips(&mut m, L1, &[7], 1);
        send_room(&mut m, 1, 7, 2);
        let a = feed(&mut m, L1, &ack_frame(1, SealedStatus::RateLimited), 3);
        assert_eq!(outcomes(&a), vec![SendOutcome::RateLimited]);
        assert_eq!(counts(&a, TOKEN_ROOM_BODY_NO_ROUTE), 0);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a room body that is refused by every carrier not reporting
    /// `NoRoute`, and one `Held` ack not finishing it.
    #[test]
    fn a_room_body_send_ends_on_the_first_held_or_when_every_carrier_refuses() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr_c(&mut m, L1, false, true, 0);
        attr_c(&mut m, L2, false, true, 1);
        send_room(&mut m, 1, 7, 2);
        let a = feed(&mut m, L1, &ack_frame(1, SealedStatus::Refused), 3);
        assert!(outcomes(&a).is_empty());
        assert_eq!(m.outstanding(), 1);
        let a = feed(&mut m, L2, &ack_frame(1, SealedStatus::Refused), 4);
        assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        assert_eq!(m.outstanding(), 0);
        send_room(&mut m, 2, 7, 5);
        let a = feed(&mut m, L2, &ack_frame(2, SealedStatus::Held), 6);
        assert_eq!(outcomes(&a), vec![SendOutcome::Held]);
        assert_eq!(m.outstanding(), 0);
    }

    /// Catches a recipient that gets a room body twice when two carriers each
    /// pass a copy, and a carrier that does not forward to the recipient.
    #[test]
    fn a_room_body_sent_over_two_carriers_reaches_the_recipient_once() {
        const S: usize = 0;
        const C1: usize = 1;
        const C2: usize = 2;
        const RC: usize = 3;
        let mut net = Net::new(vec![
            MailboxConfig::default(),
            MailboxConfig::default(),
            MailboxConfig::default(),
            MailboxConfig::default(),
        ]);
        net.run(
            RC,
            MailEvent::LocalRecipients {
                recipients: vec![rid(7)],
            },
        );
        net.connect_full(C1, 1, (false, false), RC, 1, (false, false), 0);
        net.connect_full(C2, 1, (false, false), RC, 2, (false, false), 0);
        net.connect_full(S, 1, (false, true), C1, 2, (false, false), 0);
        net.connect_full(S, 2, (false, true), C2, 2, (false, false), 0);
        net.run(
            S,
            MailEvent::Send {
                id: eid(1),
                recipient: rid(7),
                ttl_s: 60,
                scope: SealedScope::RoomBody,
                bytes: env(20),
                now_ms: 100,
            },
        );
        assert_eq!(net.delivered[RC], vec![eid(1)]);
        assert_eq!(net.outcomes[S].len(), 1);
        assert_eq!(net.nodes[C1].held_bytes() + net.nodes[C2].held_bytes(), 0);
    }

    // ---- the seen table, silence, defaults and room announcements

    fn recipient_lists(a: &[MailAction]) -> Vec<(LinkHandle, Vec<[u8; 32]>)> {
        a.iter()
            .filter_map(|x| match x {
                MailAction::Send {
                    link,
                    frame: Frame::SealedRecipients { recipients },
                } => Some((*link, recipients.clone())),
                _ => None,
            })
            .collect()
    }

    const LIFE_MS: u64 = 7_200_000;

    /// `DeliveredAtMostOnce`. Catches a seen table that forgets a live id to
    /// make room: with the table full of live ids, an already-delivered
    /// envelope sent again is acknowledged `Delivered` and not handed to the
    /// host a second time, and a NEW envelope is refused.
    #[test]
    fn a_full_seen_table_never_forgets_a_live_id_and_refuses_the_new_envelope() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            seen_ids: 3,
            per_link_at_once: u32::MAX,
            ..MailboxConfig::default()
        });
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(7)],
        });
        attr(&mut m, L1, false, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(delivers(&a), 1);
        feed(&mut m, L1, &sealed(2, 8, 60, 0, 5), 2);
        feed(&mut m, L1, &sealed(3, 8, 60, 0, 5), 3);
        // The table holds three live ids. A new one is refused.
        let a = feed(&mut m, L1, &sealed(4, 8, 60, 0, 5), 4);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(counts(&a, TOKEN_SEEN_FULL), 1);
        assert_eq!(m.held_for(&rid(8)), vec![eid(2), eid(3)]);
        // The delivered envelope, sent again, is not delivered again.
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 5);
        assert_eq!(delivers(&a), 0);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Delivered)]);
        // Ids are kept one lifetime from first seen, to the millisecond.
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), LIFE_MS);
        assert_eq!(
            delivers(&a),
            0,
            "id 1 was first seen at 1 and lives to {LIFE_MS} + 1"
        );
        let a = feed(&mut m, L1, &sealed(5, 8, 60, 0, 5), LIFE_MS);
        assert_eq!(counts(&a, TOKEN_SEEN_FULL), 1);
        // After the lifetime the ids are forgotten and a new envelope is taken.
        let a = feed(&mut m, L1, &sealed(6, 9, 60, 0, 5), LIFE_MS + 3);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        assert_eq!(m.seen.len(), 1);
    }

    /// `FloodNeverEvictsOthers`. Catches a flood of new ids that pushes an
    /// older id out of the table.
    #[test]
    fn a_flood_of_new_ids_fills_the_seen_table_and_is_refused_never_evicting() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            seen_ids: 100,
            stranger_per_window: u32::MAX,
            stranger_per_link_per_window: u32::MAX,
            per_link_at_once: u32::MAX,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 1, 60, 0, 5), 1);
        keyed(&mut m, L2, 0);
        let mut refused = 0;
        for i in 2..400u16 {
            // Spread over many recipients so no per-recipient bound is hit.
            let rcpt = u8::try_from(i % 200).unwrap() + 1;
            let a = feed(&mut m, L2, &sealed(i, rcpt, 60, 0, 5), 2);
            refused += counts(&a, TOKEN_SEEN_FULL);
            assert!(acks(&a).iter().all(|(_, s)| *s != SealedStatus::Refused));
        }
        assert_eq!(m.seen.len(), 100);
        assert!(refused > 200);
        assert!(m.seen.contains_key(&eid(1)), "the first id was pushed out");
        let a = feed(&mut m, L1, &sealed(1, 1, 60, 0, 5), 3);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
    }

    /// Catches a stranger who is told that something was refused: a refusal
    /// of any kind is counted and answered with no frame at all, while an
    /// attributed peer in the same case is told `Refused`.
    #[test]
    fn a_stranger_whose_envelope_is_refused_gets_no_frame_but_a_peer_gets_refused() {
        // Rate, hops, room body, no hold, seen full, recipient full.
        let cases: Vec<(&str, MailboxConfig, Frame, &'static str)> = vec![
            (
                "hops",
                MailboxConfig::default(),
                sealed(1, 7, 60, 1, 5),
                TOKEN_STRANGER_HOPS,
            ),
            (
                "room body",
                MailboxConfig::default(),
                room(1, 7, 0),
                TOKEN_ROOM_BODY_FROM_STRANGER,
            ),
            (
                "does not hold",
                MailboxConfig::default(),
                sealed(1, 7, 60, 0, 5),
                TOKEN_REFUSED,
            ),
            (
                "seen full",
                MailboxConfig {
                    hold: true,
                    seen_ids: 0,
                    ..MailboxConfig::default()
                },
                sealed(1, 7, 60, 0, 5),
                TOKEN_SEEN_FULL,
            ),
            (
                "recipient full",
                MailboxConfig {
                    hold: true,
                    max_held_per_recipient: 0,
                    ..MailboxConfig::default()
                },
                sealed(1, 7, 60, 0, 5),
                TOKEN_RECIPIENT_FULL,
            ),
            (
                "total full",
                MailboxConfig {
                    hold: true,
                    max_held_total_bytes: 0,
                    ..MailboxConfig::default()
                },
                sealed(1, 7, 60, 0, 5),
                TOKEN_FULL,
            ),
            (
                "stranger rate",
                MailboxConfig {
                    hold: true,
                    stranger_per_link_per_window: 0,
                    ..MailboxConfig::default()
                },
                sealed(1, 7, 60, 0, 5),
                TOKEN_STRANGER_RATE,
            ),
        ];
        for (name, cfg, frame, token) in cases {
            let mut m = Mailbox::new(cfg);
            keyed(&mut m, L1, 0);
            let a = feed(&mut m, L1, &frame, 1);
            assert_eq!(counts(&a, token), 1, "{name}");
            assert!(
                a.iter().all(|x| !matches!(x, MailAction::Send { .. })),
                "{name}: a stranger was sent a frame: {a:?}"
            );
        }
        // The same refusals to an attributed peer are told as `Refused`.
        for (name, cfg, frame) in [
            (
                "does not hold",
                MailboxConfig::default(),
                sealed(1, 7, 60, 0, 5),
            ),
            (
                "seen full",
                MailboxConfig {
                    hold: true,
                    seen_ids: 0,
                    ..MailboxConfig::default()
                },
                sealed(1, 7, 60, 0, 5),
            ),
            (
                "no route for a room body",
                MailboxConfig::default(),
                room(1, 7, 0),
            ),
        ] {
            let mut m = Mailbox::new(cfg);
            attr(&mut m, L1, false, 0);
            let a = feed(&mut m, L1, &frame, 1);
            assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)], "{name}");
        }
    }

    /// Catches a stranger who is acknowledged `Held` or `Delivered` being
    /// silenced too: only refusals are silent.
    #[test]
    fn a_strangers_accepted_envelope_is_still_acknowledged() {
        let mut m = holder();
        keyed(&mut m, L1, 0);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        let a = feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
    }

    /// Catches a default that holds for others on a node that is not owned,
    /// or a lifetime that is not two hours.
    #[test]
    fn relay_and_mailbox_are_on_for_an_owned_node_only_and_the_lifetime_is_two_hours() {
        assert!(MailboxConfig::for_node(true, false).hold);
        assert!(!MailboxConfig::for_node(true, true).hold);
        assert!(!MailboxConfig::for_node(false, false).hold);
        assert!(!MailboxConfig::for_node(false, true).hold);
        assert!(!MailboxConfig::default().hold);
        let c = MailboxConfig::for_node(true, false);
        assert_eq!(c.max_hold_ms, 7_200_000);
        assert_eq!(u64::from(MAX_SEALED_TTL_S) * 1000, c.max_hold_ms);
        assert_eq!(MAX_SEALED_LEN, 48 * 1024);
        assert_eq!(MAX_SEALED_HOPS, 2);
        // A held envelope with the longest ttl lives two hours, not one.
        let mut m = Mailbox::new(c);
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1, 7, MAX_SEALED_TTL_S, 0, 5), 0);
        tick(&mut m, 3_600_001);
        assert_eq!(m.held_for(&rid(7)).len(), 1);
        tick(&mut m, 7_200_000);
        assert!(m.held_for(&rid(7)).is_empty());
    }

    /// Catches a room id announced to a link whose peer is not a member, or
    /// whose membership is unknown, or to a stranger.
    #[test]
    fn a_room_id_is_announced_only_to_links_whose_peer_is_a_member() {
        let room_id = rid(9);
        let ident = rid(5);
        let mut m = Mailbox::new(MailboxConfig::default());
        for l in [L1, L2, L3] {
            attr(&mut m, l, false, 0);
        }
        keyed(&mut m, LinkHandle(4), 0);
        let mut seen_actions: Vec<MailAction> = Vec::new();
        let mut run = |m: &mut Mailbox, ev: MailEvent<'_>| {
            let a = m.on(ev);
            seen_actions.extend(a.clone());
            a
        };
        let a = run(
            &mut m,
            MailEvent::LocalRooms {
                rooms: vec![room_id],
            },
        );
        assert!(
            recipient_lists(&a).is_empty(),
            "no answer yet means no announce"
        );
        let member = |link, member| MailEvent::LinkMembership {
            link,
            room: room_id,
            member,
        };
        let a = run(&mut m, member(L1, Membership::Member));
        assert_eq!(recipient_lists(&a), vec![(L1, vec![room_id])]);
        let a = run(&mut m, member(L2, Membership::NotMember));
        assert!(recipient_lists(&a).is_empty());
        let a = run(&mut m, member(L3, Membership::Unknown));
        assert!(recipient_lists(&a).is_empty());
        // A stranger's answer is ignored and counted.
        let a = run(&mut m, member(LinkHandle(4), Membership::Member));
        assert!(recipient_lists(&a).is_empty());
        assert_eq!(counts(&a, TOKEN_MEMBERSHIP_IGNORED), 1);
        // An unknown link too.
        let a = run(&mut m, member(LinkHandle(99), Membership::Member));
        assert_eq!(counts(&a, TOKEN_MEMBERSHIP_IGNORED), 1);
        // Identity ids go to every attributed link, rooms only to members, and
        // the same list is not sent twice.
        let a = run(
            &mut m,
            MailEvent::LocalRecipients {
                recipients: vec![ident],
            },
        );
        let mut got = recipient_lists(&a);
        got.sort_by_key(|(l, _)| l.0);
        let both = if ident < room_id {
            vec![ident, room_id]
        } else {
            vec![room_id, ident]
        };
        assert_eq!(
            got,
            vec![
                (L1, vec![ident, room_id]),
                (L2, vec![ident]),
                (L3, vec![ident])
            ],
            "identities first, then member rooms ({both:?} is sorted)"
        );
        let a = run(&mut m, member(L1, Membership::Member));
        assert!(recipient_lists(&a).is_empty());
        // A removal retracts the room id from that link.
        let a = run(&mut m, member(L1, Membership::NotMember));
        assert_eq!(recipient_lists(&a), vec![(L1, vec![ident])]);
        run(&mut m, member(L1, Membership::Member));
        // A room this node stops answering for is retracted everywhere.
        let a = run(&mut m, MailEvent::LocalRooms { rooms: vec![] });
        assert_eq!(recipient_lists(&a), vec![(L1, vec![ident])]);
        // At no time did a non-member or stranger link see the room id.
        for act in &seen_actions {
            if let MailAction::Send {
                link,
                frame: Frame::SealedRecipients { recipients },
            } = act
            {
                if recipients.contains(&room_id) {
                    assert_eq!(*link, L1, "room id sent to {link:?}");
                }
                assert_ne!(*link, LinkHandle(4), "a stranger was announced to");
            }
        }
    }

    /// Catches an announce to a stranger's link when this node's own
    /// recipients change.
    #[test]
    fn a_strangers_link_is_never_announced_to() {
        let mut m = Mailbox::new(MailboxConfig::default());
        keyed(&mut m, L1, 0);
        let a = m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(5)],
        });
        assert!(recipient_lists(&a).is_empty());
        attr(&mut m, L2, false, 1);
        let a = m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(5), rid(6)],
        });
        assert_eq!(recipient_lists(&a).len(), 1);
    }

    /// Catches a list that exceeds what one frame carries.
    #[test]
    fn an_announce_never_exceeds_the_frame_limit() {
        let mut m = Mailbox::new(MailboxConfig::default());
        attr(&mut m, L1, false, 0);
        let ids: Vec<[u8; 32]> = (0..64u8).map(rid).collect();
        m.on(MailEvent::LocalRecipients { recipients: ids });
        m.on(MailEvent::LocalRooms {
            rooms: vec![rid(200)],
        });
        let a = m.on(MailEvent::LinkMembership {
            link: L1,
            room: rid(200),
            member: Membership::Member,
        });
        // 64 identities fill the frame; the room does not fit, so no new list.
        assert!(recipient_lists(&a)
            .iter()
            .all(|(_, l)| l.len() <= MAX_RECIPIENTS_PER_FRAME));
    }

    // ---- debug

    /// Catches a `Debug` that prints envelope bytes anywhere in the core.
    #[test]
    fn debug_output_never_shows_envelope_bytes() {
        let mut m = holder();
        attr(&mut m, L1, false, 0);
        let bytes: Arc<[u8]> = Arc::from(vec![0xABu8, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF]);
        let f = Frame::Sealed {
            id: eid(1),
            recipient: rid(7),
            ttl_s: 60,
            hops: 0,
            scope: SealedScope::Stranger,
            bytes: Arc::clone(&bytes),
        };
        let ev = MailEvent::Frame {
            link: L1,
            frame: &f,
            now_ms: 1,
        };
        let text_ev = format!("{ev:?}");
        let a = m.on(ev);
        m.on(MailEvent::LocalRecipients {
            recipients: vec![rid(9)],
        });
        let deliver = MailAction::Deliver {
            id: eid(1),
            recipient: rid(7),
            bytes,
        };
        let text = format!("{text_ev}{a:?}{deliver:?}{m:?}");
        for needle in ["171", "205", "239"] {
            assert!(!text.contains(needle), "{needle} in {text}");
        }
        assert!(text.contains("bytes_len"));
    }

    // ---- full path

    /// Three cores wired through a queue, standing in for the driver.
    struct Net {
        nodes: Vec<Mailbox>,
        /// (node, link) -> (peer node, peer's link)
        wires: HashMap<(usize, LinkHandle), (usize, LinkHandle)>,
        delivered: Vec<Vec<[u8; 16]>>,
        outcomes: Vec<Vec<SendOutcome>>,
        now: u64,
    }

    impl Net {
        fn new(cfgs: Vec<MailboxConfig>) -> Self {
            let n = cfgs.len();
            Self {
                nodes: cfgs.into_iter().map(Mailbox::new).collect(),
                wires: HashMap::new(),
                delivered: vec![Vec::new(); n],
                outcomes: vec![Vec::new(); n],
                now: 0,
            }
        }

        fn run(&mut self, node: usize, ev: MailEvent<'_>) {
            if let MailEvent::LinkAttributed { now_ms, .. }
            | MailEvent::LinkKeyed { now_ms, .. }
            | MailEvent::LinkClosed { now_ms, .. }
            | MailEvent::Frame { now_ms, .. }
            | MailEvent::Send { now_ms, .. }
            | MailEvent::Tick { now_ms } = &ev
            {
                self.now = self.now.max(*now_ms);
            }
            let mut queue: VecDeque<(usize, Vec<MailAction>)> = VecDeque::new();
            queue.push_back((node, self.nodes[node].on(ev)));
            let mut steps = 0;
            while let Some((n, actions)) = queue.pop_front() {
                steps += 1;
                assert!(steps < 1_000, "the cores loop");
                for act in actions {
                    match act {
                        MailAction::Send { link, frame } => {
                            let bytes = frame.encode().unwrap();
                            let frame = Frame::decode(&bytes).unwrap();
                            if let Some(&(peer, plink)) = self.wires.get(&(n, link)) {
                                let now = self.now;
                                let out = self.nodes[peer].on(MailEvent::Frame {
                                    link: plink,
                                    frame: &frame,
                                    now_ms: now,
                                });
                                queue.push_back((peer, out));
                            }
                        }
                        MailAction::Deliver { id, .. } => self.delivered[n].push(id),
                        MailAction::Outcome { outcome, .. } => self.outcomes[n].push(outcome),
                        MailAction::Count { .. } | MailAction::WakeAt { .. } => {}
                    }
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn connect(
            &mut self,
            a: usize,
            la: u64,
            a_fwd: bool,
            b: usize,
            lb: u64,
            b_fwd: bool,
            now: u64,
        ) {
            self.connect_full(a, la, (a_fwd, false), b, lb, (b_fwd, false), now);
        }

        /// Connect two nodes; each side gives (forwarder, carrier) for its peer.
        #[allow(clippy::too_many_arguments)]
        fn connect_full(
            &mut self,
            a: usize,
            la: u64,
            (a_fwd, a_car): (bool, bool),
            b: usize,
            lb: u64,
            (b_fwd, b_car): (bool, bool),
            now: u64,
        ) {
            self.wires.insert((a, LinkHandle(la)), (b, LinkHandle(lb)));
            self.wires.insert((b, LinkHandle(lb)), (a, LinkHandle(la)));
            self.run(
                a,
                MailEvent::LinkAttributed {
                    link: LinkHandle(la),
                    forwarder: a_fwd,
                    carrier: a_car,
                    now_ms: now,
                },
            );
            self.run(
                b,
                MailEvent::LinkAttributed {
                    link: LinkHandle(lb),
                    forwarder: b_fwd,
                    carrier: b_car,
                    now_ms: now,
                },
            );
        }
    }

    const A: usize = 0;
    const F: usize = 1;
    const R: usize = 2;

    fn trio() -> Net {
        let held = MailboxConfig {
            hold: true,
            ..MailboxConfig::default()
        };
        let mut net = Net::new(vec![
            MailboxConfig::default(),
            held,
            MailboxConfig::default(),
        ]);
        net.run(
            R,
            MailEvent::LocalRecipients {
                recipients: vec![rid(7)],
            },
        );
        // A's link to F: A sees F as a forwarder.
        net.connect(A, 1, true, F, 1, false, 0);
        net
    }

    /// Catches a hold that is lost, delivered twice, or left in the mailbox
    /// after the recipient's ack: the whole path with the recipient offline
    /// at send time.
    #[test]
    fn a_sleeping_recipient_gets_the_envelope_once_when_it_connects() {
        let mut net = trio();
        net.run(
            A,
            MailEvent::Send {
                id: eid(1),
                recipient: rid(7),
                ttl_s: 600,
                scope: SealedScope::Stranger,
                bytes: env(100),
                now_ms: 1_000,
            },
        );
        assert_eq!(net.outcomes[A], vec![SendOutcome::Held]);
        assert_eq!(net.nodes[F].held_bytes(), 100);
        assert!(net.delivered[R].is_empty());
        // R connects; its core announces its recipient id on attribution.
        net.connect(F, 2, false, R, 1, false, 5_000);
        assert_eq!(net.delivered[R], vec![eid(1)]);
        assert_eq!(net.nodes[F].held_bytes(), 0);
        assert!(net.nodes[F].held_for(&rid(7)).is_empty());
        // R reconnecting does not deliver it again.
        net.run(
            F,
            MailEvent::LinkClosed {
                link: LinkHandle(2),
                now_ms: 6_000,
            },
        );
        net.connect(F, 3, false, R, 2, false, 7_000);
        assert_eq!(net.delivered[R].len(), 1);
    }

    /// Catches a hold that never lets go: the recipient never connects.
    #[test]
    fn mail_for_a_recipient_that_never_connects_is_gone_after_the_hold_time() {
        let mut net = trio();
        net.run(
            A,
            MailEvent::Send {
                id: eid(1),
                recipient: rid(7),
                ttl_s: 3600,
                scope: SealedScope::Stranger,
                bytes: env(100),
                now_ms: 1_000,
            },
        );
        assert_eq!(net.nodes[F].held_bytes(), 100);
        net.run(
            F,
            MailEvent::Tick {
                now_ms: 1_000 + 3_599_999,
            },
        );
        assert_eq!(net.nodes[F].held_bytes(), 100);
        net.run(
            F,
            MailEvent::Tick {
                now_ms: 1_000 + 3_600_000,
            },
        );
        assert_eq!(net.nodes[F].held_bytes(), 0);
        assert_eq!(net.nodes[F].recipients_held_for(), 0);
    }

    /// Catches a duplicate that is stored twice, through the whole path.
    #[test]
    fn a_duplicate_sent_twice_to_the_forwarder_is_held_once() {
        let mut net = trio();
        for now in [1_000, 2_000] {
            net.run(
                F,
                MailEvent::Frame {
                    link: LinkHandle(1),
                    frame: &sealed(1, 7, 600, 0, 100),
                    now_ms: now,
                },
            );
        }
        assert_eq!(net.nodes[F].held_for(&rid(7)).len(), 1);
        assert_eq!(net.nodes[F].held_bytes(), 100);
    }

    /// Catches a recipient directly linked that is not told apart from a
    /// forwarder: a direct link gives `Delivered`.
    #[test]
    fn a_direct_link_to_the_recipient_gives_delivered() {
        let mut net = trio();
        net.connect(A, 2, false, R, 3, false, 100);
        net.run(
            A,
            MailEvent::Send {
                id: eid(5),
                recipient: rid(7),
                ttl_s: 60,
                scope: SealedScope::Stranger,
                bytes: env(10),
                now_ms: 200,
            },
        );
        assert_eq!(net.delivered[R], vec![eid(5)]);
        assert_eq!(net.outcomes[A], vec![SendOutcome::Delivered]);
        assert_eq!(net.nodes[F].held_bytes(), 0);
    }
}
