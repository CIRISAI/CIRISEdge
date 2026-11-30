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

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use crate::mesh::frame::{
    Frame, SealedStatus, MAX_RECIPIENTS_PER_FRAME, MAX_SEALED_HOPS, MAX_SEALED_LEN,
    MAX_SEALED_TTL_S, RECIPIENT_LEN,
};
use crate::mesh::link::LinkHandle;

/// An envelope was refused: this link sent too many in one window.
pub const TOKEN_RATE_LIMITED: &str = "mesh_mail_rate_limited";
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
}

/// The bounds and timings of a `Mailbox`.
#[derive(Debug, Clone)]
pub struct MailboxConfig {
    /// Whether this node holds envelopes for others. Default false: only a
    /// node that chooses to forward holds for others (a seat sets true).
    pub hold: bool,
    /// Most envelope bytes held in all. Default 16 MiB.
    pub max_held_total_bytes: usize,
    /// Most envelopes held for one recipient. Default 32.
    pub max_held_per_recipient: usize,
    /// Most envelope bytes held for one recipient. Default 256 KiB.
    pub max_held_per_recipient_bytes: usize,
    /// Most recipients with a mailbox at once. Default 8192.
    pub max_recipients_tracked: usize,
    /// Longest hold, in milliseconds. An envelope's own ttl may shorten it,
    /// never lengthen it. Default one hour.
    pub max_hold_ms: u64,
    /// Most envelopes accepted from one link per window. Default 20.
    pub per_link_per_window: u32,
    /// The rate window, in milliseconds. Default 60 000.
    pub window_ms: u64,
    /// How many envelope ids are remembered for duplicate suppression, oldest
    /// first out. Default 8192.
    pub seen_ids: usize,
    /// Most envelopes this node is sending and awaiting an ack for. Default 64.
    pub max_outstanding: usize,
    /// How long to wait for an ack on a live link before resending, and the
    /// least gap between two drains of one envelope to one link. Default 5000.
    pub resend_after_ms: u64,
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            hold: false,
            max_held_total_bytes: 16 * 1024 * 1024,
            max_held_per_recipient: 32,
            max_held_per_recipient_bytes: 256 * 1024,
            max_recipients_tracked: 8_192,
            max_hold_ms: 3_600_000,
            per_link_per_window: 20,
            window_ms: 60_000,
            seen_ids: 8_192,
            max_outstanding: 64,
            resend_after_ms: 5_000,
        }
    }
}

/// An input to the core.
pub enum MailEvent<'a> {
    /// The host: the recipient ids this node answers for. Replaces the
    /// previous set. At most `MAX_RECIPIENTS_PER_FRAME` are kept.
    LocalRecipients {
        /// The ids.
        recipients: Vec<[u8; RECIPIENT_LEN]>,
    },
    /// A link's peer is attributed.
    LinkAttributed {
        /// The link.
        link: LinkHandle,
        /// The peer is one this node may hand envelopes to hold (a seat or a
        /// preferred peer).
        forwarder: bool,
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
            MailEvent::LinkAttributed {
                link,
                forwarder,
                now_ms,
            } => f
                .debug_struct("LinkAttributed")
                .field("link", link)
                .field("forwarder", forwarder)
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
                bytes,
                now_ms,
            } => f
                .debug_struct("Send")
                .field("id", id)
                .field("recipient", recipient)
                .field("ttl_s", ttl_s)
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
    forwarder: bool,
    /// Higher is more recently attributed.
    seq: u64,
    recipients: HashSet<[u8; RECIPIENT_LEN]>,
    window_start: u64,
    window_count: u32,
}

struct Held {
    id: [u8; 16],
    bytes: Arc<[u8]>,
    /// The hops the envelope had when it arrived.
    hops: u8,
    expires_ms: u64,
    last_sent: Option<(LinkHandle, u64)>,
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
    tried: Vec<LinkHandle>,
    current: Option<Current>,
}

/// The sealed-envelope core. See the module docs.
pub struct Mailbox {
    cfg: MailboxConfig,
    local: HashSet<[u8; RECIPIENT_LEN]>,
    links: HashMap<LinkHandle, LinkState>,
    next_seq: u64,
    seen: HashMap<[u8; 16], bool>,
    seen_order: VecDeque<[u8; 16]>,
    boxes: HashMap<[u8; RECIPIENT_LEN], Box_>,
    held_index: HashMap<[u8; 16], [u8; RECIPIENT_LEN]>,
    held_bytes: usize,
    next_expiry: Option<u64>,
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
            links: HashMap::new(),
            next_seq: 0,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            boxes: HashMap::new(),
            held_index: HashMap::new(),
            held_bytes: 0,
            next_expiry: None,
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
            MailEvent::LocalRecipients { .. } => self.last_now,
            MailEvent::LinkAttributed { now_ms, .. }
            | MailEvent::LinkClosed { now_ms, .. }
            | MailEvent::Frame { now_ms, .. }
            | MailEvent::Send { now_ms, .. }
            | MailEvent::Tick { now_ms } => *now_ms,
        };
        let now = now.max(self.last_now);
        self.last_now = now;
        self.sweep(now, &mut out);
        let is_tick = matches!(ev, MailEvent::Tick { .. });
        match ev {
            MailEvent::LocalRecipients { recipients } => self.on_local(recipients, now, &mut out),
            MailEvent::LinkAttributed {
                link, forwarder, ..
            } => self.on_attributed(link, forwarder, now, &mut out),
            MailEvent::LinkClosed { link, .. } => self.on_closed(link, now, &mut out),
            MailEvent::Frame { link, frame, .. } => self.on_frame(link, frame, now, &mut out),
            MailEvent::Send {
                id,
                recipient,
                ttl_s,
                bytes,
                ..
            } => self.on_send(id, recipient, ttl_s, bytes, now, &mut out),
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
        let mut next = self.next_expiry;
        for o in &self.outs {
            let mut t = o.expires_ms;
            if let Some(c) = &o.current {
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
        if !self.next_expiry.is_some_and(|t| now >= t) {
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
        let ids: Vec<[u8; 16]> = self.outs.iter().map(|o| o.id).collect();
        for id in ids {
            let Some(pos) = self.outs.iter().position(|o| o.id == id) else {
                continue;
            };
            let Some(o) = self.outs.get(pos) else {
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
            let Some(c) = &o.current else { continue };
            if now < c.sent_ms.saturating_add(self.cfg.resend_after_ms) {
                continue;
            }
            if c.resent {
                // A second silence counts as that link refusing.
                self.refused_by_link(id, now, out);
            } else {
                let link = c.link;
                let frame = Self::out_frame(o, now);
                if let Some(o) = self.outs.get_mut(pos) {
                    if let Some(c) = o.current.as_mut() {
                        c.sent_ms = now;
                        c.resent = true;
                    }
                }
                if let Some(frame) = frame {
                    out.push(MailAction::Send { link, frame });
                }
            }
        }
    }

    // ---------------------------------------------------------- links

    fn local_list(&self) -> Vec<[u8; RECIPIENT_LEN]> {
        let mut v: Vec<_> = self.local.iter().copied().collect();
        v.sort_unstable();
        v
    }

    fn announce(&self, link: LinkHandle, out: &mut Vec<MailAction>) {
        out.push(MailAction::Send {
            link,
            frame: Frame::SealedRecipients {
                recipients: self.local_list(),
            },
        });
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
        let new: HashSet<_> = recipients.into_iter().collect();
        if new == self.local {
            return;
        }
        self.local = new;
        let mut links: Vec<LinkHandle> = self.links.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for l in links {
            self.announce(l, out);
        }
        // Mail held for a recipient that is now this node's own goes to the host.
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
                        self.remember(h.id, true);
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

    fn on_attributed(
        &mut self,
        link: LinkHandle,
        forwarder: bool,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let (window_start, window_count) = self
            .links
            .get(&link)
            .map_or((now, 0), |l| (l.window_start, l.window_count));
        self.links.insert(
            link,
            LinkState {
                forwarder,
                seq,
                recipients: HashSet::new(),
                window_start,
                window_count,
            },
        );
        if !self.local.is_empty() {
            self.announce(link, out);
        }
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
            if o.current.as_ref().is_some_and(|c| c.link == link) {
                o.current = None;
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

    // --------------------------------------------------------- frames

    fn on_frame(&mut self, link: LinkHandle, frame: &Frame, now: u64, out: &mut Vec<MailAction>) {
        match frame {
            Frame::Sealed {
                id,
                recipient,
                ttl_s,
                hops,
                bytes,
            } => {
                if !self.links.contains_key(&link) {
                    count(out, TOKEN_UNATTRIBUTED_LINK);
                    return;
                }
                self.on_sealed(link, (*id, *recipient, *ttl_s, *hops), bytes, now, out);
            }
            Frame::SealedAck { id, status } => {
                if !self.links.contains_key(&link) {
                    count(out, TOKEN_UNATTRIBUTED_LINK);
                    return;
                }
                self.on_ack(link, *id, *status, now, out);
            }
            Frame::SealedRecipients { recipients } => {
                if !self.links.contains_key(&link) {
                    count(out, TOKEN_UNATTRIBUTED_LINK);
                    return;
                }
                self.on_recipients(link, recipients, now, out);
            }
            _ => count(out, TOKEN_UNEXPECTED_FRAME),
        }
    }

    /// Remember an id, oldest out first.
    fn remember(&mut self, id: [u8; 16], delivered: bool) {
        if self.cfg.seen_ids == 0 {
            return;
        }
        if self.seen.insert(id, delivered).is_none() {
            self.seen_order.push_back(id);
        }
        while self.seen_order.len() > self.cfg.seen_ids {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
    }

    fn on_sealed(
        &mut self,
        link: LinkHandle,
        head: ([u8; 16], [u8; RECIPIENT_LEN], u32, u8),
        bytes: &Arc<[u8]>,
        now: u64,
        out: &mut Vec<MailAction>,
    ) {
        let (id, recipient, ttl_s, hops) = head;
        // 1. The rate, charged before anything else.
        let window_ms = self.cfg.window_ms;
        let limit = self.cfg.per_link_per_window;
        let limited = self.links.get_mut(&link).is_none_or(|ls| {
            if now.saturating_sub(ls.window_start) >= window_ms {
                ls.window_start = now;
                ls.window_count = 0;
            }
            if ls.window_count >= limit {
                true
            } else {
                ls.window_count = ls.window_count.saturating_add(1);
                false
            }
        });
        if limited {
            count(out, TOKEN_RATE_LIMITED);
            ack(out, link, id, SealedStatus::Refused);
            return;
        }
        // 2. A duplicate is answered as before and never stored twice.
        if let Some(&delivered) = self.seen.get(&id) {
            count(out, TOKEN_DUPLICATE);
            let status = if delivered {
                SealedStatus::Delivered
            } else {
                SealedStatus::Held
            };
            ack(out, link, id, status);
            return;
        }
        // 3. Route.
        if self.local.contains(&recipient) {
            self.remember(id, true);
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
            ack(out, link, id, SealedStatus::Refused);
            return;
        }
        if let Some(to) = self.link_for(&recipient, Some(link), &[]) {
            self.remember(id, false);
            count(out, TOKEN_FORWARDED);
            out.push(MailAction::Send {
                link: to,
                frame: Frame::Sealed {
                    id,
                    recipient,
                    ttl_s,
                    hops: hops.saturating_add(1),
                    bytes: Arc::clone(bytes),
                },
            });
            ack(out, link, id, SealedStatus::Held);
            return;
        }
        if self.cfg.hold {
            match self.hold(id, recipient, ttl_s, hops, bytes, now) {
                Ok(()) => {
                    self.remember(id, false);
                    count(out, TOKEN_HELD);
                    ack(out, link, id, SealedStatus::Held);
                }
                Err(token) => {
                    count(out, token);
                    ack(out, link, id, SealedStatus::Refused);
                }
            }
            return;
        }
        count(out, TOKEN_REFUSED);
        ack(out, link, id, SealedStatus::Refused);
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
        });
        self.held_index.insert(id, recipient);
        self.held_bytes = self.held_bytes.saturating_add(len);
        self.next_expiry = Some(self.next_expiry.map_or(expires_ms, |n| n.min(expires_ms)));
        Ok(())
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
        let gap = self.cfg.resend_after_ms;
        for r in wanted {
            if self.link_for(&r, None, &[]) != Some(link) {
                continue;
            }
            let Some(b) = self.boxes.get_mut(&r) else {
                continue;
            };
            for h in &mut b.items {
                if h.expires_ms <= now || h.hops >= MAX_SEALED_HOPS {
                    continue;
                }
                if let Some((l, t)) = h.last_sent {
                    if l == link && now.saturating_sub(t) < gap {
                        continue;
                    }
                }
                h.last_sent = Some((link, now));
                out.push(MailAction::Send {
                    link,
                    frame: Frame::Sealed {
                        id: h.id,
                        recipient: r,
                        ttl_s: remaining_s(h.expires_ms, now),
                        hops: h.hops.saturating_add(1),
                        bytes: Arc::clone(&h.bytes),
                    },
                });
            }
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
        if let Some(o) = self.outs.iter().find(|o| o.id == id) {
            if o.current.as_ref().is_some_and(|c| c.link == link) {
                match status {
                    SealedStatus::Delivered => self.finish_out(id, SendOutcome::Delivered, out),
                    SealedStatus::Held => self.finish_out(id, SendOutcome::Held, out),
                    SealedStatus::Refused => self.refused_by_link(id, now, out),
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
            if status == SealedStatus::Delivered && answers {
                self.remove_held(&recipient, id);
                count(out, TOKEN_DRAINED);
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
        id: [u8; 16],
        recipient: [u8; RECIPIENT_LEN],
        ttl_s: u32,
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
                outcome: SendOutcome::NoRoute,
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
            tried: Vec::new(),
            current: None,
        });
        self.route_out(id, now, out);
    }

    fn out_frame(o: &Out, now: u64) -> Option<Frame> {
        Some(Frame::Sealed {
            id: o.id,
            recipient: o.recipient,
            ttl_s: remaining_s(o.expires_ms, now),
            hops: 0,
            bytes: Arc::clone(&o.bytes),
        })
    }

    /// Choose the next link for an outstanding envelope and send on it. A
    /// link whose peer answers for the recipient comes first; then the
    /// forwarder attributed longest. With none left: wait if nothing was
    /// tried yet, else `NoRoute`.
    fn route_out(&mut self, id: [u8; 16], now: u64, out: &mut Vec<MailAction>) {
        let Some(o) = self.outs.iter().find(|o| o.id == id) else {
            return;
        };
        let direct = self.link_for(&o.recipient, None, &o.tried);
        let chosen = direct.or_else(|| {
            self.links
                .iter()
                .filter(|(l, s)| s.forwarder && !o.tried.contains(l))
                .min_by_key(|(_, s)| s.seq)
                .map(|(l, _)| *l)
        });
        match chosen {
            Some(link) => {
                let frame = Self::out_frame(o, now);
                if let Some(o) = self.outs.iter_mut().find(|o| o.id == id) {
                    o.tried.push(link);
                    o.current = Some(Current {
                        link,
                        sent_ms: now,
                        resent: false,
                    });
                }
                if let Some(frame) = frame {
                    out.push(MailAction::Send { link, frame });
                }
            }
            None => {
                if o.tried.is_empty() {
                    if let Some(o) = self.outs.iter_mut().find(|o| o.id == id) {
                        o.current = None;
                    }
                } else {
                    self.finish_out(id, SendOutcome::NoRoute, out);
                }
            }
        }
    }

    /// The link an envelope was on refused it, or stayed silent twice.
    fn refused_by_link(&mut self, id: [u8; 16], now: u64, out: &mut Vec<MailAction>) {
        if let Some(o) = self.outs.iter_mut().find(|o| o.id == id) {
            o.current = None;
        }
        self.route_out(id, now, out);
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
            .filter(|o| o.current.is_none())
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
    fn the_per_link_rate_is_charged_first_and_resets_each_window() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            per_link_per_window: 3,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        for i in 0..3 {
            let a = feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 10);
            assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
        }
        let a = feed(&mut m, L1, &sealed(3, 7, 60, 0, 5), 20);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
        assert_eq!(counts(&a, TOKEN_RATE_LIMITED), 1);
        assert_eq!(m.held_for(&rid(7)).len(), 3);
        // A duplicate of a known id is charged too.
        let a = feed(&mut m, L1, &sealed(0, 7, 60, 0, 5), 30);
        assert_eq!(counts(&a, TOKEN_RATE_LIMITED), 1);
        // A new window.
        let a = feed(&mut m, L1, &sealed(4, 7, 60, 0, 5), 60_010);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Held)]);
    }

    /// Catches a link that can dodge the rate by being a different link
    /// than the one that filled its window.
    #[test]
    fn the_rate_is_kept_per_link() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            per_link_per_window: 1,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        attr(&mut m, L2, false, 0);
        feed(&mut m, L1, &sealed(1, 7, 60, 0, 5), 1);
        let a = feed(&mut m, L1, &sealed(2, 7, 60, 0, 5), 2);
        assert_eq!(acks(&a), vec![(L1, SealedStatus::Refused)]);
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

    /// Catches a seen table that grows without bound or keeps the newest out.
    #[test]
    fn the_seen_table_forgets_the_oldest_id_first() {
        let mut m = Mailbox::new(MailboxConfig {
            hold: true,
            seen_ids: 2,
            per_link_per_window: u32::MAX,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        for i in 1..=3 {
            feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 1);
        }
        assert_eq!(m.seen.len(), 2);
        assert!(!m.seen.contains_key(&eid(1)));
        assert!(m.seen.contains_key(&eid(3)));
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
            per_link_per_window: u32::MAX,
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
            per_link_per_window: u32::MAX,
            ..MailboxConfig::default()
        });
        attr(&mut m, L1, false, 0);
        feed(&mut m, L1, &sealed(1000, 9, 60, 0, 5), 1);
        for i in 0..200 {
            feed(&mut m, L1, &sealed(i, 7, 60, 0, 5), 1);
        }
        assert_eq!(m.held_for(&rid(7)).len(), 32);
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
            per_link_per_window: u32::MAX,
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
        assert_eq!(m.held_for(&rid(8)), vec![eid(3)]);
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
        let a = feed(&mut m, L1, &Frame::Have { ids: vec![] }, 1);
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
    /// waiting for one.
    #[test]
    fn a_send_with_no_forwarder_waits_and_goes_out_when_one_appears() {
        let mut m = Mailbox::new(MailboxConfig::default());
        let a = send_ev(&mut m, 1, 7, 60, 0);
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
            assert_eq!(outcomes(&a), vec![SendOutcome::NoRoute]);
        }
        let a = m.on(MailEvent::Send {
            id: eid(2),
            recipient: rid(7),
            ttl_s: 60,
            bytes: env(0),
            now_ms: 0,
        });
        assert_eq!(counts(&a, TOKEN_SEND_INVALID), 1);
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
            self.wires.insert((a, LinkHandle(la)), (b, LinkHandle(lb)));
            self.wires.insert((b, LinkHandle(lb)), (a, LinkHandle(la)));
            self.run(
                a,
                MailEvent::LinkAttributed {
                    link: LinkHandle(la),
                    forwarder: a_fwd,
                    now_ms: now,
                },
            );
            self.run(
                b,
                MailEvent::LinkAttributed {
                    link: LinkHandle(lb),
                    forwarder: b_fwd,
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
                bytes: env(10),
                now_ms: 200,
            },
        );
        assert_eq!(net.delivered[R], vec![eid(5)]);
        assert_eq!(net.outcomes[A], vec![SendOutcome::Delivered]);
        assert_eq!(net.nodes[F].held_bytes(), 0);
    }
}
