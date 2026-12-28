//! The mailbox core, connected for the runtime.
//!
//! `MailWire` owns a [`Mailbox`] and turns the runtime's events into
//! `MailEvent`s and the core's `MailAction`s into frames on links, calls to
//! the host and counts. It does no I/O of its own: frames go out through a
//! resolver that gives the link's frame sender, and the host is told through a
//! small trait. The clock is passed in.
//!
//! RUNTIME HOOKUP
//! ==============
//! Nothing here edits `node.rs` or `peer.rs`. The runtime owner makes these
//! changes, in this order of importance.
//!
//! 1. Register the consumer. In `Mesh::start`, or wherever adapters are set
//!    up, call `handle.register_consumer(MAIL_CONSUMER)` and keep the
//!    receiver. Every `Routed` it yields goes to `MailInput::Routed`.
//!    `route_other` in `node.rs` already offers every frame to consumers
//!    first, including frames from a link with no attributed peer.
//! 2. Let a stranger's `Sealed` through. In `peer.rs`, `allowed_unattributed`
//!    must also accept `Frame::Sealed { .. }` (and ONLY that: not `SealedAck`
//!    and not `SealedRecipients`). Without it an unattributed link's envelope
//!    is refused before any consumer sees it.
//! 3. Feed attributed link up and down. Take `handle.links()` once and give
//!    each `LinkOut` to `MailInput::Link`. (The wire also attributes a link
//!    lazily from the first `Routed` whose `peer` is `Some`, so a race between
//!    the two channels loses nothing.)
//! 4. Feed the live link set. Every second, and whenever a tick is due, give
//!    `MailInput::Live(handle.peers().iter().map(|p| p.link).collect())`. A
//!    stranger's link has no close event of its own; this is how the core
//!    forgets it.
//! 5. A frame sender for every link, attributed or not. Add to `MeshHandle`:
//!    `pub fn frame_sender(&self, link: LinkHandle) -> Option<mpsc::Sender<Frame>>`
//!    returning `self.sh.lock().links.get(&link).map(|i| i.out.clone())`
//!    (`LinkInfo::out`). Pass `Arc::new(move |l| handle.frame_sender(l))` as
//!    the `SenderOf` argument of `MailWire::new`. A stranger's
//!    `SealedAck` goes out this way.
//! 6. The input task. One tokio task owns the `MailWire`. It selects over:
//!    the consumer receiver (`MailInput::Routed`), the `links()` receiver
//!    (`MailInput::Link`), a command channel the host's calls write
//!    (`Identities`, `Rooms`, `Send`, `Membership`), and
//!    `sleep_until(next_wake())`, which sends `MailInput::Tick`. After every
//!    input it calls `membership_asks(now)` and answers each ask (item 7).
//! 7. Room membership. The core announces a room id only to a link whose
//!    peer the store has said is a member. `room_member` is NOT served by the
//!    real adapter yet (`store_port/persist.rs` `room_member_impl` is
//!    "unavailable"), so until it is: after each input call
//!    `membership_asks(now)` and answer the whole list with
//!    `answer_unknown(&asks, now)`. Unknown means do not announce, so no room
//!    id leaves the node and a non-member never sees one. When the verb is
//!    served, the task reads `StorePort::room_member(&room, &key)` for each
//!    `MemberAsk` (the key is the 32-byte thumbprint of `ask.peer`; the
//!    runtime owner resolves it) and sends `MailInput::Membership`. `Member`
//!    and `NotMember` are the store's word; `Waiting` and any error are
//!    `Unknown`, never `NotMember`.
//! 8. Local rooms. RULED (CC 3.1.3.2: "a sealed envelope addressed to one room
//!    key"; CC 2.6.1.11: the addressee is the thumbprint of that room key). A
//!    ROOM KEY is one long-lived hybrid key pair per device per room, and it
//!    has a `kid` (CC 2.6.1.7: the key's 32-byte thumbprint). An EPOCH KEY is
//!    the symmetric key a writing device mints per epoch; it has no `kid` and is
//!    never an address. An envelope for every member of a room is ONE ENVELOPE
//!    PER RECIPIENT ROOM KEY, each addressed to that key's `kid` and sealed (by
//!    the host) to that key's X-Wing public key. The sender's own `kid` is
//!    never a shared address for the room. A node announces, to member links
//!    only, the `kid`s of ITS OWN room keys, one per private room it is in:
//!    never another member's `kid`, and nothing about epoch keys. Edge derives
//!    none of these: the host supplies them from the store's key records.
//!    `Rooms` has no list of its rooms today (`keys.rs` `Rooms::lock`); add one
//!    if the host needs it. Call `MailWire::sync_rooms(held, now)` whenever the
//!    set changes (after `install_room_grant`, `install_device_grant`, a mint,
//!    a removal); it does nothing when the set is unchanged. Identity
//!    recipients (the node's own identity-key `kid`s) go through
//!    `MailInput::Identities`. The host sends a room message as N calls to
//!    `send_sealed`, one per recipient `kid`.
//! 9. The host. Implement [`MailHost`]: `deliver` is the host's `on_sealed`
//!    handler, `outcome` reports `send_sealed`, `count` goes to
//!    `Recorder::count(token, Scope::Link(link))` or the node scope, and
//!    `is_forwarder` / `is_carrier` are the host's words about a peer (a seat
//!    or preferred peer; a peer that agreed to carry room bodies).
//! 10. `owned`. `MeshConfig` gains `owned: bool` and `mail_opt_out: bool`,
//!     both set by the HOST: `owned` is true when the host holds an owner
//!     binding for this node (it is not `announced`: an unowned announced node
//!     serves the pairing plane only and holds no mail). Build the wire with
//!     `MailWire::for_node(cfg.owned, cfg.mail_opt_out, sender_of, host)`. For
//!     an owned node relay and mailbox are ON (7,200 s, 48 KiB, 2 hops,
//!     refuse-new when full); the opt-out turns the mailbox off. `MeshHandle`
//!     gains `send_sealed(id, recipient, ttl_s, scope, bytes)`,
//!     `set_identity_recipients(Vec<[u8; 32]>)`; both write `MailInput`s to the
//!     task's channel.
//!
//! PACING FOR `send_sealed`. A host that sends many envelopes must pace to
//! these numbers, which exist to stop floods and are kept for 47.0:
//! - at most 64 envelopes outstanding (sent and awaiting an ack)
//!   (`max_outstanding`); the 65th gets `Outcome::NoRoute` with
//!   `mesh_mail_outstanding_full`;
//! - at most 20 envelopes a minute from one attributed link
//!   (`per_link_per_window`), so a carrier or forwarder accepts no more than 20
//!   a minute from this node over one link; the rest are refused `Refused`;
//! - a `RoomBody` goes to up to 4 carrier links per recipient
//!   (`max_carriers`), so N recipients make up to 4N frames.
//!
//! Room chat bodies are rows that replicate, not envelopes. What rides the
//! mailbox to a whole room (invitations, binding flows) is rare, one envelope
//! per recipient room key.
//!
//! Store verbs used: none by this file. `room_member` (item 7) is the
//! runtime task's, and answers `Unknown` until the adapter serves it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::mesh::frame::{Frame, SealedScope, RECIPIENT_LEN};
use crate::mesh::link::LinkHandle;
use crate::mesh::mailbox::{
    MailAction, MailEvent, Mailbox, MailboxConfig, Membership, SendOutcome,
};
use crate::mesh::node::{ConsumerSpec, LinkOut, Routed, WhenFull};
use crate::store_port::PeerRef;

/// The name the consumer registers under.
pub const CONSUMER_NAME: &str = "mailbox";
/// Frames the consumer may have queued before it drops.
pub const CONSUMER_CAPACITY: usize = 256;
/// Most keyed (unattributed) links the wire tracks.
pub const MAX_KEYED_LINKS: usize = 4_096;
/// How long a membership ask may go unanswered before it is asked again.
pub const MEMBER_ASK_TIMEOUT_MS: u64 = 60_000;
/// How long after an `Unknown` answer the ask is made again.
pub const MEMBER_RETRY_MS: u64 = 30_000;
/// How long after the store could not say whether a link's peer answers for a
/// claimed recipient id the question is put again.
pub const CLAIM_RETRY_MS: u64 = 5_000;
/// How long after the store first said a link's peer does NOT answer for a
/// claimed recipient id the question may be put again: the row that ties the
/// key to the peer's node often lands a moment later (CIRISEdge#1164). Each
/// further refusal doubles the wait, up to [`CLAIM_REFUSED_RETRY_MS`].
pub const CLAIM_REFUSED_FIRST_RETRY_MS: u64 = 1_000;
/// The longest wait after a refused claim. On a store that changes all the
/// time a false claim costs one read per this long, after the first few.
pub const CLAIM_REFUSED_RETRY_MS: u64 = 30_000;
/// The least time between two store reads for one claim honoured unchecked
/// (the store held nothing about the id). It is put to the store again only
/// after the store has CHANGED since it was last asked: once the key's record
/// or the room's rows land, the claim is proven or refused like any other. On
/// a store that does not change, a held link costs no read.
pub const CLAIM_UNVERIFIED_RECHECK_MS: u64 = 60_000;
/// Most claim questions handed out by one `claim_asks` call.
pub const MAX_CLAIM_ASKS: usize = 64;
/// Most recipient ids one link may claim (one frame's worth).
pub const MAX_CLAIMS_PER_LINK: usize = 64;

/// The store said a link's peer answers for a recipient id it claimed.
pub const TOKEN_CLAIM_PROVEN: &str = "mesh_wire_mail_claim_proven";
/// The store said a link's peer does not answer for a recipient id it
/// claimed: the claim is not honoured.
pub const TOKEN_CLAIM_REFUSED: &str = "mesh_wire_mail_claim_refused";
/// A link's peer claimed a recipient id the store holds nothing about: the
/// claim is honoured unchecked.
pub const TOKEN_CLAIM_UNVERIFIED: &str = "mesh_wire_mail_claim_unverified";
/// A link claimed more recipient ids than one link may; the rest are dropped.
pub const TOKEN_CLAIMS_TRUNCATED: &str = "mesh_wire_mail_claims_truncated";

/// A frame could not be queued on its link (the queue was full).
pub const TOKEN_SEND_DROPPED: &str = "mesh_wire_mail_send_dropped";
/// A frame was for a link the runtime no longer has.
pub const TOKEN_NO_SENDER: &str = "mesh_wire_mail_no_sender";
/// A stranger's link was not tracked: the table is full.
pub const TOKEN_KEYED_FULL: &str = "mesh_wire_mail_keyed_table_full";

/// Whether the consumer takes a frame: the three sealed-envelope frames.
pub fn accepts(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Sealed { .. } | Frame::SealedAck { .. } | Frame::SealedRecipients { .. }
    )
}

/// The consumer to register with `MeshHandle::register_consumer`.
pub const MAIL_CONSUMER: ConsumerSpec = ConsumerSpec {
    name: CONSUMER_NAME,
    accepts,
    capacity: CONSUMER_CAPACITY,
    when_full: WhenFull::Drop,
};

/// Finds the frame sender of any link, attributed or not.
pub type SenderOf = Arc<dyn Fn(LinkHandle) -> Option<mpsc::Sender<Frame>> + Send + Sync>;

/// What the host supplies.
pub trait MailHost: Send + Sync {
    /// An envelope for one of this node's recipients: the host's `on_sealed`.
    fn deliver(&self, id: [u8; 16], recipient: [u8; RECIPIENT_LEN], bytes: Arc<[u8]>);
    /// What became of an envelope this node sent.
    fn outcome(&self, id: [u8; 16], outcome: SendOutcome);
    /// Add one to a telemetry counter.
    fn count(&self, token: &'static str);
    /// The peer is one this node may hand envelopes to hold.
    fn is_forwarder(&self, peer: &PeerRef) -> bool;
    /// The peer agreed to carry this node's room bodies.
    fn is_carrier(&self, peer: &PeerRef) -> bool;
}

/// One input to the wire.
pub enum MailInput {
    /// A frame from the consumer queue.
    Routed(Routed),
    /// An attributed link came up or went down.
    Link(LinkOut),
    /// The links the runtime has now.
    Live(Vec<LinkHandle>),
    /// The identity-key recipient ids this node answers for.
    Identities(Vec<[u8; RECIPIENT_LEN]>),
    /// The room-key recipient ids this node answers for.
    Rooms(Vec<[u8; RECIPIENT_LEN]>),
    /// The store's answer for one link and room.
    Membership {
        /// The link.
        link: LinkHandle,
        /// The room id.
        room: [u8; RECIPIENT_LEN],
        /// The answer.
        member: Membership,
    },
    /// The host's word on whether the node is owned now (a node claimed after
    /// its start). An owned node holds mail for others unless the host opted
    /// out at start; an unowned node never holds.
    Owned(bool),
    /// The store's answer for one link and one recipient id it claimed.
    Claim {
        /// The link.
        link: LinkHandle,
        /// The claimed recipient id.
        id: [u8; RECIPIENT_LEN],
        /// The answer.
        holds: Claim,
    },
    /// The host's `send_sealed`. Pace to 64 outstanding, 20 a minute per
    /// attributed link, and up to 4 carriers per recipient (see the pacing
    /// note at the top of this file).
    Send {
        /// Names the envelope.
        id: [u8; 16],
        /// The recipient id.
        recipient: [u8; RECIPIENT_LEN],
        /// The lifetime in seconds.
        ttl_s: u32,
        /// What the envelope is for.
        scope: SealedScope,
        /// The sealed bytes.
        bytes: Arc<[u8]>,
    },
    /// Time passed.
    Tick,
}

/// A question for the store: is this link's peer a member of this room?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberAsk {
    /// The link to answer for.
    pub link: LinkHandle,
    /// The peer on it.
    pub peer: PeerRef,
    /// The room id.
    pub room: [u8; RECIPIENT_LEN],
}

/// A question for the store: does this link's peer answer for this recipient
/// id (a key thumbprint) it claimed in `SealedRecipients`?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimAsk {
    /// The link to answer for.
    pub link: LinkHandle,
    /// The peer on it.
    pub peer: PeerRef,
    /// The claimed recipient id.
    pub id: [u8; RECIPIENT_LEN],
}

/// The store's word on a claimed recipient id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The link's peer answers for the id: envelopes for it go to that link.
    Holds,
    /// It does not: the claim is not honoured.
    Refused,
    /// The store holds nothing about the id (no key record, no room): it
    /// cannot be anyone's the store knows, so the claim is honoured as an
    /// unchecked one and counted. A seat outside a private room reads a room
    /// voice's id this way: it holds none of the room's rows.
    Unverifiable,
    /// The store cannot say yet: not honoured, and asked again.
    Unknown,
}

/// One question put to the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Question {
    /// When it was asked.
    at: u64,
    /// The store's change count then. The answer may miss a row stored after
    /// it, so a wait for a change counts from here, not from the answer.
    seen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimState {
    /// Asked, no answer yet.
    Pending(Question),
    /// The store said the peer answers for the id.
    Proven,
    /// Honoured unchecked (the store held nothing about the id): ask again
    /// from `at`, once the store has changed from `seen` (`None`: the store
    /// could not say, so ask at `at` whatever it holds).
    Unverified { at: u64, seen: Option<u64> },
    /// Honoured unchecked and being asked again.
    Rechecking(Question),
    /// Not proven: ask again from `at`, once the store has changed from
    /// `seen` (`None`: the store could not say, so ask at `at`).
    Retry { at: u64, seen: Option<u64> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskState {
    /// Asked at this time, no answer yet.
    Pending(u64),
    /// Answered `Member` or `NotMember`.
    Answered,
    /// Answered `Unknown`: ask again at this time.
    Retry(u64),
}

/// The mailbox core and everything it needs from the runtime.
pub struct MailWire {
    core: Mailbox,
    sender_of: SenderOf,
    host: Arc<dyn MailHost>,
    attributed: HashMap<LinkHandle, PeerRef>,
    keyed: HashSet<LinkHandle>,
    rooms: Vec<[u8; RECIPIENT_LEN]>,
    asks: HashMap<(LinkHandle, [u8; RECIPIENT_LEN]), AskState>,
    /// What each attributed link claims to answer for, in the order claimed.
    claims: HashMap<LinkHandle, Vec<[u8; RECIPIENT_LEN]>>,
    /// The store's word on each claim. The core is told only the proven ones.
    claim_state: HashMap<(LinkHandle, [u8; RECIPIENT_LEN]), ClaimState>,
    /// Claims the store refused, each with the wait its last refusal set. A
    /// repeated refusal is counted once and doubles the wait. An entry ends
    /// when the claim is honoured or withdrawn, or the link closes; sending
    /// the same claim again leaves it as it is.
    claim_refused: HashMap<(LinkHandle, [u8; RECIPIENT_LEN]), u64>,
    /// The store's change count, as the runtime last told it: an answer the
    /// store gave is not asked for again until this moves.
    store_gen: u64,
    /// The host opted out of holding at start: `Owned(true)` never turns it on.
    hold_opt_out: bool,
    wake: Option<u64>,
}

impl std::fmt::Debug for MailWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailWire")
            .field("attributed", &self.attributed.len())
            .field("keyed", &self.keyed.len())
            .field("core", &self.core)
            .finish_non_exhaustive()
    }
}

impl MailWire {
    /// A wire over a fresh core.
    pub fn new(cfg: MailboxConfig, sender_of: SenderOf, host: Arc<dyn MailHost>) -> Self {
        Self {
            core: Mailbox::new(cfg),
            sender_of,
            host,
            attributed: HashMap::new(),
            keyed: HashSet::new(),
            rooms: Vec::new(),
            asks: HashMap::new(),
            claims: HashMap::new(),
            claim_state: HashMap::new(),
            claim_refused: HashMap::new(),
            store_gen: 0,
            hold_opt_out: false,
            wake: None,
        }
    }

    /// A wire for a node the host has declared owned or not. An owned node
    /// holds mail for others unless the host opts out; an unowned node never
    /// does. See [`MailboxConfig::for_node`].
    pub fn for_node(
        owned: bool,
        mail_opt_out: bool,
        sender_of: SenderOf,
        host: Arc<dyn MailHost>,
    ) -> Self {
        let mut w = Self::new(
            MailboxConfig::for_node(owned, mail_opt_out),
            sender_of,
            host,
        );
        w.hold_opt_out = mail_opt_out;
        w
    }

    /// The room recipient ids this node holds now (from `RoomsWire`). Does
    /// nothing when the set is the one already given.
    pub fn sync_rooms(&mut self, held: &[[u8; RECIPIENT_LEN]], now_ms: u64) {
        let mut want: Vec<[u8; RECIPIENT_LEN]> = held.to_vec();
        want.sort_unstable();
        want.dedup();
        let mut have = self.rooms.clone();
        have.sort_unstable();
        if want == have {
            return;
        }
        self.handle(MailInput::Rooms(want), now_ms);
    }

    /// Answer every ask `Unknown`: the store does not serve `room_member` yet,
    /// and `Unknown` means no room id is announced to that link.
    pub fn answer_unknown(&mut self, asks: &[MemberAsk], now_ms: u64) {
        for ask in asks {
            self.handle(
                MailInput::Membership {
                    link: ask.link,
                    room: ask.room,
                    member: Membership::Unknown,
                },
                now_ms,
            );
        }
    }

    /// The core, for tests and gauges.
    pub fn core(&self) -> &Mailbox {
        &self.core
    }

    /// When to call `handle(MailInput::Tick, ..)` next, if anything is due.
    pub fn next_wake(&self) -> Option<u64> {
        self.wake
    }

    /// Feed one input at time `now_ms`.
    pub fn handle(&mut self, input: MailInput, now_ms: u64) {
        match input {
            MailInput::Routed(r) => self.on_routed(r, now_ms),
            MailInput::Link(LinkOut::Up(up)) => {
                let (link, peer) = (up.link, up.peer.clone());
                self.ensure_attributed(link, &peer, now_ms);
            }
            MailInput::Link(LinkOut::Down { link, .. }) => self.close(link, now_ms),
            MailInput::Live(live) => self.reconcile(&live, now_ms),
            MailInput::Identities(recipients) => {
                let a = self.core.on(MailEvent::LocalRecipients { recipients });
                self.apply(a);
            }
            MailInput::Rooms(rooms) => {
                self.rooms.clone_from(&rooms);
                let keep: HashSet<[u8; RECIPIENT_LEN]> = rooms.iter().copied().collect();
                self.asks.retain(|(_, r), _| keep.contains(r));
                let a = self.core.on(MailEvent::LocalRooms { rooms });
                self.apply(a);
            }
            MailInput::Membership { link, room, member } => {
                let state = if member == Membership::Unknown {
                    AskState::Retry(now_ms.saturating_add(MEMBER_RETRY_MS))
                } else {
                    AskState::Answered
                };
                self.asks.insert((link, room), state);
                let a = self
                    .core
                    .on(MailEvent::LinkMembership { link, room, member });
                self.apply(a);
            }
            MailInput::Owned(owned) => self.core.set_hold(owned && !self.hold_opt_out),
            MailInput::Claim { link, id, holds } => self.on_claim_answer(link, id, holds, now_ms),
            MailInput::Send {
                id,
                recipient,
                ttl_s,
                scope,
                bytes,
            } => {
                let a = self.core.on(MailEvent::Send {
                    id,
                    recipient,
                    ttl_s,
                    scope,
                    bytes,
                    now_ms,
                });
                self.apply(a);
            }
            MailInput::Tick => {
                self.wake = None;
                let a = self.core.on(MailEvent::Tick { now_ms });
                self.apply(a);
            }
        }
    }

    /// The membership questions to put to the store now: every attributed
    /// link and local room not yet asked, asked too long ago, or due a retry.
    /// Each ask returned is marked pending.
    pub fn membership_asks(&mut self, now_ms: u64) -> Vec<MemberAsk> {
        let mut out = Vec::new();
        let mut links: Vec<LinkHandle> = self.attributed.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for link in links {
            let Some(peer) = self.attributed.get(&link).cloned() else {
                continue;
            };
            for room in &self.rooms {
                let key = (link, *room);
                let due = match self.asks.get(&key) {
                    None => true,
                    Some(AskState::Answered) => false,
                    Some(AskState::Pending(t)) => {
                        now_ms.saturating_sub(*t) >= MEMBER_ASK_TIMEOUT_MS
                    }
                    Some(AskState::Retry(t)) => *t <= now_ms,
                };
                if due {
                    self.asks.insert(key, AskState::Pending(now_ms));
                    out.push(MemberAsk {
                        link,
                        peer: peer.clone(),
                        room: *room,
                    });
                }
            }
        }
        out
    }

    /// The store's change count (any number that moves when a statement is
    /// stored). A claim the store answered "not this peer's" or "nothing held
    /// about it" is asked again only after this moves from what it was when the
    /// question was put: the answer cannot change on a store that has not.
    pub fn store_changed_to(&mut self, count: u64) {
        self.store_gen = count;
    }

    /// The claim questions to put to the store now: every recipient id an
    /// attributed link claims that is not proven, not asked yet, asked too
    /// long ago or due a retry. At most `MAX_CLAIM_ASKS` a call; each ask
    /// returned is marked pending.
    pub fn claim_asks(&mut self, now_ms: u64) -> Vec<ClaimAsk> {
        let mut out = Vec::new();
        let mut links: Vec<LinkHandle> = self.claims.keys().copied().collect();
        links.sort_by_key(|l| l.0);
        for link in links {
            let Some(peer) = self.attributed.get(&link).cloned() else {
                continue;
            };
            let ids = self.claims.get(&link).cloned().unwrap_or_default();
            for id in ids {
                if out.len() >= MAX_CLAIM_ASKS {
                    return out;
                }
                let state = self.claim_state.get(&(link, id)).copied();
                let due = match state {
                    None => true,
                    Some(ClaimState::Proven) => false,
                    Some(ClaimState::Pending(q) | ClaimState::Rechecking(q)) => {
                        now_ms.saturating_sub(q.at) >= MEMBER_ASK_TIMEOUT_MS
                    }
                    Some(ClaimState::Retry { at, seen } | ClaimState::Unverified { at, seen }) => {
                        at <= now_ms && seen != Some(self.store_gen)
                    }
                };
                if due {
                    let question = Question {
                        at: now_ms,
                        seen: self.store_gen,
                    };
                    // A claim honoured unchecked stays honoured while it is
                    // asked about again.
                    let asking = match state {
                        Some(ClaimState::Unverified { .. } | ClaimState::Rechecking(_)) => {
                            ClaimState::Rechecking(question)
                        }
                        _ => ClaimState::Pending(question),
                    };
                    self.claim_state.insert((link, id), asking);
                    out.push(ClaimAsk {
                        link,
                        peer: peer.clone(),
                        id,
                    });
                }
            }
        }
        out
    }

    /// An attributed link's `SealedRecipients`: what its peer CLAIMS to
    /// answer for. Nothing is honoured on the claim alone. The claims are
    /// kept, the store is asked about each (`claim_asks`), and the core is
    /// told only the ids the store has proven.
    fn on_claims(&mut self, link: LinkHandle, list: &[[u8; RECIPIENT_LEN]], now_ms: u64) {
        let mut ids: Vec<[u8; RECIPIENT_LEN]> = Vec::new();
        for r in list {
            if ids.len() >= MAX_CLAIMS_PER_LINK {
                self.host.count(TOKEN_CLAIMS_TRUNCATED);
                break;
            }
            if !ids.contains(r) {
                ids.push(*r);
            }
        }
        self.claim_state
            .retain(|(l, r), _| *l != link || ids.contains(r));
        self.claim_refused
            .retain(|(l, r), _| *l != link || ids.contains(r));
        self.claims.insert(link, ids);
        self.tell_proven(link, now_ms);
    }

    /// The store's answer to one claim question.
    fn on_claim_answer(
        &mut self,
        link: LinkHandle,
        id: [u8; RECIPIENT_LEN],
        holds: Claim,
        now_ms: u64,
    ) {
        if !self.claims.get(&link).is_some_and(|c| c.contains(&id)) {
            return;
        }
        // Honoured now: proven, or unchecked (also while it is asked again).
        let was_honoured = matches!(
            self.claim_state.get(&(link, id)),
            Some(ClaimState::Proven | ClaimState::Unverified { .. } | ClaimState::Rechecking(_))
        );
        let was_unchecked = matches!(
            self.claim_state.get(&(link, id)),
            Some(ClaimState::Unverified { .. } | ClaimState::Rechecking(_))
        );
        let seen = match self.claim_state.get(&(link, id)) {
            Some(ClaimState::Pending(q) | ClaimState::Rechecking(q)) => q.seen,
            _ => self.store_gen,
        };
        match holds {
            Claim::Holds => {
                self.claim_state.insert((link, id), ClaimState::Proven);
                self.claim_refused.remove(&(link, id));
                if !was_honoured || was_unchecked {
                    self.host.count(TOKEN_CLAIM_PROVEN);
                }
                if !was_honoured {
                    self.tell_proven(link, now_ms);
                }
            }
            Claim::Unverifiable => {
                self.claim_state.insert(
                    (link, id),
                    ClaimState::Unverified {
                        at: now_ms.saturating_add(CLAIM_UNVERIFIED_RECHECK_MS),
                        seen: Some(seen),
                    },
                );
                self.claim_refused.remove(&(link, id));
                if !was_honoured {
                    self.host.count(TOKEN_CLAIM_UNVERIFIED);
                    self.tell_proven(link, now_ms);
                }
            }
            Claim::Refused => {
                let before = self.claim_refused.get(&(link, id)).copied();
                let wait = before.map_or(CLAIM_REFUSED_FIRST_RETRY_MS, |w| {
                    w.saturating_mul(2).min(CLAIM_REFUSED_RETRY_MS)
                });
                self.claim_refused.insert((link, id), wait);
                self.claim_state.insert(
                    (link, id),
                    ClaimState::Retry {
                        at: now_ms.saturating_add(wait),
                        seen: Some(seen),
                    },
                );
                if before.is_none() {
                    self.host.count(TOKEN_CLAIM_REFUSED);
                    // Named once per link and id (#1114): mail for this id
                    // does not go to this link while the claim stays refused.
                    tracing::info!(
                        link = link.0,
                        recipient = %hex_prefix(&id),
                        "mailbox: a peer's claim to answer for a recipient was refused; \
                         its mail does not go to this link"
                    );
                }
                if was_honoured {
                    self.tell_proven(link, now_ms);
                }
            }
            Claim::Unknown => {
                // The store cannot say right now. A claim honoured unchecked
                // stays so and is asked again soon; a proven one is kept.
                if was_unchecked {
                    self.claim_state.insert(
                        (link, id),
                        ClaimState::Unverified {
                            at: now_ms.saturating_add(CLAIM_RETRY_MS),
                            seen: None,
                        },
                    );
                } else if !was_honoured {
                    self.claim_state.insert(
                        (link, id),
                        ClaimState::Retry {
                            at: now_ms.saturating_add(CLAIM_RETRY_MS),
                            seen: None,
                        },
                    );
                }
            }
        }
    }

    /// Tell the core which recipient ids `link` answers for: the claimed ids
    /// the store has proven, and no others.
    fn tell_proven(&mut self, link: LinkHandle, now_ms: u64) {
        let proven: Vec<[u8; RECIPIENT_LEN]> = self
            .claims
            .get(&link)
            .map(|ids| {
                ids.iter()
                    .filter(|r| {
                        // Proven, or honoured unchecked (also while that is
                        // being asked again).
                        matches!(
                            self.claim_state.get(&(link, **r)),
                            Some(
                                ClaimState::Proven
                                    | ClaimState::Unverified { .. }
                                    | ClaimState::Rechecking(_)
                            )
                        )
                    })
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let frame = Frame::SealedRecipients { recipients: proven };
        let a = self.core.on(MailEvent::Frame {
            link,
            frame: &frame,
            now_ms,
        });
        self.apply(a);
    }

    // ----------------------------------------------------------- links

    fn on_routed(&mut self, r: Routed, now_ms: u64) {
        let Routed { link, peer, frame } = r;
        let attributed = peer.is_some();
        match peer {
            Some(p) => self.ensure_attributed(link, &p, now_ms),
            None => {
                if !self.ensure_keyed(link, now_ms) {
                    return;
                }
            }
        }
        // An attributed peer's recipient list is a claim, checked against the
        // store before the core hears of it. (A stranger's goes to the core,
        // which ignores and counts it.)
        if attributed {
            if let Frame::SealedRecipients { recipients } = &frame {
                self.on_claims(link, recipients, now_ms);
                return;
            }
        }
        let a = self.core.on(MailEvent::Frame {
            link,
            frame: &frame,
            now_ms,
        });
        self.apply(a);
    }

    fn ensure_keyed(&mut self, link: LinkHandle, now_ms: u64) -> bool {
        if self.attributed.contains_key(&link) || self.keyed.contains(&link) {
            return true;
        }
        if self.keyed.len() >= MAX_KEYED_LINKS {
            self.host.count(TOKEN_KEYED_FULL);
            return false;
        }
        self.keyed.insert(link);
        let a = self.core.on(MailEvent::LinkKeyed { link, now_ms });
        self.apply(a);
        true
    }

    fn ensure_attributed(&mut self, link: LinkHandle, peer: &PeerRef, now_ms: u64) {
        if self.attributed.contains_key(&link) {
            return;
        }
        self.keyed.remove(&link);
        self.attributed.insert(link, peer.clone());
        let forwarder = self.host.is_forwarder(peer);
        let carrier = self.host.is_carrier(peer);
        let a = self.core.on(MailEvent::LinkAttributed {
            link,
            forwarder,
            carrier,
            now_ms,
        });
        self.apply(a);
    }

    fn close(&mut self, link: LinkHandle, now_ms: u64) {
        let known = self.attributed.remove(&link).is_some() | self.keyed.remove(&link);
        self.asks.retain(|(l, _), _| *l != link);
        self.claims.remove(&link);
        self.claim_state.retain(|(l, _), _| *l != link);
        self.claim_refused.retain(|(l, _), _| *l != link);
        if known {
            let a = self.core.on(MailEvent::LinkClosed { link, now_ms });
            self.apply(a);
        }
    }

    /// Close every link the runtime no longer has.
    fn reconcile(&mut self, live: &[LinkHandle], now_ms: u64) {
        let live: HashSet<LinkHandle> = live.iter().copied().collect();
        let mut gone: Vec<LinkHandle> = self
            .attributed
            .keys()
            .chain(self.keyed.iter())
            .filter(|l| !live.contains(*l))
            .copied()
            .collect();
        gone.sort_by_key(|l| l.0);
        gone.dedup();
        for link in gone {
            self.close(link, now_ms);
        }
    }

    // --------------------------------------------------------- actions

    fn apply(&mut self, actions: Vec<MailAction>) {
        for a in actions {
            match a {
                MailAction::Send { link, frame } => match (self.sender_of)(link) {
                    Some(tx) => {
                        if tx.try_send(frame).is_err() {
                            self.host.count(TOKEN_SEND_DROPPED);
                        }
                    }
                    None => self.host.count(TOKEN_NO_SENDER),
                },
                MailAction::Deliver {
                    id,
                    recipient,
                    bytes,
                } => self.host.deliver(id, recipient, bytes),
                MailAction::Outcome { id, outcome } => self.host.outcome(id, outcome),
                MailAction::Count { token } => self.host.count(token),
                MailAction::WakeAt { now_ms } => {
                    self.wake = Some(self.wake.map_or(now_ms, |w| w.min(now_ms)));
                }
            }
        }
    }
}

/// The first six bytes of a recipient id, in hex: enough to match a log line
/// to the sender's, no more.
fn hex_prefix(id: &[u8; RECIPIENT_LEN]) -> String {
    id.iter().take(6).fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Host {
        delivered: Mutex<Vec<[u8; 16]>>,
        outcomes: Mutex<Vec<SendOutcome>>,
        counts: Mutex<Vec<&'static str>>,
    }

    impl MailHost for Host {
        fn deliver(&self, id: [u8; 16], _r: [u8; 32], _b: Arc<[u8]>) {
            self.delivered.lock().unwrap().push(id);
        }
        fn outcome(&self, _id: [u8; 16], o: SendOutcome) {
            self.outcomes.lock().unwrap().push(o);
        }
        fn count(&self, t: &'static str) {
            self.counts.lock().unwrap().push(t);
        }
        fn is_forwarder(&self, _p: &PeerRef) -> bool {
            true
        }
        fn is_carrier(&self, _p: &PeerRef) -> bool {
            false
        }
    }

    type Rx = mpsc::Receiver<Frame>;

    fn wire(cfg: MailboxConfig, links: &[u64]) -> (MailWire, Arc<Host>, HashMap<u64, Rx>) {
        let host = Arc::new(Host::default());
        let mut senders = HashMap::new();
        let mut rxs = HashMap::new();
        for l in links {
            let (tx, rx) = mpsc::channel(16);
            senders.insert(LinkHandle(*l), tx);
            rxs.insert(*l, rx);
        }
        let sender_of: SenderOf = Arc::new(move |l| senders.get(&l).cloned());
        let h: Arc<dyn MailHost> = host.clone();
        (MailWire::new(cfg, sender_of, h), host, rxs)
    }

    fn sealed(id: u8, to: u8) -> Frame {
        Frame::Sealed {
            id: [id; 16],
            recipient: [to; 32],
            ttl_s: 60,
            hops: 0,
            scope: SealedScope::Stranger,
            bytes: Arc::from(vec![7u8; 5]),
        }
    }

    fn routed(link: u64, peer: Option<&str>, frame: Frame) -> MailInput {
        MailInput::Routed(Routed {
            link: LinkHandle(link),
            peer: peer.map(PeerRef::new),
            frame,
        })
    }

    /// Catches a stranger's envelope that is not tracked as a keyed link, or
    /// whose acknowledgement does not go back on its own link.
    #[test]
    fn a_strangers_envelope_is_held_and_acked_on_its_own_link() {
        let cfg = MailboxConfig::for_node(true, false);
        let (mut w, host, mut rxs) = wire(cfg, &[1]);
        w.handle(routed(1, None, sealed(1, 9)), 10);
        let f = rxs.get_mut(&1).unwrap().try_recv().unwrap();
        assert!(matches!(f, Frame::SealedAck { .. }));
        assert_eq!(w.core().held_for(&[9; 32]).len(), 1);
        assert!(host.delivered.lock().unwrap().is_empty());
    }

    /// Catches a node that does not hold: the default is no hold, and a
    /// stranger's refusal is silent.
    #[test]
    fn an_unowned_node_does_not_hold_and_a_stranger_is_told_nothing() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(false, false), &[1]);
        w.handle(routed(1, None, sealed(1, 9)), 10);
        assert!(rxs.get_mut(&1).unwrap().try_recv().is_err());
        assert!(host.counts.lock().unwrap().contains(&"mesh_mail_refused"));
    }

    /// Catches an attributed frame that arrives before the link's `Up`: the
    /// link is attributed from the frame and a later `Up` changes nothing.
    #[test]
    fn a_frame_before_the_link_up_attributes_the_link_once() {
        let (mut w, _host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[2]);
        w.handle(routed(2, Some("peer-a"), sealed(1, 9)), 10);
        let f = rxs.get_mut(&2).unwrap().try_recv().unwrap();
        assert!(matches!(f, Frame::SealedAck { .. }));
        assert_eq!(w.attributed.len(), 1);
        assert!(w.keyed.is_empty());
    }

    /// Catches a delivery that does not reach the host, and a local recipient
    /// that is not announced to an attributed peer.
    #[test]
    fn a_local_recipient_is_delivered_to_the_host_and_announced() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[3]);
        w.handle(MailInput::Identities(vec![[4; 32]]), 1);
        w.handle(routed(3, Some("peer-b"), sealed(1, 4)), 2);
        assert_eq!(host.delivered.lock().unwrap().len(), 1);
        let rx = rxs.get_mut(&3).unwrap();
        let mut kinds = Vec::new();
        while let Ok(f) = rx.try_recv() {
            kinds.push(f.kind_name());
        }
        assert!(kinds.contains(&"mesh_sealed_recipients"), "{kinds:?}");
        assert!(kinds.contains(&"mesh_sealed_ack"), "{kinds:?}");
    }

    /// Catches a claim honoured unchecked for the life of the link: a peer
    /// claims an id the store holds nothing about (honoured, counted), the
    /// key's record lands later, and the claim is never looked at again. It
    /// is asked again once the store has changed (and no sooner than
    /// `CLAIM_UNVERIFIED_RECHECK_MS`), stays honoured while it is asked, and
    /// is then proven or refused like any other. On a store that has not
    /// changed it is never asked again: a held link costs a relay no read.
    #[test]
    fn a_claim_honoured_unchecked_is_checked_again_once_the_store_can_say() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[1, 2]);
        let claim = |w: &mut MailWire, holds: Claim, at: u64| {
            w.handle(
                MailInput::Claim {
                    link: LinkHandle(2),
                    id: [9; 32],
                    holds,
                },
                at,
            );
        };
        let sent_to_2 = |rxs: &mut HashMap<u64, Rx>| {
            let mut n = 0;
            while let Ok(f) = rxs.get_mut(&2).unwrap().try_recv() {
                if matches!(f, Frame::Sealed { .. }) {
                    n += 1;
                }
            }
            n
        };
        w.handle(
            routed(
                2,
                Some("peer-claimant"),
                Frame::SealedRecipients {
                    recipients: vec![[9; 32]],
                },
            ),
            10,
        );
        assert_eq!(w.claim_asks(11).len(), 1);
        claim(&mut w, Claim::Unverifiable, 12);
        assert!(host
            .counts
            .lock()
            .unwrap()
            .contains(&TOKEN_CLAIM_UNVERIFIED));
        // Honoured: an envelope for the id goes to the link.
        w.handle(routed(1, None, sealed(1, 9)), 13);
        assert_eq!(sent_to_2(&mut rxs), 1);
        let has = Frame::SealedAck {
            id: [1; 16],
            status: crate::mesh::frame::SealedStatus::Delivered,
        };
        w.handle(routed(2, Some("peer-claimant"), has), 14);
        // The store has not changed: never asked again, however long.
        let t = 12 + CLAIM_UNVERIFIED_RECHECK_MS;
        assert!(w.claim_asks(t).is_empty(), "no read of an unchanged store");
        assert!(w.claim_asks(t * 100).is_empty());
        // The store changed, but the recheck is not due yet: not asked.
        w.store_changed_to(1);
        assert!(w.claim_asks(t - 1).is_empty());
        // Changed and due: asked.
        assert_eq!(w.claim_asks(t).len(), 1, "checked again");
        // Still honoured while the store is asked.
        w.handle(routed(1, None, sealed(2, 9)), t + 1);
        assert_eq!(sent_to_2(&mut rxs), 1);
        // The key's record landed and it is another person's: refused, and
        // no further mail goes to the link.
        claim(&mut w, Claim::Refused, t + 2);
        assert!(host.counts.lock().unwrap().contains(&TOKEN_CLAIM_REFUSED));
        w.handle(routed(1, None, sealed(3, 9)), t + 3);
        assert_eq!(sent_to_2(&mut rxs), 0, "a claim now refused gets nothing");
        // That one, and the one before, which nobody said they had.
        assert_eq!(w.core().held_for(&[9; 32]).len(), 2);
    }

    /// Catches a node claimed after its start that never holds mail until it
    /// is restarted: `Owned(true)` turns holding on at once, `Owned(false)`
    /// off again, and a host that opted out at start stays out.
    #[test]
    fn a_node_owned_after_its_start_holds_mail_without_a_restart() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(false, false), &[1]);
        w.hold_opt_out = false;
        w.handle(routed(1, None, sealed(1, 9)), 10);
        assert!(host.counts.lock().unwrap().contains(&"mesh_mail_refused"));
        assert!(w.core().held_for(&[9; 32]).is_empty());
        w.handle(MailInput::Owned(true), 11);
        w.handle(routed(1, None, sealed(2, 9)), 12);
        assert_eq!(w.core().held_for(&[9; 32]).len(), 1, "held once owned");
        assert!(matches!(
            rxs.get_mut(&1).unwrap().try_recv().unwrap(),
            Frame::SealedAck { .. }
        ));
        w.handle(MailInput::Owned(false), 13);
        assert!(!w.core().holds());
        // Opted out at start: owning the node later does not turn it on.
        let host2 = Arc::new(Host::default());
        let h: Arc<dyn MailHost> = host2;
        let mut out = MailWire::for_node(false, true, Arc::new(|_| None), h);
        out.handle(MailInput::Owned(true), 1);
        assert!(!out.core().holds());
    }

    /// Catches mail routed on a claim alone (CIRISEdge#1089: any attributed
    /// peer could claim another's recipient id, take its envelopes and drain
    /// what a seat held for it). A link's `SealedRecipients` is a claim: the
    /// store is asked, and until it proves the claim an envelope for that id
    /// is held, not sent to the claimant. A refused claim is never honoured
    /// and is asked again only after its wait AND a change of the store (a
    /// refusal cannot change on a store that has not); a second refusal
    /// doubles the wait; a proven claim drains the held envelope to the link.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_claimed_recipient_id_is_honoured_only_when_the_store_proves_it() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[1, 2]);
        // Link 2's peer claims recipient 9. A stranger on link 1 sends to 9.
        w.handle(
            routed(
                2,
                Some("peer-claimant"),
                Frame::SealedRecipients {
                    recipients: vec![[9; 32]],
                },
            ),
            10,
        );
        w.handle(routed(1, None, sealed(1, 9)), 11);
        let sent_to_2 = |rxs: &mut HashMap<u64, Rx>| {
            let mut n = 0;
            while let Ok(f) = rxs.get_mut(&2).unwrap().try_recv() {
                if matches!(f, Frame::Sealed { .. }) {
                    n += 1;
                }
            }
            n
        };
        assert_eq!(sent_to_2(&mut rxs), 0, "nothing on the claim alone");
        assert_eq!(w.core().held_for(&[9; 32]).len(), 1, "the seat holds it");
        // The store is asked once, about that link, peer and id.
        let asks = w.claim_asks(12);
        assert_eq!(
            asks,
            vec![ClaimAsk {
                link: LinkHandle(2),
                peer: PeerRef::new("peer-claimant"),
                id: [9; 32],
            }]
        );
        assert!(w.claim_asks(13).is_empty(), "already pending");
        // Refused: not honoured, counted once, asked again only when due.
        w.handle(
            MailInput::Claim {
                link: LinkHandle(2),
                id: [9; 32],
                holds: Claim::Refused,
            },
            14,
        );
        assert_eq!(sent_to_2(&mut rxs), 0, "a refused claim gets nothing");
        assert_eq!(w.core().held_for(&[9; 32]).len(), 1);
        let refused = |h: &Host| {
            h.counts
                .lock()
                .unwrap()
                .iter()
                .filter(|t| **t == TOKEN_CLAIM_REFUSED)
                .count()
        };
        assert_eq!(refused(&host), 1);
        // The wait is over but the store has not changed: no read, however
        // long it stays so.
        assert!(w.claim_asks(14 + CLAIM_REFUSED_FIRST_RETRY_MS).is_empty());
        assert!(w.claim_asks(14 + CLAIM_REFUSED_RETRY_MS).is_empty());
        // Changed, but the wait is not over: no read.
        w.store_changed_to(1);
        assert!(w
            .claim_asks(14 + CLAIM_REFUSED_FIRST_RETRY_MS - 1)
            .is_empty());
        let again = w.claim_asks(14 + CLAIM_REFUSED_FIRST_RETRY_MS);
        assert_eq!(
            again.len(),
            1,
            "asked again after the refusal's wait, the store having changed"
        );
        // Refused again: not counted twice.
        let t = 15 + CLAIM_REFUSED_FIRST_RETRY_MS;
        w.handle(
            MailInput::Claim {
                link: LinkHandle(2),
                id: [9; 32],
                holds: Claim::Refused,
            },
            t,
        );
        assert_eq!(refused(&host), 1);
        // Another envelope is sent and held with the first.
        w.handle(routed(1, None, sealed(3, 9)), t);
        assert_eq!(sent_to_2(&mut rxs), 0);
        // The owner binding lands and the store proves it: the held envelope
        // goes to the link.
        let t2 = t + 2 * CLAIM_REFUSED_FIRST_RETRY_MS;
        assert!(w.claim_asks(t2).is_empty(), "the store has not changed");
        w.store_changed_to(2);
        assert!(w.claim_asks(t2 - 1).is_empty(), "the wait has doubled");
        assert_eq!(w.claim_asks(t2).len(), 1);
        w.handle(
            MailInput::Claim {
                link: LinkHandle(2),
                id: [9; 32],
                holds: Claim::Holds,
            },
            t2 + 1,
        );
        assert_eq!(sent_to_2(&mut rxs), 2, "the proven claim drains the mail");
        assert!(host.counts.lock().unwrap().contains(&TOKEN_CLAIM_PROVEN));
        assert!(
            w.claim_asks(t2 + 10_000_000).is_empty(),
            "proven: not asked"
        );
        // A new claim list without the id forgets the proof.
        w.handle(
            routed(
                2,
                Some("peer-claimant"),
                Frame::SealedRecipients { recipients: vec![] },
            ),
            t2 + 2,
        );
        w.handle(routed(1, None, sealed(2, 9)), t2 + 3);
        assert_eq!(sent_to_2(&mut rxs), 0, "no longer claimed");
        // An answer for an id no longer claimed is ignored.
        w.handle(
            MailInput::Claim {
                link: LinkHandle(2),
                id: [9; 32],
                holds: Claim::Holds,
            },
            t2 + 4,
        );
        assert_eq!(sent_to_2(&mut rxs), 0);
    }

    const KEY: [u8; 32] = [9; 32];

    /// Link 2's peer claims `ids`.
    fn claims(w: &mut MailWire, ids: &[[u8; 32]], at: u64) {
        let recipients = ids.to_vec();
        w.handle(
            routed(
                2,
                Some("peer-claimant"),
                Frame::SealedRecipients { recipients },
            ),
            at,
        );
    }

    /// The store's answer about link 2 and `KEY`.
    fn answer(w: &mut MailWire, holds: Claim, at: u64) {
        let (link, id) = (LinkHandle(2), KEY);
        w.handle(MailInput::Claim { link, id, holds }, at);
    }

    /// Send a `RoomBody` for `KEY`: what became of it at once, and how many
    /// frames went to link 2.
    fn room_body(
        w: &mut MailWire,
        host: &Host,
        rxs: &mut HashMap<u64, Rx>,
        n: u8,
        at: u64,
    ) -> (Vec<SendOutcome>, usize) {
        host.outcomes.lock().unwrap().clear();
        w.handle(
            MailInput::Send {
                id: [n; 16],
                recipient: KEY,
                ttl_s: 45,
                scope: SealedScope::RoomBody,
                bytes: Arc::from(vec![1u8; 4]),
            },
            at,
        );
        let mut sent = 0;
        while let Ok(f) = rxs.get_mut(&2).unwrap().try_recv() {
            sent += usize::from(matches!(f, Frame::Sealed { .. }));
        }
        (host.outcomes.lock().unwrap().clone(), sent)
    }

    /// Catches an answer to a first call that is lost for 30 s
    /// (CIRISEdge#1164): the claim of the caller's room key is refused, and
    /// the row that ties the key to its node lands 300 ms later. With the
    /// runtime asking once a second, a `RoomBody` gets through within 2 s.
    #[test]
    fn a_room_body_gets_through_soon_after_the_row_that_proves_the_claim() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[2]);
        claims(&mut w, &[KEY], 10);
        assert_eq!(w.claim_asks(10).len(), 1);
        answer(&mut w, Claim::Refused, 10);
        let (out, sent) = room_body(&mut w, &host, &mut rxs, 1, 20);
        assert_eq!((out, sent), (vec![SendOutcome::NoRoute], 0));
        // 310 ms: the row lands.
        w.store_changed_to(1);
        // The runtime's tick, at its worst place: just before the wait ends.
        let mut now = 9 + CLAIM_REFUSED_FIRST_RETRY_MS;
        while w.claim_asks(now).is_empty() {
            now += 1_000;
            assert!(now < 60_000, "never asked again");
        }
        assert!(now <= 2_010, "asked again at {now} ms");
        answer(&mut w, Claim::Holds, now);
        let (out, sent) = room_body(&mut w, &host, &mut rxs, 2, now);
        assert_eq!((out, sent), (vec![], 1), "sent on the link");
    }

    /// Catches a row that is missed because it was stored between the
    /// question and its answer: the store changed after it was asked, so the
    /// answer may be older than the row, and no later change is needed. The
    /// same for a claim honoured unchecked.
    #[test]
    fn a_row_stored_between_a_claims_question_and_its_answer_is_not_missed() {
        let first = CLAIM_REFUSED_FIRST_RETRY_MS;
        for (holds, wait) in [
            (Claim::Refused, first),
            (Claim::Unverifiable, CLAIM_UNVERIFIED_RECHECK_MS),
        ] {
            let (mut w, _host, _rxs) = wire(MailboxConfig::for_node(true, false), &[2]);
            claims(&mut w, &[KEY], 10);
            w.store_changed_to(7);
            assert_eq!(w.claim_asks(10).len(), 1);
            w.store_changed_to(8);
            answer(&mut w, holds, 20);
            assert!(w.claim_asks(19 + wait).is_empty());
            assert_eq!(w.claim_asks(20 + wait).len(), 1, "{holds:?}");
            // Asked at count 8 and nothing stored since: not asked again.
            answer(&mut w, holds, 21 + wait);
            assert!(w.claim_asks(u64::MAX).is_empty(), "{holds:?}");
        }
    }

    /// Catches a peer that gets cheap questions out of a false claim: the
    /// store changes all the time and the peer sends its list again every
    /// second. In ten minutes the store is asked 24 times: at 0, 1, 3, 7, 15
    /// and 31 s, then once per 30 s (a fixed wait of 30 s asked 20 times).
    /// The waits start over only once the claim was proven or withdrawn.
    #[test]
    fn a_false_claim_on_a_busy_store_costs_a_bounded_number_of_questions() {
        let (mut w, host, _rxs) = wire(MailboxConfig::for_node(true, false), &[2]);
        let mut asked = Vec::new();
        for s in 0..600u64 {
            w.store_changed_to(s + 1);
            claims(&mut w, &[KEY], s * 1_000);
            if !w.claim_asks(s * 1_000).is_empty() {
                asked.push(s);
                answer(&mut w, Claim::Refused, s * 1_000);
            }
        }
        assert_eq!(asked[..7], [0, 1, 3, 7, 15, 31, 61]);
        assert_eq!(asked.len(), 24);
        let refused = |h: &Host| {
            let c = h.counts.lock().unwrap();
            c.iter().filter(|t| **t == TOKEN_CLAIM_REFUSED).count()
        };
        assert_eq!(refused(&host), 1, "one false claim, counted once");
        // Withdrawn and made again: a new claim, with the first wait.
        claims(&mut w, &[], 600_000);
        claims(&mut w, &[KEY], 600_000);
        assert_eq!(w.claim_asks(600_000).len(), 1);
        answer(&mut w, Claim::Refused, 600_000);
        assert_eq!(refused(&host), 2);
        w.store_changed_to(1_000);
        let again = 600_000 + CLAIM_REFUSED_FIRST_RETRY_MS;
        assert_eq!(w.claim_asks(again).len(), 1);
        answer(&mut w, Claim::Holds, again);
        assert!(w.claim_refused.is_empty(), "proven: no wait is kept");
    }

    /// Catches a room id announced before the store says the peer is a
    /// member, and a membership ask that is repeated before it is due.
    #[test]
    fn a_room_is_announced_only_after_a_member_answer_and_asks_are_not_repeated() {
        let (mut w, _host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[5]);
        w.handle(routed(5, Some("peer-c"), sealed(1, 9)), 1);
        rxs.get_mut(&5).unwrap().try_recv().unwrap();
        w.handle(MailInput::Rooms(vec![[8; 32]]), 2);
        assert!(
            rxs.get_mut(&5).unwrap().try_recv().is_err(),
            "no answer yet"
        );
        let asks = w.membership_asks(3);
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].room, [8; 32]);
        assert!(w.membership_asks(4).is_empty(), "already pending");
        // An Unknown answer announces nothing and is asked again later.
        w.handle(
            MailInput::Membership {
                link: LinkHandle(5),
                room: [8; 32],
                member: Membership::Unknown,
            },
            5,
        );
        assert!(rxs.get_mut(&5).unwrap().try_recv().is_err());
        assert!(w.membership_asks(5 + MEMBER_RETRY_MS - 1).is_empty());
        assert_eq!(w.membership_asks(5 + MEMBER_RETRY_MS).len(), 1);
        w.handle(
            MailInput::Membership {
                link: LinkHandle(5),
                room: [8; 32],
                member: Membership::Member,
            },
            6,
        );
        let f = rxs.get_mut(&5).unwrap().try_recv().unwrap();
        assert!(matches!(
            f,
            Frame::SealedRecipients { recipients } if recipients == vec![[8u8; 32]]
        ));
        assert!(w.membership_asks(10_000_000).is_empty(), "answered");
    }

    /// Catches a closed link whose state, asks and core entry linger, and a
    /// stranger link the runtime no longer lists.
    #[test]
    fn a_link_that_is_no_longer_live_is_forgotten_everywhere() {
        let (mut w, _host, _rxs) = wire(MailboxConfig::for_node(true, false), &[1, 2]);
        w.handle(routed(1, None, sealed(1, 9)), 1);
        w.handle(routed(2, Some("peer-d"), sealed(2, 9)), 1);
        w.handle(MailInput::Rooms(vec![[8; 32]]), 2);
        assert_eq!(w.membership_asks(3).len(), 1);
        w.handle(MailInput::Live(vec![LinkHandle(2)]), 4);
        assert!(w.keyed.is_empty() && w.attributed.len() == 1);
        w.handle(MailInput::Live(vec![]), 5);
        assert!(w.attributed.is_empty() && w.asks.is_empty());
    }

    /// Catches a send that is not carried out: with a forwarder linked, the
    /// envelope goes out on its link and a `Held` ack ends it.
    #[test]
    fn a_host_send_goes_to_the_forwarder_and_its_ack_reports_the_outcome() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(false, false), &[6]);
        w.handle(
            routed(
                6,
                Some("peer-e"),
                Frame::SealedRecipients { recipients: vec![] },
            ),
            1,
        );
        w.handle(
            MailInput::Send {
                id: [3; 16],
                recipient: [9; 32],
                ttl_s: 60,
                scope: SealedScope::Stranger,
                bytes: Arc::from(vec![1u8; 4]),
            },
            2,
        );
        let f = rxs.get_mut(&6).unwrap().try_recv().unwrap();
        assert!(matches!(f, Frame::Sealed { .. }));
        w.handle(
            routed(
                6,
                Some("peer-e"),
                Frame::SealedAck {
                    id: [3; 16],
                    status: crate::mesh::frame::SealedStatus::Held,
                },
            ),
            3,
        );
        assert_eq!(*host.outcomes.lock().unwrap(), vec![SendOutcome::Held]);
    }

    /// Catches a room set that is re-sent when unchanged, and an `Unknown`
    /// answer that announces a room id.
    #[test]
    fn rooms_sync_only_on_change_and_unknown_answers_announce_nothing() {
        let (mut w, _host, mut rxs) = wire(MailboxConfig::for_node(true, false), &[5]);
        w.handle(routed(5, Some("peer-f"), sealed(1, 9)), 1);
        rxs.get_mut(&5).unwrap().try_recv().unwrap();
        w.sync_rooms(&[[8; 32], [7; 32]], 2);
        assert_eq!(w.rooms.len(), 2);
        w.sync_rooms(&[[7; 32], [8; 32], [8; 32]], 3);
        assert_eq!(w.rooms.len(), 2);
        let asks = w.membership_asks(4);
        assert_eq!(asks.len(), 2);
        w.answer_unknown(&asks, 5);
        assert!(
            rxs.get_mut(&5).unwrap().try_recv().is_err(),
            "nothing announced"
        );
        assert!(w.membership_asks(6).is_empty());
        w.sync_rooms(&[[7; 32]], 7);
        assert_eq!(w.rooms, vec![[7; 32]]);
    }

    /// Catches an owned node whose host opted out still holding mail, and the
    /// `for_node` constructor ignoring its inputs.
    #[test]
    fn an_owned_node_that_opted_out_holds_nothing_and_for_node_builds_the_wire() {
        let (mut w, host, mut rxs) = wire(MailboxConfig::for_node(true, true), &[1]);
        w.handle(routed(1, Some("peer-g"), sealed(1, 9)), 1);
        let f = rxs.get_mut(&1).unwrap().try_recv().unwrap();
        assert!(matches!(
            f,
            Frame::SealedAck {
                status: crate::mesh::frame::SealedStatus::Refused,
                ..
            }
        ));
        assert!(host.counts.lock().unwrap().contains(&"mesh_mail_refused"));
        let sender_of: SenderOf = Arc::new(|_| None);
        let h: Arc<dyn MailHost> = host;
        let built = MailWire::for_node(true, false, sender_of, h);
        assert_eq!(built.core().held_bytes(), 0);
    }

    /// Catches the consumer taking a frame it should not.
    #[test]
    fn the_consumer_takes_only_the_three_sealed_frames() {
        assert!(accepts(&sealed(1, 1)));
        assert!(accepts(&Frame::SealedRecipients { recipients: vec![] }));
        assert!(!accepts(&Frame::Want { ids: vec![] }));
        assert!(!accepts(&Frame::Call { bytes: vec![1] }));
    }
}
