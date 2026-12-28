//! The shaper and the shaping book, connected for the runtime.
//!
//! `ShapeWire` owns one [`ShapingBook`] for the node and one [`Shaper`] for
//! each shaped link. It turns the runtime's events into book and shaper events
//! and returns what the runtime must do as `ShapeOut`s. It does no I/O, takes
//! the time as an argument and keeps every table bounded by the book's bounds
//! (a shaper exists only for a link the book shaped).
//!
//! Which frames ride the shaped tier: [`lane_of`] is the one place. Identity,
//! consent and chat rows, requests and their answers, wants, misses, sealed
//! envelopes and objects ride the contact lane; a `Have` rides the sync lane;
//! a row rides the lane the store's `send_class` names (chat is contact).
//! `Hello` never rides (it is sent before shaping resolves) and `Call`
//! frames and media never ride (the audio and video planes are other links).
//!
//! DEFAULT FOR 47.0: OFF. `MeshConfig.shaping` is `Option<ShapingPolicy>` and
//! the default is `None`: no `ShapeWire` is built, no `CSHO` is sent, and every
//! link runs unshaped. Why: negotiation is a wire exchange (the dialler's offer
//! is the first sealed frame after `Attributed`, and a missing answer closes
//! the link in 10 s), so a peer that does not run it would be closed on. The
//! open questions (whether chat rides a shaped link on day one, the plane byte
//! that keeps bulk and A/V off a shaped link, negotiation on an unattributed
//! link) are not ruled. The host turns shaping on for the whole fleet in one
//! release by passing `Some(policy)`; with `Some`, every identity-plane link
//! negotiates, an off-by-default policy (`offers_by_default: false`) answering
//! `off` at once.
//!
//! RUNTIME HOOKUP
//! ==============
//! Nothing here edits `node.rs` or `peer.rs`. The runtime owner makes these
//! changes. The seal and the link layer are not touched by this file: the
//! runtime seals and sends what comes out.
//!
//! 1. Link-open carries the plane. `peer.rs` `CLNK` v2 has a plane byte
//!    (0 identity, 1 bulk, 2 av). Only an identity-plane link is passed to
//!    `ShapeInput::Keyed { identity_plane: true, .. }`; for any other plane the
//!    runtime does not call this file at all and the link runs unshaped.
//!    Until the plane byte exists, pass `identity_plane: true` for every link
//!    and shape nothing else.
//! 2. Negotiation. When a link reaches `Attributed` and the plane is
//!    identity, call `ShapeInput::Keyed`. `direct` is the link layer's
//!    one-hop answer (`LinkLayer::path_of(link, dest)` is `Neighbour` or
//!    `Direct`; `Unknown` is false). `part_size` is `LinkLayer::part_size`.
//!    `facts` is `PeerFacts { seat, obligation }` from the store verbs
//!    `seat_of(peer)` and `obligation_of(peer)` (not in the port yet: pass
//!    `PeerFacts::UNRESOLVED` until they are, which sheds nothing).
//!    Use `keyed_from(&up, layer.part_size(up.link), facts)` on `LinkOut::Up`
//!    and `ShapeInput::Closed` on `LinkOut::Down`. A path change calls
//!    `path_changed(link, layer.path_of(link, dest))`; feed what it returns.
//! 3. Offers. Each `ShapeOut::SendControl { link, bytes }` is one `CSHO`
//!    (the slot report `CSHC` rides inside cells and never comes out here).
//!    Seal it on `Lane::Channel` as one message and send it. Each inbound
//!    sealed Channel message on a link that has not resolved and starts with
//!    `CSHO` goes to `ShapeInput::Offer` (at the responder) or
//!    `ShapeInput::Answer` (at the dialler). The dialler holds its frames for
//!    the replication layer until `Release`.
//! 4. Release. `ShapeOut::Release { link, shaped }` is the moment to hand the
//!    link up (`LinkUp`). From the next byte, a shaped link carries only
//!    cells in both directions (`is_shaped`).
//! 5. Outbound frames. For a shaped link, give each frame the replication
//!    layer would have sealed to `ShapeInput::Enqueue { link, frame, row }`
//!    (`row` is the store's `send_class` for a `Row`, else `None`) instead of
//!    sealing it. Read the replication queue only while `room(link, lane)` is
//!    at least the head frame's length, so a full lane back-pressures the
//!    driver. A `ShapeOut::Refused { retry: true }` is `mesh_shape_lane_full`:
//!    try again after `room` grows, never drop. A row over 64 KiB must not be
//!    advertised on a shaped link at all (`MAX_SHAPED_MESSAGE`); the book
//!    never sees it.
//! 6. Cells out. Each `ShapeOut::EmitCell { link, plaintext }` is exactly
//!    `cell_bytes` long: seal it on `Lane::Channel` (one lane only, so the
//!    seal counter rises by one per cell) and send it as one message. Never
//!    hold it behind the egress budget; if the budget is wired, charge it at
//!    `cell + 26` plus the packet overhead.
//! 7. Cells in. On a shaped link every inbound sealed message is opened on
//!    Channel, its length checked, and given to `ShapeInput::Cell`. A message
//!    of any other length, or on any other lane, closes the link
//!    (`mesh_shape_wrong_frame`): that check is the runtime's, it knows the
//!    seal. Each `ShapeOut::Deliver { link, frame }` is an inbound frame, to
//!    be routed as if it had arrived bare.
//! 8. The tick. After every input call `next_wake()`; the link task needs a
//!    `sleep_until` arm of its own that feeds `ShapeInput::Tick` (a 100 ms
//!    ticker cannot keep a 42 ms seat gap). One task owns the `ShapeWire`;
//!    give it the inputs through a channel.
//! 9. Events the book needs: `ShapeInput::DirectLost` (a path change to
//!    forwarded), `Closed` (the link closed), `Tier` (the load ladder's
//!    `SharedLadder` tier), `Policy` (the host's class, opt-in, `shaped_only`,
//!    and `ShapingPolicy::for_node(class, owned, relay_opt_out)`), `Seats`
//!    (the roster's seats).
//! 10. `ShapeOut::CloseLink` closes the link at the layer. `BuildReferral
//!     { candidates, then }`: read each candidate's key record and route row
//!     from the store, include a row only when the store's `may_receive` says
//!     the refused peer may have it, encode with `Referral::encode_within`,
//!     send that as one sealed Channel message if it has any entry, then send
//!     `then` (a `CSHO`); the book's next output for the link is `CloseLink`
//!     or `Release`. A stranger's refusal never gets here: it is silence.
//! 11. `MeshConfig` gains `shaping: ShapingPolicy` and `shaper_seed: fn() ->
//!     [u8; 32]` (OS random in production, fixed in tests).
//!
//! Store verbs used: `seat_of`, `obligation_of`, `send_class`, `may_receive`
//! (and the key and route reads for a referral). None is called here.

use std::collections::HashMap;
use std::sync::Arc;

use crate::load_ladder::ServiceTier;
use crate::mesh::frame::Frame;
use crate::mesh::link::{LinkHandle, PathKind};
use crate::mesh::node::AttributedLink;
use crate::mesh::shape::book::{BookAction, BookEvent, PeerFacts, ShapingBook, ShapingPolicy};
use crate::mesh::shape::cell::{OfferKind, Sender, ShapeOffer, SlotReport, SLOTS_MAGIC};
use crate::mesh::shape::shaper::{
    Shaper, ShaperAction, ShaperConfig, ShaperEvent, TOKEN_LANE_FULL,
};
use crate::mesh::shape::CellLane;
use crate::store_port::plane::{
    row_plane, LinkShaping, RowPlane, LARGE_ROW_BYTES, TOKEN_REFUSED_NO_BULK,
};
use crate::store_port::PeerRef;

/// A frame that never rides the shaped tier was given to a shaped link.
pub const TOKEN_NEVER_SHAPED: &str = "mesh_wire_shape_never_shaped";
/// A chat row was given to a shaped link between two ordinary offering nodes:
/// it rides the unshaped plane beside it (not retryable on this link).
pub const TOKEN_NEEDS_UNSHAPED: &str = "mesh_wire_shape_needs_unshaped_link";
/// A frame could not be encoded.
pub const TOKEN_ENCODE_FAILED: &str = "mesh_wire_shape_encode_failed";
/// A cell came for a link that is not shaped.
pub const TOKEN_CELL_UNSHAPED: &str = "mesh_wire_shape_cell_unshaped";
/// A message inside a cell is not a frame.
pub const TOKEN_BAD_MESSAGE: &str = "mesh_wire_shape_bad_message";
/// An enqueue named a link that is not shaped.
pub const TOKEN_ENQUEUE_UNSHAPED: &str = "mesh_wire_shape_enqueue_unshaped";
/// A cell this node sent carried real bytes.
pub const TOKEN_CELL_SENT_REAL: &str = "mesh_shape_cells_sent_real";
/// A cell this node sent was cover.
pub const TOKEN_CELL_SENT_COVER: &str = "mesh_shape_cells_sent_cover";

/// The tokens a cell sent and a cell received on a link of `class` are
/// counted under: times `SHAPED_CELL_BYTES` is the class's bytes each way
/// (cell bytes, before the seal and the transport's framing).
const fn cell_tokens(class: crate::mesh::shape::BudgetClass) -> (&'static str, &'static str) {
    match class {
        crate::mesh::shape::BudgetClass::Seat => (
            "mesh_shape_cells_sent_seat",
            "mesh_shape_cells_received_seat",
        ),
        crate::mesh::shape::BudgetClass::Server => (
            "mesh_shape_cells_sent_server",
            "mesh_shape_cells_received_server",
        ),
        crate::mesh::shape::BudgetClass::Home => (
            "mesh_shape_cells_sent_home",
            "mesh_shape_cells_received_home",
        ),
        crate::mesh::shape::BudgetClass::PhoneWifi
        | crate::mesh::shape::BudgetClass::PhoneCellular
        | crate::mesh::shape::BudgetClass::Off => (
            "mesh_shape_cells_sent_phone",
            "mesh_shape_cells_received_phone",
        ),
    }
}

/// The store's `send_class` of a row: the cell lane it rides on a shaped link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLane {
    /// Small and urgent: identity, consent, retractions, chat.
    Contact,
    /// Everything else.
    Sync,
}

/// What the store says of a row: its lane, its family and its whole size. The
/// family is the store's answer, never read off the row; the plane is the
/// kernel's rule over it ([`crate::store_port::plane::row_plane`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowFacts {
    /// The cell lane.
    pub lane: RowLane,
    /// The row's family, as the store names it.
    pub family: Arc<str>,
    /// The row's whole size in bytes.
    pub whole_size: u64,
    /// A bulk link to the peer is up and carries replication: a row of the
    /// bulk plane is the bulk session's, never this link's.
    pub bulk_link: bool,
}

/// The lane a frame rides on a shaped link, or `None` if it never rides. This
/// assumes the carriage rule allows it (one end shaped-only); use
/// [`carriage_of`] to decide whether chat rides at all.
///
/// A class the store cannot place is contact (a refusal-to-place never makes
/// a row bulk). `Hello` is exchanged before shaping resolves and `Call`
/// frames belong to the audio and video plane, and `Blob` frames to the blob
/// plane, which refuses a shaped link: none of them rides.
pub fn lane_of(frame: &Frame, row: Option<&RowFacts>) -> Option<CellLane> {
    match carriage_of(frame, row, true) {
        Carriage::Lane(l) => Some(l),
        Carriage::NeedsUnshapedLink | Carriage::Never | Carriage::Refused(_) => None,
    }
}

/// Where a frame may go, given what the two ends of the link are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carriage {
    /// It rides this lane of the shaped link.
    Lane(CellLane),
    /// It does not ride THIS shaped link (chat between two ordinary offering
    /// nodes); it crosses the unshaped bulk plane beside it. It is never
    /// dropped and never put on shaped frames as a fallback: if no unshaped
    /// link can be had, the send waits or fails by name.
    NeedsUnshapedLink,
    /// It never rides a shaped link (hello, call, blob).
    Never,
    /// The kernel's rule refuses it on this link, by this token.
    Refused(&'static str),
}

/// CONTRACT of what rides a shaped link (CC 5.4.3, ruling of 2026-11-30):
///
/// * Between two ORDINARY offering nodes (neither end shaped-only) a shaped
///   link carries identity and consent rows, the public (accord) set and its
///   objects, requests and answers, sealed envelopes, wants, misses, have
///   lists, cover, onion-tier packets and a proxy's traffic. Rows of a bulk
///   family (chat, files, stream heads, delivery acks) and any row over 64 KiB
///   do NOT ride it: they are `NeedsUnshapedLink` (the kernel's rule).
/// * When ONE END is shaped-only (`one_end_shaped_only` true: this node's
///   policy or the peer's offer flag, `ShapingBook::one_end_shaped_only`),
///   those rows also ride, on the row's lane; a file over 64 KiB, or another
///   row over the frame limit, is refused by name (the kernel's refusals).
/// * `Hello` (sent before shaping resolves), `Call` frames and blob frames
///   never ride; the real-time audio and video plane is never shaped. A
///   shaped-only node holds no call.
/// * A failed bulk dial never falls back onto shaped frames.
///
/// The runtime owner feeds `one_end_shaped_only` from the book (the book
/// knows both ends' flags); `ShapeWire::enqueue` already does.
pub fn carriage_of(frame: &Frame, row: Option<&RowFacts>, one_end_shaped_only: bool) -> Carriage {
    match frame {
        Frame::Have { .. } => Carriage::Lane(CellLane::Sync),
        Frame::Want { .. }
        | Frame::Miss { .. }
        | Frame::Request { .. }
        | Frame::Response { .. }
        | Frame::Sealed { .. }
        | Frame::SealedAck { .. }
        | Frame::SealedRecipients { .. }
        | Frame::Object { .. } => Carriage::Lane(CellLane::Contact),
        Frame::Row { .. } => match row {
            None => Carriage::Lane(CellLane::Contact),
            Some(f) => {
                // A file's ROW is a row: whatever the file's size, its row
                // carries no bytes over 16 KiB, so it crosses a shaped link
                // like any row. Only the BYTES of a large file are refused
                // there, where they are fetched (`plane_bytes`).
                // A link in the shaper is a shaped one, so shaping was agreed.
                let link = if one_end_shaped_only {
                    LinkShaping::shaped_only()
                } else {
                    LinkShaping::Offering
                };
                match row_plane(&f.family, f.whole_size, link) {
                    // The bulk plane. With a bulk link up the bulk session owns
                    // the row and the shaped link is not its path. With none
                    // the pair runs as a 47.0.0 pair does: a row up to 64 KiB
                    // rides the shaped link, and a larger one is refused by
                    // name.
                    Ok(RowPlane::Bulk) if f.bulk_link => Carriage::NeedsUnshapedLink,
                    Ok(RowPlane::Bulk) if f.whole_size > LARGE_ROW_BYTES => {
                        Carriage::Refused(TOKEN_REFUSED_NO_BULK)
                    }
                    Ok(RowPlane::Row | RowPlane::Single | RowPlane::Bulk) => {
                        Carriage::Lane(match f.lane {
                            RowLane::Sync => CellLane::Sync,
                            RowLane::Contact => CellLane::Contact,
                        })
                    }
                    Err(r) => Carriage::Refused(r.token()),
                }
            }
        },
        // The blob plane refuses a shaped link itself (`ON_SHAPED_LINK` in wire/blob.rs),
        // so a blob frame never rides a shaped link either.
        Frame::Hello { .. } | Frame::Call { .. } | Frame::Blob(_) => Carriage::Never,
    }
}

/// True when the path is one hop: the only paths a link may be shaped on.
/// `Unknown` is not direct, so nothing is shaped on a guess.
pub fn is_direct(path: PathKind) -> bool {
    matches!(path, PathKind::Neighbour | PathKind::Direct)
}

/// The `Keyed` input for a link that just became attributed.
///
/// `part_size` is `LinkLayer::part_size(up.link)`; `facts` is the store's
/// answer (`PeerFacts::UNRESOLVED` until the verbs exist). The plane is
/// identity: the caller must not call this for any other plane.
pub fn keyed_from(up: &AttributedLink, part_size: usize, facts: PeerFacts) -> ShapeInput {
    ShapeInput::Keyed {
        link: up.link,
        peer: Some(up.peer.clone()),
        initiator: up.initiator,
        part_size,
        direct: is_direct(up.path),
        identity_plane: true,
        facts,
    }
}

/// The input a path change calls for: a shaped link whose path is no longer
/// one hop closes. `None` for any other change.
pub fn path_changed(link: LinkHandle, now: PathKind) -> Option<ShapeInput> {
    (!is_direct(now)).then_some(ShapeInput::DirectLost { link })
}

/// An `off` answer to a dialler's `CSHO`, for a node that runs no book. The
/// default (shaping `None`) never needs it; it is for a node that wants to
/// answer an offer without shaping. `None` when the bytes are not an offer.
pub fn off_answer(offer: &[u8]) -> Option<Vec<u8>> {
    ShapeOffer::decode(offer, Sender::Dialler).ok()?;
    ShapeOffer::off(OfferKind::Answer)
        .encode()
        .ok()
        .map(|b| b.to_vec())
}

/// Produces a fresh 32-byte seed for each shaper.
pub type SeedFn = Arc<dyn Fn() -> [u8; 32] + Send + Sync>;

/// One input to the wire.
pub enum ShapeInput {
    /// An identity-plane link reached `Attributed`.
    Keyed {
        /// The link.
        link: LinkHandle,
        /// The attributed peer.
        peer: Option<PeerRef>,
        /// This node dialled it.
        initiator: bool,
        /// The link's largest message.
        part_size: usize,
        /// The link is one hop.
        direct: bool,
        /// It is an identity-plane link.
        identity_plane: bool,
        /// What the store says about the peer.
        facts: PeerFacts,
    },
    /// An offer arrived (at the responder): one `CSHO` message.
    Offer {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
    },
    /// An answer arrived (at the dialler): one `CSHO` message.
    Answer {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
    },
    /// A shaped link is no longer one hop.
    DirectLost {
        /// The link.
        link: LinkHandle,
    },
    /// A link closed.
    Closed {
        /// The link.
        link: LinkHandle,
    },
    /// The load tier changed.
    Tier(ServiceTier),
    /// The node's policy changed.
    Policy(Box<ShapingPolicy>),
    /// The seats on the roster changed.
    Seats(Vec<PeerRef>),
    /// A frame to send on a shaped link.
    Enqueue {
        /// The link.
        link: LinkHandle,
        /// The frame.
        frame: Frame,
        /// The store's class of a row; `None` for any other frame.
        row: Option<RowFacts>,
    },
    /// One opened inbound cell.
    Cell {
        /// The link.
        link: LinkHandle,
        /// The cell's plaintext.
        plaintext: Vec<u8>,
    },
    /// Time passed.
    Tick,
    /// An onion frame (`CONP` and its packet) for the shaped link `link`: one
    /// message on the onion lane, whatever the frame is.
    EnqueueOnion {
        /// The link.
        link: LinkHandle,
        /// The whole frame.
        frame: Vec<u8>,
    },
}

/// What the runtime must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeOut {
    /// Seal on Channel and send as one message (a `CSHO`).
    SendControl {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
    },
    /// Build a referral, send it if it has entries, then send `then`.
    BuildReferral {
        /// The link.
        link: LinkHandle,
        /// Peers with free slots, best first.
        candidates: Vec<PeerRef>,
        /// The `CSHO` to send after.
        then: Vec<u8>,
    },
    /// Hand the link up now.
    Release {
        /// The link.
        link: LinkHandle,
        /// True when the link is shaped from here on.
        shaped: bool,
        /// The agreed bytes per second when shaped; `None` when unshaped.
        rate: Option<u32>,
    },
    /// Close the link at the layer.
    CloseLink {
        /// The link.
        link: LinkHandle,
        /// Why.
        token: &'static str,
    },
    /// Seal on Channel and send: exactly `cell_bytes` long.
    EmitCell {
        /// The link.
        link: LinkHandle,
        /// The cell.
        plaintext: Vec<u8>,
    },
    /// An inbound frame, to route as if it had arrived bare.
    Deliver {
        /// The link.
        link: LinkHandle,
        /// The frame.
        frame: Frame,
    },
    /// An enqueue was refused.
    Refused {
        /// The link.
        link: LinkHandle,
        /// Why.
        token: &'static str,
        /// True when it is only a full lane: retry when `room` grows.
        retry: bool,
    },
    /// Add one to a counter.
    Count {
        /// The counter.
        token: &'static str,
    },
    /// A message inside a cell that is an onion frame, for the onion wire.
    DeliverOnion {
        /// The shaped link it came on.
        link: LinkHandle,
        /// The whole frame.
        frame: Vec<u8>,
    },
}

/// The book and the shapers.
pub struct ShapeWire {
    book: ShapingBook,
    shapers: HashMap<LinkHandle, Shaper>,
    peers: HashMap<LinkHandle, PeerRef>,
    seed_of: SeedFn,
    book_wake: Option<u64>,
    link_wake: HashMap<LinkHandle, u64>,
}

impl std::fmt::Debug for ShapeWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShapeWire")
            .field("book", &self.book)
            .field("shaped", &self.shapers.len())
            .finish_non_exhaustive()
    }
}

impl ShapeWire {
    /// A wire for `policy`. `book_seed` orders referral ties; `seed_of` seeds
    /// each shaper.
    pub fn new(policy: ShapingPolicy, book_seed: [u8; 32], seed_of: SeedFn) -> Self {
        Self {
            book: ShapingBook::new(policy, book_seed),
            shapers: HashMap::new(),
            peers: HashMap::new(),
            seed_of,
            book_wake: None,
            link_wake: HashMap::new(),
        }
    }

    /// The book, for gauges and tests.
    pub fn book(&self) -> &ShapingBook {
        &self.book
    }

    /// True when either end of the shaped link asked for shaping (this
    /// node's policy or the peer's offer).
    pub fn one_end_shaped_only(&self, link: LinkHandle) -> bool {
        self.book.one_end_shaped_only(link)
    }

    /// True when the shaped link's peer asked for shaping (it is
    /// shaped-only).
    pub fn peer_shaped_only(&self, link: LinkHandle) -> bool {
        self.book.peer_shaped_only(link)
    }

    /// True when the link is shaped and carries only cells.
    pub fn is_shaped(&self, link: LinkHandle) -> bool {
        self.shapers.contains_key(&link)
    }

    /// Bytes free in a shaped link's lane, for back-pressure. Zero when the
    /// link is not shaped.
    pub fn room(&self, link: LinkHandle, lane: CellLane) -> usize {
        self.shapers.get(&link).map_or(0, |s| s.room(lane))
    }

    /// The earliest time something is due, if anything is.
    pub fn next_wake(&self) -> Option<u64> {
        self.link_wake.values().copied().chain(self.book_wake).min()
    }

    /// Feed one input at time `now_ms`; get what the runtime must do.
    #[allow(clippy::too_many_lines)]
    pub fn handle(&mut self, input: ShapeInput, now_ms: u64) -> Vec<ShapeOut> {
        let mut out = Vec::new();
        match input {
            ShapeInput::Keyed {
                link,
                peer,
                initiator,
                part_size,
                direct,
                identity_plane,
                facts,
            } => {
                if let Some(p) = &peer {
                    self.peers.insert(link, p.clone());
                }
                self.book_event(
                    BookEvent::Keyed {
                        link,
                        peer,
                        initiator,
                        part_size,
                        direct,
                        identity_plane,
                        facts,
                        now_ms,
                    },
                    now_ms,
                    &mut out,
                );
            }
            ShapeInput::Offer { link, bytes } => {
                self.book_event(
                    BookEvent::Offer {
                        link,
                        bytes,
                        now_ms,
                    },
                    now_ms,
                    &mut out,
                );
            }
            ShapeInput::Answer { link, bytes } => {
                self.book_event(
                    BookEvent::Answer {
                        link,
                        bytes,
                        now_ms,
                    },
                    now_ms,
                    &mut out,
                );
            }
            ShapeInput::DirectLost { link } => {
                self.book_event(BookEvent::DirectLost { link }, now_ms, &mut out);
            }
            ShapeInput::Closed { link } => {
                self.shapers.remove(&link);
                self.link_wake.remove(&link);
                self.peers.remove(&link);
                self.book_event(BookEvent::Closed { link }, now_ms, &mut out);
            }
            ShapeInput::Tier(tier) => {
                self.book_event(BookEvent::Tier { tier, now_ms }, now_ms, &mut out);
            }
            ShapeInput::Policy(policy) => {
                self.book_event(
                    BookEvent::Policy {
                        policy: *policy,
                        now_ms,
                    },
                    now_ms,
                    &mut out,
                );
            }
            ShapeInput::Seats(seats) => {
                self.book_event(BookEvent::SeatsChanged { seats }, now_ms, &mut out);
            }
            ShapeInput::Enqueue { link, frame, row } => {
                self.enqueue(link, &frame, row.as_ref(), now_ms, &mut out);
            }
            ShapeInput::Cell { link, plaintext } => {
                let Some(s) = self.shapers.get_mut(&link) else {
                    out.push(ShapeOut::Count {
                        token: TOKEN_CELL_UNSHAPED,
                    });
                    return out;
                };
                out.push(ShapeOut::Count {
                    token: cell_tokens(s.agreement().class).1,
                });
                let actions = s.on(ShaperEvent::Cell {
                    plaintext: &plaintext,
                    now_ms,
                });
                self.shaper_actions(link, actions, now_ms, &mut out);
            }
            ShapeInput::Tick => self.tick(now_ms, &mut out),
            ShapeInput::EnqueueOnion { link, frame } => {
                self.enqueue_raw(
                    link,
                    crate::onion::carriage::ONION_LANE,
                    frame,
                    now_ms,
                    &mut out,
                );
            }
        }
        out
    }

    // ----------------------------------------------------------- tick

    fn tick(&mut self, now_ms: u64, out: &mut Vec<ShapeOut>) {
        let mut due: Vec<LinkHandle> = self
            .link_wake
            .iter()
            .filter(|(_, t)| **t <= now_ms)
            .map(|(l, _)| *l)
            .collect();
        due.sort_by_key(|l| l.0);
        for link in due {
            self.link_wake.remove(&link);
            let actions = match self.shapers.get_mut(&link) {
                Some(s) => s.on(ShaperEvent::Tick { now_ms }),
                None => continue,
            };
            self.shaper_actions(link, actions, now_ms, out);
        }
        // The book reads real-idle from the shapers on each wake.
        let mut idle: Vec<(LinkHandle, u64)> = self
            .shapers
            .iter()
            .map(|(l, s)| (*l, s.last_real_ms()))
            .collect();
        idle.sort_by_key(|(l, _)| l.0);
        for (link, last_real_ms) in idle {
            self.book_event(
                BookEvent::RealIdle {
                    link,
                    last_real_ms,
                    now_ms,
                },
                now_ms,
                out,
            );
        }
        if self.book_wake.is_some_and(|t| t <= now_ms) {
            self.book_wake = None;
        }
        self.book_event(BookEvent::Tick { now_ms }, now_ms, out);
    }

    // ------------------------------------------------------- the book

    fn book_event(&mut self, ev: BookEvent, now_ms: u64, out: &mut Vec<ShapeOut>) {
        let actions = self.book.on(ev);
        for a in actions {
            match a {
                BookAction::Send { link, bytes } => out.push(ShapeOut::SendControl { link, bytes }),
                BookAction::BuildReferral {
                    link,
                    candidates,
                    then,
                } => out.push(ShapeOut::BuildReferral {
                    link,
                    candidates,
                    then,
                }),
                BookAction::Shape { link, agreement } => {
                    let rate = agreement.bytes_per_s;
                    let cfg = ShaperConfig {
                        agreement,
                        seed: (self.seed_of)(),
                    };
                    let mut shaper = Shaper::new(cfg);
                    let started = shaper.on(ShaperEvent::Start { now_ms });
                    self.shapers.insert(link, shaper);
                    self.shaper_actions(link, started, now_ms, out);
                    out.push(ShapeOut::Release {
                        link,
                        shaped: true,
                        rate: Some(rate),
                    });
                }
                BookAction::Unshaped { link } => {
                    out.push(ShapeOut::Release {
                        link,
                        shaped: false,
                        rate: None,
                    });
                }
                BookAction::Close { link, token } => {
                    self.shapers.remove(&link);
                    self.link_wake.remove(&link);
                    out.push(ShapeOut::CloseLink { link, token });
                }
                BookAction::ReportSlots {
                    free_slots,
                    inbound_dials,
                } => {
                    let bytes = SlotReport {
                        free_slots,
                        inbound_dials,
                    }
                    .encode()
                    .to_vec();
                    let mut links: Vec<LinkHandle> = self.shapers.keys().copied().collect();
                    links.sort_by_key(|l| l.0);
                    for link in links {
                        self.enqueue_raw(link, CellLane::Contact, bytes.clone(), now_ms, out);
                    }
                }
                BookAction::WakeAt { now_ms: t } => {
                    self.book_wake = Some(self.book_wake.map_or(t, |w| w.min(t)));
                }
                BookAction::Count { token } => out.push(ShapeOut::Count { token }),
            }
        }
    }

    // ------------------------------------------------------- shapers

    fn enqueue(
        &mut self,
        link: LinkHandle,
        frame: &Frame,
        row: Option<&RowFacts>,
        now_ms: u64,
        out: &mut Vec<ShapeOut>,
    ) {
        let one_end = self.book.one_end_shaped_only(link);
        let lane = match carriage_of(frame, row, one_end) {
            Carriage::Lane(l) => l,
            Carriage::NeedsUnshapedLink => {
                out.push(ShapeOut::Refused {
                    link,
                    token: TOKEN_NEEDS_UNSHAPED,
                    retry: false,
                });
                return;
            }
            Carriage::Never => {
                out.push(ShapeOut::Refused {
                    link,
                    token: TOKEN_NEVER_SHAPED,
                    retry: false,
                });
                return;
            }
            Carriage::Refused(token) => {
                out.push(ShapeOut::Refused {
                    link,
                    token,
                    retry: false,
                });
                return;
            }
        };
        match frame.encode() {
            Ok(message) => {
                // A row asked for again while its first copy still waits is
                // not queued twice. Anything else may repeat on purpose.
                let ev = if matches!(frame, Frame::Row { .. }) {
                    ShaperEvent::EnqueueRow { lane, message }
                } else {
                    ShaperEvent::Enqueue { lane, message }
                };
                self.feed(link, ev, now_ms, out);
            }
            Err(_) => out.push(ShapeOut::Refused {
                link,
                token: TOKEN_ENCODE_FAILED,
                retry: false,
            }),
        }
    }

    fn enqueue_raw(
        &mut self,
        link: LinkHandle,
        lane: CellLane,
        message: Vec<u8>,
        now_ms: u64,
        out: &mut Vec<ShapeOut>,
    ) {
        self.feed(link, ShaperEvent::Enqueue { lane, message }, now_ms, out);
    }

    fn feed(
        &mut self,
        link: LinkHandle,
        ev: ShaperEvent<'_>,
        now_ms: u64,
        out: &mut Vec<ShapeOut>,
    ) {
        let Some(s) = self.shapers.get_mut(&link) else {
            out.push(ShapeOut::Refused {
                link,
                token: TOKEN_ENQUEUE_UNSHAPED,
                retry: false,
            });
            return;
        };
        let actions = s.on(ev);
        self.shaper_actions(link, actions, now_ms, out);
    }

    fn shaper_actions(
        &mut self,
        link: LinkHandle,
        actions: Vec<ShaperAction>,
        now_ms: u64,
        out: &mut Vec<ShapeOut>,
    ) {
        for a in actions {
            match a {
                ShaperAction::EmitCell {
                    plaintext, real, ..
                } => {
                    if let Some(s) = self.shapers.get(&link) {
                        out.push(ShapeOut::Count {
                            token: cell_tokens(s.agreement().class).0,
                        });
                    }
                    out.push(ShapeOut::Count {
                        token: if real {
                            TOKEN_CELL_SENT_REAL
                        } else {
                            TOKEN_CELL_SENT_COVER
                        },
                    });
                    out.push(ShapeOut::EmitCell { link, plaintext });
                }
                ShaperAction::Deliver { message } => self.on_message(link, &message, now_ms, out),
                ShaperAction::Refuse { token } => out.push(ShapeOut::Refused {
                    link,
                    token,
                    retry: token == TOKEN_LANE_FULL,
                }),
                ShaperAction::WakeAt { now_ms: t } => {
                    let e = self.link_wake.entry(link).or_insert(t);
                    *e = (*e).min(t);
                }
                ShaperAction::Close { token } => {
                    self.shapers.remove(&link);
                    self.link_wake.remove(&link);
                    self.book_event(BookEvent::Closed { link }, now_ms, out);
                    out.push(ShapeOut::CloseLink { link, token });
                }
                ShaperAction::Count { token } => out.push(ShapeOut::Count { token }),
            }
        }
    }

    /// A whole message from inside a cell: a slot report, or a mesh frame.
    fn on_message(
        &mut self,
        link: LinkHandle,
        message: &[u8],
        now_ms: u64,
        out: &mut Vec<ShapeOut>,
    ) {
        if message.get(..4) == Some(&SLOTS_MAGIC[..]) {
            if let (Ok(r), Some(peer)) = (SlotReport::decode(message), self.peers.get(&link)) {
                let peer = peer.clone();
                self.book_event(
                    BookEvent::PeerSlots {
                        peer,
                        free_slots: r.free_slots,
                        inbound_dials: r.inbound_dials,
                        now_ms,
                    },
                    now_ms,
                    out,
                );
            } else {
                out.push(ShapeOut::Count {
                    token: TOKEN_BAD_MESSAGE,
                });
            }
            return;
        }
        // An onion frame is not a mesh frame: it goes to the onion wire, which
        // decides whether this node relays it.
        if crate::onion::relay::is_onion_frame(message) {
            out.push(ShapeOut::DeliverOnion {
                link,
                frame: message.to_vec(),
            });
            return;
        }
        match Frame::decode(message) {
            Ok(frame) => out.push(ShapeOut::Deliver { link, frame }),
            Err(e) => {
                out.push(ShapeOut::Count { token: e.token() });
                out.push(ShapeOut::CloseLink {
                    link,
                    token: TOKEN_BAD_MESSAGE,
                });
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn facts(lane: RowLane, family: &str, whole_size: u64) -> RowFacts {
        RowFacts {
            lane,
            family: Arc::from(family),
            whole_size,
            bulk_link: false,
        }
    }

    fn chat() -> RowFacts {
        facts(RowLane::Contact, "chat:message", 1)
    }

    fn chat_bulk() -> RowFacts {
        RowFacts {
            bulk_link: true,
            ..chat()
        }
    }

    fn contact() -> RowFacts {
        facts(RowLane::Contact, "key:record", 1)
    }

    fn sync_row() -> RowFacts {
        facts(RowLane::Sync, "scores:x", 1)
    }
    use crate::load_ladder::PeerObligation;
    use crate::mesh::frame::{StatementId, MAX_SEALED_LEN};
    use crate::mesh::shape::BudgetClass;
    use crate::mesh::shape::SHAPED_CELL_BYTES;

    const PART: usize = 1_426;

    fn seed_fn(n: u8) -> SeedFn {
        Arc::new(move || [n; 32])
    }

    fn policy() -> ShapingPolicy {
        ShapingPolicy::for_node(BudgetClass::Server, true, false)
    }

    fn keyed(w: &mut ShapeWire, link: u64, initiator: bool, now: u64) -> Vec<ShapeOut> {
        w.handle(
            ShapeInput::Keyed {
                link: LinkHandle(link),
                peer: Some(PeerRef::new("peer-x")),
                initiator,
                part_size: PART,
                direct: true,
                identity_plane: true,
                facts: PeerFacts {
                    seat: false,
                    obligation: PeerObligation::Ordinary,
                },
            },
            now,
        )
    }

    fn control(outs: &[ShapeOut]) -> Vec<Vec<u8>> {
        outs.iter()
            .filter_map(|o| match o {
                ShapeOut::SendControl { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .collect()
    }

    fn released(outs: &[ShapeOut]) -> Vec<bool> {
        outs.iter()
            .filter_map(|o| match o {
                ShapeOut::Release { shaped, .. } => Some(*shaped),
                _ => None,
            })
            .collect()
    }

    fn cells(outs: &[ShapeOut]) -> Vec<Vec<u8>> {
        outs.iter()
            .filter_map(|o| match o {
                ShapeOut::EmitCell { plaintext, .. } => Some(plaintext.clone()),
                _ => None,
            })
            .collect()
    }

    /// Catches a frame on the wrong lane, or A/V and hello riding a shaped
    /// link.
    #[test]
    fn frames_ride_the_lanes_the_design_names_and_call_and_hello_never_ride() {
        let have = Frame::Have { entries: vec![] };
        assert_eq!(lane_of(&have, None), Some(CellLane::Sync));
        let want = Frame::Want {
            ids: vec![StatementId([1; 32])],
        };
        assert_eq!(lane_of(&want, None), Some(CellLane::Contact));
        let sealed = Frame::SealedAck {
            id: [1; 16],
            status: crate::mesh::frame::SealedStatus::Held,
        };
        assert_eq!(lane_of(&sealed, None), Some(CellLane::Contact));
        let row = Frame::Row {
            row_id: crate::mesh::frame::RowId([1; 32]),
            statement_id: crate::mesh::frame::StatementId([2; 32]),
            statement: Arc::from(vec![1u8]),
        };
        assert_eq!(lane_of(&row, Some(&sync_row())), Some(CellLane::Sync));
        assert_eq!(lane_of(&row, Some(&chat())), Some(CellLane::Contact));
        assert_eq!(lane_of(&row, Some(&contact())), Some(CellLane::Contact));
        assert_eq!(lane_of(&row, None), Some(CellLane::Contact));
        assert_eq!(lane_of(&Frame::Call { bytes: vec![1] }, None), None);
        assert_eq!(lane_of(&Frame::Hello { statements: vec![] }, None), None);
        const { assert!(MAX_SEALED_LEN > 0) };
    }

    /// Catches chat riding a shaped link between two ordinary offering nodes,
    /// and chat not riding when one end is shaped-only (CC 5.4.3).
    #[test]
    fn chat_rides_a_shaped_link_only_when_one_end_is_shaped_only() {
        let row = Frame::Row {
            row_id: crate::mesh::frame::RowId([1; 32]),
            statement_id: crate::mesh::frame::StatementId([2; 32]),
            statement: Arc::from(vec![1u8]),
        };
        // With a bulk link up chat is the bulk session's, not this link's.
        assert_eq!(
            carriage_of(&row, Some(&chat_bulk()), false),
            Carriage::NeedsUnshapedLink
        );
        // With none the pair runs as a 47.0.0 pair does: chat rides the shaped
        // link, and a row over 64 KiB (a large file never crosses it) is
        // refused by name.
        assert_eq!(
            carriage_of(&row, Some(&chat()), false),
            Carriage::Lane(CellLane::Contact)
        );
        // A file's ROW is a row: it crosses a shaped link at any size up to
        // the row limit (its bytes, over 16 KiB, are refused where they are
        // fetched, not here). Over 64 KiB with no bulk link it is refused as
        // any row of the bulk plane is.
        let big = facts(RowLane::Contact, "file:v1", 70_000);
        assert_eq!(
            carriage_of(&row, Some(&big), false),
            Carriage::Refused(TOKEN_REFUSED_NO_BULK)
        );
        let mid = facts(RowLane::Contact, "file:v1", 20_000);
        assert_eq!(
            carriage_of(&row, Some(&mid), false),
            Carriage::Lane(CellLane::Contact)
        );
        assert_eq!(
            carriage_of(&row, Some(&mid), true),
            Carriage::Lane(CellLane::Contact)
        );
        let small = facts(RowLane::Contact, "file:v1", 12_000);
        assert_eq!(
            carriage_of(&row, Some(&small), false),
            Carriage::Lane(CellLane::Contact)
        );
        // Another bulk row (chat) keeps the 64 KiB row threshold.
        let big_chat = facts(RowLane::Contact, "chat:message:v1", 70_000);
        assert_eq!(
            carriage_of(&row, Some(&big_chat), false),
            Carriage::Refused(TOKEN_REFUSED_NO_BULK)
        );
        assert_eq!(
            carriage_of(&row, Some(&chat()), true),
            Carriage::Lane(CellLane::Contact)
        );
        // Identity and consent rows, sync rows and the public set ride either way.
        for one_end in [false, true] {
            assert_eq!(
                carriage_of(&row, Some(&contact()), one_end),
                Carriage::Lane(CellLane::Contact)
            );
            assert_eq!(
                carriage_of(&row, Some(&sync_row()), one_end),
                Carriage::Lane(CellLane::Sync)
            );
            assert_eq!(
                carriage_of(&Frame::Call { bytes: vec![1] }, None, one_end),
                Carriage::Never
            );
        }
        // Through the wire: two ordinary offering nodes refuse chat by name;
        // with a shaped-only end it is queued.
        for (so, want_refused) in [(false, true), (true, false)] {
            let mut pa = policy();
            pa.shaped_only = so;
            let mut a = ShapeWire::new(pa, [1; 32], seed_fn(11));
            let mut b = ShapeWire::new(policy(), [2; 32], seed_fn(22));
            let offer = control(&keyed(&mut a, 1, true, 0)).remove(0);
            keyed(&mut b, 9, false, 0);
            let answer = control(&b.handle(
                ShapeInput::Offer {
                    link: LinkHandle(9),
                    bytes: offer,
                },
                1,
            ))
            .remove(0);
            a.handle(
                ShapeInput::Answer {
                    link: LinkHandle(1),
                    bytes: answer,
                },
                2,
            );
            assert!(a.is_shaped(LinkHandle(1)), "shaped_only {so}");
            let outs = a.handle(
                ShapeInput::Enqueue {
                    link: LinkHandle(1),
                    frame: row.clone(),
                    row: Some(chat_bulk()),
                },
                3,
            );
            let refused = outs.iter().any(|o| {
                matches!(
                    o,
                    ShapeOut::Refused {
                        token: TOKEN_NEEDS_UNSHAPED,
                        retry: false,
                        ..
                    }
                )
            });
            assert_eq!(refused, want_refused, "shaped_only {so}");
        }
    }

    /// Catches a negotiation that does not release both ends shaped, a cell
    /// of a different size, and a frame that does not cross whole.
    #[test]
    fn two_wires_negotiate_shape_and_carry_a_frame_in_equal_cells() {
        let mut a = ShapeWire::new(policy(), [1; 32], seed_fn(11));
        let mut b = ShapeWire::new(policy(), [2; 32], seed_fn(22));
        let offer = control(&keyed(&mut a, 1, true, 0)).remove(0);
        keyed(&mut b, 9, false, 0);
        let outs = b.handle(
            ShapeInput::Offer {
                link: LinkHandle(9),
                bytes: offer,
            },
            1,
        );
        assert_eq!(released(&outs), vec![true]);
        let answer = control(&outs).remove(0);
        let outs = a.handle(
            ShapeInput::Answer {
                link: LinkHandle(1),
                bytes: answer,
            },
            2,
        );
        assert_eq!(released(&outs), vec![true]);
        assert!(a.is_shaped(LinkHandle(1)) && b.is_shaped(LinkHandle(9)));
        // A wants something from B.
        let want = Frame::Want {
            ids: vec![StatementId([7; 32])],
        };
        let outs = a.handle(
            ShapeInput::Enqueue {
                link: LinkHandle(1),
                frame: want.clone(),
                row: None,
            },
            3,
        );
        assert!(
            outs.is_empty(),
            "an enqueue emits nothing by itself: {outs:?}"
        );
        let mut got = None;
        let mut now = 3;
        let mut sizes = Vec::new();
        for _ in 0..10_000 {
            now = a.next_wake().unwrap().min(b.next_wake().unwrap());
            let outs = a.handle(ShapeInput::Tick, now);
            for c in cells(&outs) {
                sizes.push(c.len());
                for o in b.handle(
                    ShapeInput::Cell {
                        link: LinkHandle(9),
                        plaintext: c,
                    },
                    now,
                ) {
                    if let ShapeOut::Deliver { frame, .. } = o {
                        got = Some(frame);
                    }
                }
            }
            let outs = b.handle(ShapeInput::Tick, now);
            for c in cells(&outs) {
                sizes.push(c.len());
            }
            if got.is_some() {
                break;
            }
        }
        assert_eq!(got, Some(want), "the frame never crossed (now {now})");
        assert!(sizes.iter().all(|s| *s == usize::from(SHAPED_CELL_BYTES)));
        assert!(sizes.len() >= 2);
    }

    /// A row the peer asks for again while its first copy waits in the link's
    /// queue is not queued twice; a want may repeat. Catches a wire that hands
    /// rows to the shaper as any other message.
    #[test]
    fn a_row_asked_for_twice_is_queued_once_on_a_shaped_link() {
        let mut a = ShapeWire::new(policy(), [1; 32], seed_fn(11));
        let mut b = ShapeWire::new(policy(), [2; 32], seed_fn(22));
        let offer = control(&keyed(&mut a, 1, true, 0)).remove(0);
        keyed(&mut b, 9, false, 0);
        let outs = b.handle(
            ShapeInput::Offer {
                link: LinkHandle(9),
                bytes: offer,
            },
            1,
        );
        let answer = control(&outs).remove(0);
        a.handle(
            ShapeInput::Answer {
                link: LinkHandle(1),
                bytes: answer,
            },
            2,
        );
        assert!(a.is_shaped(LinkHandle(1)));
        let mut ask = |frame: Frame, row: Option<RowFacts>| {
            let outs = a.handle(
                ShapeInput::Enqueue {
                    link: LinkHandle(1),
                    frame,
                    row,
                },
                3,
            );
            assert!(
                !outs.iter().any(|o| matches!(o, ShapeOut::Refused { .. })),
                "{outs:?}"
            );
            outs.iter()
                .filter(|o| {
                    matches!(o, ShapeOut::Count { token }
                    if *token == crate::mesh::shape::shaper::TOKEN_ROW_STILL_QUEUED)
                })
                .count()
        };
        let row = |n: u8| Frame::Row {
            row_id: crate::mesh::frame::RowId([n; 32]),
            statement_id: StatementId([n; 32]),
            statement: std::sync::Arc::from(&[n; 900][..]),
        };
        assert_eq!(ask(row(1), Some(sync_row())), 0);
        assert_eq!(ask(row(2), Some(sync_row())), 0);
        assert_eq!(ask(row(1), Some(sync_row())), 1);
        let want = Frame::Want {
            ids: vec![StatementId([7; 32])],
        };
        assert_eq!(ask(want.clone(), None) + ask(want, None), 0);
    }

    /// Catches a frame that must not ride being queued, and an enqueue on a
    /// link that is not shaped.
    #[test]
    fn a_call_frame_and_an_unshaped_link_are_refused_by_name() {
        let mut w = ShapeWire::new(policy(), [1; 32], seed_fn(1));
        let outs = w.handle(
            ShapeInput::Enqueue {
                link: LinkHandle(3),
                frame: Frame::Call { bytes: vec![1] },
                row: None,
            },
            0,
        );
        assert_eq!(
            outs,
            vec![ShapeOut::Refused {
                link: LinkHandle(3),
                token: TOKEN_NEVER_SHAPED,
                retry: false
            }]
        );
        let outs = w.handle(
            ShapeInput::Enqueue {
                link: LinkHandle(3),
                frame: Frame::Want { ids: vec![] },
                row: None,
            },
            0,
        );
        assert!(matches!(
            outs[0],
            ShapeOut::Refused {
                token: TOKEN_ENQUEUE_UNSHAPED,
                ..
            }
        ));
        let outs = w.handle(
            ShapeInput::Cell {
                link: LinkHandle(3),
                plaintext: vec![0; 10],
            },
            0,
        );
        assert_eq!(
            outs,
            vec![ShapeOut::Count {
                token: TOKEN_CELL_UNSHAPED
            }]
        );
    }

    /// Catches a path rule that shapes on a guess, a path change that does not
    /// close a shaped link, and an off answer to anything but an offer.
    #[test]
    fn only_one_hop_paths_are_shapeable_and_a_forwarded_path_closes() {
        assert!(is_direct(PathKind::Neighbour) && is_direct(PathKind::Direct));
        assert!(!is_direct(PathKind::Unknown));
        assert!(!is_direct(PathKind::Forwarded { hops: 2 }));
        assert!(path_changed(LinkHandle(1), PathKind::Direct).is_none());
        assert!(matches!(
            path_changed(LinkHandle(1), PathKind::Forwarded { hops: 1 }),
            Some(ShapeInput::DirectLost { .. })
        ));
        let mut a = ShapeWire::new(policy(), [1; 32], seed_fn(1));
        let offer = control(&keyed(&mut a, 1, true, 0)).remove(0);
        let ans = off_answer(&offer).unwrap();
        assert_eq!(ans.len(), 20);
        assert!(off_answer(&ans).is_none(), "an answer is not an offer");
        assert!(off_answer(&[1, 2, 3]).is_none());
    }

    /// Catches a closed link that keeps its shaper or its wake.
    #[test]
    fn a_closed_link_loses_its_shaper_and_its_wake() {
        let mut a = ShapeWire::new(policy(), [1; 32], seed_fn(11));
        let mut b = ShapeWire::new(policy(), [2; 32], seed_fn(22));
        let offer = control(&keyed(&mut a, 1, true, 0)).remove(0);
        keyed(&mut b, 9, false, 0);
        let answer = control(&b.handle(
            ShapeInput::Offer {
                link: LinkHandle(9),
                bytes: offer,
            },
            1,
        ))
        .remove(0);
        a.handle(
            ShapeInput::Answer {
                link: LinkHandle(1),
                bytes: answer,
            },
            2,
        );
        assert!(a.is_shaped(LinkHandle(1)));
        a.handle(
            ShapeInput::Closed {
                link: LinkHandle(1),
            },
            3,
        );
        assert!(!a.is_shaped(LinkHandle(1)));
        assert!(a.link_wake.is_empty());
        assert_eq!(a.room(LinkHandle(1), CellLane::Contact), 0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod plane_tests {

    /// The kernel's answer for every family x shaping x size, and where it
    /// differs from the rule edge kept before (`plane_of`: chat to the bulk
    /// plane between two offering nodes, everything else on the shaped link,
    /// no size or family gate). The kernel decides; the differences are
    /// listed in the job report.
    #[test]
    fn the_kernels_plane_for_every_family_shaping_and_size_and_where_it_left_the_old_rule() {
        use crate::store_port::plane::{
            row_plane, LinkShaping as Ls, PlaneRefusal as Pr, RowPlane as Rp,
        };
        let families = [
            "key:record",
            "chat:message",
            "file:v1",
            "stream:head",
            "delivery_ack:s1",
            "scores:other",
        ];
        let bulk = |f: &str| {
            f.starts_with("chat:")
                || f.starts_with("file:")
                || f == "stream:head"
                || f.starts_with("delivery_ack:")
        };
        let mut differences = Vec::new();
        for f in families {
            // small, larger than a cell, larger than the frame limit
            for size in [1u64, 2_000, 70_000] {
                assert_eq!(row_plane(f, size, Ls::None), Ok(Rp::Single), "{f} {size}");
                // Offering: a bulk family, or anything over 64 KiB, is bulk.
                let want = if bulk(f) || size > 65_536 {
                    Rp::Bulk
                } else {
                    Rp::Row
                };
                let got = row_plane(f, size, Ls::Offering);
                assert_eq!(got, Ok(want), "offering {f} {size}");
                let old = if f == "chat:message" {
                    Rp::Bulk
                } else {
                    Rp::Row
                };
                if got != Ok(old) {
                    differences.push(format!("offering {f} {size}: was {old:?}, now {got:?}"));
                }
                // Shaped-only: every row rides the shaped link up to the frame
                // limit, a file's row among them (kernel 0.6.7: no file arm
                // for rows); a row over the limit is ShapedFrameLimit.
                let want = if size <= 65_600 {
                    Ok(Rp::Row)
                } else {
                    Err(Pr::ShapedFrameLimit)
                };
                let got = row_plane(f, size, Ls::shaped_only());
                assert_eq!(got, want, "shaped-only {f} {size}");
                if got != Ok(Rp::Row) {
                    differences.push(format!("shaped-only {f} {size}: was Row, now {got:?}"));
                }
            }
        }
        // Eleven cells on an offering link (a file, stream head or ack of any
        // size; any other family over 64 KiB) and six on a shaped-only link
        // (everything over the frame limit); nothing else moved.
        assert_eq!(differences.len(), 17, "{differences:#?}");
    }

    /// Would catch a file's bytes crossing a shaped link by the row's rule: the
    /// FETCH of a file's bytes is asked by the file's declared size. On a
    /// shaped-only link over 16 KiB is refused; an offering pair's fetch rides
    /// the bulk link; with no shaping, the one link.
    #[test]
    fn the_bytes_of_a_file_are_asked_by_the_declared_size() {
        use crate::store_port::plane::{
            bytes_plane, bytes_refused_on_shaped, LinkShaping as Ls, PlaneRefusal as Pr,
            RowPlane as Rp,
        };
        assert_eq!(bytes_plane(16_384, Ls::shaped_only()), Ok(Rp::Row));
        assert_eq!(bytes_plane(16_385, Ls::shaped_only()), Err(Pr::TooLarge));
        assert_eq!(bytes_plane(9_000_000, Ls::Offering), Ok(Rp::Bulk));
        assert_eq!(bytes_plane(9_000_000, Ls::None), Ok(Rp::Single));
        assert!(bytes_refused_on_shaped(16_385) && !bytes_refused_on_shaped(16_384));
    }
}
