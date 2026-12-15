//! The codecs of a shaped link: the negotiation message, the fixed-size cell,
//! the slot report and the referral. All integers are big-endian.
//!
//! The cell is exactly `cell_bytes` long whatever it carries, cover included,
//! so no length tells a real cell from a cover cell. The decoder is strict and
//! allocation-bounded: it never allocates from a length field before the
//! field has been checked against its limit and the bytes that remain.

use std::sync::Arc;

use rand::RngCore;
use thiserror::Error;

use super::{
    BudgetClass, CellLane, CELL_HEADER_LEN, MAX_BYTES_PER_S, MAX_ENTRY_ROWS, MAX_REFERRALS,
    MAX_REFERRAL_BYTES, MAX_REFERRAL_STATEMENT, MAX_RHO_MILLI, MAX_SHAPED_MESSAGE, MAX_WINDOW_S,
    MIN_CELL_BYTES, SHAPED_CELL_BYTES,
};
use crate::mesh::frame::{RowId, ID_LEN};

/// Magic of the negotiation message.
pub const OFFER_MAGIC: [u8; 4] = *b"CSHO";
/// Magic of the slot report.
pub const SLOTS_MAGIC: [u8; 4] = *b"CSHC";
/// Magic of the referral.
pub const REFERRAL_MAGIC: [u8; 4] = *b"CSHR";
/// Version byte of each of the three messages.
pub const SHAPE_VERSION: u8 = 0x01;
/// Version byte of a cell.
pub const CELL_VERSION: u8 = 0x01;

/// Exact length of a negotiation message.
pub const OFFER_LEN: usize = 20;
/// Exact length of a slot report.
pub const SLOTS_LEN: usize = 8;

/// Token for a cell that must close the link.
pub const TOKEN_CELL_MALFORMED: &str = "mesh_shape_cell_malformed";
/// Token for a negotiation message that must close the link.
pub const TOKEN_OFFER_MALFORMED: &str = "mesh_shape_offer_malformed";
/// Token for a slot report or referral that must close the link.
pub const TOKEN_CONTROL_MALFORMED: &str = "mesh_shape_control_malformed";

const FLAG_FIRST: u8 = 0b01;
const FLAG_LAST: u8 = 0b10;
const FLAG_SHAPED_ONLY: u8 = 0b01;

const KIND_COVER: u8 = 0x00;
const KIND_DATA: u8 = 0x01;

// ------------------------------------------------------------ negotiation

/// What a negotiation message says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferKind {
    /// The dialler's offer. Wire byte 0.
    Offer,
    /// The responder's answer. Wire byte 1.
    Answer,
    /// The responder refuses the link (past the bound, or under load). Wire
    /// byte 2.
    Refused,
}

/// Which end of the link sent a negotiation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// The end that dialled.
    Dialler,
    /// The end that answered.
    Responder,
}

/// The negotiation message, exactly `OFFER_LEN` bytes.
///
/// Layout: `CSHO`, version, kind, class, flags (bit 0 `shaped_only`),
/// `cell_bytes` u16, `bytes_per_s` u32, `rho_milli` u16, `window_s` u32.
/// When `class` is `Off` the four numbers are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeOffer {
    /// Offer, answer or refusal.
    pub kind: OfferKind,
    /// The class on offer.
    pub class: BudgetClass,
    /// This end requires shaping: it "asks".
    pub shaped_only: bool,
    /// The cell size, `MIN_CELL_BYTES..=SHAPED_CELL_BYTES`, or 0 for `Off`.
    pub cell_bytes: u16,
    /// Bytes per second, `1..=MAX_BYTES_PER_S`, or 0 for `Off`.
    pub bytes_per_s: u32,
    /// The real-cell share in thousandths, `1..=1000`, or 0 for `Off`.
    pub rho_milli: u16,
    /// The budget window in seconds, `1..=MAX_WINDOW_S`, or 0 for `Off`.
    pub window_s: u32,
}

/// Why a negotiation message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OfferError {
    /// The length is not `OFFER_LEN`.
    #[error("shape offer has the wrong length")]
    WrongLength,
    /// The magic is not `CSHO`.
    #[error("shape offer magic is unknown")]
    BadMagic,
    /// The version byte is not 1.
    #[error("shape offer version is unknown")]
    BadVersion,
    /// The kind byte is not 0, 1 or 2.
    #[error("shape offer kind is unknown")]
    BadKind,
    /// The kind may not come from this end of the link.
    #[error("shape offer kind came from the wrong end")]
    WrongDirection,
    /// The class byte is not 0 to 5.
    #[error("shape offer class is unknown")]
    BadClass,
    /// A reserved flag bit is set.
    #[error("shape offer sets a reserved flag")]
    ReservedFlag,
    /// A number is outside its range for this class.
    #[error("shape offer field {field} is out of range")]
    OutOfRange {
        /// Which field.
        field: &'static str,
    },
}

impl OfferError {
    /// A stable lowercase token for telemetry: the link closes.
    pub const fn token(&self) -> &'static str {
        TOKEN_OFFER_MALFORMED
    }
}

impl ShapeOffer {
    /// An offer of no shaping.
    pub const fn off(kind: OfferKind) -> Self {
        Self {
            kind,
            class: BudgetClass::Off,
            shaped_only: false,
            cell_bytes: 0,
            bytes_per_s: 0,
            rho_milli: 0,
            window_s: 0,
        }
    }

    fn check(&self) -> Result<(), OfferError> {
        if self.class == BudgetClass::Off {
            if self.cell_bytes != 0 {
                return Err(OfferError::OutOfRange {
                    field: "cell_bytes",
                });
            }
            if self.bytes_per_s != 0 {
                return Err(OfferError::OutOfRange {
                    field: "bytes_per_s",
                });
            }
            if self.rho_milli != 0 {
                return Err(OfferError::OutOfRange { field: "rho_milli" });
            }
            if self.window_s != 0 {
                return Err(OfferError::OutOfRange { field: "window_s" });
            }
            return Ok(());
        }
        if !(MIN_CELL_BYTES..=SHAPED_CELL_BYTES).contains(&self.cell_bytes) {
            return Err(OfferError::OutOfRange {
                field: "cell_bytes",
            });
        }
        if !(1..=MAX_BYTES_PER_S).contains(&self.bytes_per_s) {
            return Err(OfferError::OutOfRange {
                field: "bytes_per_s",
            });
        }
        if !(1..=MAX_RHO_MILLI).contains(&self.rho_milli) {
            return Err(OfferError::OutOfRange { field: "rho_milli" });
        }
        if !(1..=MAX_WINDOW_S).contains(&self.window_s) {
            return Err(OfferError::OutOfRange { field: "window_s" });
        }
        Ok(())
    }

    /// Encode. Refuses a value `decode` would refuse.
    pub fn encode(&self) -> Result<[u8; OFFER_LEN], OfferError> {
        self.check()?;
        let mut out = [0u8; OFFER_LEN];
        out[0..4].copy_from_slice(&OFFER_MAGIC);
        out[4] = SHAPE_VERSION;
        out[5] = match self.kind {
            OfferKind::Offer => 0,
            OfferKind::Answer => 1,
            OfferKind::Refused => 2,
        };
        out[6] = self.class.byte();
        out[7] = if self.shaped_only {
            FLAG_SHAPED_ONLY
        } else {
            0
        };
        out[8..10].copy_from_slice(&self.cell_bytes.to_be_bytes());
        out[10..14].copy_from_slice(&self.bytes_per_s.to_be_bytes());
        out[14..16].copy_from_slice(&self.rho_milli.to_be_bytes());
        out[16..20].copy_from_slice(&self.window_s.to_be_bytes());
        Ok(out)
    }

    /// Decode one message sent by `from`. Kind 0 comes only from the dialler;
    /// kinds 1 and 2 only from the responder.
    pub fn decode(bytes: &[u8], from: Sender) -> Result<Self, OfferError> {
        let b: &[u8; OFFER_LEN] = bytes.try_into().map_err(|_| OfferError::WrongLength)?;
        if b[0..4] != OFFER_MAGIC {
            return Err(OfferError::BadMagic);
        }
        if b[4] != SHAPE_VERSION {
            return Err(OfferError::BadVersion);
        }
        let kind = match b[5] {
            0 => OfferKind::Offer,
            1 => OfferKind::Answer,
            2 => OfferKind::Refused,
            _ => return Err(OfferError::BadKind),
        };
        let allowed = match kind {
            OfferKind::Offer => from == Sender::Dialler,
            OfferKind::Answer | OfferKind::Refused => from == Sender::Responder,
        };
        if !allowed {
            return Err(OfferError::WrongDirection);
        }
        let class = BudgetClass::from_byte(b[6]).ok_or(OfferError::BadClass)?;
        if b[7] & !FLAG_SHAPED_ONLY != 0 {
            return Err(OfferError::ReservedFlag);
        }
        let offer = Self {
            kind,
            class,
            shaped_only: b[7] & FLAG_SHAPED_ONLY != 0,
            cell_bytes: u16::from_be_bytes([b[8], b[9]]),
            bytes_per_s: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            rho_milli: u16::from_be_bytes([b[14], b[15]]),
            window_s: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
        };
        offer.check()?;
        Ok(offer)
    }
}

// ------------------------------------------------------------------ cell

/// One piece of a message inside a cell.
///
/// Layout: lane u8, flags u8 (bit 0 first, bit 1 last; a whole message sets
/// both), payload length u16, then `total` u32 only when `first && !last`,
/// then the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The lane the message rides.
    pub lane: CellLane,
    /// This is the first piece of its message.
    pub first: bool,
    /// This is the last piece of its message.
    pub last: bool,
    /// The message's full length. `Some` exactly when `first && !last`.
    pub total: Option<u32>,
    /// This piece, never empty.
    pub payload: Vec<u8>,
}

impl Segment {
    /// A whole message in one segment.
    pub fn whole(lane: CellLane, payload: Vec<u8>) -> Self {
        Self {
            lane,
            first: true,
            last: true,
            total: None,
            payload,
        }
    }

    /// Bytes this segment takes in a cell.
    pub fn wire_len(&self) -> usize {
        segment_overhead(self.first && !self.last).saturating_add(self.payload.len())
    }
}

/// Bytes a segment's header takes: 4, plus 4 for the total of a first piece
/// that is not also the last.
pub const fn segment_overhead(first_not_last: bool) -> usize {
    if first_not_last {
        8
    } else {
        4
    }
}

/// What a cell carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapedCell {
    /// Nothing: a cell sent so the schedule has no gaps.
    Cover,
    /// One or more segments, at least one.
    Data(Vec<Segment>),
}

/// Why a cell was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CellError {
    /// The cell is not exactly `cell_bytes` long.
    #[error("shaped cell has the wrong length")]
    WrongLength,
    /// The cell size is outside `MIN_CELL_BYTES..=SHAPED_CELL_BYTES`.
    #[error("shaped cell size is not allowed")]
    BadCellSize,
    /// The kind byte is not 0 or 1.
    #[error("shaped cell kind is unknown")]
    BadKind,
    /// The version byte is not 1.
    #[error("shaped cell version is unknown")]
    BadVersion,
    /// `used` is past the cell, nonzero in cover, or zero in a data cell.
    #[error("shaped cell used length is not allowed")]
    BadUsed,
    /// A segment runs past `used`, or bytes are left that no segment owns.
    #[error("shaped cell segment runs past the used bytes")]
    SegmentPastUsed,
    /// The lane byte is not 0 or 1.
    #[error("shaped cell lane is unknown")]
    BadLane,
    /// A reserved flag bit is set, or neither first nor last is set when
    /// the segment is the first of nothing: see `ContinuationFlags`.
    #[error("shaped cell segment flags are not allowed")]
    BadFlags,
    /// A segment payload is empty.
    #[error("shaped cell segment is empty")]
    EmptySegment,
    /// A message total is zero, over `MAX_SHAPED_MESSAGE`, or not larger than
    /// the first piece.
    #[error("shaped cell message total is not allowed")]
    BadTotal,
    /// A piece arrived with no message open on its lane.
    #[error("shaped cell continues a message that is not open")]
    NothingOpen,
    /// A first piece arrived while a message on its lane is open.
    #[error("shaped cell starts a message while one is open")]
    AlreadyOpen,
    /// A message got more bytes than its total.
    #[error("shaped cell message is longer than its total")]
    PastTotal,
    /// A message ended with fewer bytes than its total.
    #[error("shaped cell message is shorter than its total")]
    ShortOfTotal,
    /// An encode was asked for no segments, or segments that do not fit.
    #[error("shaped cell segments do not fit")]
    DoesNotFit,
}

impl CellError {
    /// A stable lowercase token for telemetry: the link closes.
    pub const fn token(&self) -> &'static str {
        TOKEN_CELL_MALFORMED
    }
}

fn check_cell_size(cell_bytes: u16) -> Result<usize, CellError> {
    if !(MIN_CELL_BYTES..=SHAPED_CELL_BYTES).contains(&cell_bytes) {
        return Err(CellError::BadCellSize);
    }
    Ok(usize::from(cell_bytes))
}

/// Bytes of a cell of `cell_bytes` that segments may use.
pub const fn cell_capacity(cell_bytes: u16) -> usize {
    (cell_bytes as usize).saturating_sub(CELL_HEADER_LEN)
}

impl ShapedCell {
    /// Encode into exactly `cell_bytes` bytes. The header is fixed and the
    /// rest of the cell past the segments is filled from `pad`, so a cover
    /// cell never repeats.
    pub fn encode<R: RngCore + ?Sized>(
        &self,
        cell_bytes: u16,
        pad: &mut R,
    ) -> Result<Vec<u8>, CellError> {
        let size = check_cell_size(cell_bytes)?;
        let mut out = Vec::with_capacity(size);
        match self {
            ShapedCell::Cover => {
                out.push(KIND_COVER);
                out.push(CELL_VERSION);
                out.extend_from_slice(&0u16.to_be_bytes());
            }
            ShapedCell::Data(segments) => {
                if segments.is_empty() {
                    return Err(CellError::DoesNotFit);
                }
                out.push(KIND_DATA);
                out.push(CELL_VERSION);
                out.extend_from_slice(&[0, 0]);
                for s in segments {
                    put_segment(&mut out, s)?;
                }
                let used = out.len().saturating_sub(CELL_HEADER_LEN);
                if out.len() > size {
                    return Err(CellError::DoesNotFit);
                }
                let used = u16::try_from(used).map_err(|_| CellError::DoesNotFit)?;
                out[2..4].copy_from_slice(&used.to_be_bytes());
            }
        }
        let at = out.len();
        out.resize(size, 0);
        pad.fill_bytes(&mut out[at..]);
        Ok(out)
    }

    /// Decode exactly one cell of `cell_bytes` bytes. The pad is not checked:
    /// it is random.
    pub fn decode(bytes: &[u8], cell_bytes: u16) -> Result<Self, CellError> {
        let size = check_cell_size(cell_bytes)?;
        if bytes.len() != size {
            return Err(CellError::WrongLength);
        }
        let kind = bytes[0];
        if kind != KIND_COVER && kind != KIND_DATA {
            return Err(CellError::BadKind);
        }
        if bytes[1] != CELL_VERSION {
            return Err(CellError::BadVersion);
        }
        let used = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if used > size - CELL_HEADER_LEN {
            return Err(CellError::BadUsed);
        }
        if kind == KIND_COVER {
            return if used == 0 {
                Ok(ShapedCell::Cover)
            } else {
                Err(CellError::BadUsed)
            };
        }
        if used == 0 {
            return Err(CellError::BadUsed);
        }
        let body = &bytes[CELL_HEADER_LEN..CELL_HEADER_LEN + used];
        let mut rest = body;
        let mut segments = Vec::new();
        while !rest.is_empty() {
            let (seg, after) = take_segment(rest)?;
            segments.push(seg);
            rest = after;
        }
        Ok(ShapedCell::Data(segments))
    }
}

fn put_segment(out: &mut Vec<u8>, s: &Segment) -> Result<(), CellError> {
    if s.payload.is_empty() {
        return Err(CellError::EmptySegment);
    }
    let len = u16::try_from(s.payload.len()).map_err(|_| CellError::DoesNotFit)?;
    let first_not_last = s.first && !s.last;
    match (first_not_last, s.total) {
        (true, Some(t)) => {
            let t = check_total(t, s.payload.len())?;
            let _ = t;
        }
        (false, None) => {}
        _ => return Err(CellError::BadTotal),
    }
    out.push(s.lane.byte());
    out.push((if s.first { FLAG_FIRST } else { 0 }) | (if s.last { FLAG_LAST } else { 0 }));
    out.extend_from_slice(&len.to_be_bytes());
    if let Some(t) = s.total {
        out.extend_from_slice(&t.to_be_bytes());
    }
    out.extend_from_slice(&s.payload);
    Ok(())
}

/// A total must be at most `MAX_SHAPED_MESSAGE` and larger than the first piece.
fn check_total(total: u32, first_len: usize) -> Result<usize, CellError> {
    let t = usize::try_from(total).map_err(|_| CellError::BadTotal)?;
    if t == 0 || t > MAX_SHAPED_MESSAGE || t <= first_len {
        return Err(CellError::BadTotal);
    }
    Ok(t)
}

fn take_segment(rest: &[u8]) -> Result<(Segment, &[u8]), CellError> {
    let head = rest.get(..4).ok_or(CellError::SegmentPastUsed)?;
    let lane = CellLane::from_byte(head[0]).ok_or(CellError::BadLane)?;
    let flags = head[1];
    if flags & !(FLAG_FIRST | FLAG_LAST) != 0 {
        return Err(CellError::BadFlags);
    }
    let first = flags & FLAG_FIRST != 0;
    let last = flags & FLAG_LAST != 0;
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if len == 0 {
        return Err(CellError::EmptySegment);
    }
    let mut after = &rest[4..];
    let total = if first && !last {
        let t = after.get(..4).ok_or(CellError::SegmentPastUsed)?;
        let t = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
        after = &after[4..];
        check_total(t, len)?;
        Some(t)
    } else {
        None
    };
    let payload = after.get(..len).ok_or(CellError::SegmentPastUsed)?;
    Ok((
        Segment {
            lane,
            first,
            last,
            total,
            payload: payload.to_vec(),
        },
        &after[len..],
    ))
}

// ------------------------------------------------------------ reassembly

#[derive(Default)]
struct Open {
    total: usize,
    buf: Vec<u8>,
}

/// Puts the pieces of messages back together, one open message per lane, each
/// at most `MAX_SHAPED_MESSAGE` bytes. Memory is therefore bounded by two
/// messages however a peer behaves.
#[derive(Default)]
pub struct Reassembler {
    open: [Option<Open>; 2],
}

impl std::fmt::Debug for Reassembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reassembler")
            .field(
                "open_lanes",
                &self.open.iter().filter(|o| o.is_some()).count(),
            )
            .finish()
    }
}

impl Reassembler {
    /// An empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held in open messages.
    pub fn buffered(&self) -> usize {
        self.open.iter().flatten().map(|o| o.buf.len()).sum()
    }

    /// Take one segment. Returns the whole message when this segment ends it.
    /// An error means the peer broke the rules and the link closes.
    pub fn push(&mut self, seg: &Segment) -> Result<Option<(CellLane, Vec<u8>)>, CellError> {
        let slot = self
            .open
            .get_mut(seg.lane.index())
            .ok_or(CellError::BadLane)?;
        if seg.first {
            if slot.is_some() {
                return Err(CellError::AlreadyOpen);
            }
            if seg.last {
                return Ok(Some((seg.lane, seg.payload.clone())));
            }
            let total = seg
                .total
                .map(|t| check_total(t, seg.payload.len()))
                .transpose()?
                .ok_or(CellError::BadTotal)?;
            *slot = Some(Open {
                total,
                buf: seg.payload.clone(),
            });
            return Ok(None);
        }
        let open = slot.as_mut().ok_or(CellError::NothingOpen)?;
        let new_len = open.buf.len().saturating_add(seg.payload.len());
        if new_len > open.total {
            return Err(CellError::PastTotal);
        }
        open.buf.extend_from_slice(&seg.payload);
        if seg.last {
            if new_len != open.total {
                return Err(CellError::ShortOfTotal);
            }
            let done = slot.take().map(|o| o.buf).unwrap_or_default();
            return Ok(Some((seg.lane, done)));
        }
        Ok(None)
    }
}

// --------------------------------------------------------------- control

/// Why a slot report or referral was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ControlError {
    /// The buffer ends before the message does, or has bytes after it.
    #[error("shape control message has the wrong length")]
    WrongLength,
    /// The magic is not the expected one.
    #[error("shape control message magic is unknown")]
    BadMagic,
    /// The version byte is not 1.
    #[error("shape control message version is unknown")]
    BadVersion,
    /// A count is over its limit or a required count is zero.
    #[error("shape control message field {field} is out of range")]
    OutOfRange {
        /// Which field.
        field: &'static str,
    },
    /// A statement is empty.
    #[error("shape control message has an empty statement")]
    EmptyStatement,
    /// The message is over `MAX_REFERRAL_BYTES`.
    #[error("shape referral is over its size limit")]
    TooLarge,
}

impl ControlError {
    /// A stable lowercase token for telemetry: the link closes.
    pub const fn token(&self) -> &'static str {
        TOKEN_CONTROL_MALFORMED
    }
}

/// The slot report: exactly `SLOTS_LEN` bytes, `CSHC`, version, `free_slots`
/// u8, `inbound_dials` u16. Sent inside cells on the contact lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotReport {
    /// Shaped links this node can still take.
    pub free_slots: u8,
    /// Unsolicited inbound dials in the last hour, saturating.
    pub inbound_dials: u16,
}

impl SlotReport {
    /// Encode.
    pub fn encode(&self) -> [u8; SLOTS_LEN] {
        let mut out = [0u8; SLOTS_LEN];
        out[0..4].copy_from_slice(&SLOTS_MAGIC);
        out[4] = SHAPE_VERSION;
        out[5] = self.free_slots;
        out[6..8].copy_from_slice(&self.inbound_dials.to_be_bytes());
        out
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        let b: &[u8; SLOTS_LEN] = bytes.try_into().map_err(|_| ControlError::WrongLength)?;
        if b[0..4] != SLOTS_MAGIC {
            return Err(ControlError::BadMagic);
        }
        if b[4] != SHAPE_VERSION {
            return Err(ControlError::BadVersion);
        }
        Ok(Self {
            free_slots: b[5],
            inbound_dials: u16::from_be_bytes([b[6], b[7]]),
        })
    }
}

/// One node a referral names: its slots and its signed rows (its key record,
/// then its route row), as opaque statements the store verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferralEntry {
    /// Shaped links the node reports free.
    pub free_slots: u8,
    /// Unsolicited inbound dials the node reports for the last hour.
    pub inbound_dials: u16,
    /// One to `MAX_ENTRY_ROWS` rows, each statement one to
    /// `MAX_REFERRAL_STATEMENT` bytes.
    pub rows: Vec<(RowId, Arc<[u8]>)>,
}

/// The referral sent just before a refusal.
///
/// Layout: `CSHR`, version, count u8 (0 to 3), then per entry `free_slots` u8,
/// `inbound_dials` u16, n u8 (1 to 8), and n times `row_id[32]`, len u32,
/// statement. At most `MAX_REFERRAL_BYTES` in all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Referral {
    /// At most `MAX_REFERRALS` entries.
    pub entries: Vec<ReferralEntry>,
}

const REFERRAL_HEAD: usize = 6;

#[cfg(test)]
fn entry_len(e: &ReferralEntry) -> usize {
    4usize.saturating_add(
        e.rows
            .iter()
            .map(|(_, s)| ID_LEN + 4 + s.len())
            .fold(0usize, usize::saturating_add),
    )
}

impl Referral {
    /// Encode, dropping entries from the end until the message fits
    /// `MAX_REFERRALS` and `max_len` (itself at most `MAX_REFERRAL_BYTES`);
    /// never a frame cut in the middle of an entry. Returns the bytes and how
    /// many entries were kept. An entry that is itself malformed is an error.
    #[cfg(test)]
    pub fn encode_within(&self, max_len: usize) -> Result<(Vec<u8>, usize), ControlError> {
        let max_len = max_len.min(MAX_REFERRAL_BYTES);
        for e in &self.entries {
            if e.rows.is_empty() || e.rows.len() > MAX_ENTRY_ROWS {
                return Err(ControlError::OutOfRange { field: "rows" });
            }
            for (_, s) in &e.rows {
                if s.is_empty() {
                    return Err(ControlError::EmptyStatement);
                }
                if s.len() > MAX_REFERRAL_STATEMENT {
                    return Err(ControlError::OutOfRange { field: "statement" });
                }
            }
        }
        let mut kept = 0usize;
        let mut total = REFERRAL_HEAD;
        for e in self.entries.iter().take(MAX_REFERRALS) {
            let next = total.saturating_add(entry_len(e));
            if next > max_len {
                break;
            }
            total = next;
            kept += 1;
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&REFERRAL_MAGIC);
        out.push(SHAPE_VERSION);
        out.push(u8::try_from(kept).map_err(|_| ControlError::OutOfRange { field: "count" })?);
        for e in self.entries.iter().take(kept) {
            out.push(e.free_slots);
            out.extend_from_slice(&e.inbound_dials.to_be_bytes());
            out.push(
                u8::try_from(e.rows.len())
                    .map_err(|_| ControlError::OutOfRange { field: "rows" })?,
            );
            for (id, s) in &e.rows {
                out.extend_from_slice(&id.0);
                let len = u32::try_from(s.len())
                    .map_err(|_| ControlError::OutOfRange { field: "statement" })?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(s);
            }
        }
        Ok((out, kept))
    }

    /// Decode exactly one referral.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() > MAX_REFERRAL_BYTES {
            return Err(ControlError::TooLarge);
        }
        let mut rest = bytes;
        let head = take(&mut rest, REFERRAL_HEAD)?;
        if head[0..4] != REFERRAL_MAGIC {
            return Err(ControlError::BadMagic);
        }
        if head[4] != SHAPE_VERSION {
            return Err(ControlError::BadVersion);
        }
        let count = usize::from(head[5]);
        if count > MAX_REFERRALS {
            return Err(ControlError::OutOfRange { field: "count" });
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let hd = take(&mut rest, 4)?;
            let count_rows = usize::from(hd[3]);
            if count_rows == 0 || count_rows > MAX_ENTRY_ROWS {
                return Err(ControlError::OutOfRange { field: "rows" });
            }
            let mut rows = Vec::with_capacity(count_rows);
            for _ in 0..count_rows {
                let id: [u8; ID_LEN] = take(&mut rest, ID_LEN)?
                    .try_into()
                    .map_err(|_| ControlError::WrongLength)?;
                let lb = take(&mut rest, 4)?;
                let len = usize::try_from(u32::from_be_bytes([lb[0], lb[1], lb[2], lb[3]]))
                    .map_err(|_| ControlError::OutOfRange { field: "statement" })?;
                if len == 0 {
                    return Err(ControlError::EmptyStatement);
                }
                if len > MAX_REFERRAL_STATEMENT {
                    return Err(ControlError::OutOfRange { field: "statement" });
                }
                let stmt = take(&mut rest, len)?;
                rows.push((RowId(id), Arc::from(stmt)));
            }
            entries.push(ReferralEntry {
                free_slots: hd[0],
                inbound_dials: u16::from_be_bytes([hd[1], hd[2]]),
                rows,
            });
        }
        if !rest.is_empty() {
            return Err(ControlError::WrongLength);
        }
        Ok(Self { entries })
    }
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], ControlError> {
    let head = r.get(..n).ok_or(ControlError::WrongLength)?;
    *r = r.get(n..).ok_or(ControlError::WrongLength)?;
    Ok(head)
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([7u8; 32])
    }

    fn good_offer() -> ShapeOffer {
        ShapeOffer {
            kind: OfferKind::Offer,
            class: BudgetClass::Home,
            shaped_only: true,
            cell_bytes: 1_400,
            bytes_per_s: 2_800,
            rho_milli: 500,
            window_s: 600,
        }
    }

    /// Catches a change in the wire layout of the negotiation message.
    #[test]
    fn the_offer_has_exact_golden_bytes() {
        let bytes = good_offer().encode().unwrap();
        let golden: Vec<u8> = [
            &b"CSHO"[..],
            &[0x01, 0x00, 0x03, 0x01],
            &1_400u16.to_be_bytes(),
            &2_800u32.to_be_bytes(),
            &500u16.to_be_bytes(),
            &600u32.to_be_bytes(),
        ]
        .concat();
        assert_eq!(bytes.to_vec(), golden);
        assert_eq!(golden.len(), OFFER_LEN);
        let off = ShapeOffer::off(OfferKind::Answer).encode().unwrap();
        assert_eq!(
            off.to_vec(),
            [&b"CSHO"[..], &[0x01, 0x01, 0x00, 0x00], &[0u8; 12]].concat()
        );
    }

    /// Test 1. Catches an offer that does not survive a round trip, or any
    /// field that is let through out of range.
    #[test]
    fn an_offer_round_trips_and_every_field_out_of_range_is_refused_by_name() {
        for kind in [OfferKind::Offer, OfferKind::Answer, OfferKind::Refused] {
            for class in [
                BudgetClass::PhoneCellular,
                BudgetClass::PhoneWifi,
                BudgetClass::Home,
                BudgetClass::Server,
                BudgetClass::Seat,
            ] {
                let o = ShapeOffer {
                    kind,
                    class,
                    ..good_offer()
                };
                let from = if kind == OfferKind::Offer {
                    Sender::Dialler
                } else {
                    Sender::Responder
                };
                assert_eq!(ShapeOffer::decode(&o.encode().unwrap(), from).unwrap(), o);
            }
            let o = ShapeOffer::off(kind);
            let from = if kind == OfferKind::Offer {
                Sender::Dialler
            } else {
                Sender::Responder
            };
            assert_eq!(ShapeOffer::decode(&o.encode().unwrap(), from).unwrap(), o);
        }
        let base = good_offer().encode().unwrap();
        let bad = |at: usize, v: &[u8], want: OfferError| {
            let mut b = base;
            b[at..at + v.len()].copy_from_slice(v);
            assert_eq!(ShapeOffer::decode(&b, Sender::Dialler), Err(want), "{at}");
        };
        bad(0, b"XSHO", OfferError::BadMagic);
        bad(4, &[2], OfferError::BadVersion);
        bad(5, &[3], OfferError::BadKind);
        bad(6, &[6], OfferError::BadClass);
        bad(7, &[0b10], OfferError::ReservedFlag);
        bad(7, &[0b11], OfferError::ReservedFlag);
        let range = |field| OfferError::OutOfRange { field };
        bad(8, &95u16.to_be_bytes(), range("cell_bytes"));
        bad(8, &1_401u16.to_be_bytes(), range("cell_bytes"));
        bad(10, &0u32.to_be_bytes(), range("bytes_per_s"));
        bad(
            10,
            &(MAX_BYTES_PER_S + 1).to_be_bytes(),
            range("bytes_per_s"),
        );
        bad(14, &0u16.to_be_bytes(), range("rho_milli"));
        bad(14, &1_001u16.to_be_bytes(), range("rho_milli"));
        bad(16, &0u32.to_be_bytes(), range("window_s"));
        bad(16, &(MAX_WINDOW_S + 1).to_be_bytes(), range("window_s"));
        // The edges are allowed.
        let mut edge = good_offer();
        edge.cell_bytes = MIN_CELL_BYTES;
        edge.bytes_per_s = MAX_BYTES_PER_S;
        edge.rho_milli = 1;
        edge.window_s = MAX_WINDOW_S;
        assert!(ShapeOffer::decode(&edge.encode().unwrap(), Sender::Dialler).is_ok());
        // Off carries zeros, nothing else.
        let mut off = ShapeOffer::off(OfferKind::Offer).encode().unwrap();
        for at in [8usize, 10, 14, 16] {
            let mut b = off;
            b[at + if at == 8 || at == 14 { 1 } else { 3 }] = 1;
            assert!(matches!(
                ShapeOffer::decode(&b, Sender::Dialler),
                Err(OfferError::OutOfRange { .. })
            ));
        }
        off[7] = 1;
        assert!(ShapeOffer::decode(&off, Sender::Dialler).is_ok());
        // Length.
        for len in [0usize, 19, 21] {
            let b = vec![0u8; len];
            assert_eq!(
                ShapeOffer::decode(&b, Sender::Dialler),
                Err(OfferError::WrongLength)
            );
        }
        assert_eq!(OfferError::BadKind.token(), TOKEN_OFFER_MALFORMED);
    }

    /// Catches a dialler that accepts an answer, or a responder an offer.
    #[test]
    fn an_offer_kind_is_accepted_only_from_the_end_that_may_send_it() {
        let offer = good_offer().encode().unwrap();
        assert_eq!(
            ShapeOffer::decode(&offer, Sender::Responder),
            Err(OfferError::WrongDirection)
        );
        for k in [OfferKind::Answer, OfferKind::Refused] {
            let b = ShapeOffer {
                kind: k,
                ..good_offer()
            }
            .encode()
            .unwrap();
            assert_eq!(
                ShapeOffer::decode(&b, Sender::Dialler),
                Err(OfferError::WrongDirection)
            );
            assert!(ShapeOffer::decode(&b, Sender::Responder).is_ok());
        }
    }

    fn seg(lane: CellLane, n: usize) -> Segment {
        Segment::whole(lane, vec![0xA5; n])
    }

    /// Catches a change in the wire layout of a cell.
    #[test]
    fn a_cell_has_exact_golden_bytes() {
        struct Zero;
        impl RngCore for Zero {
            fn next_u32(&mut self) -> u32 {
                0
            }
            fn next_u64(&mut self) -> u64 {
                0
            }
            fn fill_bytes(&mut self, d: &mut [u8]) {
                d.fill(0xEE);
            }
            fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand::Error> {
                d.fill(0xEE);
                Ok(())
            }
        }
        let cell = ShapedCell::Data(vec![
            Segment::whole(CellLane::Contact, vec![1, 2]),
            Segment {
                lane: CellLane::Sync,
                first: true,
                last: false,
                total: Some(10),
                payload: vec![3, 4, 5],
            },
            Segment {
                lane: CellLane::Sync,
                first: false,
                last: true,
                total: None,
                payload: vec![6],
            },
        ]);
        let b = cell.encode(MIN_CELL_BYTES, &mut Zero).unwrap();
        let used = (4 + 2) + (8 + 3) + (4 + 1);
        let mut golden = vec![0x01, 0x01, 0x00, u8::try_from(used).unwrap()];
        golden.extend_from_slice(&[0, 0b11, 0, 2, 1, 2]);
        golden.extend_from_slice(&[1, 0b01, 0, 3, 0, 0, 0, 10, 3, 4, 5]);
        golden.extend_from_slice(&[1, 0b10, 0, 1, 6]);
        golden.resize(usize::from(MIN_CELL_BYTES), 0xEE);
        assert_eq!(b, golden);
        assert_eq!(ShapedCell::decode(&b, MIN_CELL_BYTES).unwrap(), cell);
        let c = ShapedCell::Cover.encode(MIN_CELL_BYTES, &mut Zero).unwrap();
        let mut golden = vec![0x00, 0x01, 0, 0];
        golden.resize(usize::from(MIN_CELL_BYTES), 0xEE);
        assert_eq!(c, golden);
    }

    /// Test 2. Catches a cell whose length depends on what it carries: a real
    /// cell and a cover cell must be the same length at every payload size.
    #[test]
    fn a_cell_is_exactly_cell_bytes_whether_it_is_cover_one_segment_or_many() {
        let mut r = rng();
        for cell_bytes in [MIN_CELL_BYTES, 500, SHAPED_CELL_BYTES] {
            let size = usize::from(cell_bytes);
            let cap = cell_capacity(cell_bytes);
            let cover = ShapedCell::Cover.encode(cell_bytes, &mut r).unwrap();
            assert_eq!(cover.len(), size);
            // One whole segment at every payload length that fits.
            for n in 1..=(cap - 4) {
                let c = ShapedCell::Data(vec![seg(CellLane::Sync, n)]);
                let b = c.encode(cell_bytes, &mut r).unwrap();
                assert_eq!(b.len(), size, "payload {n}");
                assert_eq!(ShapedCell::decode(&b, cell_bytes).unwrap(), c);
            }
            // Many small segments.
            let many = ShapedCell::Data(
                (0..(cap / 5).min(40))
                    .map(|i| {
                        seg(
                            if i % 2 == 0 {
                                CellLane::Contact
                            } else {
                                CellLane::Sync
                            },
                            1,
                        )
                    })
                    .collect(),
            );
            let b = many.encode(cell_bytes, &mut r).unwrap();
            assert_eq!(b.len(), size);
            assert_eq!(ShapedCell::decode(&b, cell_bytes).unwrap(), many);
            // A payload one byte too long does not fit and is refused, never
            // grown.
            let big = ShapedCell::Data(vec![seg(CellLane::Sync, cap - 4 + 1)]);
            assert_eq!(big.encode(cell_bytes, &mut r), Err(CellError::DoesNotFit));
        }
        // Cover cells never repeat their pad.
        let a = ShapedCell::Cover.encode(SHAPED_CELL_BYTES, &mut r).unwrap();
        let b = ShapedCell::Cover.encode(SHAPED_CELL_BYTES, &mut r).unwrap();
        assert_ne!(a, b);
        assert_eq!(a[..4], b[..4]);
    }

    /// Catches a decoder that accepts a cell of the wrong size or header.
    #[test]
    fn a_cell_of_the_wrong_size_kind_version_or_used_is_refused() {
        let mut r = rng();
        let good = ShapedCell::Data(vec![seg(CellLane::Sync, 10)])
            .encode(200, &mut r)
            .unwrap();
        assert_eq!(
            ShapedCell::decode(&good[..199], 200),
            Err(CellError::WrongLength)
        );
        let mut long = good.clone();
        long.push(0);
        assert_eq!(ShapedCell::decode(&long, 200), Err(CellError::WrongLength));
        assert_eq!(ShapedCell::decode(&good, 95), Err(CellError::BadCellSize));
        assert_eq!(
            ShapedCell::decode(&good, 1_401),
            Err(CellError::BadCellSize)
        );
        let mut b = good.clone();
        b[0] = 2;
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadKind));
        let mut b = good.clone();
        b[1] = 2;
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadVersion));
        let mut b = good.clone();
        b[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadUsed));
        let mut cover = ShapedCell::Cover.encode(200, &mut r).unwrap();
        cover[3] = 1;
        assert_eq!(ShapedCell::decode(&cover, 200), Err(CellError::BadUsed));
    }

    /// Test 3 (codec half). Catches a segment that is let run past `used` or
    /// the cell, a total over the bound, or a malformed segment header.
    #[test]
    fn a_segment_past_used_or_a_total_over_the_bound_is_refused() {
        let mut r = rng();
        let good = ShapedCell::Data(vec![seg(CellLane::Sync, 10)])
            .encode(200, &mut r)
            .unwrap();
        // used = 14; the segment says 10 bytes; cut `used` to 13.
        let mut b = good.clone();
        b[2..4].copy_from_slice(&13u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::SegmentPastUsed));
        // `used` past the cell.
        let mut b = good.clone();
        b[2..4].copy_from_slice(&197u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadUsed));
        // A segment longer than the cell.
        let mut b = good.clone();
        b[6..8].copy_from_slice(&500u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::SegmentPastUsed));
        // Bytes left over inside `used` that are too few for a header.
        let mut b = good.clone();
        b[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::SegmentPastUsed));
        // Lane, flags, empty.
        let mut b = good.clone();
        b[4] = 2;
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadLane));
        let mut b = good.clone();
        b[5] = 0b100;
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::BadFlags));
        let mut b = good.clone();
        b[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(ShapedCell::decode(&b, 200), Err(CellError::EmptySegment));
        // A first piece with a total over the bound, zero, or not past the piece.
        let first = |total: u32| {
            let mut b = vec![KIND_DATA, CELL_VERSION, 0, 11, 1, FLAG_FIRST, 0, 3];
            b.extend_from_slice(&total.to_be_bytes());
            b.extend_from_slice(&[1, 2, 3]);
            b.resize(200, 0);
            b
        };
        assert!(ShapedCell::decode(&first(4), 200).is_ok());
        let over = u32::try_from(MAX_SHAPED_MESSAGE + 1).unwrap();
        assert_eq!(
            ShapedCell::decode(&first(over), 200),
            Err(CellError::BadTotal)
        );
        assert_eq!(ShapedCell::decode(&first(0), 200), Err(CellError::BadTotal));
        assert_eq!(ShapedCell::decode(&first(3), 200), Err(CellError::BadTotal));
        let max = u32::try_from(MAX_SHAPED_MESSAGE).unwrap();
        assert!(ShapedCell::decode(&first(max), 200).is_ok());
        // Encode refuses what decode would.
        let bad_total = Segment {
            lane: CellLane::Sync,
            first: true,
            last: false,
            total: Some(over),
            payload: vec![1],
        };
        assert_eq!(
            ShapedCell::Data(vec![bad_total]).encode(200, &mut r),
            Err(CellError::BadTotal)
        );
        let no_total = Segment {
            lane: CellLane::Sync,
            first: true,
            last: false,
            total: None,
            payload: vec![1],
        };
        assert_eq!(
            ShapedCell::Data(vec![no_total]).encode(200, &mut r),
            Err(CellError::BadTotal)
        );
        assert_eq!(
            ShapedCell::Data(vec![]).encode(200, &mut r),
            Err(CellError::DoesNotFit)
        );
        assert_eq!(CellError::BadTotal.token(), TOKEN_CELL_MALFORMED);
    }

    fn piece(lane: CellLane, first: bool, last: bool, total: Option<u32>, n: usize) -> Segment {
        Segment {
            lane,
            first,
            last,
            total,
            payload: vec![0x5A; n],
        }
    }

    /// Test 3 (reassembly half). Catches a continuation with nothing open, a
    /// second first piece, bytes past the total and a short end.
    #[test]
    fn a_continuation_with_nothing_open_or_an_overrun_closes_the_link() {
        let c = CellLane::Contact;
        let mut ra = Reassembler::new();
        assert_eq!(
            ra.push(&piece(c, false, true, None, 2)),
            Err(CellError::NothingOpen)
        );
        assert_eq!(
            ra.push(&piece(c, false, false, None, 2)),
            Err(CellError::NothingOpen)
        );
        assert_eq!(ra.push(&piece(c, true, false, Some(5), 2)), Ok(None));
        assert_eq!(
            ra.push(&piece(c, true, true, None, 1)),
            Err(CellError::AlreadyOpen)
        );
        assert_eq!(
            ra.push(&piece(c, true, false, Some(9), 2)),
            Err(CellError::AlreadyOpen)
        );
        assert_eq!(
            ra.push(&piece(c, false, false, None, 4)),
            Err(CellError::PastTotal)
        );
        let mut ra = Reassembler::new();
        ra.push(&piece(c, true, false, Some(5), 2)).unwrap();
        assert_eq!(
            ra.push(&piece(c, false, true, None, 2)),
            Err(CellError::ShortOfTotal)
        );
        let mut ra = Reassembler::new();
        ra.push(&piece(c, true, false, Some(5), 2)).unwrap();
        let done = ra.push(&piece(c, false, true, None, 3)).unwrap().unwrap();
        assert_eq!(done.0, c);
        assert_eq!(done.1.len(), 5);
        assert_eq!(ra.buffered(), 0);
    }

    /// Catches two lanes that cannot each hold a message open at once, and a
    /// reassembler that holds more than two messages of memory.
    #[test]
    fn the_two_lanes_reassemble_independently_and_memory_stays_bounded() {
        let mut ra = Reassembler::new();
        let c = CellLane::Contact;
        let s = CellLane::Sync;
        ra.push(&piece(c, true, false, Some(4), 2)).unwrap();
        ra.push(&piece(s, true, false, Some(6), 3)).unwrap();
        let a = ra.push(&piece(s, false, true, None, 3)).unwrap().unwrap();
        assert_eq!((a.0, a.1.len()), (s, 6));
        let b = ra.push(&piece(c, false, true, None, 2)).unwrap().unwrap();
        assert_eq!((b.0, b.1.len()), (c, 4));
        // A claimed total is never allocated up front.
        let max = u32::try_from(MAX_SHAPED_MESSAGE).unwrap();
        let mut ra = Reassembler::new();
        ra.push(&piece(c, true, false, Some(max), 1)).unwrap();
        ra.push(&piece(s, true, false, Some(max), 1)).unwrap();
        assert_eq!(ra.buffered(), 2);
    }

    /// Catches a change in the slot report layout.
    #[test]
    fn the_slot_report_has_exact_golden_bytes_and_refuses_what_is_not_one() {
        let r = SlotReport {
            free_slots: 3,
            inbound_dials: 0x0102,
        };
        let b = r.encode();
        assert_eq!(b.to_vec(), [&b"CSHC"[..], &[1, 3, 1, 2]].concat());
        assert_eq!(SlotReport::decode(&b).unwrap(), r);
        assert_eq!(SlotReport::decode(&b[..7]), Err(ControlError::WrongLength));
        let mut x = b;
        x[0] = b'X';
        assert_eq!(SlotReport::decode(&x), Err(ControlError::BadMagic));
        let mut x = b;
        x[4] = 2;
        assert_eq!(SlotReport::decode(&x), Err(ControlError::BadVersion));
    }

    fn entry(n: usize, len: usize, tag: u8) -> ReferralEntry {
        ReferralEntry {
            free_slots: tag,
            inbound_dials: u16::from(tag) * 3,
            rows: (0..n)
                .map(|i| {
                    (
                        RowId([tag.wrapping_add(u8::try_from(i).unwrap()); 32]),
                        Arc::from(vec![tag; len]),
                    )
                })
                .collect(),
        }
    }

    /// Catches a change in the referral layout.
    #[test]
    fn a_referral_has_exact_golden_bytes() {
        let r = Referral {
            entries: vec![ReferralEntry {
                free_slots: 2,
                inbound_dials: 0x0304,
                rows: vec![(RowId([9; 32]), Arc::from(vec![7u8, 8]))],
            }],
        };
        let (b, kept) = r.encode_within(MAX_REFERRAL_BYTES).unwrap();
        assert_eq!(kept, 1);
        let golden = [
            &b"CSHR"[..],
            &[1, 1],
            &[2, 3, 4, 1],
            &[9; 32],
            &[0, 0, 0, 2, 7, 8],
        ]
        .concat();
        assert_eq!(b, golden);
        assert_eq!(Referral::decode(&b).unwrap(), r);
    }

    /// Test 4. Catches a referral that does not round-trip, one that cuts an
    /// entry or the frame instead of dropping whole entries from the end, and
    /// a fourth entry let through.
    #[test]
    fn a_referral_of_three_entries_round_trips_and_a_fourth_is_dropped_from_the_end() {
        let three = Referral {
            entries: vec![entry(2, 100, 1), entry(1, 50, 2), entry(8, 10, 3)],
        };
        let (b, kept) = three.encode_within(MAX_REFERRAL_BYTES).unwrap();
        assert_eq!(kept, 3);
        assert_eq!(Referral::decode(&b).unwrap(), three);
        let four = Referral {
            entries: vec![
                entry(2, 100, 1),
                entry(1, 50, 2),
                entry(8, 10, 3),
                entry(1, 5, 4),
            ],
        };
        let (b4, kept) = four.encode_within(MAX_REFERRAL_BYTES).unwrap();
        assert_eq!(kept, 3);
        assert_eq!(b4, b);
        // Over the byte limit: whole entries go from the end, the frame stays.
        let big = Referral {
            entries: vec![
                entry(5, MAX_REFERRAL_STATEMENT, 1),
                entry(1, MAX_REFERRAL_STATEMENT, 2),
            ],
        };
        let (bb, kept) = big.encode_within(MAX_REFERRAL_BYTES).unwrap();
        assert_eq!(kept, 1);
        assert!(bb.len() <= MAX_REFERRAL_BYTES);
        assert_eq!(Referral::decode(&bb).unwrap().entries.len(), 1);
        // A smaller caller limit (the link's message size) is honoured.
        let (small, kept) = three.encode_within(400).unwrap();
        assert!(small.len() <= 400);
        assert_eq!(kept, 2);
        // Nothing fits: an empty, valid referral, never a cut frame.
        let (none, kept) = three.encode_within(10).unwrap();
        assert_eq!(kept, 0);
        assert_eq!(Referral::decode(&none).unwrap(), Referral::default());
    }

    /// Catches a referral decoder that is looser than the encoder.
    #[test]
    fn a_malformed_referral_is_refused_by_name() {
        let ok = Referral {
            entries: vec![entry(1, 4, 1)],
        }
        .encode_within(MAX_REFERRAL_BYTES)
        .unwrap()
        .0;
        let mut b = ok.clone();
        b[5] = 4;
        assert_eq!(
            Referral::decode(&b),
            Err(ControlError::OutOfRange { field: "count" })
        );
        let mut b = ok.clone();
        b[9] = 0;
        assert_eq!(
            Referral::decode(&b),
            Err(ControlError::OutOfRange { field: "rows" })
        );
        b[9] = 9;
        assert_eq!(
            Referral::decode(&b),
            Err(ControlError::OutOfRange { field: "rows" })
        );
        let mut b = ok.clone();
        b[10 + 32..10 + 36].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(Referral::decode(&b), Err(ControlError::EmptyStatement));
        let mut b = ok.clone();
        b[10 + 32..10 + 36].copy_from_slice(&(16_385u32).to_be_bytes());
        assert_eq!(
            Referral::decode(&b),
            Err(ControlError::OutOfRange { field: "statement" })
        );
        let mut b = ok.clone();
        b.push(0);
        assert_eq!(Referral::decode(&b), Err(ControlError::WrongLength));
        assert_eq!(
            Referral::decode(&ok[..ok.len() - 1]),
            Err(ControlError::WrongLength)
        );
        let mut b = ok.clone();
        b[0] = b'X';
        assert_eq!(Referral::decode(&b), Err(ControlError::BadMagic));
        let mut b = ok.clone();
        b[4] = 9;
        assert_eq!(Referral::decode(&b), Err(ControlError::BadVersion));
        assert_eq!(
            Referral::decode(&vec![0u8; MAX_REFERRAL_BYTES + 1]),
            Err(ControlError::TooLarge)
        );
        // Encode refuses a malformed entry.
        let empty = Referral {
            entries: vec![ReferralEntry {
                free_slots: 0,
                inbound_dials: 0,
                rows: vec![],
            }],
        };
        assert!(empty.encode_within(MAX_REFERRAL_BYTES).is_err());
        assert_eq!(ControlError::BadMagic.token(), TOKEN_CONTROL_MALFORMED);
    }

    /// Catches a decoder that panics on arbitrary input.
    #[test]
    fn twenty_thousand_pseudo_random_inputs_never_panic_any_decoder() {
        let mut r = ChaCha20Rng::from_seed([1u8; 32]);
        for i in 0..20_000usize {
            let len = usize::try_from(r.next_u32() % 300).unwrap();
            let mut buf = vec![0u8; len];
            r.fill_bytes(&mut buf);
            if i % 2 == 0 && buf.len() >= 6 {
                let m = [OFFER_MAGIC, SLOTS_MAGIC, REFERRAL_MAGIC][i / 2 % 3];
                buf[..4].copy_from_slice(&m);
                buf[4] = 1;
            }
            let _ = ShapeOffer::decode(&buf, Sender::Dialler);
            let _ = ShapeOffer::decode(&buf, Sender::Responder);
            let _ = SlotReport::decode(&buf);
            let _ = Referral::decode(&buf);
            let _ = ShapedCell::decode(&buf, 96);
            if buf.len() >= 96 {
                buf[0] = u8::from(i % 2 == 0);
                buf[1] = 1;
                let _ = ShapedCell::decode(&buf[..96], 96);
            }
        }
    }

    fn to_hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    struct FillEe;
    impl RngCore for FillEe {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, d: &mut [u8]) {
            d.fill(0xEE);
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand::Error> {
            d.fill(0xEE);
            Ok(())
        }
    }

    const KAT_CELL: &str = "01010016000300020102010100030000000a0304050102000106eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const KAT_COVER: &str = "00010000eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const KAT_CSHO: &str = "4353484f01000301057800000af001f400000258";
    const KAT_CSHC: &str = "4353484301030102";
    const KAT_CSHR: &str = "435348520101020304010909090909090909090909090909090909090909090909090909090909090909000000020708";

    /// Catches a known-answer in `SHAPING_WIRE_FORMS.md` that the code does
    /// not produce: each form is encoded from its golden input and compared
    /// with the literal, and the document must carry exactly that literal.
    #[test]
    fn the_known_answers_in_the_wire_forms_document_are_what_the_code_encodes() {
        let doc = include_str!("../../../docs/SHAPING_WIRE_FORMS.md");
        let cell = ShapedCell::Data(vec![
            Segment::whole(CellLane::Contact, vec![1, 2]),
            Segment {
                lane: CellLane::Sync,
                first: true,
                last: false,
                total: Some(10),
                payload: vec![3, 4, 5],
            },
            Segment {
                lane: CellLane::Sync,
                first: false,
                last: true,
                total: None,
                payload: vec![6],
            },
        ]);
        assert_eq!(
            to_hex(&cell.encode(MIN_CELL_BYTES, &mut FillEe).unwrap()),
            KAT_CELL
        );
        assert_eq!(
            to_hex(
                &ShapedCell::Cover
                    .encode(MIN_CELL_BYTES, &mut FillEe)
                    .unwrap()
            ),
            KAT_COVER
        );
        assert_eq!(to_hex(&good_offer().encode().unwrap()), KAT_CSHO);
        let slots = SlotReport {
            free_slots: 3,
            inbound_dials: 0x0102,
        };
        assert_eq!(to_hex(&slots.encode()), KAT_CSHC);
        let referral = Referral {
            entries: vec![ReferralEntry {
                free_slots: 2,
                inbound_dials: 0x0304,
                rows: vec![(RowId([9; 32]), Arc::from(vec![7u8, 8]))],
            }],
        };
        assert_eq!(
            to_hex(&referral.encode_within(MAX_REFERRAL_BYTES).unwrap().0),
            KAT_CSHR
        );
        for lit in [KAT_CELL, KAT_COVER, KAT_CSHO, KAT_CSHC, KAT_CSHR] {
            assert!(doc.contains(&format!("`{lit}`")), "document lacks {lit}");
        }
    }
}
