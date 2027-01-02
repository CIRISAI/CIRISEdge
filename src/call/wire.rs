//! The call wire: one chunk per datagram, and the reliable control frames.
//!
//! Two shapes live here, and both are fixed binary. There is no JSON and no
//! serde. All integers are big-endian. A decoder checks every length against its
//! limit and against the bytes that remain before it takes anything.
//!
//! **A chunk** rides alone in one link datagram, byte for byte as the older
//! wire had it:
//!
//! ```text
//! off  len  field
//! 0    32   stream_id
//! 32   8    epoch         the call group's epoch
//! 40   8    chunk_seq     (from 0 in each epoch)
//! 48   1    codec_id      0x01 scalable, 0x04 temporal-layered, 0xFF opaque
//! 49   1    spatial
//! 50   1    temporal
//! 51   1    quality
//! 52   n    outer hop AEAD over (inner ciphertext with tag || 72-byte trailer),
//!           with its 16-byte tag
//! ```
//!
//! The trailer is `source_ms u64 || Ed25519 signature 64`. There is no form
//! byte. The header is not an AEAD input.
//!
//! **A control message** rides whole and reliable inside `Frame::Call`:
//! `version 0x01 || kind || body`, with one fixed body layout per kind.

use thiserror::Error;

use super::types::{CodecClass, Layer, RefuseReason, Role, ShedReason, StreamId};

/// Bytes of a chunk header.
pub const HEADER_LEN: usize = 52;
/// Bytes of the trailer: the source time and the signature.
pub const TRAILER_LEN: usize = 72;
/// Bytes of the AEAD tag each seal ends in.
pub const TAG_LEN: usize = 16;
/// Bytes a chunk adds to its media: header, two tags and the trailer.
pub const CHUNK_OVERHEAD: usize = HEADER_LEN + TAG_LEN + TAG_LEN + TRAILER_LEN;
/// The plaintext of the link seal's datagram lane at the base MTU. A chunk of a
/// call with a node up to 47.8.0 in it is cut to this, never to the current
/// link's size, so a relay can forward it onto any link unchanged.
pub const BASE_CHUNK_PLAINTEXT: usize = 401;
/// The media bytes one chunk carries at the base budget.
pub const BASE_FRAME_BUDGET: usize = BASE_CHUNK_PLAINTEXT - CHUNK_OVERHEAD;
/// The shortest chunk: a header and two tags (an empty media frame, no trailer
/// room is checked here; the trailer is checked after the outer open).
pub const MIN_CHUNK_LEN: usize = HEADER_LEN + 2 * TAG_LEN;
/// The media bytes one chunk carries where all in the call take it: 33 times the
/// base, for one signature. Each hop divides it for its link
/// ([`super::parts`]).
pub const LARGE_FRAME_BUDGET: usize = 8 * 1024;
/// The longest chunk.
pub const MAX_CHUNK_LEN: usize = LARGE_FRAME_BUDGET + CHUNK_OVERHEAD;
/// The shortest outer plaintext: an inner tag and the trailer.
pub const MIN_OPENED_LEN: usize = TAG_LEN + TRAILER_LEN;

/// The version byte of a control message.
pub const CALL_VERSION: u8 = 0x01;
/// The longest control message, which is the longest `Frame::Call` body.
pub const MAX_CALL_MESSAGE: usize = crate::mesh::frame::MAX_CALL_FRAME_LEN;
/// Bytes a control message adds before its body: the version and the kind.
pub const CALL_PREFIX_LEN: usize = 2;
/// The longest binding a `Binding` message carries.
pub const MAX_BINDING_LEN: usize = 8192;
const _: () = assert!(MAX_BINDING_LEN + CALL_PREFIX_LEN <= MAX_CALL_MESSAGE);
/// Bytes of a backlog stamp.
pub const STAMP_LEN: usize = 124;
/// The most ancestors an OFFER names. A stream is at most 5 deep, in a call larger
/// than one cell, and the member that offers it sits above its listener, so it has
/// at most 4 above itself.
pub const MAX_ANCESTORS: usize = 4;
/// The most ancestors a node up to 47.11.2 reads; it refuses an OFFER with more. In a
/// call it attends a stream is at most 3 deep, and no OFFER names more.
pub const MAX_ANCESTORS_47: usize = 3;

const KIND_BINDING: u8 = 0x01;
const KIND_SUBSCRIBE: u8 = 0x02;
const KIND_UNSUBSCRIBE: u8 = 0x03;
const KIND_ADMIT: u8 = 0x04;
const KIND_REFUSE: u8 = 0x05;
const KIND_SHED: u8 = 0x06;
const KIND_OFFER: u8 = 0x07;
const KIND_STAMP: u8 = 0x08;
const KIND_HELLO: u8 = 0x09;
const KIND_CARRIES: u8 = 0x0A;
const KIND_PICTURE_MISSING: u8 = 0x0B;
const KIND_PICTURE_ROOM: u8 = 0x0C;
const KIND_LOOKS_AT: u8 = 0x0D;
const KIND_WANTS: u8 = 0x0E;
const KIND_HOLDS: u8 = 0x0F;
const KIND_NEEDS: u8 = 0x10;
/// [`Carries`]' flag: the sender reads a picture that comes as a stream.
const CARRIES_PICTURE_STREAMS: u8 = 0x01;
/// [`Carries`]' flag: the layers the sender asks for on a SUBSCRIBE are the most that
/// it and those it passes the stream on to need.
const CARRIES_WHOLE_ASKS: u8 = 0x02;
/// [`Hello`]'s flag: the sender holds a leaf of the group it names.
const HELLO_MEMBER: u8 = 0x01;

/// Why a chunk or a control message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireError {
    /// The chunk is shorter than a header and two tags.
    #[error("call chunk is too short")]
    ChunkTooShort,
    /// The chunk is longer than any.
    #[error("call chunk is too long")]
    ChunkTooLong,
    /// A header field is off its rule: an unknown codec byte, or a layer the
    /// codec class may not carry.
    #[error("call chunk header field {field} is malformed")]
    HeaderMalformed {
        /// Which field.
        field: &'static str,
    },
    /// The control message ends before its body does.
    #[error("call message is truncated")]
    Truncated,
    /// Bytes remain after the control message.
    #[error("call message has trailing bytes")]
    TrailingBytes,
    /// The version byte is not 0x01.
    #[error("call message version is unknown")]
    VersionUnknown,
    /// The kind byte is not one this build knows.
    #[error("call message kind is unknown")]
    KindUnknown,
    /// A length or count is over its limit.
    #[error("call message field {field} is over its limit")]
    OverLimit {
        /// Which field.
        field: &'static str,
    },
    /// A field that must not be empty is empty.
    #[error("call message field {field} is empty")]
    EmptyField {
        /// Which field.
        field: &'static str,
    },
    /// A field holds a value off its rule: a reserved bit set, or an unknown
    /// role or reason byte.
    #[error("call message field {field} is not allowed")]
    FieldInvalid {
        /// Which field.
        field: &'static str,
    },
}

impl WireError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            WireError::ChunkTooShort => "call_chunk_too_short",
            WireError::ChunkTooLong => "call_chunk_too_long",
            WireError::HeaderMalformed { .. } => "call_header_malformed",
            WireError::Truncated => "call_message_truncated",
            WireError::TrailingBytes => "call_message_trailing_bytes",
            WireError::VersionUnknown => "call_message_version_unknown",
            WireError::KindUnknown => "call_message_kind_unknown",
            WireError::OverLimit { .. } => "call_message_over_limit",
            WireError::EmptyField { .. } => "call_message_empty_field",
            WireError::FieldInvalid { .. } => "call_message_field_invalid",
        }
    }
}

// ---------------------------------------------------------------- chunks

/// The header of a chunk, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkHeader {
    /// The stream the chunk belongs to.
    pub stream: StreamId,
    /// The epoch of the call group the chunk is sealed at.
    pub epoch: u64,
    /// The chunk's number in its epoch, from 0.
    pub seq: u64,
    /// The layer class.
    pub codec: CodecClass,
    /// The layer cell.
    pub layer: Layer,
}

/// A chunk parsed once. Holding one proves the layout checks passed.
#[derive(Clone, Copy, Debug)]
pub struct ChunkRef<'a> {
    /// The parsed header.
    pub header: ChunkHeader,
    /// The 52 header bytes as they arrived.
    pub header_bytes: &'a [u8; HEADER_LEN],
    /// The outer ciphertext with its tag. At least 32 bytes.
    pub sealed: &'a [u8],
}

/// Parse one chunk. The proof that the layout checks passed is the returned type.
///
/// The checks run in this order: the length, the codec byte, the layer rule.
pub fn parse_chunk(bytes: &[u8]) -> Result<ChunkRef<'_>, WireError> {
    if bytes.len() < MIN_CHUNK_LEN {
        return Err(WireError::ChunkTooShort);
    }
    if bytes.len() > MAX_CHUNK_LEN {
        return Err(WireError::ChunkTooLong);
    }
    let (head, sealed) = bytes.split_at(HEADER_LEN);
    let header_bytes: &[u8; HEADER_LEN] = head.try_into().map_err(|_| WireError::ChunkTooShort)?;
    let mut cur = Reader { rest: head };
    let stream = StreamId(cur.array32()?);
    let epoch = cur.u64()?;
    let seq = cur.u64()?;
    let codec =
        CodecClass::from_byte(cur.u8()?).ok_or(WireError::HeaderMalformed { field: "codec" })?;
    let layer = Layer {
        spatial: cur.u8()?,
        temporal: cur.u8()?,
        quality: cur.u8()?,
    };
    if !codec.allows(layer) {
        return Err(WireError::HeaderMalformed { field: "layer" });
    }
    Ok(ChunkRef {
        header: ChunkHeader {
            stream,
            epoch,
            seq,
            codec,
            layer,
        },
        header_bytes,
        sealed,
    })
}

/// Write the 52 header bytes of `h`. The header is not checked; use
/// [`write_chunk`] to refuse a header the parser would refuse.
pub fn write_header(h: &ChunkHeader, out: &mut [u8; HEADER_LEN]) {
    let mut at = 0usize;
    let mut put = |src: &[u8]| {
        if let Some(dst) = out.get_mut(at..at + src.len()) {
            dst.copy_from_slice(src);
        }
        at += src.len();
    };
    put(&h.stream.0);
    put(&h.epoch.to_be_bytes());
    put(&h.seq.to_be_bytes());
    put(&[
        h.codec.byte(),
        h.layer.spatial,
        h.layer.temporal,
        h.layer.quality,
    ]);
}

/// Append one whole chunk: the header and the outer ciphertext.
///
/// It refuses what [`parse_chunk`] would refuse, so nothing this node sends is
/// refused by an honest receiver. On an error nothing is left appended.
pub fn write_chunk(h: &ChunkHeader, sealed: &[u8], out: &mut Vec<u8>) -> Result<(), WireError> {
    if !h.codec.allows(h.layer) {
        return Err(WireError::HeaderMalformed { field: "layer" });
    }
    if sealed.len() < 2 * TAG_LEN {
        return Err(WireError::ChunkTooShort);
    }
    if HEADER_LEN + sealed.len() > MAX_CHUNK_LEN {
        return Err(WireError::ChunkTooLong);
    }
    let mut head = [0u8; HEADER_LEN];
    write_header(h, &mut head);
    out.extend_from_slice(&head);
    out.extend_from_slice(sealed);
    Ok(())
}

/// Split what the outer open returned into the inner ciphertext and the
/// trailer. `None` when it is too short to hold an inner tag and a trailer.
pub fn split_opened(opened: &[u8]) -> Option<(&[u8], &[u8; TRAILER_LEN])> {
    if opened.len() < MIN_OPENED_LEN {
        return None;
    }
    let (inner, tail) = opened.split_at(opened.len() - TRAILER_LEN);
    Some((inner, tail.try_into().ok()?))
}

/// The publisher's source time in milliseconds, from a trailer.
pub fn trailer_source_ms(t: &[u8; TRAILER_LEN]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(t.get(..8).unwrap_or(&[0u8; 8]));
    u64::from_be_bytes(b)
}

/// The 64-byte signature in a trailer.
pub fn trailer_signature(t: &[u8; TRAILER_LEN]) -> [u8; 64] {
    let mut s = [0u8; 64];
    s.copy_from_slice(t.get(8..).unwrap_or(&[0u8; 64]));
    s
}

// ----------------------------------------------------------- control frames

/// The wire length of an OFFER with no ancestors: `ver || kind || stream 32 ||
/// depth || flags || headroom 8 || fwd_headroom 8 || latency 4 || age 4 || n`.
pub const OFFER_BASE_LEN: usize = 2 + 32 + 1 + 1 + 8 + 8 + 4 + 4 + 1;

/// The length of `f` on the wire (`ver ‖ kind ‖ body`), for the arithmetic
/// that budgets control traffic. A binding is its own length plus the header.
#[must_use]
pub fn wire_len(f: &CallFrameOwned) -> usize {
    match f {
        CallFrameOwned::Binding(b) => 2 + b.len(),
        // stream ‖ role ‖ flags ‖ three maxima; stream ‖ reason ‖ retry_after.
        CallFrameOwned::Subscribe(_) | CallFrameOwned::Refuse(_) => 2 + 32 + 5,
        CallFrameOwned::Unsubscribe(_) => 2 + 32,
        // stream ‖ role; stream ‖ reason.
        CallFrameOwned::Admit(..) | CallFrameOwned::Shed(_) => 2 + 32 + 1,
        CallFrameOwned::Offer(o) => OFFER_BASE_LEN + 16 * o.ancestors.len(),
        CallFrameOwned::Stamp(_) => 2 + STAMP_LEN,
    }
}

/// An ancestor on the wire: the first 16 bytes of `SHA-256(key id)`.
pub type AncestorHash = [u8; 16];

/// SUBSCRIBE `flags` bit 0: the requester can itself forward (it may use the
/// forwarder reserve).
pub const SUBSCRIBE_FORWARD_CAPABLE: u8 = 0b0000_0001;
/// SUBSCRIBE `flags` bit 1: the requester takes no picture of the stream, only
/// its sound; the three layer bytes say nothing then. A node up to 47.11.2
/// refuses a SUBSCRIBE with a flag it does not know, so the bit is sent only
/// to an end whose [`Carries`] said that its asks are whole.
pub const SUBSCRIBE_NO_PICTURE: u8 = 0b0000_0010;
/// The flags of a SUBSCRIBE that this build knows.
const SUBSCRIBE_FLAGS: u8 = SUBSCRIBE_FORWARD_CAPABLE | SUBSCRIBE_NO_PICTURE;

/// OFFER `flags` bit 0: this member offers to relay (policy; the old RELAY
/// capability bit).
pub const OFFER_RELAYS: u8 = 0b0000_0001;
/// OFFER `flags` bit 1: this member is itself receiving the stream
/// (always set for its publisher).
pub const OFFER_FORWARDING: u8 = 0b0000_0010;

/// Kind 0x02: ask a parent for a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscribe {
    /// The stream.
    pub stream: StreamId,
    /// Primary (the full stream) or standby (the warm audio-only copy).
    pub role: Role,
    /// [`SUBSCRIBE_FORWARD_CAPABLE`], [`SUBSCRIBE_NO_PICTURE`] and reserved
    /// bits (zero).
    pub flags: u8,
    /// The most spatial layer the requester takes (255 with the others: all).
    pub max_spatial: u8,
    /// The most temporal layer.
    pub max_temporal: u8,
    /// The most quality layer.
    pub max_quality: u8,
}

/// Kind 0x05: a parent's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refuse {
    /// The stream.
    pub stream: StreamId,
    /// Why.
    pub reason: RefuseReason,
    /// Do not ask again before this many ms.
    pub retry_after_ms: u32,
}

/// Kind 0x06: a parent drops a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shed {
    /// The stream.
    pub stream: StreamId,
    /// Why.
    pub reason: ShedReason,
}

/// Kind 0x07: a forwarder's periodic advertisement of a stream it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The stream.
    pub stream: StreamId,
    /// The offerer's depth (the publisher is 0).
    pub depth: u8,
    /// [`OFFER_RELAYS`] | [`OFFER_FORWARDING`].
    pub flags: u8,
    /// Admission headroom for a new primary (bits/s); 0 is full.
    pub headroom_bps: u64,
    /// The headroom a forward-capable primary could get.
    pub fwd_headroom_bps: u64,
    /// Latency from the publisher to the offerer (ms).
    pub upstream_latency_ms: u32,
    /// Age of the uplink estimate the headroom was computed from (ms).
    pub estimate_age_ms: u32,
    /// The offerer's ancestry, root first, at most [`MAX_ANCESTORS`].
    pub ancestors: Vec<AncestorHash>,
}

/// One control frame, borrowed from the bytes it was decoded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallFrame<'a> {
    /// Kind 0x01: a whole hybrid-signed binding. The tree never reads it.
    Binding(&'a [u8]),
    /// Kind 0x02.
    Subscribe(Subscribe),
    /// Kind 0x03.
    Unsubscribe(StreamId),
    /// Kind 0x04.
    Admit(StreamId, Role),
    /// Kind 0x05.
    Refuse(Refuse),
    /// Kind 0x06.
    Shed(Shed),
    /// Kind 0x07.
    Offer(Offer),
    /// Kind 0x08: a backlog stamp, forwarded byte for byte.
    Stamp(&'a [u8; STAMP_LEN]),
}

/// The owned form, for what the tree sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallFrameOwned {
    /// Kind 0x01.
    Binding(Vec<u8>),
    /// Kind 0x02.
    Subscribe(Subscribe),
    /// Kind 0x03.
    Unsubscribe(StreamId),
    /// Kind 0x04.
    Admit(StreamId, Role),
    /// Kind 0x05.
    Refuse(Refuse),
    /// Kind 0x06.
    Shed(Shed),
    /// Kind 0x07.
    Offer(Offer),
    /// Kind 0x08.
    Stamp(Box<[u8; STAMP_LEN]>),
}

impl CallFrameOwned {
    /// The borrowed view.
    #[must_use]
    pub fn as_frame(&self) -> CallFrame<'_> {
        match self {
            Self::Binding(b) => CallFrame::Binding(b),
            Self::Subscribe(s) => CallFrame::Subscribe(*s),
            Self::Unsubscribe(s) => CallFrame::Unsubscribe(*s),
            Self::Admit(s, r) => CallFrame::Admit(*s, *r),
            Self::Refuse(r) => CallFrame::Refuse(*r),
            Self::Shed(s) => CallFrame::Shed(*s),
            Self::Offer(o) => CallFrame::Offer(o.clone()),
            Self::Stamp(b) => CallFrame::Stamp(b),
        }
    }
}

impl CallFrame<'_> {
    /// A fixed lowercase token naming the kind, for telemetry.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            CallFrame::Binding(_) => "call_binding",
            CallFrame::Subscribe(_) => "call_subscribe",
            CallFrame::Unsubscribe(_) => "call_unsubscribe",
            CallFrame::Admit(..) => "call_admit",
            CallFrame::Refuse(_) => "call_refuse",
            CallFrame::Shed(_) => "call_shed",
            CallFrame::Offer(_) => "call_offer",
            CallFrame::Stamp(_) => "call_stamp",
        }
    }

    /// The owned form.
    #[must_use]
    pub fn to_owned_frame(&self) -> CallFrameOwned {
        match self {
            Self::Binding(b) => CallFrameOwned::Binding(b.to_vec()),
            Self::Subscribe(s) => CallFrameOwned::Subscribe(*s),
            Self::Unsubscribe(s) => CallFrameOwned::Unsubscribe(*s),
            Self::Admit(s, r) => CallFrameOwned::Admit(*s, *r),
            Self::Refuse(r) => CallFrameOwned::Refuse(*r),
            Self::Shed(s) => CallFrameOwned::Shed(*s),
            Self::Offer(o) => CallFrameOwned::Offer(o.clone()),
            Self::Stamp(b) => CallFrameOwned::Stamp(Box::new(**b)),
        }
    }
}

/// The fields of a backlog stamp, read off its 124 bytes. This is layout
/// only: the signature is the auth layer's to verify against the stream's
/// bound chunk key before a stamp reaches the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampFields {
    /// The stream.
    pub stream: StreamId,
    /// Its epoch.
    pub epoch: u64,
    /// The publisher's clock when it stamped (UNIX ms).
    pub sent_ms: u64,
    /// Its uplink backlog then (ms).
    pub backlog_ms: u32,
    /// The highest chunk_seq it had sealed then.
    pub last_sealed_seq: u64,
}

impl StampFields {
    /// Read the fields.
    #[must_use]
    pub fn read(b: &[u8; STAMP_LEN]) -> Self {
        let u64_at = |i: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[i..i + 8]);
            u64::from_be_bytes(a)
        };
        let mut stream = [0u8; 32];
        stream.copy_from_slice(&b[..32]);
        let mut bl = [0u8; 4];
        bl.copy_from_slice(&b[48..52]);
        Self {
            stream: StreamId(stream),
            epoch: u64_at(32),
            sent_ms: u64_at(40),
            backlog_ms: u32::from_be_bytes(bl),
            last_sealed_seq: u64_at(52),
        }
    }

    /// Write the fields with an all-zero signature (tests, and the auth
    /// layer's own signing builds on the same layout).
    #[must_use]
    pub fn write_unsigned(&self) -> [u8; STAMP_LEN] {
        let mut v = [0u8; STAMP_LEN];
        v[..32].copy_from_slice(&self.stream.0);
        v[32..40].copy_from_slice(&self.epoch.to_be_bytes());
        v[40..48].copy_from_slice(&self.sent_ms.to_be_bytes());
        v[48..52].copy_from_slice(&self.backlog_ms.to_be_bytes());
        v[52..60].copy_from_slice(&self.last_sealed_seq.to_be_bytes());
        v
    }
}

/// Append the encoding of `f`. It refuses a value that breaks a limit, so
/// nothing this node sends is refused by an honest decoder. On an error nothing
/// is left appended.
pub fn encode(f: &CallFrame<'_>, out: &mut Vec<u8>) -> Result<(), WireError> {
    let start = out.len();
    let result = write_frame(f, out);
    if result.is_err() {
        out.truncate(start);
    }
    result
}

fn prefix(out: &mut Vec<u8>, kind: u8) {
    out.push(CALL_VERSION);
    out.push(kind);
}

fn write_frame(f: &CallFrame<'_>, out: &mut Vec<u8>) -> Result<(), WireError> {
    match f {
        CallFrame::Binding(b) => {
            if b.is_empty() {
                return Err(WireError::EmptyField { field: "binding" });
            }
            if b.len() > MAX_BINDING_LEN {
                return Err(WireError::OverLimit { field: "binding" });
            }
            prefix(out, KIND_BINDING);
            out.extend_from_slice(b);
        }
        CallFrame::Subscribe(s) => {
            prefix(out, KIND_SUBSCRIBE);
            out.extend_from_slice(&s.stream.0);
            out.push(s.role.code());
            if s.flags & !SUBSCRIBE_FLAGS != 0 {
                return Err(WireError::FieldInvalid { field: "flags" });
            }
            out.push(s.flags);
            out.push(s.max_spatial);
            out.push(s.max_temporal);
            out.push(s.max_quality);
        }
        CallFrame::Unsubscribe(s) => {
            prefix(out, KIND_UNSUBSCRIBE);
            out.extend_from_slice(&s.0);
        }
        CallFrame::Admit(s, r) => {
            prefix(out, KIND_ADMIT);
            out.extend_from_slice(&s.0);
            out.push(r.code());
        }
        CallFrame::Refuse(r) => {
            prefix(out, KIND_REFUSE);
            out.extend_from_slice(&r.stream.0);
            out.push(r.reason.code());
            out.extend_from_slice(&r.retry_after_ms.to_be_bytes());
        }
        CallFrame::Shed(sh) => {
            prefix(out, KIND_SHED);
            out.extend_from_slice(&sh.stream.0);
            out.push(sh.reason.code());
        }
        CallFrame::Offer(o) => {
            if o.ancestors.len() > MAX_ANCESTORS {
                return Err(WireError::OverLimit { field: "ancestry" });
            }
            if o.flags & !(OFFER_RELAYS | OFFER_FORWARDING) != 0 {
                return Err(WireError::FieldInvalid { field: "flags" });
            }
            let n = u8::try_from(o.ancestors.len())
                .map_err(|_| WireError::OverLimit { field: "ancestry" })?;
            prefix(out, KIND_OFFER);
            out.extend_from_slice(&o.stream.0);
            out.push(o.depth);
            out.push(o.flags);
            out.extend_from_slice(&o.headroom_bps.to_be_bytes());
            out.extend_from_slice(&o.fwd_headroom_bps.to_be_bytes());
            out.extend_from_slice(&o.upstream_latency_ms.to_be_bytes());
            out.extend_from_slice(&o.estimate_age_ms.to_be_bytes());
            out.push(n);
            for a in &o.ancestors {
                out.extend_from_slice(a);
            }
        }
        CallFrame::Stamp(s) => {
            prefix(out, KIND_STAMP);
            out.extend_from_slice(&s[..]);
        }
    }
    Ok(())
}

/// Kind 0x09, the call hello. Each end of a link says which call group it is in
/// before the link becomes a leg of a call. The sender is the link's attributed
/// peer, so the frame names no device. A sender that holds no leaf yet asks with
/// it to be let in.
///
/// It is between the two ends of a link and is never forwarded, so it is no
/// [`CallFrame`]: the call core and the relay tree never see one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// The call group's id.
    pub group: [u8; 32],
    /// The newest epoch the sender opens media of; 0 while it opens none.
    pub epoch: u64,
    /// The sender holds a leaf of the group.
    pub member: bool,
    /// The sender is making the Commit that follows `epoch`, or has made it and
    /// does not hold its key yet: whoever would make one too waits (#1245).
    pub making: bool,
}

/// The bit of a hello's epoch that says [`Hello::making`]. It is no flag, for
/// a node up to 47.8.0 refuses a hello with a flag it does not know, and the
/// call with it; such a node reads a far epoch here and compares it only with
/// its own.
const HELLO_MAKING: u64 = 1 << 63;

impl Hello {
    /// The message: `ver || kind || group || epoch_be8 || flags`, the epoch's
    /// highest bit set while the sender is making a Commit.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(43);
        prefix(&mut out, KIND_HELLO);
        out.extend_from_slice(&self.group);
        let making = if self.making { HELLO_MAKING } else { 0 };
        out.extend_from_slice(&(self.epoch & !HELLO_MAKING | making).to_be_bytes());
        out.push(if self.member { HELLO_MEMBER } else { 0 });
        out
    }

    /// The hello in `bytes`; `None` where the message is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_HELLO, body @ ..] => Some(Self::body(body)),
            _ => None,
        }
    }

    fn body(body: &[u8]) -> Result<Self, WireError> {
        let mut cur = Reader { rest: body };
        let (group, epoch, flags) = (cur.array32()?, cur.u64()?, cur.u8()?);
        if flags & !HELLO_MEMBER != 0 {
            return Err(WireError::FieldInvalid { field: "flags" });
        }
        if !cur.rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self {
            group,
            epoch: epoch & !HELLO_MAKING,
            member: flags & HELLO_MEMBER != 0,
            making: epoch & HELLO_MAKING != 0,
        })
    }
}

/// Kind 0x0A: what the sender takes. It is said on each link as it comes up.
///
/// From then on the other end may send it media divided by [`super::parts`], ask
/// for what was lost, and send chunks as large as both numbers allow. A node up to
/// 47.8.0 drops the message unread and says none, so a call with one in it goes on
/// as before. Like [`Hello`] it is between two ends and is no [`CallFrame`].
///
/// After the two numbers comes a byte of flags, which a node up to 47.10.0 does
/// not send and ignores: without it nothing is flagged. More after it is for
/// later, and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carries {
    /// The most media bytes of one chunk that the sender takes.
    pub most: u32,
    /// The least that those take whom the sender has other links to: it may have
    /// to forward a chunk to them. It is said again when it changes.
    pub others: u32,
    /// The sender reads a picture that comes as a stream of this link
    /// ([`super::picture`]). An end that has not said so is sent none: a node up
    /// to 47.10.0 takes every stream and reads none, without a word.
    pub pictures: bool,
    /// The layers the sender asks for on a SUBSCRIBE are the most that it and
    /// those it passes the stream on to need (CC 5.3.3.9: "a relay forwards only
    /// the streams and layers downstream asked for"). Only the ask of an end that
    /// said so is obeyed: a node up to 47.11.2 asks for what its own viewer
    /// shows, and a parent that sent it no more would starve whoever takes the
    /// stream from it.
    pub whole_asks: bool,
}

impl Carries {
    /// The message: `ver || kind || most_be4 || others_be4 || flags`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11);
        prefix(&mut out, KIND_CARRIES);
        out.extend_from_slice(&self.most.to_be_bytes());
        out.extend_from_slice(&self.others.to_be_bytes());
        let mut flags = 0;
        if self.pictures {
            flags |= CARRIES_PICTURE_STREAMS;
        }
        if self.whole_asks {
            flags |= CARRIES_WHOLE_ASKS;
        }
        out.push(flags);
        out
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_CARRIES, body @ ..] => {
                let mut cur = Reader { rest: body };
                let two = cur.u32().and_then(|most| Ok((most, cur.u32()?)));
                // A flag this build does not know is for later.
                let flags = cur.u8().unwrap_or(0);
                Some(two.map(|(most, others)| Self {
                    most,
                    others,
                    pictures: flags & CARRIES_PICTURE_STREAMS != 0,
                    whole_asks: flags & CARRIES_WHOLE_ASKS != 0,
                }))
            }
            _ => None,
        }
    }
}

/// Kind 0x0D: the sender looks at `stream`, or no longer does. It goes to whom
/// the stream comes from, and only to an end that said in [`Carries`] that it
/// reads pictures as streams; any other is sent none. That end sends the base
/// layer of a stream its viewer looks at before the base layers of the others.
/// Like [`Hello`] it is between two ends: it is not passed on, and it rides the
/// link's sealed channel, so nobody between the two learns it. More after the
/// two is for later, and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LooksAt {
    /// The stream.
    pub stream: StreamId,
    /// Whether the sender looks at it.
    pub on: bool,
}

impl LooksAt {
    /// The message: `ver || kind || stream || on`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(35);
        prefix(&mut out, KIND_LOOKS_AT);
        out.extend_from_slice(&self.stream.0);
        out.push(u8::from(self.on));
        out
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_LOOKS_AT, body @ ..] => {
                let mut cur = Reader { rest: body };
                Some(cur.array32().and_then(|s| {
                    let on = match cur.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(WireError::FieldInvalid { field: "on" }),
                    };
                    Ok(Self {
                        stream: StreamId(s),
                        on,
                    })
                }))
            }
            _ => None,
        }
    }
}

/// Kind 0x0B: a picture of `stream` did not come, and the ones after it can't be
/// shown without it. It goes to the publisher, or to whoever has a link to it,
/// and only to an end that said [`Carries`]; any other drops it unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureMissing {
    /// The stream.
    pub stream: StreamId,
}

impl PictureMissing {
    /// The message: `ver || kind || stream`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        prefix(&mut out, KIND_PICTURE_MISSING);
        out.extend_from_slice(&self.stream.0);
        out
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_PICTURE_MISSING, body @ ..] => {
                let mut cur = Reader { rest: body };
                Some(cur.array32().and_then(|s| {
                    if cur.rest.is_empty() {
                        Ok(Self {
                            stream: StreamId(s),
                        })
                    } else {
                        Err(WireError::TrailingBytes)
                    }
                }))
            }
            _ => None,
        }
    }
}

/// Kind 0x0C: whoever passes `stream` on has room for a picture of no more than `bps`
/// ([`super::fair`]). It goes to where the stream comes from, up to its publisher, and
/// only to an end that said [`Carries`]; any other drops it unread. More after the two is
/// for later, and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureRoom {
    /// The stream.
    pub stream: StreamId,
    /// The largest picture rate, bit/s; `u64::MAX`: no limit any more.
    pub bps: u64,
}

impl PictureRoom {
    /// The message: `ver || kind || stream || bps_be8`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(42);
        prefix(&mut out, KIND_PICTURE_ROOM);
        out.extend_from_slice(&self.stream.0);
        out.extend_from_slice(&self.bps.to_be_bytes());
        out
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_PICTURE_ROOM, body @ ..] => {
                let mut cur = Reader { rest: body };
                Some(cur.array32().and_then(|s| {
                    let bps = cur.u64()?;
                    Ok(Self {
                        stream: StreamId(s),
                        bps,
                    })
                }))
            }
            _ => None,
        }
    }
}

/// Kind 0x0E: the sender needs `stream` and has nobody to take it from. It asks the end
/// that gets this to take the stream, so that it can be taken from there: that end
/// then offers it like any stream it passes on, and is asked for it like any parent.
///
/// The ask holds for a few seconds and is said again while it is needed. It goes toward
/// the stream's publisher, to the member the stream's binding came from. `hops` is how
/// many members the ask has passed: the one who shows the stream says 0, and a member
/// that asks on for it says one more, so an ask that went round in a ring ends. It is
/// sent only to an end whose [`Carries`] said that its asks are whole; any other would
/// count it as a message of a kind it does not know. More after the two is for later,
/// and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wants {
    /// The stream.
    pub stream: StreamId,
    /// How many members the ask has passed.
    pub hops: u8,
}

impl Wants {
    /// The message: `ver || kind || stream || hops`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(35);
        prefix(&mut out, KIND_WANTS);
        out.extend_from_slice(&self.stream.0);
        out.push(self.hops);
        out
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        match bytes {
            [CALL_VERSION, KIND_WANTS, body @ ..] => {
                let mut cur = Reader { rest: body };
                Some(cur.array32().and_then(|s| {
                    let hops = cur.u8()?;
                    Ok(Self {
                        stream: StreamId(s),
                        hops,
                    })
                }))
            }
            _ => None,
        }
    }
}

/// The name of a stream binding: the first 16 bytes of the SHA-256 of the
/// binding as it is sent. A binding that changes in any bit (a new epoch, a
/// signed end) has another name.
pub type BindingName = [u8; 16];

/// The name of the binding `wire`.
#[must_use]
pub fn binding_name(wire: &[u8]) -> BindingName {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(wire);
    let mut name = [0u8; 16];
    name.copy_from_slice(&h[..16]);
    name
}

/// The most names one message lists: its count is one byte.
pub const MAX_BINDING_NAMES: usize = 255;

/// Kinds 0x0F and 0x10: bindings by name.
///
/// A binding is some 3,500 bytes, for it carries two signatures. In a call
/// where every member sends every binding to every link, a member of a call
/// of 50 sends 3 MB of them as the call starts. With `ask` off (0x0F) the
/// sender says which bindings it holds and gives to whoever asks. With `ask`
/// on (0x10) it asks the end that gets this to send it the bindings named.
///
/// The message is `ver || kind || count || count × 16 bytes`, with 1 to 255
/// names. More after them is for later, and ignored. It is sent only to an
/// end whose [`Carries`] said that its asks are whole; any other would count
/// it as a message of a kind it does not know. Like [`Wants`] it is between
/// two ends and is no [`CallFrame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingNames {
    /// The sender asks for the bindings named; off, it says that it holds
    /// them.
    pub ask: bool,
    /// The names.
    pub names: Vec<BindingName>,
}

impl BindingNames {
    /// The message. More than [`MAX_BINDING_NAMES`] names are cut: the caller
    /// sends the rest in another message ([`Self::messages`]).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = self.names.len().min(MAX_BINDING_NAMES);
        let mut out = Vec::with_capacity(3 + 16 * n);
        prefix(&mut out, if self.ask { KIND_NEEDS } else { KIND_HOLDS });
        out.push(u8::try_from(n).unwrap_or(u8::MAX));
        for name in &self.names[..n] {
            out.extend_from_slice(name);
        }
        out
    }

    /// `names` as messages, as many as they take. No name, no message.
    #[must_use]
    pub fn messages(ask: bool, names: &[BindingName]) -> Vec<Vec<u8>> {
        names
            .chunks(MAX_BINDING_NAMES)
            .map(|c| {
                Self {
                    ask,
                    names: c.to_vec(),
                }
                .encode()
            })
            .collect()
    }

    /// The message in `bytes`; `None` where it is of another kind.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Result<Self, WireError>> {
        let (ask, body) = match bytes {
            [CALL_VERSION, KIND_HOLDS, body @ ..] => (false, body),
            [CALL_VERSION, KIND_NEEDS, body @ ..] => (true, body),
            _ => return None,
        };
        let mut cur = Reader { rest: body };
        let mut read = || -> Result<Self, WireError> {
            let n = cur.u8()?;
            if n == 0 {
                return Err(WireError::EmptyField { field: "names" });
            }
            let mut names = Vec::with_capacity(usize::from(n));
            for _ in 0..n {
                names.push(cur.array16()?);
            }
            Ok(Self { ask, names })
        };
        Some(read())
    }
}

/// Decode exactly one control message from the whole buffer.
#[allow(clippy::too_many_lines)] // one arm per kind, in wire order, in one place
pub fn decode(bytes: &[u8]) -> Result<CallFrame<'_>, WireError> {
    if bytes.len() > MAX_CALL_MESSAGE {
        return Err(WireError::OverLimit { field: "message" });
    }
    let mut cur = Reader { rest: bytes };
    if cur.u8()? != CALL_VERSION {
        return Err(WireError::VersionUnknown);
    }
    let frame = match cur.u8()? {
        KIND_BINDING => {
            if cur.rest.is_empty() {
                return Err(WireError::EmptyField { field: "binding" });
            }
            if cur.rest.len() > MAX_BINDING_LEN {
                return Err(WireError::OverLimit { field: "binding" });
            }
            let b = cur.rest;
            cur.rest = &[];
            CallFrame::Binding(b)
        }
        KIND_SUBSCRIBE => {
            let stream = StreamId(cur.array32()?);
            let role =
                Role::from_code(cur.u8()?).ok_or(WireError::FieldInvalid { field: "role" })?;
            let flags = cur.u8()?;
            if flags & !SUBSCRIBE_FLAGS != 0 {
                return Err(WireError::FieldInvalid { field: "flags" });
            }
            CallFrame::Subscribe(Subscribe {
                stream,
                role,
                flags,
                max_spatial: cur.u8()?,
                max_temporal: cur.u8()?,
                max_quality: cur.u8()?,
            })
        }
        KIND_UNSUBSCRIBE => CallFrame::Unsubscribe(StreamId(cur.array32()?)),
        KIND_ADMIT => {
            let stream = StreamId(cur.array32()?);
            let role =
                Role::from_code(cur.u8()?).ok_or(WireError::FieldInvalid { field: "role" })?;
            CallFrame::Admit(stream, role)
        }
        KIND_REFUSE => {
            let stream = StreamId(cur.array32()?);
            let reason = RefuseReason::from_code(cur.u8()?)
                .ok_or(WireError::FieldInvalid { field: "reason" })?;
            CallFrame::Refuse(Refuse {
                stream,
                reason,
                retry_after_ms: cur.u32()?,
            })
        }
        KIND_SHED => {
            let stream = StreamId(cur.array32()?);
            let reason = ShedReason::from_code(cur.u8()?)
                .ok_or(WireError::FieldInvalid { field: "reason" })?;
            CallFrame::Shed(Shed { stream, reason })
        }
        KIND_OFFER => {
            let stream = StreamId(cur.array32()?);
            let depth = cur.u8()?;
            let flags = cur.u8()?;
            if flags & !(OFFER_RELAYS | OFFER_FORWARDING) != 0 {
                return Err(WireError::FieldInvalid { field: "flags" });
            }
            let headroom_bps = cur.u64()?;
            let fwd_headroom_bps = cur.u64()?;
            let upstream_latency_ms = cur.u32()?;
            let estimate_age_ms = cur.u32()?;
            let n = usize::from(cur.u8()?);
            if n > MAX_ANCESTORS {
                return Err(WireError::OverLimit { field: "ancestry" });
            }
            let mut ancestors = Vec::with_capacity(n);
            for _ in 0..n {
                ancestors.push(cur.array16()?);
            }
            CallFrame::Offer(Offer {
                stream,
                depth,
                flags,
                headroom_bps,
                fwd_headroom_bps,
                upstream_latency_ms,
                estimate_age_ms,
                ancestors,
            })
        }
        KIND_STAMP => {
            let b = cur.take(STAMP_LEN)?;
            CallFrame::Stamp(b.try_into().map_err(|_| WireError::Truncated)?)
        }
        _ => return Err(WireError::KindUnknown),
    };
    if !cur.rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(frame)
}

/// The kind byte of an encoded control message, without decoding it.
pub fn peek_kind(bytes: &[u8]) -> Option<u8> {
    match bytes {
        [CALL_VERSION, kind, ..] => Some(*kind),
        _ => None,
    }
}

// ----------------------------------------------------------------- reading

/// A forward-only reader. It returns `Truncated` rather than slicing past the end.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let head = self.rest.get(..n).ok_or(WireError::Truncated)?;
        self.rest = self.rest.get(n..).ok_or(WireError::Truncated)?;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        self.take(1)?.first().copied().ok_or(WireError::Truncated)
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u64::from_be_bytes(b))
    }

    fn array16(&mut self) -> Result<[u8; 16], WireError> {
        self.take(16)?.try_into().map_err(|_| WireError::Truncated)
    }

    fn array32(&mut self) -> Result<[u8; 32], WireError> {
        self.take(32)?.try_into().map_err(|_| WireError::Truncated)
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sid(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    /// Would catch: the flag of a whole ask moving or sharing a bit with the flag
    /// for pictures; a node up to 47.10.0, which sends no flags, read as saying
    /// either; a flag of a later build refusing the message.
    #[test]
    fn a_whole_ask_is_the_second_flag_of_what_an_end_carries() {
        for (pictures, whole_asks) in [(false, false), (true, false), (false, true), (true, true)] {
            let c = Carries {
                most: 8_192,
                others: 245,
                pictures,
                whole_asks,
            };
            let b = c.encode();
            assert_eq!(b.len(), 11);
            assert_eq!(b[10], u8::from(pictures) | (u8::from(whole_asks) << 1));
            assert_eq!(Carries::decode(&b), Some(Ok(c)));
        }
        let said = Carries {
            most: 8_192,
            others: 245,
            pictures: true,
            whole_asks: true,
        }
        .encode();
        // A node up to 47.10.0 sends the two numbers and no flags.
        let old = Carries::decode(&said[..10]).unwrap().unwrap();
        assert!(!old.pictures && !old.whole_asks);
        // A later build's flags and bytes are not this build's to refuse.
        let mut later = said.clone();
        later[10] |= 0b1111_1100;
        later.extend_from_slice(&[9, 9]);
        let read = Carries::decode(&later).unwrap().unwrap();
        assert!(read.pictures && read.whole_asks);
    }

    /// Would catch: the ask for a stream moving its stream or its count; a later
    /// build's bytes after them refusing the message; a message cut short read as
    /// an ask; and the ask taken for a message of the tree, which knows no kind
    /// `0x0E` and counts it as unknown.
    #[test]
    fn an_ask_to_take_a_stream_is_35_bytes_and_more_is_for_later() {
        let w = Wants {
            stream: sid(5),
            hops: 2,
        };
        let b = w.encode();
        assert_eq!(b.len(), 35);
        assert_eq!((b[0], b[1], b[34]), (CALL_VERSION, 0x0E, 2));
        assert_eq!(&b[2..34], &sid(5).0);
        assert_eq!(Wants::decode(&b), Some(Ok(w)));
        let mut later = b.clone();
        later.extend_from_slice(&[1, 2, 3]);
        assert_eq!(Wants::decode(&later), Some(Ok(w)));
        assert!(matches!(Wants::decode(&b[..34]), Some(Err(_))));
        assert_eq!(Wants::decode(&enc(&CallFrame::Unsubscribe(sid(5)))), None);
        assert_eq!(decode(&b).unwrap_err(), WireError::KindUnknown);
    }

    /// Would catch: the list of binding names moving its count or its names;
    /// "holds" read as "needs"; a list of none, or one cut short, read as a
    /// list; a later build's bytes after the names refusing it; a name that is
    /// the same for two bindings that differ in a bit; and more than 255 names
    /// put into one message, whose count is a byte.
    #[test]
    fn bindings_are_named_by_sixteen_bytes_and_listed_by_count() {
        let names: Vec<BindingName> = (0u8..3).map(|i| [i + 1; 16]).collect();
        for (ask, kind) in [(false, 0x0F), (true, 0x10)] {
            let m = BindingNames {
                ask,
                names: names.clone(),
            };
            let b = m.encode();
            assert_eq!(b.len(), 3 + 3 * 16);
            assert_eq!((b[0], b[1], b[2]), (CALL_VERSION, kind, 3));
            assert_eq!(&b[3..19], &[1u8; 16]);
            assert_eq!(&b[35..51], &[3u8; 16]);
            assert_eq!(BindingNames::decode(&b), Some(Ok(m.clone())));
            let mut later = b.clone();
            later.extend_from_slice(&[9, 9]);
            assert_eq!(BindingNames::decode(&later), Some(Ok(m)));
            assert!(matches!(BindingNames::decode(&b[..50]), Some(Err(_))));
            assert!(matches!(
                BindingNames::decode(&[CALL_VERSION, kind, 0]),
                Some(Err(WireError::EmptyField { .. }))
            ));
            assert_eq!(decode(&b).unwrap_err(), WireError::KindUnknown);
        }
        assert_eq!(
            BindingNames::decode(&enc(&CallFrame::Unsubscribe(sid(5)))),
            None
        );
        let mut wire = vec![7u8; 3_500];
        let one = binding_name(&wire);
        wire[3_499] ^= 1;
        assert_ne!(one, binding_name(&wire));
        assert_eq!(one.len(), 16);
        let many: Vec<BindingName> = (0u16..300)
            .map(|i| {
                let mut n = [0u8; 16];
                n[..2].copy_from_slice(&i.to_be_bytes());
                n
            })
            .collect();
        let msgs = BindingNames::messages(true, &many);
        assert_eq!(msgs.len(), 2);
        let read: Vec<BindingName> = msgs
            .iter()
            .flat_map(|m| BindingNames::decode(m).unwrap().unwrap().names)
            .collect();
        assert_eq!(read, many);
        assert!(BindingNames::messages(false, &[]).is_empty());
    }

    /// Would catch: a hello whose layout moves; one read with an unknown flag, cut
    /// short or with bytes left over; one taken for a message of the call core.
    #[test]
    fn a_hello_is_43_bytes_and_read_whole_or_not_at_all() {
        for (member, making) in [(false, false), (true, false), (true, true)] {
            let h = Hello {
                group: [7; 32],
                epoch: 0x0102_0304_0506_0708,
                member,
                making,
            };
            let b = h.encode();
            assert_eq!(b.len(), 43);
            assert_eq!(b[..2], [CALL_VERSION, 0x09]);
            assert_eq!(b[2..34], [7; 32]);
            // The epoch's highest bit says that a Commit is being made; the
            // flags stay what every version reads.
            let first = if making { 0x81 } else { 1 };
            assert_eq!(b[34..42], [first, 2, 3, 4, 5, 6, 7, 8]);
            assert_eq!(b[42], u8::from(member));
            assert_eq!(Hello::decode(&b), Some(Ok(h)));
            for n in 2..b.len() {
                assert!(matches!(Hello::decode(&b[..n]), Some(Err(_))), "{n} bytes");
            }
            let mut flag = b.clone();
            flag[42] |= 0x02;
            assert_eq!(
                Hello::decode(&flag),
                Some(Err(WireError::FieldInvalid { field: "flags" }))
            );
            let mut long = b.clone();
            long.push(0);
            assert_eq!(Hello::decode(&long), Some(Err(WireError::TrailingBytes)));
            assert!(decode(&b).is_err(), "the call core reads no hello");
        }
        for f in all_frames() {
            let mut b = Vec::new();
            encode(&f, &mut b).unwrap();
            assert_eq!(Hello::decode(&b), None);
        }
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn all_frames() -> Vec<CallFrame<'static>> {
        static STAMP: [u8; STAMP_LEN] = [0x77; STAMP_LEN];
        vec![
            CallFrame::Binding(&[1, 2, 3]),
            CallFrame::Subscribe(Subscribe {
                stream: sid(2),
                role: Role::Standby,
                flags: SUBSCRIBE_FORWARD_CAPABLE,
                max_spatial: 1,
                max_temporal: 2,
                max_quality: 0,
            }),
            CallFrame::Subscribe(Subscribe {
                stream: sid(2),
                role: Role::Primary,
                flags: 0,
                max_spatial: 255,
                max_temporal: 255,
                max_quality: 255,
            }),
            CallFrame::Unsubscribe(sid(3)),
            CallFrame::Admit(sid(4), Role::Primary),
            CallFrame::Refuse(Refuse {
                stream: sid(5),
                reason: RefuseReason::DepthLimit,
                retry_after_ms: 1234,
            }),
            CallFrame::Shed(Shed {
                stream: sid(6),
                reason: ShedReason::Preempted,
            }),
            CallFrame::Offer(Offer {
                stream: sid(7),
                depth: 1,
                flags: OFFER_RELAYS,
                headroom_bps: 5_000_000,
                fwd_headroom_bps: 3_000_000,
                upstream_latency_ms: 90,
                estimate_age_ms: 400,
                ancestors: vec![[0x11; 16], [0x22; 16]],
            }),
            CallFrame::Offer(Offer {
                stream: sid(7),
                depth: 0,
                flags: OFFER_FORWARDING,
                headroom_bps: 0,
                fwd_headroom_bps: 0,
                upstream_latency_ms: 0,
                estimate_age_ms: 0,
                ancestors: vec![],
            }),
            CallFrame::Stamp(&STAMP),
        ]
    }

    fn enc(f: &CallFrame<'_>) -> Vec<u8> {
        let mut v = Vec::new();
        encode(f, &mut v).unwrap();
        v
    }

    // ---- chunks

    fn header(codec: CodecClass, layer: Layer) -> ChunkHeader {
        ChunkHeader {
            stream: sid(0xA1),
            epoch: 0x0102_0304_0506_0708,
            seq: 0x1112_1314_1516_1718,
            codec,
            layer,
        }
    }

    fn chunk(h: &ChunkHeader, sealed: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_chunk(h, sealed, &mut out).unwrap();
        out
    }

    #[test]
    fn the_budget_arithmetic_is_the_designs() {
        assert_eq!(HEADER_LEN, 32 + 8 + 8 + 4);
        assert_eq!(CHUNK_OVERHEAD, 156);
        assert_eq!(BASE_FRAME_BUDGET, 245);
        assert_eq!(MIN_CHUNK_LEN, 84);
        assert_eq!(MAX_BINDING_LEN, 8192);
        assert_eq!(MAX_CALL_MESSAGE, 8208);
    }

    #[test]
    fn the_header_golden_bytes_are_exact() {
        let h = header(
            CodecClass::Svc,
            Layer {
                spatial: 2,
                temporal: 3,
                quality: 1,
            },
        );
        let mut out = [0u8; HEADER_LEN];
        write_header(&h, &mut out);
        let want: Vec<u8> = [
            &[0xA1; 32][..],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            &[0x01, 2, 3, 1],
        ]
        .concat();
        assert_eq!(out.to_vec(), want);
    }

    #[test]
    fn a_whole_chunk_has_exact_golden_bytes_and_parses_back() {
        let h = header(CodecClass::Opaque, Layer::BASE);
        let bytes = chunk(&h, &[0xC3u8; 40]);
        let want: Vec<u8> = [
            &[0xA1; 32][..],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            &[0xFF, 0, 0, 0],
            &[0xC3; 40],
        ]
        .concat();
        assert_eq!(bytes, want);
        let c = parse_chunk(&bytes).unwrap();
        assert_eq!(c.header, h);
        assert_eq!(c.sealed, &[0xC3u8; 40][..]);
        assert_eq!(c.header_bytes.as_slice(), &bytes[..HEADER_LEN]);
    }

    #[test]
    fn the_trailer_splits_off_an_opened_chunk() {
        let mut opened = vec![0x11u8; 30];
        let mut t = [0x5Au8; TRAILER_LEN];
        t[..8].copy_from_slice(&1_790_000_000_000u64.to_be_bytes());
        opened.extend_from_slice(&t);
        let (inner, trailer) = split_opened(&opened).unwrap();
        assert_eq!(inner, &[0x11u8; 30][..]);
        assert_eq!(trailer, &t);
        assert_eq!(trailer_source_ms(trailer), 1_790_000_000_000);
        assert_eq!(trailer_signature(trailer), [0x5A; 64]);
        assert!(split_opened(&opened[..MIN_OPENED_LEN - 1]).is_none());
        assert!(split_opened(&opened[..MIN_OPENED_LEN]).is_some());
        assert!(split_opened(&[]).is_none());
    }

    #[test]
    fn every_codec_class_round_trips_at_the_shortest_and_the_longest_chunk() {
        let layers = [
            (
                CodecClass::Svc,
                Layer {
                    spatial: 2,
                    temporal: 3,
                    quality: 1,
                },
            ),
            (
                CodecClass::TemporalLayered,
                Layer {
                    spatial: 0,
                    temporal: 2,
                    quality: 0,
                },
            ),
            (CodecClass::Opaque, Layer::BASE),
        ];
        for (codec, layer) in layers {
            let h = header(codec, layer);
            for n in [2 * TAG_LEN, MAX_CHUNK_LEN - HEADER_LEN] {
                let bytes = chunk(&h, &vec![0xEE; n]);
                assert_eq!(parse_chunk(&bytes).unwrap().header, h);
            }
        }
    }

    #[test]
    fn a_length_error_is_refused_by_name_at_each_edge() {
        let h = header(CodecClass::Opaque, Layer::BASE);
        let ok = chunk(&h, &[1u8; 40]);
        for cut in 0..MIN_CHUNK_LEN {
            assert_eq!(
                parse_chunk(&ok[..cut]).unwrap_err(),
                WireError::ChunkTooShort,
                "{cut}"
            );
        }
        let mut out = vec![9u8];
        assert_eq!(
            write_chunk(&h, &[0u8; 31], &mut out).unwrap_err(),
            WireError::ChunkTooShort
        );
        assert_eq!(out, vec![9u8]);
        let mut long = chunk(&h, &vec![1u8; MAX_CHUNK_LEN - HEADER_LEN]);
        assert!(parse_chunk(&long).is_ok());
        long.push(0);
        let e = parse_chunk(&long).unwrap_err();
        assert_eq!(e, WireError::ChunkTooLong);
        assert_eq!(e.token(), "call_chunk_too_long");
        assert!(write_chunk(
            &h,
            &vec![1u8; MAX_CHUNK_LEN - HEADER_LEN + 1],
            &mut Vec::new()
        )
        .is_err());
    }

    #[test]
    fn a_header_with_an_opaque_codec_and_a_nonzero_layer_is_refused() {
        let bytes = chunk(&header(CodecClass::Opaque, Layer::BASE), &[1u8; 40]);
        for at in [49usize, 50, 51] {
            let mut b = bytes.clone();
            b[at] = 1;
            let e = parse_chunk(&b).unwrap_err();
            assert_eq!(e, WireError::HeaderMalformed { field: "layer" });
            assert_eq!(e.token(), "call_header_malformed");
        }
        let bad = header(
            CodecClass::Opaque,
            Layer {
                spatial: 0,
                temporal: 1,
                quality: 0,
            },
        );
        let mut out = vec![9u8];
        assert!(write_chunk(&bad, &[0u8; 40], &mut out).is_err());
        assert_eq!(out, vec![9u8], "nothing is left appended");
    }

    #[test]
    fn a_temporal_layered_header_must_have_spatial_and_quality_zero() {
        let mut b = chunk(
            &header(
                CodecClass::TemporalLayered,
                Layer {
                    spatial: 0,
                    temporal: 3,
                    quality: 0,
                },
            ),
            &[1u8; 40],
        );
        assert!(parse_chunk(&b).is_ok());
        for at in [49usize, 51] {
            let mut c = b.clone();
            c[at] = 1;
            assert_eq!(
                parse_chunk(&c).unwrap_err(),
                WireError::HeaderMalformed { field: "layer" }
            );
        }
        b[48] = 0x01;
        b[49] = 1;
        assert!(
            parse_chunk(&b).is_ok(),
            "the same layer is fine for a scalable stream"
        );
    }

    #[test]
    fn an_unknown_or_reserved_codec_byte_is_refused() {
        let good = chunk(&header(CodecClass::Svc, Layer::BASE), &[1u8; 40]);
        for codec in [0x00u8, 0x02, 0x03, 0x05, 0x7F, 0xFE] {
            let mut b = good.clone();
            b[48] = codec;
            assert_eq!(
                parse_chunk(&b).unwrap_err(),
                WireError::HeaderMalformed { field: "codec" },
                "{codec:#04x}"
            );
        }
    }

    // ---- control frames

    #[test]
    fn every_control_frame_round_trips() {
        for f in all_frames() {
            let bytes = enc(&f);
            assert_eq!(decode(&bytes).unwrap(), f, "{}", f.kind_name());
            assert_eq!(peek_kind(&bytes), Some(bytes[1]));
            assert_eq!(f.to_owned_frame().as_frame(), f);
        }
    }

    #[test]
    fn control_golden_bytes_are_exact() {
        let stamp = [0x77u8; STAMP_LEN];
        let cases: Vec<(CallFrame<'_>, Vec<u8>)> = vec![
            (CallFrame::Binding(&[1, 2, 3]), vec![0x01, 0x01, 1, 2, 3]),
            (
                CallFrame::Subscribe(Subscribe {
                    stream: sid(2),
                    role: Role::Standby,
                    flags: SUBSCRIBE_FORWARD_CAPABLE,
                    max_spatial: 1,
                    max_temporal: 2,
                    max_quality: 3,
                }),
                [&[0x01, 0x02][..], &[2; 32], &[1, 1, 1, 2, 3]].concat(),
            ),
            (
                CallFrame::Unsubscribe(sid(3)),
                [&[0x01, 0x03][..], &[3; 32]].concat(),
            ),
            (
                CallFrame::Admit(sid(4), Role::Primary),
                [&[0x01, 0x04][..], &[4; 32], &[0]].concat(),
            ),
            (
                CallFrame::Refuse(Refuse {
                    stream: sid(5),
                    reason: RefuseReason::DepthLimit,
                    retry_after_ms: 1234,
                }),
                [&[0x01, 0x05][..], &[5; 32], &[2], &[0, 0, 4, 0xD2]].concat(),
            ),
            (
                CallFrame::Shed(Shed {
                    stream: sid(6),
                    reason: ShedReason::Preempted,
                }),
                [&[0x01, 0x06][..], &[6; 32], &[2]].concat(),
            ),
            (
                CallFrame::Offer(Offer {
                    stream: sid(7),
                    depth: 1,
                    flags: OFFER_RELAYS | OFFER_FORWARDING,
                    headroom_bps: 0x0102_0304_0506_0708,
                    fwd_headroom_bps: 9,
                    upstream_latency_ms: 90,
                    estimate_age_ms: 400,
                    ancestors: vec![[0x11; 16], [0x22; 16]],
                }),
                [
                    &[0x01, 0x07][..],
                    &[7; 32],
                    &[1, 0b11],
                    &[1, 2, 3, 4, 5, 6, 7, 8],
                    &[0, 0, 0, 0, 0, 0, 0, 9],
                    &[0, 0, 0, 90],
                    &[0, 0, 1, 0x90],
                    &[2],
                    &[0x11; 16],
                    &[0x22; 16],
                ]
                .concat(),
            ),
            (
                CallFrame::Stamp(&stamp),
                [&[0x01, 0x08][..], &[0x77; STAMP_LEN]].concat(),
            ),
        ];
        for (f, golden) in cases {
            assert_eq!(enc(&f), golden, "{}", f.kind_name());
            assert_eq!(decode(&golden).unwrap(), f);
        }
    }

    #[test]
    fn every_prefix_of_every_frame_is_refused_without_a_panic() {
        for f in all_frames() {
            let bytes = enc(&f);
            for cut in 0..bytes.len() {
                let r = decode(&bytes[..cut]);
                // A binding is the whole rest, so any non-empty body parses.
                if matches!(f, CallFrame::Binding(_)) && cut > CALL_PREFIX_LEN {
                    continue;
                }
                assert!(r.is_err(), "{} cut at {cut}", f.kind_name());
            }
        }
    }

    #[test]
    fn a_trailing_byte_is_refused_on_every_fixed_frame() {
        for f in all_frames() {
            if matches!(f, CallFrame::Binding(_)) {
                continue;
            }
            let mut bytes = enc(&f);
            bytes.push(0);
            assert_eq!(decode(&bytes).unwrap_err(), WireError::TrailingBytes);
        }
    }

    #[test]
    fn a_wrong_version_or_kind_is_refused_by_name() {
        let mut b = enc(&CallFrame::Unsubscribe(sid(3)));
        b[0] = 0x02;
        let e = decode(&b).unwrap_err();
        assert_eq!(e, WireError::VersionUnknown);
        assert_eq!(e.token(), "call_message_version_unknown");
        for kind in [0x00u8, 0x09, 0x0A, 0xFF] {
            let mut b = enc(&CallFrame::Unsubscribe(sid(3)));
            b[1] = kind;
            assert_eq!(decode(&b).unwrap_err(), WireError::KindUnknown);
        }
        assert_eq!(decode(&[]).unwrap_err(), WireError::Truncated);
        assert_eq!(decode(&[0x01]).unwrap_err(), WireError::Truncated);
    }

    #[test]
    fn an_offer_with_more_than_four_ancestors_is_refused_both_ways() {
        let mk = |n: usize| Offer {
            stream: sid(7),
            depth: 2,
            flags: OFFER_RELAYS,
            headroom_bps: 1,
            fwd_headroom_bps: 1,
            upstream_latency_ms: 1,
            estimate_age_ms: 1,
            ancestors: vec![[9u8; 16]; n],
        };
        let mut out = vec![0xEEu8];
        let e = encode(&CallFrame::Offer(mk(5)), &mut out).unwrap_err();
        assert_eq!(e, WireError::OverLimit { field: "ancestry" });
        assert_eq!(e.token(), "call_message_over_limit");
        assert_eq!(out, vec![0xEE], "nothing is left appended");
        assert_eq!((MAX_ANCESTORS, MAX_ANCESTORS_47), (4, 3));
        let four = enc(&CallFrame::Offer(mk(4)));
        assert!(decode(&four).is_ok());
        // Hand-built: the count byte says 5 and five ancestors follow.
        let mut five = enc(&CallFrame::Offer(mk(4)));
        let count_at = 2 + 32 + 1 + 1 + 8 + 8 + 4 + 4;
        five[count_at] = 5;
        five.extend_from_slice(&[9u8; 16]);
        assert_eq!(
            decode(&five).unwrap_err(),
            WireError::OverLimit { field: "ancestry" }
        );
    }

    #[test]
    fn reserved_flag_bits_and_unknown_role_and_reason_bytes_are_refused() {
        let sub = enc(&all_frames()[1]);
        let flags_at = 2 + 32 + 1;
        for bit in 2..8u8 {
            let mut b = sub.clone();
            b[flags_at] |= 1 << bit;
            assert_eq!(
                decode(&b).unwrap_err(),
                WireError::FieldInvalid { field: "flags" }
            );
        }
        // Bit 1 says "no picture" since 48. A node up to 47.11.2 refuses it as
        // it refuses the others, which is why it is sent to no such node.
        let mut b = sub.clone();
        b[flags_at] |= SUBSCRIBE_NO_PICTURE;
        assert!(matches!(
            decode(&b),
            Ok(CallFrame::Subscribe(s)) if s.flags & SUBSCRIBE_NO_PICTURE != 0
        ));
        assert_eq!(enc(&decode(&b).unwrap()), b);
        let mut b = sub.clone();
        b[2 + 32] = 2;
        assert_eq!(
            decode(&b).unwrap_err(),
            WireError::FieldInvalid { field: "role" }
        );
        let mut b = enc(&CallFrame::Refuse(Refuse {
            stream: sid(1),
            reason: RefuseReason::Loop,
            retry_after_ms: 0,
        }));
        b[2 + 32] = 7;
        assert_eq!(
            decode(&b).unwrap_err(),
            WireError::FieldInvalid { field: "reason" }
        );
        let mut b = enc(&CallFrame::Shed(Shed {
            stream: sid(1),
            reason: ShedReason::LoadShed,
        }));
        b[2 + 32] = 4;
        assert_eq!(
            decode(&b).unwrap_err(),
            WireError::FieldInvalid { field: "reason" }
        );
        let offer = enc(&all_frames()[7]);
        let mut b = offer.clone();
        b[2 + 32 + 1] |= 0b100;
        assert_eq!(
            decode(&b).unwrap_err(),
            WireError::FieldInvalid { field: "flags" }
        );
    }

    #[test]
    fn a_binding_is_bounded_and_never_empty() {
        let mut out = Vec::new();
        assert_eq!(
            encode(&CallFrame::Binding(&[]), &mut out).unwrap_err(),
            WireError::EmptyField { field: "binding" }
        );
        let big = vec![7u8; MAX_BINDING_LEN];
        encode(&CallFrame::Binding(&big), &mut out).unwrap();
        assert_eq!(out.len(), MAX_BINDING_LEN + CALL_PREFIX_LEN);
        assert_eq!(decode(&out).unwrap(), CallFrame::Binding(&big));
        let over = vec![7u8; MAX_BINDING_LEN + 1];
        let mut out2 = Vec::new();
        assert_eq!(
            encode(&CallFrame::Binding(&over), &mut out2).unwrap_err(),
            WireError::OverLimit { field: "binding" }
        );
        assert!(out2.is_empty());
        let mut hand = vec![0x01, 0x01];
        hand.extend_from_slice(&over);
        assert_eq!(
            decode(&hand).unwrap_err(),
            WireError::OverLimit { field: "binding" }
        );
        assert_eq!(
            decode(&[0x01, 0x01]).unwrap_err(),
            WireError::EmptyField { field: "binding" }
        );
    }

    #[test]
    fn every_error_token_is_distinct_lowercase_snake_case() {
        let errs = [
            WireError::ChunkTooShort,
            WireError::ChunkTooLong,
            WireError::HeaderMalformed { field: "x" },
            WireError::Truncated,
            WireError::TrailingBytes,
            WireError::VersionUnknown,
            WireError::KindUnknown,
            WireError::OverLimit { field: "x" },
            WireError::EmptyField { field: "x" },
            WireError::FieldInvalid { field: "x" },
        ];
        let mut seen = std::collections::HashSet::new();
        for e in errs {
            let t = e.token();
            assert!(t.starts_with("call_"), "{t}");
            assert!(t
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
            assert!(seen.insert(t), "{t} repeats");
        }
    }

    // ---- fuzz

    #[test]
    fn fifty_thousand_pseudo_random_byte_strings_never_panic_either_decoder() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for i in 0..50_000usize {
            let len = usize::try_from(xorshift(&mut s) % 480).unwrap();
            let mut buf: Vec<u8> = (0..len)
                .map(|_| xorshift(&mut s).to_be_bytes()[0])
                .collect();
            if i % 3 == 0 && buf.len() > 52 {
                buf[48] = [0x01, 0x04, 0xFF][(i / 3) % 3];
            }
            if i % 3 == 1 && buf.len() >= 2 {
                buf[0] = CALL_VERSION;
                buf[1] = u8::try_from(1 + (i / 3) % 8).unwrap();
            }
            let _ = parse_chunk(&buf);
            let _ = decode(&buf);
        }
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn arb_stream() -> impl Strategy<Value = StreamId> {
            any::<[u8; 32]>().prop_map(StreamId)
        }

        fn arb_offer() -> impl Strategy<Value = Offer> {
            (
                arb_stream(),
                any::<u8>(),
                0u8..4,
                any::<u64>(),
                any::<u64>(),
                any::<u32>(),
                any::<u32>(),
                proptest::collection::vec(any::<[u8; 16]>(), 0..=MAX_ANCESTORS),
            )
                .prop_map(|(stream, depth, flags, h, f, u, e, ancestors)| Offer {
                    stream,
                    depth,
                    flags,
                    headroom_bps: h,
                    fwd_headroom_bps: f,
                    upstream_latency_ms: u,
                    estimate_age_ms: e,
                    ancestors,
                })
        }

        fn arb_owned() -> impl Strategy<Value = CallFrameOwned> {
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 1..600).prop_map(CallFrameOwned::Binding),
                (
                    arb_stream(),
                    any::<bool>(),
                    0u8..2,
                    any::<u8>(),
                    any::<u8>(),
                    any::<u8>()
                )
                    .prop_map(|(stream, standby, flags, a, b, c)| {
                        CallFrameOwned::Subscribe(Subscribe {
                            stream,
                            role: if standby {
                                Role::Standby
                            } else {
                                Role::Primary
                            },
                            flags,
                            max_spatial: a,
                            max_temporal: b,
                            max_quality: c,
                        })
                    }),
                arb_stream().prop_map(CallFrameOwned::Unsubscribe),
                (arb_stream(), any::<bool>()).prop_map(|(s, b)| CallFrameOwned::Admit(
                    s,
                    if b { Role::Standby } else { Role::Primary }
                )),
                (arb_stream(), 0u8..7, any::<u32>()).prop_map(|(stream, r, retry_after_ms)| {
                    CallFrameOwned::Refuse(Refuse {
                        stream,
                        reason: RefuseReason::from_code(r).unwrap(),
                        retry_after_ms,
                    })
                }),
                (arb_stream(), 0u8..4).prop_map(|(stream, r)| CallFrameOwned::Shed(Shed {
                    stream,
                    reason: ShedReason::from_code(r).unwrap(),
                })),
                arb_offer().prop_map(CallFrameOwned::Offer),
                proptest::collection::vec(any::<u8>(), STAMP_LEN).prop_map(|v| {
                    let mut a = [0u8; STAMP_LEN];
                    a.copy_from_slice(&v);
                    CallFrameOwned::Stamp(Box::new(a))
                }),
            ]
        }

        fn arb_header() -> impl Strategy<Value = ChunkHeader> {
            (
                arb_stream(),
                any::<u64>(),
                any::<u64>(),
                prop_oneof![
                    (any::<u8>(), any::<u8>(), any::<u8>()).prop_map(|(s, t, q)| (
                        CodecClass::Svc,
                        Layer {
                            spatial: s,
                            temporal: t,
                            quality: q
                        }
                    )),
                    any::<u8>().prop_map(|t| (
                        CodecClass::TemporalLayered,
                        Layer {
                            spatial: 0,
                            temporal: t,
                            quality: 0
                        }
                    )),
                    Just((CodecClass::Opaque, Layer::BASE)),
                ],
            )
                .prop_map(|(stream, epoch, seq, (codec, layer))| ChunkHeader {
                    stream,
                    epoch,
                    seq,
                    codec,
                    layer,
                })
        }

        proptest! {
            /// Catches any in-limit control frame that does not survive a round trip.
            #[test]
            fn decode_of_encode_is_the_identity(f in arb_owned()) {
                let frame = f.as_frame();
                let mut bytes = Vec::new();
                encode(&frame, &mut bytes).unwrap();
                prop_assert_eq!(decode(&bytes).unwrap(), frame);
            }

            /// Catches a chunk that does not survive write then parse.
            #[test]
            fn parse_of_write_is_the_identity(
                h in arb_header(),
                sealed in proptest::collection::vec(any::<u8>(), (2 * TAG_LEN)..=(MAX_CHUNK_LEN - HEADER_LEN)),
            ) {
                let mut bytes = Vec::new();
                write_chunk(&h, &sealed, &mut bytes).unwrap();
                let c = parse_chunk(&bytes).unwrap();
                prop_assert_eq!(c.header, h);
                prop_assert_eq!(c.sealed, &sealed[..]);
            }

            /// Catches a decoder that panics on arbitrary bytes.
            #[test]
            fn neither_decoder_panics_on_arbitrary_bytes(
                b in proptest::collection::vec(any::<u8>(), 0..480)
            ) {
                let _ = parse_chunk(&b);
                let _ = decode(&b);
            }
        }
    }
}
