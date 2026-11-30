//! The tree's control messages as plain Rust values, shaped exactly as the
//! design's C.3 gives them for the tree's frames (SUBSCRIBE, UNSUBSCRIBE,
//! ADMIT, REFUSE, SHED, OFFER, STAMP; BINDING rides through untouched).
//!
//! These are contents, not bytes: the codec (`call::wire`, another task)
//! owns the layout `ver 0x01 ‖ kind u8 ‖ body`. Its types and these are the
//! same shape, so integration is a re-export. Field widths here are the
//! wire's: a stream is 32 bytes, an ancestor is the first 16 bytes of
//! `SHA-256(key id)`, an offer carries at most [`MAX_ANCESTORS`] of them.

use super::{RefuseReason, Role, ShedReason, StreamId};

/// The wire length of a backlog stamp: `stream 32 ‖ epoch 8 ‖ sent_ms 8 ‖
/// backlog_ms 4 ‖ last_sealed_seq 8 ‖ Ed25519 signature 64`.
pub const STAMP_LEN: usize = 124;

/// The most ancestors an OFFER names (depth is at most 3).
pub const MAX_ANCESTORS: usize = 3;

/// The wire length of an OFFER with no ancestors: `ver ‖ kind ‖ stream 32 ‖
/// depth ‖ flags ‖ headroom 8 ‖ fwd_headroom 8 ‖ latency 4 ‖ age 4 ‖ n`.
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
    /// [`SUBSCRIBE_FORWARD_CAPABLE`] and reserved bits (zero).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_reads_back_the_fields_written() {
        let f = StampFields {
            stream: StreamId([7; 32]),
            epoch: 3,
            sent_ms: 9_000,
            backlog_ms: 850,
            last_sealed_seq: 77,
        };
        assert_eq!(StampFields::read(&f.write_unsigned()), f);
    }

    #[test]
    fn owned_and_borrowed_frames_round_trip() {
        let o = Offer {
            stream: StreamId([1; 32]),
            depth: 1,
            flags: OFFER_RELAYS | OFFER_FORWARDING,
            headroom_bps: 5,
            fwd_headroom_bps: 6,
            upstream_latency_ms: 7,
            estimate_age_ms: 8,
            ancestors: vec![[9; 16]],
        };
        let f = CallFrameOwned::Offer(o);
        assert_eq!(f.as_frame().to_owned_frame(), f);
        let st = Box::new([4u8; STAMP_LEN]);
        let f = CallFrameOwned::Stamp(st);
        assert_eq!(f.as_frame().to_owned_frame(), f);
    }
}
