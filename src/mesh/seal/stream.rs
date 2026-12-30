//! The seal of a link's streams.
//!
//! A stream is a reliable, ordered run of bytes that travels on a link beside
//! its lanes: a file, a long message, one picture of a call. The per-frame
//! seal does not fit it. That seal has one counter and a window of 128 on each
//! lane, and streams overtake one another. Without a seal of its own a stream
//! would have only the carrier's classical encryption, which CC 5.3.3.10 (E1,
//! rule 3) does not accept.
//!
//! This wraps verify's link-stream seal
//! (`ciris_crypto::transit::link_stream`), so the rest of the library never
//! touches a key. Nothing here is a new construction: the key of each stream,
//! the layout, the nonce and the associated data are the upstream's.
//!
//! ```text
//! k_s    = HKDF-SHA256(k_dir(phase), salt = link_id, "CIRIS-E1-LINK-STREAM-V1" | number)
//! meta   = 0x01 | phase | number u64_be | AES-256-GCM(k_s, .., m) | tag
//! record = head u32_be | AES-256-GCM(k_s, .., unit) | tag      head = last << 31 | len
//! ```
//!
//! # The number is the carrier's
//!
//! `number` is the carrier's own number of the stream, the same at both
//! ends, and no other stream of the link has it
//! ([`StreamIn::number`](crate::mesh::link::StreamIn::number)). The sender
//! seals the meta once the carrier has said the number; the receiver opens it
//! under the number the carrier gave the stream, and a meta that names
//! another number closes the link.
//!
//! So this end counts no streams and keeps no window of numbers at the
//! receiver. A window refused a stream that waited while more streams than
//! the window holds passed it, which a file beside a call does. That a number
//! comes once is the carrier's to keep, and it keeps it under the link's
//! stream key ([`LinkSeal::stream_carrier_key`](super::LinkSeal::stream_carrier_key)),
//! which is made of the same hybrid exchange as this seal's keys. The sender
//! still refuses to seal under a number twice, whatever the carrier says: a
//! number used twice under one key repeats a nonce.
//!
//! # What this adds
//!
//! - **Records from bytes.** The carrier gives a stream's bytes in pieces of
//!   any size. [`StreamOpener::push`] holds what is not yet a whole record and
//!   never opens a part of one. It holds at most one record and what one call
//!   gave it.
//! - **Tokens.** [`StreamSealError::token`], prefixed `seal_stream_`.
//!
//! # What the seal does not cover
//!
//! The ten clear bytes ahead of the sealed meta, each record's `head`, and
//! whatever the carrier says about a stream outside its bytes: its number,
//! how much of it came, its rank, and its word that a stream was refused or
//! given up, with the code. Those are under the carrier's own seal, keyed
//! with the link's stream key: a relay reads none of them, and the far end's
//! word is the far end's. So:
//!
//! - what a stream is goes in its own meta, and a receiver reads it from
//!   there alone;
//! - what a stream carries is safe to receive twice, or its own meta says
//!   which it is. A stream that was late at this end may have arrived whole
//!   at the other, and a sender that opens it again delivers it twice.

use ciris_crypto::transit::link_stream::{
    LinkStreamAccept, LinkStreamAcceptor, LinkStreamError, LinkStreamOpener, LinkStreamSealer,
    LinkStreamSender, LINK_STREAM_HEAD_LEN, LINK_STREAM_META_MAX, LINK_STREAM_META_OVERHEAD,
    LINK_STREAM_RECORD_OVERHEAD, LINK_STREAM_SEALED_META_MAX, LINK_STREAM_UNIT_MAX,
};

/// The longest own meta of a stream, in bytes (65,509).
pub const STREAM_META_MAX: usize = LINK_STREAM_META_MAX;
/// The bytes sealing adds to a stream's own meta (26).
pub const STREAM_META_OVERHEAD: usize = LINK_STREAM_META_OVERHEAD;
/// The longest sealed meta, in bytes (65,535).
pub const STREAM_SEALED_META_MAX: usize = LINK_STREAM_SEALED_META_MAX;
/// The longest unit of one record, in bytes (16,384).
pub const STREAM_UNIT_MAX: usize = LINK_STREAM_UNIT_MAX;
/// The bytes a record adds to its unit (20).
pub const STREAM_RECORD_OVERHEAD: usize = LINK_STREAM_RECORD_OVERHEAD;

/// Every refusal of the stream seal. [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamSealError {
    /// A sealed meta shorter than its header and tag.
    #[error("stream seal: meta truncated")]
    MetaTruncated,
    /// A sealed meta over [`STREAM_SEALED_META_MAX`]. Nothing of it is opened.
    #[error("stream seal: meta too long")]
    MetaTooLong,
    /// A meta version other than 0x01.
    #[error("stream seal: version unsupported")]
    VersionUnsupported,
    /// A phase byte of 2 or more.
    #[error("stream seal: unknown key phase")]
    UnknownPhase,
    /// A phase-1 stream before this end was re-keyed.
    #[error("stream seal: phase 1 before promotion")]
    PhaseBeforePromotion,
    /// A meta or a record does not open. One error for every cause.
    #[error("stream seal: does not open")]
    OpenFailed,
    /// A record's length is outside the bounds.
    #[error("stream seal: record length")]
    RecordLength,
    /// A byte after the stream's last record.
    #[error("stream seal: bytes after the last record")]
    AfterLast,
    /// A stream of more than 2^32 records.
    #[error("stream seal: records exhausted")]
    RecordsExhausted,
    /// The stream ended before its last record. Nothing of it counts.
    #[error("stream seal: stream cut short")]
    CutShort,
    /// A phase-0 stream after phase 0 was retired. Late, not forged.
    #[error("stream seal: stale key phase")]
    StalePhase,
    /// The sealed meta names another number than the carrier gave the stream.
    #[error("stream seal: number is not the carrier's")]
    NumberMismatch,
    /// At a sender: an own meta over [`STREAM_META_MAX`].
    #[error("stream seal: own meta too long")]
    OwnMetaTooLong,
    /// At a sender: a unit over [`STREAM_UNIT_MAX`].
    #[error("stream seal: unit too long")]
    UnitTooLong,
    /// At a sender: the carrier gave a number this end has sealed a stream
    /// under, or one too far behind the newest. Nothing is sealed.
    #[error("stream seal: stream number used before")]
    NumberReused,
}

impl StreamSealError {
    /// The stable telemetry token, prefixed `seal_stream_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::MetaTruncated => "seal_stream_meta_truncated",
            Self::MetaTooLong => "seal_stream_meta_too_long",
            Self::VersionUnsupported => "seal_stream_version_unsupported",
            Self::UnknownPhase => "seal_stream_unknown_phase",
            Self::PhaseBeforePromotion => "seal_stream_phase_before_promotion",
            Self::OpenFailed => "seal_stream_open_failed",
            Self::RecordLength => "seal_stream_record_length",
            Self::AfterLast => "seal_stream_after_last",
            Self::RecordsExhausted => "seal_stream_records_exhausted",
            Self::CutShort => "seal_stream_cut_short",
            Self::StalePhase => "seal_stream_stale_phase",
            Self::NumberMismatch => "seal_stream_number_mismatch",
            Self::OwnMetaTooLong => "seal_stream_own_meta_too_long",
            Self::UnitTooLong => "seal_stream_unit_too_long",
            Self::NumberReused => "seal_stream_number_reused",
        }
    }

    /// Whether the receiver closes the link on this error. A stream that was
    /// cut short or came late is dropped and the link lives on, and what a
    /// sender is refused closes nothing.
    #[must_use]
    pub const fn closes_link(&self) -> bool {
        !matches!(
            self,
            Self::CutShort
                | Self::StalePhase
                | Self::OwnMetaTooLong
                | Self::UnitTooLong
                | Self::NumberReused
        )
    }

    /// What the upstream refused, at a receiver.
    fn received(e: LinkStreamError) -> Self {
        match e {
            LinkStreamError::MetaTruncated => Self::MetaTruncated,
            LinkStreamError::MetaTooLong => Self::MetaTooLong,
            LinkStreamError::VersionUnsupported => Self::VersionUnsupported,
            LinkStreamError::UnknownPhase => Self::UnknownPhase,
            LinkStreamError::PhaseBeforePromotion => Self::PhaseBeforePromotion,
            LinkStreamError::RecordLength => Self::RecordLength,
            LinkStreamError::AfterLast => Self::AfterLast,
            LinkStreamError::RecordsExhausted => Self::RecordsExhausted,
            LinkStreamError::CutShort => Self::CutShort,
            LinkStreamError::NumberMismatch => Self::NumberMismatch,
            // `OpenFailed`, and any refusal the upstream adds later, read the
            // same to a peer.
            _ => Self::OpenFailed,
        }
    }

    /// What the upstream refused, at a sender.
    fn sent(e: LinkStreamError) -> Self {
        match e {
            LinkStreamError::MetaTooLong => Self::OwnMetaTooLong,
            LinkStreamError::UnitTooLong => Self::UnitTooLong,
            LinkStreamError::NumberReused => Self::NumberReused,
            LinkStreamError::RecordsExhausted => Self::RecordsExhausted,
            _ => Self::AfterLast,
        }
    }
}

/// The sending half of one stream. It holds the stream's own key and no key
/// of the link, so a task can own it for as long as the stream is written.
pub struct StreamSealer(LinkStreamSealer);

impl std::fmt::Debug for StreamSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSealer")
            .field("number", &self.0.number())
            .finish_non_exhaustive()
    }
}

impl StreamSealer {
    /// Seal the stream's next unit as one record. `last` marks the stream's
    /// last record: a stream ends with exactly one, and a stream of no bytes
    /// is one empty last record.
    ///
    /// # Errors
    /// [`StreamSealError::UnitTooLong`], [`StreamSealError::AfterLast`] once
    /// the last record is sealed, [`StreamSealError::RecordsExhausted`].
    pub fn seal(&mut self, unit: &[u8], last: bool) -> Result<Vec<u8>, StreamSealError> {
        self.0.seal(unit, last).map_err(StreamSealError::sent)
    }

    /// Whether the last record is sealed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// The stream's number on its link.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.0.number()
    }
}

/// One opened unit of a stream.
#[derive(Clone, PartialEq, Eq)]
pub struct StreamUnit {
    /// The unit's bytes. May be empty.
    pub bytes: Vec<u8>,
    /// Whether this is the stream's last unit.
    pub last: bool,
}

impl std::fmt::Debug for StreamUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamUnit")
            .field("len", &self.bytes.len())
            .field("last", &self.last)
            .finish()
    }
}

/// The receiving half of one stream. Like [`StreamSealer`] it holds only the
/// stream's own key.
pub struct StreamOpener {
    opener: LinkStreamOpener,
    /// Bytes that are not yet a whole record.
    held: Vec<u8>,
}

impl std::fmt::Debug for StreamOpener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamOpener")
            .field("held", &self.held.len())
            .field("finished", &self.opener.is_finished())
            .finish_non_exhaustive()
    }
}

impl StreamOpener {
    /// Take the stream's next bytes, as the carrier gave them, and add every
    /// record they complete to `units`, in order.
    ///
    /// # Errors
    /// Each closes the link (see [`StreamSealError::closes_link`]): a record
    /// that does not open, a length outside the bounds, a byte after the last
    /// record. After an error the opener is not used again.
    pub fn push(
        &mut self,
        bytes: &[u8],
        units: &mut Vec<StreamUnit>,
    ) -> Result<(), StreamSealError> {
        if self.opener.is_finished() {
            return if bytes.is_empty() {
                Ok(())
            } else {
                Err(StreamSealError::AfterLast)
            };
        }
        self.held.extend_from_slice(bytes);
        let mut at = 0;
        let result = loop {
            let rest = &self.held[at..];
            let Some(head) = rest.first_chunk::<LINK_STREAM_HEAD_LEN>() else {
                break Ok(());
            };
            let (len, _) = match LinkStreamOpener::record_len(*head) {
                Ok(l) => l,
                Err(e) => break Err(StreamSealError::received(e)),
            };
            let Some(sealed) = rest.get(LINK_STREAM_HEAD_LEN..LINK_STREAM_HEAD_LEN + len) else {
                break Ok(());
            };
            match self.opener.open(*head, sealed) {
                Ok((bytes, last)) => units.push(StreamUnit { bytes, last }),
                Err(e) => break Err(StreamSealError::received(e)),
            }
            at += LINK_STREAM_HEAD_LEN + len;
            if self.opener.is_finished() {
                break if at == self.held.len() {
                    Ok(())
                } else {
                    Err(StreamSealError::AfterLast)
                };
            }
        };
        self.held.drain(..at);
        result
    }

    /// The carrier says the stream ended. A stream is whole only if its last
    /// record opened and nothing followed it.
    ///
    /// # Errors
    /// [`StreamSealError::CutShort`] before the last record, wherever the
    /// stream ended: drop the stream, the link stays open.
    pub fn end(&self) -> Result<(), StreamSealError> {
        self.opener
            .end(self.held.len())
            .map_err(StreamSealError::received)
    }

    /// Whether the last record has opened.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.opener.is_finished()
    }
}

/// A stream the far end opened, as the seal read its sealed meta.
#[derive(Debug)]
pub struct AcceptedStream {
    /// The stream's number on its link.
    pub number: u64,
    /// The key phase it was opened in.
    pub phase: u8,
    /// The stream's own meta, opened. What the stream is, is read from here
    /// and from nowhere else.
    pub meta: Vec<u8>,
    /// The opener of its records.
    pub opener: StreamOpener,
}

/// Both halves of one link's stream seal. Held inside
/// [`LinkSeal`](super::LinkSeal).
pub(super) struct StreamSeal {
    out: LinkStreamSender,
    incoming: LinkStreamAcceptor,
}

impl StreamSeal {
    pub(super) fn new(out: LinkStreamSender, incoming: LinkStreamAcceptor) -> Self {
        Self { out, incoming }
    }

    /// Install phase 1 for both directions.
    pub(super) fn promote(&mut self, keys: &super::SessionKeys) -> Result<(), LinkStreamError> {
        self.incoming.promote_session_keys(keys)?;
        self.out.promote_session_keys(keys)
    }

    pub(super) fn retire_previous(&mut self) {
        self.incoming.retire_phase0();
    }

    pub(super) fn open(
        &mut self,
        number: u64,
        meta: &[u8],
    ) -> Result<(StreamSealer, Vec<u8>), StreamSealError> {
        let (sealer, sealed_meta) = self.out.open(number, meta).map_err(StreamSealError::sent)?;
        Ok((StreamSealer(sealer), sealed_meta))
    }

    pub(super) fn accept(
        &mut self,
        number: u64,
        sealed_meta: &[u8],
    ) -> Result<AcceptedStream, StreamSealError> {
        match self
            .incoming
            .accept(number, sealed_meta)
            .map_err(StreamSealError::received)?
        {
            LinkStreamAccept::Stream {
                number,
                phase,
                meta,
                opener,
            } => Ok(AcceptedStream {
                number,
                phase,
                meta,
                opener: StreamOpener {
                    opener,
                    held: Vec::new(),
                },
            }),
            LinkStreamAccept::DroppedStale => Err(StreamSealError::StalePhase),
        }
    }

    pub(super) fn stale_phase_count(&self) -> u64 {
        self.incoming.stream_stale_phase()
    }
}
