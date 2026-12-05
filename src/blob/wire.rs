//! The blob frames: `CBWT` (want), `CBPC` (piece), `CBMS` (miss), `CBCN`
//! (cancel), and the disclosure-set fetch `CBDF` / `CBDP` / `CBDM`.
//!
//! Same style as [`crate::mesh::frame`]: every frame is
//! `magic[4] || version[1] || body`, all integers big-endian, hop-local and
//! unsigned (the link seals it), decoded allocation-bounded and strictly (no
//! trailing bytes, no repeated tag or blob id, no empty list, every bound a
//! named error). Errors are the mesh frame's own [`DecodeError`] and
//! [`EncodeError`].
//!
//! A `CBMS` miss carries NO reason, on purpose. A node must not reveal whether
//! it holds bytes the asker may not have, so "not held", "not yours",
//! "withdrawn", "quarantined" and "too busy" all look the same, and the retry
//! hint is the server's one configured value, never varied by cause.
//!
//! There is no holdings advert frame: who holds what is the store's answer.
//!
//! # Folding into `mesh::frame::Frame` at integration
//!
//! Three lines in `src/mesh/frame.rs`:
//! 1. a variant `Blob(crate::blob::wire::BlobFrame)` on `Frame`;
//! 2. in `Frame::write_body`: `Frame::Blob(b) => b.encode_into(out)?,` and in
//!    `Frame::decode` before the magic check:
//!    `if BlobFrame::peek_magic(bytes).is_some() { return Ok(Frame::Blob(BlobFrame::decode(bytes)?)); }`;
//! 3. in `Frame::peek_magic`: `.or_else(|| BlobFrame::peek_magic(bytes))`
//!    (and `kind_name`: `Frame::Blob(b) => b.kind_name()`).

use std::collections::HashSet;
use std::sync::Arc;

use ciris_crypto::transit::SEAL_OVERHEAD;

use crate::mesh::frame::{DecodeError, EncodeError, RowId, FRAME_VERSION, ID_LEN};
use crate::store_port::BlobId;

/// Magic of a blob `Want` frame.
pub const BLOB_WANT_MAGIC: [u8; 4] = *b"CBWT";
/// Magic of a blob piece frame.
pub const BLOB_PIECE_MAGIC: [u8; 4] = *b"CBPC";
/// Magic of a blob `Miss` frame.
pub const BLOB_MISS_MAGIC: [u8; 4] = *b"CBMS";
/// Magic of a blob `Cancel` frame.
pub const BLOB_CANCEL_MAGIC: [u8; 4] = *b"CBCN";
/// Most entries in one blob `Want`, `Miss` or `Cancel`.
pub const MAX_BLOB_ENTRIES: usize = 32;
/// Longest stored blob (one chunk, a manifest, or an inline blob): the store's
/// 1 MiB inline cap plus its envelope overhead, rounded up.
pub const MAX_BLOB_LEN: u32 = (1 << 20) + 4096;
/// Longest piece of a blob in one frame.
pub const MAX_PIECE_LEN: usize = 16 * 1024;
/// Bytes of a piece frame before its bytes: magic 4, version 1, tag 4,
/// offset 4, total 4, len 2.
pub const PIECE_HEADER_LEN: usize = 19;
/// The least a piece carries, however small the link's part.
pub const MIN_PIECE_LEN: usize = 256;

/// Magic of a disclosure-set fetch (`CBDF`): "give me row R's disclosure
/// set", on an unshaped link only.
pub const DISC_FETCH_MAGIC: [u8; 4] = *b"CBDF";
/// Magic of a piece of a disclosure set (`CBDP`).
pub const DISC_PIECE_MAGIC: [u8; 4] = *b"CBDP";
/// Magic of a disclosure fetch's refusal (`CBDM`): one answer for a stranger,
/// an unknown row, a set that is not held and a set that is erased.
pub const DISC_MISS_MAGIC: [u8; 4] = *b"CBDM";
/// Longest disclosure set a fetch carries, encoded by [`encode_set`]: far
/// over the 16 KiB a row carries inline, far under the row bound.
pub const MAX_DISC_SET_LEN: u32 = 4 << 20;
/// Most disclosures in one set.
pub const MAX_DISC_COUNT: usize = 4096;

const ALL_BLOB_MAGICS: [[u8; 4]; 7] = [
    BLOB_WANT_MAGIC,
    BLOB_PIECE_MAGIC,
    BLOB_MISS_MAGIC,
    BLOB_CANCEL_MAGIC,
    DISC_FETCH_MAGIC,
    DISC_PIECE_MAGIC,
    DISC_MISS_MAGIC,
];

/// Encode a disclosure set for the wire: a `u16` count and, for each
/// disclosure, a `u32` length and its bytes. `None` when it breaks a bound
/// (empty, too many, or longer than [`MAX_DISC_SET_LEN`]).
#[must_use]
pub fn encode_set(set: &[Vec<u8>]) -> Option<Vec<u8>> {
    if set.is_empty() || set.len() > MAX_DISC_COUNT {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&u16::try_from(set.len()).ok()?.to_be_bytes());
    for d in set {
        if d.is_empty() {
            return None;
        }
        out.extend_from_slice(&u32::try_from(d.len()).ok()?.to_be_bytes());
        out.extend_from_slice(d);
        if out.len() > usize::try_from(MAX_DISC_SET_LEN).ok()? {
            return None;
        }
    }
    Some(out)
}

/// The inverse of [`encode_set`]; `None` for anything that is not exactly one
/// set within the bounds.
#[must_use]
pub fn decode_set(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut cur = Cursor { rest: bytes };
    let n = usize::from(cur.u16().ok()?);
    if n == 0 || n > MAX_DISC_COUNT {
        return None;
    }
    let mut out = Vec::with_capacity(n.min(bytes.len() / 5));
    for _ in 0..n {
        let len = usize::try_from(cur.u32().ok()?).ok()?;
        if len == 0 {
            return None;
        }
        out.push(cur.take(len).ok()?.to_vec());
    }
    cur.rest.is_empty().then_some(out)
}

/// The piece length for a link whose largest single message is `part_size`
/// bytes: what is left after the seal and the piece header, never under
/// [`MIN_PIECE_LEN`] and never over [`MAX_PIECE_LEN`]. A sealed piece of this
/// length is one Channel message.
#[must_use]
pub fn piece_max(part_size: usize) -> usize {
    part_size
        .saturating_sub(SEAL_OVERHEAD + PIECE_HEADER_LEN)
        .clamp(MIN_PIECE_LEN, MAX_PIECE_LEN)
}

/// One blob asked for in a `Want`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobWantEntry {
    /// The asker's tag, unique among its live wants on this link.
    pub tag: u32,
    /// The blob asked for.
    pub blob_id: BlobId,
    /// Where to start sending, in bytes (below [`MAX_BLOB_LEN`]).
    pub offset: u32,
}

/// One blob frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobFrame {
    /// "Send me these blobs, which this row names, from these offsets."
    Want {
        /// The row that names the blobs. The server asks its store about
        /// every blob in this context.
        row_id: RowId,
        /// One to [`MAX_BLOB_ENTRIES`] wants.
        wants: Vec<BlobWantEntry>,
    },
    /// One piece of the blob the live want `tag` asked for.
    Piece {
        /// The want's tag.
        tag: u32,
        /// Where this piece starts in the blob.
        offset: u32,
        /// The blob's whole stored length.
        total: u32,
        /// One to [`MAX_PIECE_LEN`] bytes; `offset + len <= total`.
        bytes: Arc<[u8]>,
    },
    /// "Not available from me now."
    ///
    /// A `Miss` carries NO reason, on purpose: a node must not reveal whether
    /// it holds bytes the asker may not have. The hint is one configured value.
    Miss {
        /// The tags that are not available.
        tags: Vec<u32>,
        /// When to ask again, in milliseconds.
        retry_after_ms: u32,
    },
    /// "Stop sending these."
    Cancel {
        /// The tags to stop.
        tags: Vec<u32>,
    },
    /// "Give me this row's disclosure set." Answered by pieces
    /// ([`BlobFrame::DiscPiece`]) or by one [`BlobFrame::DiscMiss`].
    DiscFetch {
        /// The asker's tag, unique among its live fetches on this link.
        tag: u32,
        /// The row whose set is asked for.
        row_id: RowId,
    },
    /// One piece of the set the fetch `tag` asked for ([`encode_set`] bytes).
    DiscPiece {
        /// The fetch's tag.
        tag: u32,
        /// Where this piece starts in the encoded set.
        offset: u32,
        /// The encoded set's whole length.
        total: u32,
        /// One to [`MAX_PIECE_LEN`] bytes; `offset + len <= total`.
        bytes: Arc<[u8]>,
    },
    /// "Not available from me", for a fetch. No reason, on purpose, and no
    /// retry hint.
    DiscMiss {
        /// The fetch's tag.
        tag: u32,
    },
}

fn put_header(out: &mut Vec<u8>, magic: [u8; 4]) {
    out.extend_from_slice(&magic);
    out.push(FRAME_VERSION);
}

fn put_count(out: &mut Vec<u8>, n: usize, field: &'static str) -> Result<(), EncodeError> {
    if n == 0 {
        return Err(EncodeError::EmptyField { field });
    }
    if n > MAX_BLOB_ENTRIES {
        return Err(EncodeError::OverLimit { field });
    }
    let n = u16::try_from(n).map_err(|_| EncodeError::OverLimit { field })?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_tags(out: &mut Vec<u8>, tags: &[u32]) -> Result<(), EncodeError> {
    put_count(out, tags.len(), "tags")?;
    let mut seen = HashSet::with_capacity(tags.len());
    for t in tags {
        if !seen.insert(*t) {
            return Err(EncodeError::RepeatedId);
        }
        out.extend_from_slice(&t.to_be_bytes());
    }
    Ok(())
}

impl BlobFrame {
    /// Encode this frame. Refuses a value that breaks a limit, so nothing this
    /// node sends is refused by an honest decoder.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Append this frame to `out`. On an error nothing is left appended.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();
        let r = self.write_body(out);
        if r.is_err() {
            out.truncate(start);
        }
        r
    }

    fn write_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            BlobFrame::Want { row_id, wants } => {
                put_header(out, BLOB_WANT_MAGIC);
                out.extend_from_slice(&row_id.0);
                put_count(out, wants.len(), "wants")?;
                let mut tags = HashSet::with_capacity(wants.len());
                let mut ids = HashSet::with_capacity(wants.len());
                for w in wants {
                    if w.offset >= MAX_BLOB_LEN {
                        return Err(EncodeError::OverLimit { field: "offset" });
                    }
                    if !tags.insert(w.tag) || !ids.insert(w.blob_id.0) {
                        return Err(EncodeError::RepeatedId);
                    }
                    out.extend_from_slice(&w.tag.to_be_bytes());
                    out.extend_from_slice(&w.blob_id.0);
                    out.extend_from_slice(&w.offset.to_be_bytes());
                }
            }
            BlobFrame::Piece {
                tag,
                offset,
                total,
                bytes,
            } => {
                if bytes.is_empty() {
                    return Err(EncodeError::EmptyField { field: "bytes" });
                }
                if bytes.len() > MAX_PIECE_LEN {
                    return Err(EncodeError::OverLimit { field: "bytes" });
                }
                if *total > MAX_BLOB_LEN {
                    return Err(EncodeError::OverLimit { field: "total" });
                }
                let len = u16::try_from(bytes.len())
                    .map_err(|_| EncodeError::OverLimit { field: "bytes" })?;
                if u64::from(*offset) + u64::from(len) > u64::from(*total) {
                    return Err(EncodeError::OverLimit { field: "piece" });
                }
                put_header(out, BLOB_PIECE_MAGIC);
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            BlobFrame::Miss {
                tags,
                retry_after_ms,
            } => {
                put_header(out, BLOB_MISS_MAGIC);
                out.extend_from_slice(&retry_after_ms.to_be_bytes());
                put_tags(out, tags)?;
            }
            BlobFrame::Cancel { tags } => {
                put_header(out, BLOB_CANCEL_MAGIC);
                put_tags(out, tags)?;
            }
            BlobFrame::DiscFetch { tag, row_id } => {
                put_header(out, DISC_FETCH_MAGIC);
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&row_id.0);
            }
            BlobFrame::DiscPiece {
                tag,
                offset,
                total,
                bytes,
            } => {
                if bytes.is_empty() {
                    return Err(EncodeError::EmptyField { field: "bytes" });
                }
                if bytes.len() > MAX_PIECE_LEN {
                    return Err(EncodeError::OverLimit { field: "bytes" });
                }
                if *total > MAX_DISC_SET_LEN {
                    return Err(EncodeError::OverLimit { field: "total" });
                }
                let len = u16::try_from(bytes.len())
                    .map_err(|_| EncodeError::OverLimit { field: "bytes" })?;
                if u64::from(*offset) + u64::from(len) > u64::from(*total) {
                    return Err(EncodeError::OverLimit { field: "piece" });
                }
                put_header(out, DISC_PIECE_MAGIC);
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            BlobFrame::DiscMiss { tag } => {
                put_header(out, DISC_MISS_MAGIC);
                out.extend_from_slice(&tag.to_be_bytes());
            }
        }
        Ok(())
    }

    /// The magic of an encoded blob frame, or `None` when `bytes` does not
    /// start with one of the four blob magics.
    #[must_use]
    pub fn peek_magic(bytes: &[u8]) -> Option<[u8; 4]> {
        let head: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        ALL_BLOB_MAGICS.contains(&head).then_some(head)
    }

    /// A fixed lowercase token naming this variant, for telemetry.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            BlobFrame::Want { .. } => "blob_want",
            BlobFrame::Piece { .. } => "blob_piece",
            BlobFrame::Miss { .. } => "blob_miss",
            BlobFrame::Cancel { .. } => "blob_cancel",
            BlobFrame::DiscFetch { .. } => "blob_disc_fetch",
            BlobFrame::DiscPiece { .. } => "blob_disc_piece",
            BlobFrame::DiscMiss { .. } => "blob_disc_miss",
        }
    }

    /// Decode exactly one blob frame from the whole buffer.
    #[allow(clippy::too_many_lines)] // one arm per magic
    pub fn decode(bytes: &[u8]) -> Result<BlobFrame, DecodeError> {
        let mut cur = Cursor { rest: bytes };
        let magic: [u8; 4] = cur
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        if !ALL_BLOB_MAGICS.contains(&magic) {
            return Err(DecodeError::UnknownMagic);
        }
        if cur.u8()? != FRAME_VERSION {
            return Err(DecodeError::UnknownVersion);
        }
        let frame = match magic {
            BLOB_WANT_MAGIC => {
                let row_id = RowId(cur.id32()?);
                let n = cur.count("wants")?;
                let mut wants = Vec::with_capacity(n.min(cur.rest.len() / 40));
                let mut tags = HashSet::new();
                let mut ids = HashSet::new();
                for _ in 0..n {
                    let tag = cur.u32()?;
                    let blob_id = cur.id32()?;
                    let offset = cur.u32()?;
                    if offset >= MAX_BLOB_LEN {
                        return Err(DecodeError::OverLimit { field: "offset" });
                    }
                    if !tags.insert(tag) || !ids.insert(blob_id) {
                        return Err(DecodeError::RepeatedId);
                    }
                    wants.push(BlobWantEntry {
                        tag,
                        blob_id: BlobId(blob_id),
                        offset,
                    });
                }
                BlobFrame::Want { row_id, wants }
            }
            BLOB_PIECE_MAGIC => {
                let tag = cur.u32()?;
                let offset = cur.u32()?;
                let total = cur.u32()?;
                let len = usize::from(cur.u16()?);
                if len == 0 {
                    return Err(DecodeError::EmptyField { field: "bytes" });
                }
                if len > MAX_PIECE_LEN {
                    return Err(DecodeError::OverLimit { field: "bytes" });
                }
                if total > MAX_BLOB_LEN {
                    return Err(DecodeError::OverLimit { field: "total" });
                }
                if u64::from(offset) + u64::try_from(len).unwrap_or(u64::MAX) > u64::from(total) {
                    return Err(DecodeError::OverLimit { field: "piece" });
                }
                BlobFrame::Piece {
                    tag,
                    offset,
                    total,
                    bytes: Arc::from(cur.take(len)?),
                }
            }
            BLOB_MISS_MAGIC => {
                let retry_after_ms = cur.u32()?;
                BlobFrame::Miss {
                    tags: cur.tags()?,
                    retry_after_ms,
                }
            }
            BLOB_CANCEL_MAGIC => BlobFrame::Cancel { tags: cur.tags()? },
            DISC_FETCH_MAGIC => BlobFrame::DiscFetch {
                tag: cur.u32()?,
                row_id: RowId(cur.id32()?),
            },
            DISC_PIECE_MAGIC => {
                let tag = cur.u32()?;
                let offset = cur.u32()?;
                let total = cur.u32()?;
                let len = usize::from(cur.u16()?);
                if len == 0 {
                    return Err(DecodeError::EmptyField { field: "bytes" });
                }
                if len > MAX_PIECE_LEN {
                    return Err(DecodeError::OverLimit { field: "bytes" });
                }
                if total > MAX_DISC_SET_LEN {
                    return Err(DecodeError::OverLimit { field: "total" });
                }
                if u64::from(offset) + u64::try_from(len).unwrap_or(u64::MAX) > u64::from(total) {
                    return Err(DecodeError::OverLimit { field: "piece" });
                }
                BlobFrame::DiscPiece {
                    tag,
                    offset,
                    total,
                    bytes: Arc::from(cur.take(len)?),
                }
            }
            DISC_MISS_MAGIC => BlobFrame::DiscMiss { tag: cur.u32()? },
            _ => return Err(DecodeError::UnknownMagic),
        };
        if !cur.rest.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(frame)
    }
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let head = self.rest.get(..n).ok_or(DecodeError::Truncated)?;
        self.rest = self.rest.get(n..).ok_or(DecodeError::Truncated)?;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        self.take(1)?.first().copied().ok_or(DecodeError::Truncated)
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u16::from_be_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    fn id32(&mut self) -> Result<[u8; ID_LEN], DecodeError> {
        self.take(ID_LEN)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)
    }

    /// A list count: one to [`MAX_BLOB_ENTRIES`].
    fn count(&mut self, field: &'static str) -> Result<usize, DecodeError> {
        let n = usize::from(self.u16()?);
        if n == 0 {
            return Err(DecodeError::EmptyField { field });
        }
        if n > MAX_BLOB_ENTRIES {
            return Err(DecodeError::OverLimit { field });
        }
        Ok(n)
    }

    fn tags(&mut self) -> Result<Vec<u32>, DecodeError> {
        let n = self.count("tags")?;
        let mut out = Vec::with_capacity(n.min(self.rest.len() / 4));
        let mut seen = HashSet::new();
        for _ in 0..n {
            let t = self.u32()?;
            if !seen.insert(t) {
                return Err(DecodeError::RepeatedId);
            }
            out.push(t);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "wire/tests.rs"]
mod tests;
