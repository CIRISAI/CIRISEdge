//! Binary frames for the clean mesh.
//!
//! Every frame is `magic[4] || version[1] || body`. All integers are
//! big-endian. A frame is hop-local: one node says it to the node at the
//! other end of a sealed link, so a frame is not signed. A statement is a
//! signed row held as opaque bytes, and this module never looks inside one.
//!
//! The decoder is allocation-bounded. It never allocates from a length field
//! before the field has been checked against its limit and against the bytes
//! that remain.

use std::collections::HashSet;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Longest id, in bytes.
pub const MAX_ID_LEN: usize = 64;
/// Most ids in one `Have`, `Want` or `Miss` frame.
pub const MAX_IDS_PER_FRAME: usize = 512;
/// Longest statement, in bytes.
pub const MAX_STATEMENT_LEN: usize = 1 << 20;
/// Longest key record statement, in bytes.
pub const MAX_KEY_RECORD_LEN: usize = 16 * 1024;
/// Longest opaque request or response payload, in bytes.
pub const MAX_OPAQUE_PAYLOAD: usize = 8 * 1024;
/// Longest request proof, in bytes.
pub const MAX_PROOF_LEN: usize = 8 * 1024;
/// Longest refusal name, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// The version byte every frame carries.
pub const FRAME_VERSION: u8 = 0x01;

/// Magic of a `Hello` frame.
///
/// The brief named `CHLO`, but that magic is already the A/V stream hello
/// (`wire_bytes::tag::AV_HELLO`), so this frame uses `CMHL`.
pub const HELLO_MAGIC: [u8; 4] = *b"CMHL";
/// Magic of a `Have` frame.
pub const HAVE_MAGIC: [u8; 4] = *b"CHAV";
/// Magic of a `Want` frame.
pub const WANT_MAGIC: [u8; 4] = *b"CWNT";
/// Magic of a `Row` frame.
pub const ROW_MAGIC: [u8; 4] = *b"CROW";
/// Magic of a `Miss` frame.
pub const MISS_MAGIC: [u8; 4] = *b"CMIS";
/// Magic of a `Request` frame.
pub const REQUEST_MAGIC: [u8; 4] = *b"CREQ";
/// Magic of a `Response` frame.
pub const RESPONSE_MAGIC: [u8; 4] = *b"CRSP";

/// Domain label that opens a request proof preimage.
pub const REQUEST_PROOF_LABEL: &[u8] = b"ciris-edge/mesh-request/v1";

const ALL_MAGICS: [[u8; 4]; 7] = [
    HELLO_MAGIC,
    HAVE_MAGIC,
    WANT_MAGIC,
    ROW_MAGIC,
    MISS_MAGIC,
    REQUEST_MAGIC,
    RESPONSE_MAGIC,
];

/// An id: opaque bytes, one to `MAX_ID_LEN` long.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id(pub Vec<u8>);

impl Id {
    /// Wrap bytes as an id. The length is checked when the frame is encoded.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Id(bytes.into())
    }

    /// The id's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// How a `Response` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The request was served. Wire byte 0.
    Ok,
    /// The request was refused, with a short name. Wire byte 1.
    ///
    /// The name is ASCII lowercase letters, digits and underscore, one to
    /// `MAX_NAME_LEN` bytes.
    Refused(String),
    /// The node is busy; ask again later. Wire byte 2.
    Busy,
}

/// One mesh frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// The first frame on a link: the sender's own key record and its own
    /// route row.
    Hello {
        /// The sender's key record statement.
        key_record: Arc<[u8]>,
        /// The sender's own route (occurrence) statement.
        occurrence: Arc<[u8]>,
    },
    /// "I hold these and you may have them."
    Have {
        /// The ids offered.
        ids: Vec<Id>,
    },
    /// "Send me these."
    Want {
        /// The ids asked for.
        ids: Vec<Id>,
    },
    /// One row, byte for byte.
    Row {
        /// The row's id.
        id: Id,
        /// The signed row, as opaque bytes.
        statement: Arc<[u8]>,
    },
    /// "Not available from me now."
    ///
    /// A `Miss` carries NO reason, on purpose. A node must not reveal whether
    /// it holds a row the asker may not have, so "I do not have it", "you may
    /// not have it" and "I am too busy" all look the same on the wire.
    Miss {
        /// The ids that are not available.
        ids: Vec<Id>,
        /// A hint for when to ask again, in milliseconds.
        retry_after_ms: u32,
    },
    /// A request for a service, proved by the sender's node key.
    Request {
        /// Correlates a `Response` with this request.
        request_id: [u8; 16],
        /// The kind of request, defined by the caller.
        kind: u32,
        /// The sender's key record statement.
        key_record: Arc<[u8]>,
        /// An opaque payload, possibly empty.
        payload: Vec<u8>,
        /// The signature over `request_proof_preimage`. Never empty.
        proof: Vec<u8>,
    },
    /// The answer to a `Request`.
    Response {
        /// The id of the request this answers.
        request_id: [u8; 16],
        /// How the request ended.
        status: Status,
        /// An opaque payload, possibly empty.
        payload: Vec<u8>,
    },
}

/// Why a frame was refused on encode. Nothing this node sends is refused by
/// an honest decoder, because encode refuses first.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EncodeError {
    /// A count or length is over its limit.
    #[error("mesh frame field {field} is over its limit")]
    OverLimit {
        /// Which field.
        field: &'static str,
    },
    /// A field that must not be empty is empty.
    #[error("mesh frame field {field} is empty")]
    EmptyField {
        /// Which field.
        field: &'static str,
    },
    /// An id appears twice in one list.
    #[error("mesh frame list repeats an id")]
    RepeatedId,
    /// A refusal name has a byte outside lowercase letters, digits and underscore.
    #[error("mesh frame refusal name is not allowed")]
    BadName,
}

/// Why a buffer was refused on decode.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// The buffer ends before the frame does.
    #[error("mesh frame is truncated")]
    Truncated,
    /// A count or length is over its limit.
    #[error("mesh frame field {field} is over its limit")]
    OverLimit {
        /// Which field.
        field: &'static str,
    },
    /// Bytes remain after the frame.
    #[error("mesh frame has trailing bytes")]
    TrailingBytes,
    /// The magic is not a mesh magic.
    #[error("mesh frame magic is unknown")]
    UnknownMagic,
    /// The version byte is not `FRAME_VERSION`.
    #[error("mesh frame version is unknown")]
    UnknownVersion,
    /// An id, statement or proof that must not be empty is empty.
    #[error("mesh frame field {field} is empty")]
    EmptyField {
        /// Which field.
        field: &'static str,
    },
    /// An id appears twice in one list.
    #[error("mesh frame list repeats an id")]
    RepeatedId,
    /// The status byte is not 0, 1 or 2.
    #[error("mesh frame status byte is not allowed")]
    BadStatus,
    /// A refusal name is empty, not UTF-8, or has a byte outside lowercase
    /// letters, digits and underscore.
    #[error("mesh frame refusal name is not allowed")]
    BadName,
}

impl DecodeError {
    /// A stable lowercase token for telemetry.
    pub fn token(&self) -> &'static str {
        match self {
            DecodeError::Truncated => "mesh_frame_truncated",
            DecodeError::OverLimit { .. } => "mesh_frame_over_limit",
            DecodeError::TrailingBytes => "mesh_frame_trailing_bytes",
            DecodeError::UnknownMagic => "mesh_frame_unknown_magic",
            DecodeError::UnknownVersion => "mesh_frame_unknown_version",
            DecodeError::EmptyField { .. } => "mesh_frame_empty_field",
            DecodeError::RepeatedId => "mesh_frame_repeated_id",
            DecodeError::BadStatus => "mesh_frame_bad_status",
            DecodeError::BadName => "mesh_frame_bad_name",
        }
    }
}

impl EncodeError {
    /// A stable lowercase token for telemetry.
    pub fn token(&self) -> &'static str {
        match self {
            EncodeError::OverLimit { .. } => "mesh_frame_over_limit",
            EncodeError::EmptyField { .. } => "mesh_frame_empty_field",
            EncodeError::RepeatedId => "mesh_frame_repeated_id",
            EncodeError::BadName => "mesh_frame_bad_name",
        }
    }
}

/// The bytes the sender's node key signs for a `Request`.
///
/// Layout: the ASCII label `ciris-edge/mesh-request/v1`, a zero byte, the
/// 16-byte request id, `kind` as a big-endian u32, a u16 length and the
/// recipient key id bytes, then the SHA-256 of the payload (32 bytes).
///
/// The label makes a signature over this preimage useless for any other
/// purpose, because no other signed structure starts with it. A recipient key
/// id longer than `u16::MAX` bytes is cut to that length.
pub fn request_proof_preimage(
    request_id: &[u8; 16],
    kind: u32,
    recipient_key_id: &str,
    payload: &[u8],
) -> Vec<u8> {
    let key = recipient_key_id.as_bytes();
    let key_len = u16::try_from(key.len()).unwrap_or(u16::MAX);
    let key = key.get(..usize::from(key_len)).unwrap_or(key);
    let mut out = Vec::with_capacity(REQUEST_PROOF_LABEL.len() + 1 + 16 + 4 + 2 + key.len() + 32);
    out.extend_from_slice(REQUEST_PROOF_LABEL);
    out.push(0);
    out.extend_from_slice(request_id);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&Sha256::digest(payload));
    out
}

/// True when `byte` may appear in a refusal name.
fn name_byte_ok(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
}

/// True when `name` is a legal refusal name.
fn name_ok(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_LEN && name.iter().copied().all(name_byte_ok)
}

// ---------------------------------------------------------------- encode

fn check_len(
    len: usize,
    max: usize,
    nonempty: bool,
    field: &'static str,
) -> Result<(), EncodeError> {
    if nonempty && len == 0 {
        return Err(EncodeError::EmptyField { field });
    }
    if len > max {
        return Err(EncodeError::OverLimit { field });
    }
    Ok(())
}

fn put_blob32(
    out: &mut Vec<u8>,
    bytes: &[u8],
    max: usize,
    nonempty: bool,
    field: &'static str,
) -> Result<(), EncodeError> {
    check_len(bytes.len(), max, nonempty, field)?;
    let len = u32::try_from(bytes.len()).map_err(|_| EncodeError::OverLimit { field })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_blob16(
    out: &mut Vec<u8>,
    bytes: &[u8],
    max: usize,
    nonempty: bool,
    field: &'static str,
) -> Result<(), EncodeError> {
    check_len(bytes.len(), max, nonempty, field)?;
    let len = u16::try_from(bytes.len()).map_err(|_| EncodeError::OverLimit { field })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_id(out: &mut Vec<u8>, id: &Id) -> Result<(), EncodeError> {
    check_len(id.0.len(), MAX_ID_LEN, true, "id")?;
    let len = u8::try_from(id.0.len()).map_err(|_| EncodeError::OverLimit { field: "id" })?;
    out.push(len);
    out.extend_from_slice(&id.0);
    Ok(())
}

fn put_ids(out: &mut Vec<u8>, ids: &[Id]) -> Result<(), EncodeError> {
    if ids.len() > MAX_IDS_PER_FRAME {
        return Err(EncodeError::OverLimit { field: "ids" });
    }
    let count = u16::try_from(ids.len()).map_err(|_| EncodeError::OverLimit { field: "ids" })?;
    out.extend_from_slice(&count.to_be_bytes());
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(ids.len());
    for id in ids {
        put_id(out, id)?;
        if !seen.insert(id.as_bytes()) {
            return Err(EncodeError::RepeatedId);
        }
    }
    Ok(())
}

fn put_header(out: &mut Vec<u8>, magic: [u8; 4]) {
    out.extend_from_slice(&magic);
    out.push(FRAME_VERSION);
}

impl Frame {
    /// Encode this frame. Refuses a value that breaks a limit, so nothing
    /// this node sends is refused by an honest decoder.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Append this frame to `out`. On an error nothing is left appended.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();
        let result = self.write_body(out);
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    fn write_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Frame::Hello {
                key_record,
                occurrence,
            } => {
                put_header(out, HELLO_MAGIC);
                put_blob32(out, key_record, MAX_KEY_RECORD_LEN, true, "key_record")?;
                put_blob32(out, occurrence, MAX_STATEMENT_LEN, true, "occurrence")?;
            }
            Frame::Have { ids } => {
                put_header(out, HAVE_MAGIC);
                put_ids(out, ids)?;
            }
            Frame::Want { ids } => {
                put_header(out, WANT_MAGIC);
                put_ids(out, ids)?;
            }
            Frame::Row { id, statement } => {
                put_header(out, ROW_MAGIC);
                put_id(out, id)?;
                put_blob32(out, statement, MAX_STATEMENT_LEN, true, "statement")?;
            }
            Frame::Miss {
                ids,
                retry_after_ms,
            } => {
                put_header(out, MISS_MAGIC);
                out.extend_from_slice(&retry_after_ms.to_be_bytes());
                put_ids(out, ids)?;
            }
            Frame::Request {
                request_id,
                kind,
                key_record,
                payload,
                proof,
            } => {
                put_header(out, REQUEST_MAGIC);
                out.extend_from_slice(request_id);
                out.extend_from_slice(&kind.to_be_bytes());
                put_blob32(out, key_record, MAX_KEY_RECORD_LEN, true, "key_record")?;
                put_blob16(out, payload, MAX_OPAQUE_PAYLOAD, false, "payload")?;
                put_blob16(out, proof, MAX_PROOF_LEN, true, "proof")?;
            }
            Frame::Response {
                request_id,
                status,
                payload,
            } => {
                put_header(out, RESPONSE_MAGIC);
                out.extend_from_slice(request_id);
                match status {
                    Status::Ok => out.push(0),
                    Status::Busy => out.push(2),
                    Status::Refused(name) => {
                        let bytes = name.as_bytes();
                        check_len(bytes.len(), MAX_NAME_LEN, true, "name")?;
                        if !name_ok(bytes) {
                            return Err(EncodeError::BadName);
                        }
                        let len = u8::try_from(bytes.len())
                            .map_err(|_| EncodeError::OverLimit { field: "name" })?;
                        out.push(1);
                        out.push(len);
                        out.extend_from_slice(bytes);
                    }
                }
                put_blob16(out, payload, MAX_OPAQUE_PAYLOAD, false, "payload")?;
            }
        }
        Ok(())
    }

    /// The magic of an encoded mesh frame, or `None` when `bytes` does not
    /// start with a mesh magic. Lets a transport route a frame without
    /// decoding it.
    pub fn peek_magic(bytes: &[u8]) -> Option<[u8; 4]> {
        let head: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        ALL_MAGICS.contains(&head).then_some(head)
    }

    /// A fixed lowercase token naming this variant, for telemetry.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Frame::Hello { .. } => "mesh_hello",
            Frame::Have { .. } => "mesh_have",
            Frame::Want { .. } => "mesh_want",
            Frame::Row { .. } => "mesh_row",
            Frame::Miss { .. } => "mesh_miss",
            Frame::Request { .. } => "mesh_request",
            Frame::Response { .. } => "mesh_response",
        }
    }

    /// Decode exactly one frame from the whole buffer.
    pub fn decode(bytes: &[u8]) -> Result<Frame, DecodeError> {
        let mut cur = Cursor { rest: bytes };
        let magic: [u8; 4] = cur
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        if !ALL_MAGICS.contains(&magic) {
            return Err(DecodeError::UnknownMagic);
        }
        if cur.u8()? != FRAME_VERSION {
            return Err(DecodeError::UnknownVersion);
        }
        let frame = match magic {
            HELLO_MAGIC => Frame::Hello {
                key_record: cur.blob32(MAX_KEY_RECORD_LEN, true, "key_record")?,
                occurrence: cur.blob32(MAX_STATEMENT_LEN, true, "occurrence")?,
            },
            HAVE_MAGIC => Frame::Have { ids: cur.ids()? },
            WANT_MAGIC => Frame::Want { ids: cur.ids()? },
            ROW_MAGIC => Frame::Row {
                id: cur.id()?,
                statement: cur.blob32(MAX_STATEMENT_LEN, true, "statement")?,
            },
            MISS_MAGIC => {
                let retry_after_ms = cur.u32()?;
                Frame::Miss {
                    ids: cur.ids()?,
                    retry_after_ms,
                }
            }
            REQUEST_MAGIC => {
                let request_id = cur.request_id()?;
                let kind = cur.u32()?;
                let key_record = cur.blob32(MAX_KEY_RECORD_LEN, true, "key_record")?;
                let payload = cur.blob16(MAX_OPAQUE_PAYLOAD, false, "payload")?;
                let proof = cur.blob16(MAX_PROOF_LEN, true, "proof")?;
                Frame::Request {
                    request_id,
                    kind,
                    key_record,
                    payload,
                    proof,
                }
            }
            RESPONSE_MAGIC => {
                let request_id = cur.request_id()?;
                let status = match cur.u8()? {
                    0 => Status::Ok,
                    2 => Status::Busy,
                    1 => {
                        let len = usize::from(cur.u8()?);
                        if len > MAX_NAME_LEN {
                            return Err(DecodeError::OverLimit { field: "name" });
                        }
                        let raw = cur.take(len)?;
                        if !name_ok(raw) {
                            return Err(DecodeError::BadName);
                        }
                        let name = std::str::from_utf8(raw).map_err(|_| DecodeError::BadName)?;
                        Status::Refused(name.to_owned())
                    }
                    _ => return Err(DecodeError::BadStatus),
                };
                let payload = cur.blob16(MAX_OPAQUE_PAYLOAD, false, "payload")?;
                Frame::Response {
                    request_id,
                    status,
                    payload,
                }
            }
            _ => return Err(DecodeError::UnknownMagic),
        };
        if !cur.rest.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(frame)
    }
}

/// True when `bytes` starts with a mesh frame magic.
pub fn is_mesh_frame(bytes: &[u8]) -> bool {
    Frame::peek_magic(bytes).is_some()
}

// ---------------------------------------------------------------- decode

/// A forward-only reader. It returns `Truncated` rather than slicing past
/// the end.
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

    fn request_id(&mut self) -> Result<[u8; 16], DecodeError> {
        self.take(16)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)
    }

    /// Check a length against its limit and the bytes remaining, then take it.
    fn bounded(
        &mut self,
        len: usize,
        max: usize,
        nonempty: bool,
        field: &'static str,
    ) -> Result<&'a [u8], DecodeError> {
        if len > max {
            return Err(DecodeError::OverLimit { field });
        }
        if nonempty && len == 0 {
            return Err(DecodeError::EmptyField { field });
        }
        self.take(len)
    }

    fn blob32(
        &mut self,
        max: usize,
        nonempty: bool,
        field: &'static str,
    ) -> Result<Arc<[u8]>, DecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| DecodeError::OverLimit { field })?;
        Ok(Arc::from(self.bounded(len, max, nonempty, field)?))
    }

    fn blob16(
        &mut self,
        max: usize,
        nonempty: bool,
        field: &'static str,
    ) -> Result<Vec<u8>, DecodeError> {
        let len = usize::from(self.u16()?);
        Ok(self.bounded(len, max, nonempty, field)?.to_vec())
    }

    fn id_bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::from(self.u8()?);
        self.bounded(len, MAX_ID_LEN, true, "id")
    }

    fn id(&mut self) -> Result<Id, DecodeError> {
        Ok(Id(self.id_bytes()?.to_vec()))
    }

    fn ids(&mut self) -> Result<Vec<Id>, DecodeError> {
        let count = usize::from(self.u16()?);
        if count > MAX_IDS_PER_FRAME {
            return Err(DecodeError::OverLimit { field: "ids" });
        }
        // Each id costs at least two bytes, so the buffer bounds the count.
        let mut ids = Vec::with_capacity(count.min(self.rest.len() / 2));
        let mut seen: HashSet<&'a [u8]> = HashSet::new();
        for _ in 0..count {
            let bytes = self.id_bytes()?;
            if !seen.insert(bytes) {
                return Err(DecodeError::RepeatedId);
            }
            ids.push(Id(bytes.to_vec()));
        }
        Ok(ids)
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn arc(bytes: &[u8]) -> Arc<[u8]> {
        Arc::from(bytes)
    }

    fn ids_n(n: usize, len: usize) -> Vec<Id> {
        (0..n)
            .map(|i| {
                let mut v = vec![0xEEu8; len];
                let b = u16::try_from(i).unwrap().to_be_bytes();
                if len >= 2 {
                    v[0] = b[0];
                    v[1] = b[1];
                } else {
                    v[0] = b[1];
                }
                Id(v)
            })
            .collect()
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn pseudo(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| xorshift(&mut s).to_be_bytes()[0])
            .collect()
    }

    /// One small valid frame of each variant.
    fn small_frames() -> Vec<Frame> {
        vec![
            Frame::Hello {
                key_record: arc(&[1]),
                occurrence: arc(&[2]),
            },
            Frame::Have {
                ids: vec![Id(vec![1]), Id(vec![2, 3])],
            },
            Frame::Want {
                ids: vec![Id(vec![9])],
            },
            Frame::Row {
                id: Id(vec![7]),
                statement: arc(&[1, 2, 3]),
            },
            Frame::Miss {
                ids: vec![Id(vec![5])],
                retry_after_ms: 1000,
            },
            Frame::Request {
                request_id: [0x11; 16],
                kind: 7,
                key_record: arc(&[0xAA]),
                payload: vec![1, 2],
                proof: vec![0xFF],
            },
            Frame::Response {
                request_id: [0x22; 16],
                status: Status::Refused("no".into()),
                payload: vec![],
            },
            Frame::Response {
                request_id: [0x22; 16],
                status: Status::Ok,
                payload: vec![9],
            },
            Frame::Response {
                request_id: [0x22; 16],
                status: Status::Busy,
                payload: vec![],
            },
        ]
    }

    /// Frames at the minimum size and at every limit exactly.
    fn limit_frames() -> Vec<Frame> {
        vec![
            Frame::Hello {
                key_record: arc(&vec![1; MAX_KEY_RECORD_LEN]),
                occurrence: arc(&vec![2; MAX_STATEMENT_LEN]),
            },
            Frame::Have {
                ids: ids_n(MAX_IDS_PER_FRAME, MAX_ID_LEN),
            },
            Frame::Have { ids: vec![] },
            Frame::Want {
                ids: ids_n(MAX_IDS_PER_FRAME, MAX_ID_LEN),
            },
            Frame::Row {
                id: Id(vec![3; MAX_ID_LEN]),
                statement: arc(&vec![4; MAX_STATEMENT_LEN]),
            },
            Frame::Miss {
                ids: ids_n(MAX_IDS_PER_FRAME, MAX_ID_LEN),
                retry_after_ms: u32::MAX,
            },
            Frame::Request {
                request_id: [0xFF; 16],
                kind: u32::MAX,
                key_record: arc(&vec![5; MAX_KEY_RECORD_LEN]),
                payload: vec![6; MAX_OPAQUE_PAYLOAD],
                proof: vec![7; MAX_PROOF_LEN],
            },
            Frame::Request {
                request_id: [0; 16],
                kind: 0,
                key_record: arc(&[1]),
                payload: vec![],
                proof: vec![1],
            },
            Frame::Response {
                request_id: [1; 16],
                status: Status::Refused("a".repeat(MAX_NAME_LEN)),
                payload: vec![8; MAX_OPAQUE_PAYLOAD],
            },
        ]
    }

    /// Catches an encoder or decoder that drops, reorders or mangles a field
    /// at minimum size or at a limit.
    #[test]
    fn every_variant_round_trips_at_minimum_size_and_at_every_limit() {
        for f in small_frames().into_iter().chain(limit_frames()) {
            let bytes = f.encode().unwrap();
            assert_eq!(Frame::decode(&bytes).unwrap(), f, "{}", f.kind_name());
            let mut out = vec![0xAB];
            f.encode_into(&mut out).unwrap();
            assert_eq!(&out[1..], &bytes[..]);
        }
    }

    fn hdr(magic: [u8; 4]) -> Vec<u8> {
        let mut v = magic.to_vec();
        v.push(FRAME_VERSION);
        v
    }

    fn over_limit_enc(f: &Frame) {
        assert!(
            matches!(f.encode(), Err(EncodeError::OverLimit { .. })),
            "{f:?}"
        );
    }

    /// Catches a limit that is off by one, or a check that runs after the
    /// allocation, on the encode side.
    #[test]
    fn every_limit_plus_one_is_refused_by_encode() {
        over_limit_enc(&Frame::Hello {
            key_record: arc(&vec![1; MAX_KEY_RECORD_LEN + 1]),
            occurrence: arc(&[1]),
        });
        over_limit_enc(&Frame::Hello {
            key_record: arc(&[1]),
            occurrence: arc(&vec![1; MAX_STATEMENT_LEN + 1]),
        });
        over_limit_enc(&Frame::Have {
            ids: ids_n(MAX_IDS_PER_FRAME + 1, 2),
        });
        over_limit_enc(&Frame::Want {
            ids: vec![Id(vec![1; MAX_ID_LEN + 1])],
        });
        over_limit_enc(&Frame::Miss {
            ids: ids_n(MAX_IDS_PER_FRAME + 1, 2),
            retry_after_ms: 0,
        });
        over_limit_enc(&Frame::Row {
            id: Id(vec![1; MAX_ID_LEN + 1]),
            statement: arc(&[1]),
        });
        over_limit_enc(&Frame::Row {
            id: Id(vec![1]),
            statement: arc(&vec![1; MAX_STATEMENT_LEN + 1]),
        });
        let req = |k: usize, p: usize, pr: usize| Frame::Request {
            request_id: [0; 16],
            kind: 0,
            key_record: arc(&vec![1; k]),
            payload: vec![1; p],
            proof: vec![1; pr],
        };
        over_limit_enc(&req(MAX_KEY_RECORD_LEN + 1, 0, 1));
        over_limit_enc(&req(1, MAX_OPAQUE_PAYLOAD + 1, 1));
        over_limit_enc(&req(1, 0, MAX_PROOF_LEN + 1));
        over_limit_enc(&Frame::Response {
            request_id: [0; 16],
            status: Status::Ok,
            payload: vec![1; MAX_OPAQUE_PAYLOAD + 1],
        });
        over_limit_enc(&Frame::Response {
            request_id: [0; 16],
            status: Status::Refused("a".repeat(MAX_NAME_LEN + 1)),
            payload: vec![],
        });
    }

    /// Catches an encode failure that leaves half a frame in the caller's buffer.
    #[test]
    fn a_refused_encode_leaves_the_buffer_as_it_was() {
        let mut out = vec![1, 2, 3];
        let f = Frame::Row {
            id: Id(vec![1]),
            statement: arc(&vec![1; MAX_STATEMENT_LEN + 1]),
        };
        assert!(f.encode_into(&mut out).is_err());
        assert_eq!(out, vec![1, 2, 3]);
    }

    fn over_limit_dec(bytes: &[u8]) {
        assert!(
            matches!(Frame::decode(bytes), Err(DecodeError::OverLimit { .. })),
            "{:?}",
            Frame::decode(bytes)
        );
    }

    fn be32(n: usize) -> [u8; 4] {
        u32::try_from(n).unwrap().to_be_bytes()
    }

    /// Catches a decoder that trusts a length field before checking its limit,
    /// including one that reports Truncated for a field that is simply too big.
    #[test]
    fn every_limit_plus_one_is_refused_by_decode_from_hand_built_bytes() {
        let with = |magic, parts: &[&[u8]]| {
            let mut v = hdr(magic);
            for p in parts {
                v.extend_from_slice(p);
            }
            v
        };
        over_limit_dec(&with(HELLO_MAGIC, &[&be32(MAX_KEY_RECORD_LEN + 1)]));
        over_limit_dec(&with(
            HELLO_MAGIC,
            &[&be32(1), &[1], &be32(MAX_STATEMENT_LEN + 1)],
        ));
        let count = u16::try_from(MAX_IDS_PER_FRAME + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(HAVE_MAGIC, &[&count]));
        over_limit_dec(&with(WANT_MAGIC, &[&count]));
        over_limit_dec(&with(MISS_MAGIC, &[&[0; 4], &count]));
        let long_id = u8::try_from(MAX_ID_LEN + 1).unwrap();
        over_limit_dec(&with(HAVE_MAGIC, &[&[0, 1], &[long_id]]));
        over_limit_dec(&with(ROW_MAGIC, &[&[long_id]]));
        over_limit_dec(&with(ROW_MAGIC, &[&[1, 1], &be32(MAX_STATEMENT_LEN + 1)]));
        let rid = [0u8; 16];
        over_limit_dec(&with(
            REQUEST_MAGIC,
            &[&rid, &[0; 4], &be32(MAX_KEY_RECORD_LEN + 1)],
        ));
        let p = u16::try_from(MAX_OPAQUE_PAYLOAD + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(REQUEST_MAGIC, &[&rid, &[0; 4], &be32(1), &[1], &p]));
        let pr = u16::try_from(MAX_PROOF_LEN + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(
            REQUEST_MAGIC,
            &[&rid, &[0; 4], &be32(1), &[1], &[0, 0], &pr],
        ));
        over_limit_dec(&with(RESPONSE_MAGIC, &[&rid, &[0], &p]));
        over_limit_dec(&with(
            RESPONSE_MAGIC,
            &[&rid, &[1], &[u8::try_from(MAX_NAME_LEN + 1).unwrap()]],
        ));
    }

    /// Catches a decoder that accepts a prefix of a frame, or panics on one.
    #[test]
    fn every_prefix_of_every_valid_frame_is_refused_without_a_panic() {
        // The big limit frames would make this loop slow; the small ones
        // cover every field boundary.
        for f in small_frames() {
            let bytes = f.encode().unwrap();
            for cut in 0..bytes.len() {
                let r = Frame::decode(&bytes[..cut]);
                assert!(r.is_err(), "{} cut {cut}", f.kind_name());
            }
        }
    }

    /// Catches a decoder that ignores bytes after the frame.
    #[test]
    fn one_trailing_byte_is_refused() {
        for f in small_frames().into_iter().chain(limit_frames()) {
            let mut bytes = f.encode().unwrap();
            bytes.push(0);
            assert_eq!(
                Frame::decode(&bytes),
                Err(DecodeError::TrailingBytes),
                "{}",
                f.kind_name()
            );
        }
    }

    /// Catches a list check that lets the same id in twice, on either side.
    #[test]
    fn a_repeated_id_in_have_want_and_miss_is_refused() {
        let dup = vec![Id(vec![1, 2]), Id(vec![3]), Id(vec![1, 2])];
        for f in [
            Frame::Have { ids: dup.clone() },
            Frame::Want { ids: dup.clone() },
            Frame::Miss {
                ids: dup.clone(),
                retry_after_ms: 0,
            },
        ] {
            assert_eq!(f.encode(), Err(EncodeError::RepeatedId));
        }
        let body = [0u8, 3, 2, 1, 2, 1, 3, 2, 1, 2];
        for (magic, pre) in [
            (HAVE_MAGIC, &[][..]),
            (WANT_MAGIC, &[][..]),
            (MISS_MAGIC, &[0u8, 0, 0, 0][..]),
        ] {
            let mut v = hdr(magic);
            v.extend_from_slice(pre);
            v.extend_from_slice(&body);
            assert_eq!(Frame::decode(&v), Err(DecodeError::RepeatedId));
        }
    }

    /// Catches an empty id, key record, occurrence, statement or proof being
    /// let through.
    #[test]
    fn a_zero_length_id_and_a_zero_length_statement_are_refused() {
        let empty_cases = [
            Frame::Have {
                ids: vec![Id(vec![])],
            },
            Frame::Row {
                id: Id(vec![]),
                statement: arc(&[1]),
            },
            Frame::Row {
                id: Id(vec![1]),
                statement: arc(&[]),
            },
            Frame::Hello {
                key_record: arc(&[]),
                occurrence: arc(&[1]),
            },
            Frame::Hello {
                key_record: arc(&[1]),
                occurrence: arc(&[]),
            },
            Frame::Request {
                request_id: [0; 16],
                kind: 0,
                key_record: arc(&[1]),
                payload: vec![],
                proof: vec![],
            },
        ];
        for f in empty_cases {
            assert!(matches!(f.encode(), Err(EncodeError::EmptyField { .. })));
        }
        let dec = |magic, rest: &[u8]| {
            let mut v = hdr(magic);
            v.extend_from_slice(rest);
            Frame::decode(&v)
        };
        let is_empty =
            |r: Result<Frame, DecodeError>| matches!(r, Err(DecodeError::EmptyField { .. }));
        assert!(is_empty(dec(HAVE_MAGIC, &[0, 1, 0])));
        assert!(is_empty(dec(ROW_MAGIC, &[0])));
        assert!(is_empty(dec(ROW_MAGIC, &[1, 1, 0, 0, 0, 0])));
        assert!(is_empty(dec(HELLO_MAGIC, &[0, 0, 0, 0])));
        assert!(is_empty(dec(HELLO_MAGIC, &[0, 0, 0, 1, 1, 0, 0, 0, 0])));
        let mut req = vec![0u8; 16];
        req.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0]);
        assert!(is_empty(dec(REQUEST_MAGIC, &req)));
    }

    /// Catches a codec that alters, re-frames or truncates statement bytes.
    #[test]
    fn a_statement_comes_out_byte_identical_for_a_64_kib_pseudo_random_body() {
        let body = pseudo(64 * 1024, 0x9E37_79B9_7F4A_7C15);
        let f = Frame::Row {
            id: Id(vec![1, 2, 3]),
            statement: arc(&body),
        };
        let bytes = f.encode().unwrap();
        match Frame::decode(&bytes).unwrap() {
            Frame::Row { statement, .. } => assert_eq!(&statement[..], &body[..]),
            other => panic!("wrong variant {other:?}"),
        }
        let tail = &bytes[bytes.len() - body.len()..];
        assert_eq!(tail, &body[..]);
    }

    /// Catches a change in the wire layout of any variant.
    #[test]
    fn golden_bytes_for_each_variant_are_exact() {
        let cases: Vec<(Frame, Vec<u8>)> = vec![
            (
                Frame::Hello {
                    key_record: arc(&[0xAA, 0xBB]),
                    occurrence: arc(&[0xCC]),
                },
                [
                    &b"CMHL"[..],
                    &[0x01],
                    &[0, 0, 0, 2, 0xAA, 0xBB],
                    &[0, 0, 0, 1, 0xCC],
                ]
                .concat(),
            ),
            (
                Frame::Have {
                    ids: vec![Id(vec![1]), Id(vec![2, 3])],
                },
                [&b"CHAV"[..], &[0x01, 0, 2, 1, 1, 2, 2, 3]].concat(),
            ),
            (
                Frame::Want {
                    ids: vec![Id(vec![9])],
                },
                [&b"CWNT"[..], &[0x01, 0, 1, 1, 9]].concat(),
            ),
            (
                Frame::Row {
                    id: Id(vec![7]),
                    statement: arc(&[1, 2, 3]),
                },
                [&b"CROW"[..], &[0x01, 1, 7, 0, 0, 0, 3, 1, 2, 3]].concat(),
            ),
            (
                Frame::Miss {
                    ids: vec![Id(vec![5])],
                    retry_after_ms: 1000,
                },
                [&b"CMIS"[..], &[0x01, 0, 0, 3, 0xE8, 0, 1, 1, 5]].concat(),
            ),
            (
                Frame::Request {
                    request_id: [0x11; 16],
                    kind: 7,
                    key_record: arc(&[0xAA]),
                    payload: vec![1, 2],
                    proof: vec![0xFF],
                },
                [
                    &b"CREQ"[..],
                    &[0x01],
                    &[0x11; 16],
                    &[0, 0, 0, 7],
                    &[0, 0, 0, 1, 0xAA],
                    &[0, 2, 1, 2],
                    &[0, 1, 0xFF],
                ]
                .concat(),
            ),
            (
                Frame::Response {
                    request_id: [0x22; 16],
                    status: Status::Ok,
                    payload: vec![9],
                },
                [&b"CRSP"[..], &[0x01], &[0x22; 16], &[0, 0, 1, 9]].concat(),
            ),
            (
                Frame::Response {
                    request_id: [0x22; 16],
                    status: Status::Refused("no".into()),
                    payload: vec![],
                },
                [
                    &b"CRSP"[..],
                    &[0x01],
                    &[0x22; 16],
                    &[1, 2, b'n', b'o', 0, 0],
                ]
                .concat(),
            ),
            (
                Frame::Response {
                    request_id: [0x22; 16],
                    status: Status::Busy,
                    payload: vec![],
                },
                [&b"CRSP"[..], &[0x01], &[0x22; 16], &[2, 0, 0]].concat(),
            ),
        ];
        for (f, golden) in cases {
            assert_eq!(f.encode().unwrap(), golden, "{}", f.kind_name());
            assert_eq!(Frame::decode(&golden).unwrap(), f);
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Catches a change to the preimage layout, or an input that the
    /// signature would not cover.
    #[test]
    fn the_request_proof_preimage_is_exact_and_covers_every_input() {
        let rid = [0x33u8; 16];
        let got = request_proof_preimage(&rid, 5, "abc", b"hello");
        let want = [
            &b"ciris-edge/mesh-request/v1"[..],
            &[0],
            &[0x33; 16],
            &[0, 0, 0, 5],
            &[0, 3, b'a', b'b', b'c'],
            &hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
        ]
        .concat();
        assert_eq!(got, want);
        let mut rid2 = rid;
        rid2[15] ^= 1;
        assert_ne!(got, request_proof_preimage(&rid2, 5, "abc", b"hello"));
        assert_ne!(got, request_proof_preimage(&rid, 6, "abc", b"hello"));
        assert_ne!(got, request_proof_preimage(&rid, 5, "abd", b"hello"));
        assert_ne!(got, request_proof_preimage(&rid, 5, "abc", b"hellp"));
    }

    /// Catches an unknown magic or version being let through, and the
    /// routing helpers disagreeing with the decoder.
    #[test]
    fn an_unknown_magic_or_version_is_refused_and_peek_routes_by_magic() {
        assert_eq!(Frame::decode(b"CHLO\x01"), Err(DecodeError::UnknownMagic));
        assert_eq!(Frame::decode(b"XXXX"), Err(DecodeError::UnknownMagic));
        assert_eq!(Frame::decode(b"CHA"), Err(DecodeError::Truncated));
        assert_eq!(
            Frame::decode(&[b'C', b'H', b'A', b'V', 2, 0, 0]),
            Err(DecodeError::UnknownVersion)
        );
        for f in small_frames() {
            let bytes = f.encode().unwrap();
            assert!(is_mesh_frame(&bytes));
            assert_eq!(Frame::peek_magic(&bytes).unwrap(), bytes[..4]);
        }
        assert!(!is_mesh_frame(b"CHLO\x01"));
        assert!(!is_mesh_frame(b"CH"));
    }

    /// Catches a status byte or refusal name being let through that an honest
    /// sender never writes.
    #[test]
    fn a_bad_status_byte_or_refusal_name_is_refused() {
        let mut v = hdr(RESPONSE_MAGIC);
        v.extend_from_slice(&[0; 16]);
        let base = v.clone();
        v.extend_from_slice(&[3, 0, 0]);
        assert_eq!(Frame::decode(&v), Err(DecodeError::BadStatus));
        for name in [&b"Ab"[..], b"a-b", b"", &[0xFF, 0xFE][..]] {
            let mut v = base.clone();
            v.push(1);
            v.push(u8::try_from(name.len()).unwrap());
            v.extend_from_slice(name);
            v.extend_from_slice(&[0, 0]);
            assert_eq!(Frame::decode(&v), Err(DecodeError::BadName), "{name:?}");
        }
        for name in ["", "Ab", "a b", "a-b", "é"] {
            let f = Frame::Response {
                request_id: [0; 16],
                status: Status::Refused(name.into()),
                payload: vec![],
            };
            assert!(f.encode().is_err(), "{name:?}");
        }
        for e in [
            DecodeError::Truncated,
            DecodeError::BadName,
            DecodeError::BadStatus,
        ] {
            assert!(e.token().starts_with("mesh_frame_"));
        }
    }

    /// Catches a decoder that panics on arbitrary input.
    #[test]
    fn twenty_thousand_pseudo_random_byte_strings_never_panic_the_decoder() {
        let mut s = 0x1234_5678_9ABC_DEF1u64;
        for i in 0..20_000usize {
            let len = usize::try_from(xorshift(&mut s) % 96).unwrap();
            let mut buf: Vec<u8> = (0..len)
                .map(|_| xorshift(&mut s).to_be_bytes()[0])
                .collect();
            // Half the strings start with a real magic and version so the
            // body parsers run.
            if i % 2 == 0 && buf.len() >= 5 {
                let m = ALL_MAGICS[i / 2 % ALL_MAGICS.len()];
                buf[..4].copy_from_slice(&m);
                buf[4] = FRAME_VERSION;
            }
            let _ = Frame::decode(&buf);
        }
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn arb_ids() -> impl Strategy<Value = Vec<Id>> {
            proptest::collection::hash_set(
                proptest::collection::vec(any::<u8>(), 1..=MAX_ID_LEN),
                0..24,
            )
            .prop_map(|s| s.into_iter().map(Id).collect())
        }

        fn arb_bytes(max: usize, min: usize) -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), min..=max.min(600))
        }

        fn arb_frame() -> impl Strategy<Value = Frame> {
            prop_oneof![
                (
                    arb_bytes(MAX_KEY_RECORD_LEN, 1),
                    arb_bytes(MAX_STATEMENT_LEN, 1)
                )
                    .prop_map(|(k, o)| Frame::Hello {
                        key_record: Arc::from(k),
                        occurrence: Arc::from(o)
                    }),
                arb_ids().prop_map(|ids| Frame::Have { ids }),
                arb_ids().prop_map(|ids| Frame::Want { ids }),
                (arb_bytes(MAX_ID_LEN, 1), arb_bytes(MAX_STATEMENT_LEN, 1)).prop_map(|(i, s)| {
                    Frame::Row {
                        id: Id(i),
                        statement: Arc::from(s),
                    }
                }),
                (arb_ids(), any::<u32>()).prop_map(|(ids, retry_after_ms)| Frame::Miss {
                    ids,
                    retry_after_ms
                }),
                (
                    any::<[u8; 16]>(),
                    any::<u32>(),
                    arb_bytes(MAX_KEY_RECORD_LEN, 1),
                    arb_bytes(MAX_OPAQUE_PAYLOAD, 0),
                    arb_bytes(MAX_PROOF_LEN, 1)
                )
                    .prop_map(|(request_id, kind, k, payload, proof)| {
                        Frame::Request {
                            request_id,
                            kind,
                            key_record: Arc::from(k),
                            payload,
                            proof,
                        }
                    }),
                (
                    any::<[u8; 16]>(),
                    prop_oneof![
                        Just(Status::Ok),
                        Just(Status::Busy),
                        "[a-z0-9_]{1,64}".prop_map(Status::Refused)
                    ],
                    arb_bytes(MAX_OPAQUE_PAYLOAD, 0)
                )
                    .prop_map(|(request_id, status, payload)| Frame::Response {
                        request_id,
                        status,
                        payload
                    }),
            ]
        }

        proptest! {
            /// Catches any in-limit frame that does not survive a round trip.
            #[test]
            fn decode_of_encode_is_the_identity_for_in_limit_frames(f in arb_frame()) {
                let bytes = f.encode().unwrap();
                prop_assert_eq!(Frame::decode(&bytes).unwrap(), f);
            }

            /// Catches a decoder that panics on arbitrary bytes.
            #[test]
            fn decode_never_panics_on_arbitrary_bytes(
                b in proptest::collection::vec(any::<u8>(), 0..300)
            ) {
                let _ = Frame::decode(&b);
            }
        }
    }
}
