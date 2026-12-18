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

use thiserror::Error;

use crate::blob::wire::{
    BlobFrame, BLOB_CANCEL_MAGIC, BLOB_MISS_MAGIC, BLOB_PIECE_MAGIC, BLOB_WANT_MAGIC,
    DISC_FETCH_MAGIC, DISC_MISS_MAGIC, DISC_PIECE_MAGIC,
};

/// Length of every id, in bytes. Statement ids and row ids are both exactly this long.
pub const ID_LEN: usize = 32;
/// Most ids in one `Have`, `Want` or `Miss` frame.
pub const MAX_IDS_PER_FRAME: usize = 512;
/// Longest statement, in bytes: 1 MiB plus 16 KiB.
///
/// The specification bounds a row's PAYLOAD at 1 MiB; the extra 16 KiB is for
/// the statement's signatures and headers around it. A `Hello` statement may
/// be this large too, but a `Hello` as a whole stays within [`MAX_HELLO_LEN`]
/// (a single maximal statement need not fit a `Hello`: the hello set is small
/// public rows, and a larger statement travels as a `Row`).
pub const MAX_STATEMENT_LEN: usize = (1 << 20) + 16 * 1024;
/// Longest key record statement, in bytes.
pub const MAX_KEY_RECORD_LEN: usize = 16 * 1024;
/// Longest opaque request or response payload, in bytes.
pub const MAX_OPAQUE_PAYLOAD: usize = 8 * 1024;
/// Longest `Call` frame body, in bytes: a whole 8,192-byte stream key binding
/// and its message prefix, with room to spare.
pub const MAX_CALL_FRAME_LEN: usize = 8192 + 16;
/// Longest request proof, in bytes.
pub const MAX_PROOF_LEN: usize = 8 * 1024;
/// Longest recipient key id in a request proof preimage, in bytes.
pub const MAX_KEY_ID_LEN: usize = 1024;
/// Longest refusal name, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// Most statements in one `Hello` frame.
pub const MAX_HELLO_STATEMENTS: usize = 32;
/// Most statement bytes in one `Hello` frame, summed over its statements.
pub const MAX_HELLO_LEN: usize = 256 * 1024;

/// The bytes a `Row` frame adds around its statement: magic, version, the row
/// id, the statement id and the length field.
pub const ROW_FRAME_OVERHEAD: usize = 4 + 1 + ID_LEN + ID_LEN + 4;

// The largest statement and its row header must fit one link message.
const _: () = assert!(
    MAX_STATEMENT_LEN + ROW_FRAME_OVERHEAD <= super::link::MAX_MESSAGE,
    "the largest statement plus its Row header must fit one link message"
);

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
/// Magic of a `Call` frame.
pub const CALL_MAGIC: [u8; 4] = *b"CCAL";
/// Magic of an `Object` frame.
pub const OBJECT_MAGIC: [u8; 4] = *b"COBJ";
/// Most statements in one `Object` frame.
pub const MAX_OBJECT_STATEMENTS: usize = 64;
/// Most statement bytes in one `Object` frame, summed over its statements.
pub const MAX_OBJECT_LEN: usize = 256 * 1024;

/// Magic of a `Sealed` frame.
pub const SEALED_MAGIC: [u8; 4] = *b"CSEV";
/// Magic of a `SealedAck` frame.
pub const SEALED_ACK_MAGIC: [u8; 4] = *b"CSEA";
/// Magic of a `SealedRecipients` frame.
pub const SEALED_RECIPIENTS_MAGIC: [u8; 4] = *b"CSER";

/// A recipient id is the 32-byte thumbprint of a key. For a
/// `Stranger` envelope it is the thumbprint of the recipient's IDENTITY key (it
/// does not change when a device rotates its encryption key). For a `RoomBody`
/// it is the thumbprint of the ROOM key.
///
/// Length of a recipient id, in bytes: the thumbprint of the recipient's key.
pub const RECIPIENT_LEN: usize = 32;
/// Longest sealed envelope, in bytes: 48 KiB. A private-room invitation or its
/// answer is several composite-signed rows in one envelope and must fit; the
/// bound stays under one shaped message.
pub const MAX_SEALED_LEN: usize = 48 * 1024;
/// Longest lifetime a sealed envelope may claim, in seconds.
pub const MAX_SEALED_TTL_S: u32 = 7200;
/// Most hops a sealed envelope may have taken.
pub const MAX_SEALED_HOPS: u8 = 2;
/// Most recipient ids in one `SealedRecipients` frame.
pub const MAX_RECIPIENTS_PER_FRAME: usize = 64;

const ALL_MAGICS: [[u8; 4]; 19] = [
    HELLO_MAGIC,
    HAVE_MAGIC,
    WANT_MAGIC,
    ROW_MAGIC,
    MISS_MAGIC,
    REQUEST_MAGIC,
    RESPONSE_MAGIC,
    SEALED_MAGIC,
    SEALED_ACK_MAGIC,
    SEALED_RECIPIENTS_MAGIC,
    OBJECT_MAGIC,
    BLOB_WANT_MAGIC,
    BLOB_PIECE_MAGIC,
    BLOB_MISS_MAGIC,
    BLOB_CANCEL_MAGIC,
    DISC_FETCH_MAGIC,
    DISC_PIECE_MAGIC,
    DISC_MISS_MAGIC,
    CALL_MAGIC,
];

/// The id of one signed statement: exactly 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId(pub [u8; ID_LEN]);

/// The id of the row a statement belongs to: exactly 32 bytes. A row can
/// have several statements, one per signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RowId(pub [u8; ID_LEN]);

/// The highest serving class a node assigns. Class 0 is identity and trust
/// (key records, routes, owner bindings, bundles, revocations, halts), class 1
/// is membership, roster, key grants and consent, class 2 is everything else.
/// A class byte above this is read as `MAX_CLASS` by the replication session.
pub const MAX_CLASS: u8 = 2;

/// One entry of a `Have`: a statement id and its serving class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HaveEntry {
    /// The statement offered.
    pub id: StatementId,
    /// Its serving class (`0..=MAX_CLASS`; a larger byte is read as 2).
    pub class: u8,
}

/// The id of an object: exactly 32 bytes. An object is a group of statements
/// the store admits whole, in one call, all or nothing (a bundle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId(pub [u8; ID_LEN]);

/// One statement in a `Hello`, with the row it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloStatement {
    /// The row this statement belongs to, as the sender offers it.
    pub row_id: RowId,
    /// The signed statement, as opaque bytes.
    pub statement: Arc<[u8]>,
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

/// What a sealed envelope is for. It decides who may carry it and whether it
/// may be held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedScope {
    /// A contact request or its acceptance, an invitation or its answer, a key
    /// wrap. The recipient id is an identity key thumbprint. A stranger may
    /// hand it in, and a holding forwarder may hold it. Wire byte 0.
    Stranger,
    /// A transient message to the members of a room, such as a call ring. The
    /// recipient id is a room key thumbprint. Never accepted from a stranger,
    /// never held. Wire byte 1.
    RoomBody,
}

impl SealedScope {
    fn byte(self) -> u8 {
        match self {
            SealedScope::Stranger => 0,
            SealedScope::RoomBody => 1,
        }
    }

    fn from_byte(b: u8) -> Result<Self, DecodeError> {
        match b {
            0 => Ok(SealedScope::Stranger),
            1 => Ok(SealedScope::RoomBody),
            _ => Err(DecodeError::BadScope),
        }
    }
}

/// What a node says about a sealed envelope it was handed. No reason is
/// carried, on purpose: a refusal must not tell a stranger why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedStatus {
    /// The envelope reached a recipient this node answers for. Wire byte 0.
    Delivered,
    /// The envelope is held or was passed on. Wire byte 1.
    Held,
    /// The envelope was not taken. Wire byte 2.
    Refused,
    /// The envelope was not taken: the sending link spent its rate for this
    /// window. Wire byte 3.
    RateLimited,
}

impl SealedStatus {
    fn byte(self) -> u8 {
        match self {
            SealedStatus::Delivered => 0,
            SealedStatus::Held => 1,
            SealedStatus::Refused => 2,
            SealedStatus::RateLimited => 3,
        }
    }

    fn from_byte(b: u8) -> Result<Self, DecodeError> {
        match b {
            0 => Ok(SealedStatus::Delivered),
            1 => Ok(SealedStatus::Held),
            2 => Ok(SealedStatus::Refused),
            3 => Ok(SealedStatus::RateLimited),
            _ => Err(DecodeError::BadStatus),
        }
    }
}

/// One mesh frame.
///
/// `Debug` is written by hand so a sealed envelope's bytes are never printed:
/// they show as a length only.
#[derive(Clone, PartialEq, Eq)]
pub enum Frame {
    /// The first frame on a link: the statements the receiver needs so
    /// nothing waits. Order is significant and is preserved. The sender lists
    /// its key record(s), then its roster rows, then both statements of its
    /// own route row.
    Hello {
        /// One to `MAX_HELLO_STATEMENTS` statements, `MAX_HELLO_LEN` bytes in
        /// all.
        statements: Vec<HelloStatement>,
    },
    /// "I hold these and you may have them." Each entry carries the
    /// statement's serving class, so the receiver can ask for the accord's
    /// rows first.
    Have {
        /// The statement ids offered, with their classes.
        entries: Vec<HaveEntry>,
    },
    /// "Send me these."
    Want {
        /// The statement ids asked for.
        ids: Vec<StatementId>,
    },
    /// One statement, byte for byte, with the row it belongs to.
    Row {
        /// The row id the sender offers. The receiver's store checks it.
        row_id: RowId,
        /// The id of this statement.
        statement_id: StatementId,
        /// The signed statement, as opaque bytes.
        statement: Arc<[u8]>,
    },
    /// "Not available from me now."
    ///
    /// A `Miss` carries NO reason, on purpose. A node must not reveal whether
    /// it holds a row the asker may not have, so "I do not have it", "you may
    /// not have it" and "I am too busy" all look the same on the wire.
    Miss {
        /// The statement ids that are not available.
        ids: Vec<StatementId>,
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
        /// The signature over `join_proof::join_proof_preimage`. Never empty.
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
    /// A sealed envelope: ciphertext from one party to one recipient key.
    /// Nobody signs it and nobody on the way can read it; this module never
    /// looks inside `bytes`.
    Sealed {
        /// Names the envelope, for duplicate suppression and for the ack.
        id: [u8; 16],
        /// The thumbprint of the recipient's key.
        recipient: [u8; RECIPIENT_LEN],
        /// The remaining lifetime in seconds, `1..=MAX_SEALED_TTL_S`.
        ttl_s: u32,
        /// How many hops the envelope has taken, `0..=MAX_SEALED_HOPS`.
        hops: u8,
        /// What the envelope is for.
        scope: SealedScope,
        /// The sealed bytes, one to `MAX_SEALED_LEN`.
        bytes: Arc<[u8]>,
    },
    /// The answer to a `Sealed`.
    SealedAck {
        /// The id of the envelope this answers.
        id: [u8; 16],
        /// What became of it.
        status: SealedStatus,
    },
    /// "I answer for these recipient ids." Sent by a node on an attributed
    /// link; it replaces the previous set for that link.
    SealedRecipients {
        /// Up to `MAX_RECIPIENTS_PER_FRAME` ids, no repeats.
        recipients: Vec<[u8; RECIPIENT_LEN]>,
    },
    /// One call message, carried whole and reliable. This module never looks
    /// inside it: the call layer owns the layout.
    Call {
        /// One to `MAX_CALL_FRAME_LEN` bytes.
        bytes: Vec<u8>,
    },
    /// A blob-plane frame (`CBWT`, `CBPC`, `CBMS`, `CBCN`, and the disclosure
    /// fetch `CBDF`, `CBDP`, `CBDM`). The codec and the
    /// rules are [`BlobFrame`]'s; this module only carries it. A miss has no
    /// reason, on purpose.
    Blob(BlobFrame),
    /// An object: statements the store admits whole or not at all (a
    /// bundle). The order of the statements is kept; this module never looks
    /// inside one. Never split across frames.
    Object {
        /// The object's id, as the store named it.
        object_id: ObjectId,
        /// One to `MAX_OBJECT_STATEMENTS` statements, `MAX_OBJECT_LEN` bytes
        /// in all, none empty.
        statements: Vec<Arc<[u8]>>,
    },
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Frame::Hello { statements } => f
                .debug_struct("Hello")
                .field("statements", statements)
                .finish(),
            Frame::Have { entries } => f.debug_struct("Have").field("entries", entries).finish(),
            Frame::Want { ids } => f.debug_struct("Want").field("ids", ids).finish(),
            Frame::Row {
                row_id,
                statement_id,
                statement,
            } => f
                .debug_struct("Row")
                .field("row_id", row_id)
                .field("statement_id", statement_id)
                .field("statement", statement)
                .finish(),
            Frame::Miss {
                ids,
                retry_after_ms,
            } => f
                .debug_struct("Miss")
                .field("ids", ids)
                .field("retry_after_ms", retry_after_ms)
                .finish(),
            Frame::Request {
                request_id,
                kind,
                key_record,
                payload,
                proof,
            } => f
                .debug_struct("Request")
                .field("request_id", request_id)
                .field("kind", kind)
                .field("key_record", key_record)
                .field("payload", payload)
                .field("proof", proof)
                .finish(),
            Frame::Response {
                request_id,
                status,
                payload,
            } => f
                .debug_struct("Response")
                .field("request_id", request_id)
                .field("status", status)
                .field("payload", payload)
                .finish(),
            Frame::Sealed {
                id,
                recipient,
                ttl_s,
                hops,
                scope,
                bytes,
            } => f
                .debug_struct("Sealed")
                .field("id", id)
                .field("recipient", recipient)
                .field("ttl_s", ttl_s)
                .field("hops", hops)
                .field("scope", scope)
                .field("bytes_len", &bytes.len())
                .finish(),
            Frame::SealedAck { id, status } => f
                .debug_struct("SealedAck")
                .field("id", id)
                .field("status", status)
                .finish(),
            Frame::SealedRecipients { recipients } => f
                .debug_struct("SealedRecipients")
                .field("recipients", recipients)
                .finish(),
            Frame::Blob(b) => f.debug_tuple("Blob").field(&b.kind_name()).finish(),
            Frame::Call { bytes } => f
                .debug_struct("Call")
                .field("bytes_len", &bytes.len())
                .finish(),
            Frame::Object {
                object_id,
                statements,
            } => f
                .debug_struct("Object")
                .field("object_id", object_id)
                .field("statements", &statements.len())
                .finish(),
        }
    }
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
    /// A sealed envelope's lifetime is zero or over `MAX_SEALED_TTL_S`.
    #[error("mesh frame sealed ttl is not allowed")]
    BadTtl,
    /// A sealed envelope has more than `MAX_SEALED_HOPS` hops.
    #[error("mesh frame sealed hops are over the limit")]
    BadHops,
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
    /// A statement, key record, proof or hello that must not be empty is empty.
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
    /// A sealed envelope's lifetime is zero or over `MAX_SEALED_TTL_S`.
    #[error("mesh frame sealed ttl is not allowed")]
    BadTtl,
    /// A sealed envelope has more than `MAX_SEALED_HOPS` hops.
    #[error("mesh frame sealed hops are over the limit")]
    BadHops,
    /// A sealed envelope's scope byte is not 0 or 1.
    #[error("mesh frame sealed scope is not allowed")]
    BadScope,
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
            DecodeError::BadTtl => "mesh_frame_bad_ttl",
            DecodeError::BadHops => "mesh_frame_bad_hops",
            DecodeError::BadScope => "mesh_frame_bad_scope",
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
            EncodeError::BadTtl => "mesh_frame_bad_ttl",
            EncodeError::BadHops => "mesh_frame_bad_hops",
        }
    }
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

fn put_ids(out: &mut Vec<u8>, ids: &[StatementId]) -> Result<(), EncodeError> {
    if ids.len() > MAX_IDS_PER_FRAME {
        return Err(EncodeError::OverLimit { field: "ids" });
    }
    let count = u16::try_from(ids.len()).map_err(|_| EncodeError::OverLimit { field: "ids" })?;
    out.extend_from_slice(&count.to_be_bytes());
    let mut seen: HashSet<&[u8; ID_LEN]> = HashSet::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(&id.0) {
            return Err(EncodeError::RepeatedId);
        }
        out.extend_from_slice(&id.0);
    }
    Ok(())
}

fn put_have(out: &mut Vec<u8>, entries: &[HaveEntry]) -> Result<(), EncodeError> {
    if entries.len() > MAX_IDS_PER_FRAME {
        return Err(EncodeError::OverLimit { field: "ids" });
    }
    let count =
        u16::try_from(entries.len()).map_err(|_| EncodeError::OverLimit { field: "ids" })?;
    out.extend_from_slice(&count.to_be_bytes());
    let mut seen: HashSet<&[u8; ID_LEN]> = HashSet::with_capacity(entries.len());
    for e in entries {
        if !seen.insert(&e.id.0) {
            return Err(EncodeError::RepeatedId);
        }
        out.extend_from_slice(&e.id.0);
        out.push(e.class);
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

    #[allow(clippy::too_many_lines)]
    fn write_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Frame::Hello { statements } => {
                if statements.is_empty() {
                    return Err(EncodeError::EmptyField {
                        field: "statements",
                    });
                }
                if statements.len() > MAX_HELLO_STATEMENTS {
                    return Err(EncodeError::OverLimit {
                        field: "statements",
                    });
                }
                let count = u8::try_from(statements.len()).map_err(|_| EncodeError::OverLimit {
                    field: "statements",
                })?;
                let total: usize = statements.iter().map(|h| h.statement.len()).sum();
                if total > MAX_HELLO_LEN {
                    return Err(EncodeError::OverLimit { field: "hello" });
                }
                put_header(out, HELLO_MAGIC);
                out.push(count);
                for h in statements {
                    out.extend_from_slice(&h.row_id.0);
                    put_blob32(out, &h.statement, MAX_STATEMENT_LEN, true, "statement")?;
                }
            }
            Frame::Have { entries } => {
                put_header(out, HAVE_MAGIC);
                put_have(out, entries)?;
            }
            Frame::Want { ids } => {
                put_header(out, WANT_MAGIC);
                put_ids(out, ids)?;
            }
            Frame::Row {
                row_id,
                statement_id,
                statement,
            } => {
                put_header(out, ROW_MAGIC);
                out.extend_from_slice(&row_id.0);
                out.extend_from_slice(&statement_id.0);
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
            Frame::Sealed {
                id,
                recipient,
                ttl_s,
                hops,
                scope,
                bytes,
            } => {
                if *ttl_s == 0 || *ttl_s > MAX_SEALED_TTL_S {
                    return Err(EncodeError::BadTtl);
                }
                if *hops > MAX_SEALED_HOPS {
                    return Err(EncodeError::BadHops);
                }
                check_len(bytes.len(), MAX_SEALED_LEN, true, "sealed")?;
                put_header(out, SEALED_MAGIC);
                out.extend_from_slice(id);
                out.extend_from_slice(recipient);
                out.extend_from_slice(&ttl_s.to_be_bytes());
                out.push(*hops);
                out.push(scope.byte());
                put_blob32(out, bytes, MAX_SEALED_LEN, true, "sealed")?;
            }
            Frame::SealedAck { id, status } => {
                put_header(out, SEALED_ACK_MAGIC);
                out.extend_from_slice(id);
                out.push(status.byte());
            }
            Frame::SealedRecipients { recipients } => {
                if recipients.len() > MAX_RECIPIENTS_PER_FRAME {
                    return Err(EncodeError::OverLimit {
                        field: "recipients",
                    });
                }
                let count =
                    u16::try_from(recipients.len()).map_err(|_| EncodeError::OverLimit {
                        field: "recipients",
                    })?;
                let mut seen: HashSet<&[u8; RECIPIENT_LEN]> =
                    HashSet::with_capacity(recipients.len());
                for r in recipients {
                    if !seen.insert(r) {
                        return Err(EncodeError::RepeatedId);
                    }
                }
                put_header(out, SEALED_RECIPIENTS_MAGIC);
                out.extend_from_slice(&count.to_be_bytes());
                for r in recipients {
                    out.extend_from_slice(r);
                }
            }
            Frame::Blob(b) => b.encode_into(out)?,
            Frame::Call { bytes } => {
                put_header(out, CALL_MAGIC);
                put_blob16(out, bytes, MAX_CALL_FRAME_LEN, true, "call")?;
            }
            Frame::Object {
                object_id,
                statements,
            } => {
                if statements.is_empty() {
                    return Err(EncodeError::EmptyField {
                        field: "statements",
                    });
                }
                if statements.len() > MAX_OBJECT_STATEMENTS {
                    return Err(EncodeError::OverLimit {
                        field: "statements",
                    });
                }
                let count = u8::try_from(statements.len()).map_err(|_| EncodeError::OverLimit {
                    field: "statements",
                })?;
                let total: usize = statements.iter().map(|b| b.len()).sum();
                if total > MAX_OBJECT_LEN {
                    return Err(EncodeError::OverLimit { field: "object" });
                }
                put_header(out, OBJECT_MAGIC);
                out.extend_from_slice(&object_id.0);
                out.push(count);
                for b in statements {
                    put_blob32(out, b, MAX_STATEMENT_LEN, true, "statement")?;
                }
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
            Frame::Sealed { .. } => "mesh_sealed",
            Frame::SealedAck { .. } => "mesh_sealed_ack",
            Frame::SealedRecipients { .. } => "mesh_sealed_recipients",
            Frame::Call { .. } => "mesh_call",
            Frame::Blob(b) => b.kind_name(),
            Frame::Object { .. } => "mesh_object",
        }
    }

    /// Decode exactly one frame from the whole buffer.
    #[allow(clippy::too_many_lines)]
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
                statements: cur.hello_statements()?,
            },
            HAVE_MAGIC => Frame::Have {
                entries: cur.have_entries()?,
            },
            WANT_MAGIC => Frame::Want { ids: cur.ids()? },
            ROW_MAGIC => Frame::Row {
                row_id: RowId(cur.id32()?),
                statement_id: StatementId(cur.id32()?),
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
            SEALED_MAGIC => {
                let id = cur.request_id()?;
                let recipient = cur.id32()?;
                let ttl_s = cur.u32()?;
                if ttl_s == 0 || ttl_s > MAX_SEALED_TTL_S {
                    return Err(DecodeError::BadTtl);
                }
                let hops = cur.u8()?;
                if hops > MAX_SEALED_HOPS {
                    return Err(DecodeError::BadHops);
                }
                let scope = SealedScope::from_byte(cur.u8()?)?;
                let bytes = cur.blob32(MAX_SEALED_LEN, true, "sealed")?;
                Frame::Sealed {
                    id,
                    recipient,
                    ttl_s,
                    hops,
                    scope,
                    bytes,
                }
            }
            SEALED_ACK_MAGIC => {
                let id = cur.request_id()?;
                let status = SealedStatus::from_byte(cur.u8()?)?;
                Frame::SealedAck { id, status }
            }
            SEALED_RECIPIENTS_MAGIC => {
                let count = usize::from(cur.u16()?);
                if count > MAX_RECIPIENTS_PER_FRAME {
                    return Err(DecodeError::OverLimit {
                        field: "recipients",
                    });
                }
                let mut recipients = Vec::with_capacity(count.min(cur.rest.len() / RECIPIENT_LEN));
                let mut seen: HashSet<[u8; RECIPIENT_LEN]> = HashSet::new();
                for _ in 0..count {
                    let r = cur.id32()?;
                    if !seen.insert(r) {
                        return Err(DecodeError::RepeatedId);
                    }
                    recipients.push(r);
                }
                Frame::SealedRecipients { recipients }
            }
            BLOB_WANT_MAGIC | BLOB_PIECE_MAGIC | BLOB_MISS_MAGIC | BLOB_CANCEL_MAGIC
            | DISC_FETCH_MAGIC | DISC_PIECE_MAGIC | DISC_MISS_MAGIC => {
                // The blob codec checks the whole buffer itself, trailing bytes
                // included.
                return Ok(Frame::Blob(BlobFrame::decode(bytes)?));
            }
            CALL_MAGIC => Frame::Call {
                bytes: cur.blob16(MAX_CALL_FRAME_LEN, true, "call")?,
            },
            OBJECT_MAGIC => Frame::Object {
                object_id: ObjectId(cur.id32()?),
                statements: cur.object_statements()?,
            },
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

    fn id32(&mut self) -> Result<[u8; ID_LEN], DecodeError> {
        self.take(ID_LEN)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)
    }

    fn object_statements(&mut self) -> Result<Vec<Arc<[u8]>>, DecodeError> {
        let count = usize::from(self.u8()?);
        if count == 0 {
            return Err(DecodeError::EmptyField {
                field: "statements",
            });
        }
        if count > MAX_OBJECT_STATEMENTS {
            return Err(DecodeError::OverLimit {
                field: "statements",
            });
        }
        // Each statement costs at least 5 bytes, so the buffer bounds the count.
        let mut out = Vec::with_capacity(count.min(self.rest.len() / 5));
        let mut total = 0usize;
        for _ in 0..count {
            let len = usize::try_from(self.u32()?)
                .map_err(|_| DecodeError::OverLimit { field: "statement" })?;
            if len > MAX_STATEMENT_LEN {
                return Err(DecodeError::OverLimit { field: "statement" });
            }
            total = total.saturating_add(len);
            if total > MAX_OBJECT_LEN {
                return Err(DecodeError::OverLimit { field: "object" });
            }
            out.push(Arc::from(self.bounded(
                len,
                MAX_STATEMENT_LEN,
                true,
                "statement",
            )?));
        }
        Ok(out)
    }

    fn hello_statements(&mut self) -> Result<Vec<HelloStatement>, DecodeError> {
        let count = usize::from(self.u8()?);
        if count == 0 {
            return Err(DecodeError::EmptyField {
                field: "statements",
            });
        }
        if count > MAX_HELLO_STATEMENTS {
            return Err(DecodeError::OverLimit {
                field: "statements",
            });
        }
        let mut out = Vec::with_capacity(count.min(self.rest.len() / (ID_LEN + 5)));
        let mut total = 0usize;
        for _ in 0..count {
            let row_id = RowId(self.id32()?);
            let len = usize::try_from(self.u32()?)
                .map_err(|_| DecodeError::OverLimit { field: "statement" })?;
            if len > MAX_STATEMENT_LEN {
                return Err(DecodeError::OverLimit { field: "statement" });
            }
            total = total.saturating_add(len);
            if total > MAX_HELLO_LEN {
                return Err(DecodeError::OverLimit { field: "hello" });
            }
            let bytes = self.bounded(len, MAX_STATEMENT_LEN, true, "statement")?;
            out.push(HelloStatement {
                row_id,
                statement: Arc::from(bytes),
            });
        }
        Ok(out)
    }

    fn have_entries(&mut self) -> Result<Vec<HaveEntry>, DecodeError> {
        let count = usize::from(self.u16()?);
        if count > MAX_IDS_PER_FRAME {
            return Err(DecodeError::OverLimit { field: "ids" });
        }
        // Each entry costs 33 bytes, so the buffer bounds the count.
        let mut out = Vec::with_capacity(count.min(self.rest.len() / (ID_LEN + 1)));
        let mut seen: HashSet<[u8; ID_LEN]> = HashSet::new();
        for _ in 0..count {
            let id = self.id32()?;
            let class = self.u8()?;
            if !seen.insert(id) {
                return Err(DecodeError::RepeatedId);
            }
            out.push(HaveEntry {
                id: StatementId(id),
                class,
            });
        }
        Ok(out)
    }

    fn ids(&mut self) -> Result<Vec<StatementId>, DecodeError> {
        let count = usize::from(self.u16()?);
        if count > MAX_IDS_PER_FRAME {
            return Err(DecodeError::OverLimit { field: "ids" });
        }
        // Each id costs 32 bytes, so the buffer bounds the count.
        let mut ids = Vec::with_capacity(count.min(self.rest.len() / ID_LEN));
        let mut seen: HashSet<[u8; ID_LEN]> = HashSet::new();
        for _ in 0..count {
            let id = self.id32()?;
            if !seen.insert(id) {
                return Err(DecodeError::RepeatedId);
            }
            ids.push(StatementId(id));
        }
        Ok(ids)
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[path = "frame_call_tests.rs"]
mod call_tests;

#[cfg(test)]
#[path = "frame_blob_tests.rs"]
mod blob_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn arc(bytes: &[u8]) -> Arc<[u8]> {
        Arc::from(bytes)
    }

    fn sid(n: u8) -> StatementId {
        StatementId([n; ID_LEN])
    }

    fn rid(n: u8) -> RowId {
        RowId([n; ID_LEN])
    }

    fn hs(n: u8, body: &[u8]) -> HelloStatement {
        HelloStatement {
            row_id: rid(n),
            statement: arc(body),
        }
    }

    /// `n` distinct statement ids.
    fn he(ids: Vec<StatementId>) -> Vec<HaveEntry> {
        ids.into_iter()
            .enumerate()
            .map(|(i, id)| HaveEntry {
                id,
                class: u8::try_from(i % 3).unwrap(),
            })
            .collect()
    }

    fn ids_n(n: usize) -> Vec<StatementId> {
        (0..n)
            .map(|i| {
                let mut v = [0xEEu8; ID_LEN];
                let b = u16::try_from(i).unwrap().to_be_bytes();
                v[0] = b[0];
                v[1] = b[1];
                StatementId(v)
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
                statements: vec![hs(1, &[1]), hs(2, &[2, 3])],
            },
            Frame::Have {
                entries: he(vec![sid(1), sid(2)]),
            },
            Frame::Want { ids: vec![sid(9)] },
            Frame::Row {
                row_id: rid(7),
                statement_id: sid(8),
                statement: arc(&[1, 2, 3]),
            },
            Frame::Miss {
                ids: vec![sid(5)],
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
            Frame::Sealed {
                id: [0x31; 16],
                recipient: [0x32; 32],
                ttl_s: 60,
                hops: 1,
                scope: SealedScope::RoomBody,
                bytes: arc(&[1, 2, 3]),
            },
            Frame::SealedAck {
                id: [0x33; 16],
                status: SealedStatus::Held,
            },
            Frame::SealedRecipients {
                recipients: vec![[1; 32], [2; 32]],
            },
        ]
    }

    /// Catches a statement bound that drifts from the specification: a row's
    /// payload is 1 MiB, and the bound adds 16 KiB for signatures and headers.
    /// A `Row` carries a statement of exactly that length and one more is
    /// refused; a `Hello` cannot carry it (its total is `MAX_HELLO_LEN`).
    #[test]
    fn the_statement_bound_is_one_mib_plus_sixteen_kib() {
        assert_eq!(MAX_STATEMENT_LEN, 1_048_576 + 16_384);
        let full = Frame::Row {
            row_id: rid(1),
            statement_id: sid(1),
            statement: arc(&vec![7; MAX_STATEMENT_LEN]),
        };
        let bytes = full.encode().unwrap();
        assert_eq!(Frame::decode(&bytes).unwrap(), full);
        over_limit_enc(&Frame::Hello {
            statements: vec![hs(1, &vec![1; MAX_STATEMENT_LEN])],
        });
    }

    /// Frames at the minimum size and at every limit exactly.
    fn limit_frames() -> Vec<Frame> {
        let per = MAX_HELLO_LEN / MAX_HELLO_STATEMENTS;
        vec![
            Frame::Hello {
                statements: (0..MAX_HELLO_STATEMENTS)
                    .map(|i| hs(u8::try_from(i).unwrap(), &vec![1; per]))
                    .collect(),
            },
            Frame::Hello {
                statements: vec![hs(1, &vec![2; MAX_HELLO_LEN])],
            },
            Frame::Have {
                entries: he(ids_n(MAX_IDS_PER_FRAME)),
            },
            Frame::Have { entries: vec![] },
            Frame::Want {
                ids: ids_n(MAX_IDS_PER_FRAME),
            },
            Frame::Row {
                row_id: rid(3),
                statement_id: sid(4),
                statement: arc(&vec![4; MAX_STATEMENT_LEN]),
            },
            Frame::Miss {
                ids: ids_n(MAX_IDS_PER_FRAME),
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
            Frame::Sealed {
                id: [0xFF; 16],
                recipient: [0xFF; 32],
                ttl_s: MAX_SEALED_TTL_S,
                hops: MAX_SEALED_HOPS,
                scope: SealedScope::RoomBody,
                bytes: arc(&vec![9; MAX_SEALED_LEN]),
            },
            Frame::Sealed {
                id: [0; 16],
                recipient: [0; 32],
                ttl_s: 1,
                hops: 0,
                scope: SealedScope::Stranger,
                bytes: arc(&[1]),
            },
            Frame::SealedRecipients {
                recipients: (0..MAX_RECIPIENTS_PER_FRAME)
                    .map(|i| [u8::try_from(i).unwrap(); 32])
                    .collect(),
            },
            Frame::SealedRecipients { recipients: vec![] },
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

    /// Catches a Hello that reorders its statements.
    #[test]
    fn a_hello_keeps_its_statements_in_order() {
        let f = Frame::Hello {
            statements: vec![hs(9, &[1]), hs(1, &[2]), hs(5, &[3]), hs(1, &[4])],
        };
        assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    }

    fn hdr(magic: [u8; 4]) -> Vec<u8> {
        let mut v = magic.to_vec();
        v.push(FRAME_VERSION);
        v
    }

    fn over_limit_enc(f: &Frame) {
        assert!(
            matches!(f.encode(), Err(EncodeError::OverLimit { .. })),
            "{}",
            f.kind_name()
        );
    }

    /// Catches a limit that is off by one on the encode side.
    #[test]
    fn every_limit_plus_one_is_refused_by_encode() {
        over_limit_enc(&Frame::Hello {
            statements: (0..=MAX_HELLO_STATEMENTS)
                .map(|i| hs(u8::try_from(i).unwrap(), &[1]))
                .collect(),
        });
        over_limit_enc(&Frame::Hello {
            statements: vec![hs(1, &vec![1; MAX_HELLO_LEN + 1])],
        });
        over_limit_enc(&Frame::Hello {
            statements: vec![hs(1, &vec![1; MAX_HELLO_LEN]), hs(2, &[1])],
        });
        over_limit_enc(&Frame::Have {
            entries: he(ids_n(MAX_IDS_PER_FRAME + 1)),
        });
        over_limit_enc(&Frame::Want {
            ids: ids_n(MAX_IDS_PER_FRAME + 1),
        });
        over_limit_enc(&Frame::Miss {
            ids: ids_n(MAX_IDS_PER_FRAME + 1),
            retry_after_ms: 0,
        });
        over_limit_enc(&Frame::Row {
            row_id: rid(1),
            statement_id: sid(1),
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
            row_id: rid(1),
            statement_id: sid(1),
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
        let row = [1u8; ID_LEN];
        over_limit_dec(&with(
            HELLO_MAGIC,
            &[&[u8::try_from(MAX_HELLO_STATEMENTS + 1).unwrap()]],
        ));
        over_limit_dec(&with(HELLO_MAGIC, &[&[1], &row, &be32(MAX_HELLO_LEN + 1)]));
        // Two statements whose lengths sum past the total limit; the second
        // length alone is in range and no body bytes follow.
        let mut two = vec![2u8];
        two.extend_from_slice(&row);
        two.extend_from_slice(&be32(MAX_HELLO_LEN));
        two.extend_from_slice(&vec![0; MAX_HELLO_LEN]);
        two.extend_from_slice(&row);
        two.extend_from_slice(&be32(1));
        over_limit_dec(&with(HELLO_MAGIC, &[&two]));
        let count = u16::try_from(MAX_IDS_PER_FRAME + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(HAVE_MAGIC, &[&count]));
        over_limit_dec(&with(WANT_MAGIC, &[&count]));
        over_limit_dec(&with(MISS_MAGIC, &[&[0; 4], &count]));
        over_limit_dec(&with(
            ROW_MAGIC,
            &[&row, &row, &be32(MAX_STATEMENT_LEN + 1)],
        ));
        let rq = [0u8; 16];
        over_limit_dec(&with(
            REQUEST_MAGIC,
            &[&rq, &[0; 4], &be32(MAX_KEY_RECORD_LEN + 1)],
        ));
        let p = u16::try_from(MAX_OPAQUE_PAYLOAD + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(REQUEST_MAGIC, &[&rq, &[0; 4], &be32(1), &[1], &p]));
        let pr = u16::try_from(MAX_PROOF_LEN + 1).unwrap().to_be_bytes();
        over_limit_dec(&with(
            REQUEST_MAGIC,
            &[&rq, &[0; 4], &be32(1), &[1], &[0, 0], &pr],
        ));
        over_limit_dec(&with(RESPONSE_MAGIC, &[&rq, &[0], &p]));
        over_limit_dec(&with(
            RESPONSE_MAGIC,
            &[&rq, &[1], &[u8::try_from(MAX_NAME_LEN + 1).unwrap()]],
        ));
    }

    /// Catches a decoder that accepts a prefix of a frame, or panics on one.
    #[test]
    fn every_prefix_of_every_valid_frame_is_refused_without_a_panic() {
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

    /// Catches a list check that lets the same statement id in twice, on
    /// either side.
    #[test]
    fn a_repeated_id_in_have_want_and_miss_is_refused() {
        let dup = vec![sid(1), sid(3), sid(1)];
        for f in [
            Frame::Have {
                entries: he(dup.clone()),
            },
            Frame::Want { ids: dup.clone() },
            Frame::Miss {
                ids: dup.clone(),
                retry_after_ms: 0,
            },
        ] {
            assert_eq!(f.encode(), Err(EncodeError::RepeatedId));
        }
        for (magic, pre, extra) in [
            (HAVE_MAGIC, &[][..], 1usize),
            (WANT_MAGIC, &[][..], 0),
            (MISS_MAGIC, &[0u8, 0, 0, 0][..], 0),
        ] {
            let mut body = vec![0u8, 3];
            for n in [1u8, 3, 1] {
                body.extend_from_slice(&[n; ID_LEN]);
                body.extend(std::iter::repeat_n(0u8, extra));
            }
            let mut v = hdr(magic);
            v.extend_from_slice(pre);
            v.extend_from_slice(&body);
            assert_eq!(Frame::decode(&v), Err(DecodeError::RepeatedId));
        }
        // Two equal row ids in a Hello are fine: a row can have two statements.
        let ok = Frame::Hello {
            statements: vec![hs(1, &[1]), hs(1, &[2])],
        };
        assert!(ok.encode().is_ok());
    }

    /// Catches an empty statement, key record, proof or hello being let through.
    #[test]
    fn a_zero_length_statement_and_a_zero_count_hello_are_refused() {
        let empty_cases = [
            Frame::Row {
                row_id: rid(1),
                statement_id: sid(1),
                statement: arc(&[]),
            },
            Frame::Hello { statements: vec![] },
            Frame::Hello {
                statements: vec![hs(1, &[])],
            },
            Frame::Request {
                request_id: [0; 16],
                kind: 0,
                key_record: arc(&[]),
                payload: vec![],
                proof: vec![1],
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
            assert!(
                matches!(f.encode(), Err(EncodeError::EmptyField { .. })),
                "{f:?}"
            );
        }
        let dec = |magic, rest: &[u8]| {
            let mut v = hdr(magic);
            v.extend_from_slice(rest);
            Frame::decode(&v)
        };
        let is_empty =
            |r: Result<Frame, DecodeError>| matches!(r, Err(DecodeError::EmptyField { .. }));
        let mut row = vec![1u8; 2 * ID_LEN];
        row.extend_from_slice(&[0, 0, 0, 0]);
        assert!(is_empty(dec(ROW_MAGIC, &row)));
        assert!(is_empty(dec(HELLO_MAGIC, &[0])));
        let mut h = vec![1u8];
        h.extend_from_slice(&[1; ID_LEN]);
        h.extend_from_slice(&[0, 0, 0, 0]);
        assert!(is_empty(dec(HELLO_MAGIC, &h)));
        let mut req = vec![0u8; 16];
        req.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(is_empty(dec(REQUEST_MAGIC, &req)));
        let mut req = vec![0u8; 16];
        req.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0]);
        assert!(is_empty(dec(REQUEST_MAGIC, &req)));
    }

    /// Catches a codec that alters, re-frames or truncates statement bytes.
    #[test]
    fn a_statement_comes_out_byte_identical_for_a_64_kib_pseudo_random_body() {
        let body = pseudo(64 * 1024, 0x9E37_79B9_7F4A_7C15);
        let f = Frame::Row {
            row_id: rid(1),
            statement_id: sid(2),
            statement: arc(&body),
        };
        let bytes = f.encode().unwrap();
        match Frame::decode(&bytes).unwrap() {
            Frame::Row { statement, .. } => assert_eq!(&statement[..], &body[..]),
            other => panic!("wrong variant {other:?}"),
        }
        let tail = &bytes[bytes.len() - body.len()..];
        assert_eq!(tail, &body[..]);
        let h = Frame::Hello {
            statements: vec![hs(1, &body)],
        };
        match Frame::decode(&h.encode().unwrap()).unwrap() {
            Frame::Hello { statements } => assert_eq!(&statements[0].statement[..], &body[..]),
            other => panic!("wrong variant {other:?}"),
        }
    }

    /// Catches a change in the wire layout of any variant.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn golden_bytes_for_each_variant_are_exact() {
        let cases: Vec<(Frame, Vec<u8>)> = vec![
            (
                Frame::Hello {
                    statements: vec![hs(0xA1, &[1, 2]), hs(0xA2, &[3])],
                },
                [
                    &b"CMHL"[..],
                    &[0x01, 2],
                    &[0xA1; 32],
                    &[0, 0, 0, 2, 1, 2],
                    &[0xA2; 32],
                    &[0, 0, 0, 1, 3],
                ]
                .concat(),
            ),
            (
                Frame::Have {
                    entries: vec![
                        HaveEntry {
                            id: sid(1),
                            class: 0,
                        },
                        HaveEntry {
                            id: sid(2),
                            class: 2,
                        },
                    ],
                },
                [&b"CHAV"[..], &[0x01, 0, 2], &[1; 32], &[0], &[2; 32], &[2]].concat(),
            ),
            (
                Frame::Want { ids: vec![sid(9)] },
                [&b"CWNT"[..], &[0x01, 0, 1], &[9; 32]].concat(),
            ),
            (
                Frame::Row {
                    row_id: rid(7),
                    statement_id: sid(8),
                    statement: arc(&[1, 2, 3]),
                },
                [
                    &b"CROW"[..],
                    &[0x01],
                    &[7; 32],
                    &[8; 32],
                    &[0, 0, 0, 3, 1, 2, 3],
                ]
                .concat(),
            ),
            (
                Frame::Miss {
                    ids: vec![sid(5)],
                    retry_after_ms: 1000,
                },
                [&b"CMIS"[..], &[0x01, 0, 0, 3, 0xE8, 0, 1], &[5; 32]].concat(),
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
            (
                Frame::Sealed {
                    id: [0x31; 16],
                    recipient: [0x32; 32],
                    ttl_s: 60,
                    hops: 1,
                    scope: SealedScope::RoomBody,
                    bytes: arc(&[7, 8]),
                },
                [
                    &b"CSEV"[..],
                    &[0x01],
                    &[0x31; 16],
                    &[0x32; 32],
                    &[0, 0, 0, 60, 1, 1],
                    &[0, 0, 0, 2, 7, 8],
                ]
                .concat(),
            ),
            (
                Frame::SealedAck {
                    id: [0x33; 16],
                    status: SealedStatus::Refused,
                },
                [&b"CSEA"[..], &[0x01], &[0x33; 16], &[2]].concat(),
            ),
            (
                Frame::SealedRecipients {
                    recipients: vec![[1; 32], [2; 32]],
                },
                [&b"CSER"[..], &[0x01, 0, 2], &[1; 32], &[2; 32]].concat(),
            ),
        ];
        for (f, golden) in cases {
            assert_eq!(f.encode().unwrap(), golden, "{}", f.kind_name());
            assert_eq!(Frame::decode(&golden).unwrap(), f);
        }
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

    /// Catches a sealed frame that lets through a zero or long lifetime, too
    /// many hops, an empty or long body, an unknown ack byte, or a repeated
    /// or over-long recipient list.
    #[test]
    fn sealed_frames_refuse_every_out_of_range_field() {
        let sealed = |ttl_s: u32, hops: u8, len: usize| Frame::Sealed {
            id: [1; 16],
            recipient: [2; 32],
            ttl_s,
            hops,
            scope: SealedScope::Stranger,
            bytes: arc(&vec![3; len]),
        };
        assert_eq!(sealed(0, 0, 1).encode(), Err(EncodeError::BadTtl));
        assert_eq!(
            sealed(MAX_SEALED_TTL_S + 1, 0, 1).encode(),
            Err(EncodeError::BadTtl)
        );
        assert_eq!(
            sealed(1, MAX_SEALED_HOPS + 1, 1).encode(),
            Err(EncodeError::BadHops)
        );
        assert!(matches!(
            sealed(1, 0, 0).encode(),
            Err(EncodeError::EmptyField { .. })
        ));
        assert!(matches!(
            sealed(1, 0, MAX_SEALED_LEN + 1).encode(),
            Err(EncodeError::OverLimit { .. })
        ));
        let good = sealed(60, 1, 2).encode().unwrap();
        // ttl at bytes 53..57, hops at 57, scope at 58, length at 59..63.
        let mut b = good.clone();
        b[53..57].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(Frame::decode(&b), Err(DecodeError::BadTtl));
        b[53..57].copy_from_slice(&(MAX_SEALED_TTL_S + 1).to_be_bytes());
        assert_eq!(Frame::decode(&b), Err(DecodeError::BadTtl));
        let mut b = good.clone();
        b[57] = MAX_SEALED_HOPS + 1;
        assert_eq!(Frame::decode(&b), Err(DecodeError::BadHops));
        let mut b = good.clone();
        for bad in 2..=255u8 {
            b[58] = bad;
            assert_eq!(Frame::decode(&b), Err(DecodeError::BadScope));
        }
        let mut b = good.clone();
        b[59..63].copy_from_slice(&0u32.to_be_bytes());
        b.truncate(63);
        assert!(matches!(
            Frame::decode(&b),
            Err(DecodeError::EmptyField { .. })
        ));
        let mut b = good.clone();
        b[59..63].copy_from_slice(&u32::try_from(MAX_SEALED_LEN + 1).unwrap().to_be_bytes());
        assert!(matches!(
            Frame::decode(&b),
            Err(DecodeError::OverLimit { .. })
        ));
        let mut b = good;
        b.push(0);
        assert_eq!(Frame::decode(&b), Err(DecodeError::TrailingBytes));

        let ack = Frame::SealedAck {
            id: [4; 16],
            status: SealedStatus::Delivered,
        }
        .encode()
        .unwrap();
        for bad in 4..=255u8 {
            let mut b = ack.clone();
            *b.last_mut().unwrap() = bad;
            assert_eq!(Frame::decode(&b), Err(DecodeError::BadStatus));
        }

        let dup = Frame::SealedRecipients {
            recipients: vec![[1; 32], [1; 32]],
        };
        assert_eq!(dup.encode(), Err(EncodeError::RepeatedId));
        let many = Frame::SealedRecipients {
            recipients: (0..=MAX_RECIPIENTS_PER_FRAME)
                .map(|i| [u8::try_from(i).unwrap(); 32])
                .collect(),
        };
        assert!(matches!(many.encode(), Err(EncodeError::OverLimit { .. })));
        let mut raw = [&b"CSER"[..], &[0x01, 0, 2], &[1; 32], &[1; 32]].concat();
        assert_eq!(Frame::decode(&raw), Err(DecodeError::RepeatedId));
        raw = [&b"CSER"[..], &[0x01, 0, 65]].concat();
        assert!(matches!(
            Frame::decode(&raw),
            Err(DecodeError::OverLimit { .. })
        ));
    }

    /// Catches a `Debug` that prints a sealed envelope's bytes.
    #[test]
    fn a_sealed_frame_debug_never_shows_its_bytes() {
        let f = Frame::Sealed {
            id: [1; 16],
            recipient: [2; 32],
            ttl_s: 5,
            hops: 0,
            scope: SealedScope::Stranger,
            bytes: arc(&[0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD]),
        };
        let text = format!("{f:?}");
        assert!(text.contains("bytes_len: 6"));
        assert!(!text.contains("222") && !text.contains("173"));
    }

    /// Catches a decoder that panics on arbitrary input.
    #[test]
    fn twenty_thousand_pseudo_random_byte_strings_never_panic_the_decoder() {
        let mut s = 0x1234_5678_9ABC_DEF1u64;
        for i in 0..20_000usize {
            let len = usize::try_from(xorshift(&mut s) % 160).unwrap();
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

    /// Catches a Row overhead constant that drifts from the encoder, or a
    /// largest statement that no longer fits one link message (H13, test 35).
    #[test]
    fn the_largest_statement_plus_its_row_frame_header_fits_one_link_message() {
        let f = Frame::Row {
            row_id: RowId([1; ID_LEN]),
            statement_id: StatementId([2; ID_LEN]),
            statement: arc(&vec![3; MAX_STATEMENT_LEN]),
        };
        let bytes = f.encode().unwrap();
        assert_eq!(bytes.len(), MAX_STATEMENT_LEN + ROW_FRAME_OVERHEAD);
        assert!(bytes.len() <= crate::mesh::link::MAX_MESSAGE);
    }

    fn obj(n: u8, parts: &[&[u8]]) -> Frame {
        Frame::Object {
            object_id: ObjectId([n; ID_LEN]),
            statements: parts.iter().map(|b| arc(b)).collect(),
        }
    }

    /// Catches a change in the Object layout (magic, version, object id, one
    /// count byte, then u32 length and bytes per statement).
    #[test]
    fn golden_bytes_for_an_object_frame_are_exact() {
        let f = obj(0xB1, &[&[1, 2], &[3]]);
        let golden = [
            &b"COBJ"[..],
            &[0x01],
            &[0xB1; 32],
            &[2],
            &[0, 0, 0, 2, 1, 2],
            &[0, 0, 0, 1, 3],
        ]
        .concat();
        assert_eq!(f.encode().unwrap(), golden);
        assert_eq!(Frame::decode(&golden).unwrap(), f);
        assert_eq!(f.kind_name(), "mesh_object");
        assert!(is_mesh_frame(&golden));
    }

    /// Catches an object that round-trips wrongly at its limits, and one that
    /// breaks a limit on encode or on decode (built by hand).
    #[test]
    fn an_object_round_trips_at_its_limits_and_refuses_one_past_them() {
        let max_count = Frame::Object {
            object_id: ObjectId([1; ID_LEN]),
            statements: (0..MAX_OBJECT_STATEMENTS)
                .map(|i| arc(&[u8::try_from(i).unwrap()]))
                .collect(),
        };
        assert_eq!(
            Frame::decode(&max_count.encode().unwrap()).unwrap(),
            max_count
        );
        let max_len = obj(2, &[&vec![7; MAX_OBJECT_LEN]]);
        assert_eq!(Frame::decode(&max_len.encode().unwrap()).unwrap(), max_len);
        // One past, on encode.
        let over_count = Frame::Object {
            object_id: ObjectId([1; ID_LEN]),
            statements: (0..=MAX_OBJECT_STATEMENTS).map(|_| arc(&[1])).collect(),
        };
        assert!(matches!(
            over_count.encode(),
            Err(EncodeError::OverLimit { .. })
        ));
        let over_len = obj(2, &[&vec![7; MAX_OBJECT_LEN], &[1]]);
        assert!(matches!(
            over_len.encode(),
            Err(EncodeError::OverLimit { .. })
        ));
        assert!(matches!(
            obj(3, &[&[]]).encode(),
            Err(EncodeError::EmptyField { .. })
        ));
        assert!(matches!(
            Frame::Object {
                object_id: ObjectId([1; ID_LEN]),
                statements: vec![]
            }
            .encode(),
            Err(EncodeError::EmptyField { .. })
        ));
        // One past, on decode, from hand-built bytes.
        let mut v = hdr(OBJECT_MAGIC);
        v.extend_from_slice(&[0; ID_LEN]);
        v.push(u8::try_from(MAX_OBJECT_STATEMENTS + 1).unwrap());
        over_limit_dec(&v);
        let mut v = hdr(OBJECT_MAGIC);
        v.extend_from_slice(&[0; ID_LEN]);
        v.push(2);
        v.extend_from_slice(&be32(MAX_OBJECT_LEN));
        v.extend_from_slice(&vec![0; MAX_OBJECT_LEN]);
        v.extend_from_slice(&be32(1));
        over_limit_dec(&v);
        // A length that claims more than the bytes left is Truncated, and the
        // buffer is not allocated from it.
        let mut v = hdr(OBJECT_MAGIC);
        v.extend_from_slice(&[0; ID_LEN]);
        v.push(1);
        v.extend_from_slice(&be32(1000));
        v.extend_from_slice(&[1, 2, 3]);
        assert_eq!(Frame::decode(&v), Err(DecodeError::Truncated));
    }

    /// Catches an object decoder that accepts a prefix, trailing bytes, or an
    /// empty statement.
    #[test]
    fn an_object_frame_refuses_every_prefix_trailing_bytes_and_an_empty_statement() {
        let f = obj(5, &[&[1, 2, 3], &[4], &[5, 6]]);
        let bytes = f.encode().unwrap();
        for cut in 0..bytes.len() {
            assert!(Frame::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut more = bytes.clone();
        more.push(0);
        assert_eq!(Frame::decode(&more), Err(DecodeError::TrailingBytes));
        let mut v = hdr(OBJECT_MAGIC);
        v.extend_from_slice(&[0; ID_LEN]);
        v.push(1);
        v.extend_from_slice(&be32(0));
        assert!(matches!(
            Frame::decode(&v),
            Err(DecodeError::EmptyField { .. })
        ));
    }

    /// Catches a codec that clamps or rejects a class byte it does not know:
    /// the session reads it as 2 and counts it, so the codec must carry it.
    #[test]
    fn an_unknown_class_byte_in_a_have_survives_the_codec() {
        let f = Frame::Have {
            entries: vec![HaveEntry {
                id: sid(4),
                class: 200,
            }],
        };
        assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn arb_ids() -> impl Strategy<Value = Vec<StatementId>> {
            proptest::collection::hash_set(any::<[u8; ID_LEN]>(), 0..24)
                .prop_map(|s| s.into_iter().map(StatementId).collect())
        }

        fn arb_bytes(max: usize, min: usize) -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), min..=max.min(600))
        }

        fn arb_frame() -> impl Strategy<Value = Frame> {
            prop_oneof![
                proptest::collection::vec(
                    (any::<[u8; ID_LEN]>(), arb_bytes(MAX_STATEMENT_LEN, 1)),
                    1..=MAX_HELLO_STATEMENTS
                )
                .prop_map(|v| Frame::Hello {
                    statements: v
                        .into_iter()
                        .map(|(r, s)| HelloStatement {
                            row_id: RowId(r),
                            statement: Arc::from(s)
                        })
                        .collect()
                }),
                arb_ids().prop_map(|ids| Frame::Have {
                    entries: ids
                        .into_iter()
                        .map(|id| HaveEntry { id, class: 1 })
                        .collect()
                }),
                arb_ids().prop_map(|ids| Frame::Want { ids }),
                (
                    any::<[u8; ID_LEN]>(),
                    any::<[u8; ID_LEN]>(),
                    arb_bytes(MAX_STATEMENT_LEN, 1)
                )
                    .prop_map(|(r, i, s)| Frame::Row {
                        row_id: RowId(r),
                        statement_id: StatementId(i),
                        statement: Arc::from(s)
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
                (
                    any::<[u8; 16]>(),
                    any::<[u8; 32]>(),
                    1..=MAX_SEALED_TTL_S,
                    0..=MAX_SEALED_HOPS,
                    prop_oneof![Just(SealedScope::Stranger), Just(SealedScope::RoomBody)],
                    arb_bytes(MAX_SEALED_LEN, 1)
                )
                    .prop_map(|(id, recipient, ttl_s, hops, scope, b)| {
                        Frame::Sealed {
                            id,
                            recipient,
                            ttl_s,
                            hops,
                            scope,
                            bytes: Arc::from(b),
                        }
                    }),
                (
                    any::<[u8; 16]>(),
                    prop_oneof![
                        Just(SealedStatus::Delivered),
                        Just(SealedStatus::Held),
                        Just(SealedStatus::Refused)
                    ]
                )
                    .prop_map(|(id, status)| Frame::SealedAck { id, status }),
                proptest::collection::hash_set(any::<[u8; 32]>(), 0..=MAX_RECIPIENTS_PER_FRAME)
                    .prop_map(|s| Frame::SealedRecipients {
                        recipients: s.into_iter().collect()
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
