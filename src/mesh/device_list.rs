//! DEVICE_LIST: a person's own nodes hand that person's device list, and
//! every later change of it, to whoever is owed it.
//!
//! Whoever holds a row a device signed as its person is owed that person's
//! device list. Without it a contact that only holds rows addressed to it
//! never hears that a device was removed, and goes on trusting it. The store
//! says who is owed what ([`StorePort::device_list_owed`]); `may_receive`
//! stays No for these rows, so ordinary replication does not send them, and
//! the receiver passes them to nobody for the same reason.
//!
//! # Wire
//!
//! Two request kinds on the request door (`mesh::request`).
//!
//! **Ask** ([`DEVICE_LIST_KIND`]): `CDE([person, seen, after])`. `person` is an
//! identity reference. `seen` is the hash of the last whole list the asker
//! took from this very node, or `null`. `after` is where to go on,
//! `[row id, byte offset]`, or `null` for the start.
//!
//! Its answer, on `Ok`: `CDE([list, pieces, next])`. `list` is the hash of the
//! whole list, present exactly when the answer starts at the list's start.
//! `pieces` is `[[row id, row hash, total length, offset, bytes], ...]` in the
//! store's order: the bytes of a row are the CDE of all its held statements,
//! and `row hash` is their SHA-256. `next` is the next `after`, or `null` when
//! done. An answer carries at most [`ANSWER_BYTES`], so a large row is cut
//! across answers. A row that changed between two of its pieces shows another
//! row hash, and the asker starts that row again. A list that changed while
//! it was paged no longer has the hash the first answer named, so the next
//! ask gets it whole; the change itself makes the node send a notice.
//!
//! **Notice** ([`DEVICE_LIST_NOTICE_KIND`]): `CDE([person])`, "ask me about this
//! person again". It carries nothing else, and is answered `Ok` with nothing,
//! whatever the receiver does about it. It names the person because a contact
//! without the list cannot tell whose node it is linked to.
//!
//! A node on an older release answers either kind `Refused(no_handler)`, and
//! is neither asked nor told again on that link.
//!
//! # Who is answered
//!
//! A peer the link is attributed to, whose key also signed the request, by a
//! node that belongs to the person. A node that is not that person's, a
//! person nobody knows, a peer that is owed nothing, a request another key
//! signed and a `seen` that is current all get the same bytes
//! ([`empty_answer`]). A store that cannot answer is `Busy`, for any person.
//!
//! # What others learn
//!
//! A peer that is owed nothing is sent no notice and gets the empty answer.
//! Two limits are known and left as they are. The TIME an answer takes is not
//! made equal: both store reads run for every ask, but a list that is sent
//! takes longer than an empty answer. And someone who watches the network can
//! see a burst of small messages to contacts after a change.
//!
//! A removed device that still runs can go on serving the old list, so a
//! contact asks every linked node of the person, and remembers `seen` per
//! person and serving node.

pub mod book;

use std::sync::Arc;

use ciris_verify_core::cde::{self, Value};
use sha2::{Digest, Sha256};

use super::frame::Status;
use crate::store_port::{peer_thumbprint, PeerRef, PortError, RowId, StorePort};

/// The request kind of an ask ("DEVL").
pub const DEVICE_LIST_KIND: u32 = 0x4445_564c;
/// The request kind of a notice ("DEVN").
pub const DEVICE_LIST_NOTICE_KIND: u32 = 0x4445_564e;

/// The most bytes of one answer, under the 8 KiB a payload may carry.
pub const ANSWER_BYTES: usize = 7 * 1024;
/// What an answer's own fields may take of [`ANSWER_BYTES`].
const ANSWER_OVERHEAD: usize = 96;
/// What a piece's own fields may take besides its bytes.
const PIECE_OVERHEAD: usize = 96;
/// The least room worth starting another piece in.
const PIECE_MIN: usize = 256;
/// The longest row an asker puts together.
pub const MAX_ROW_BYTES: usize = 2 << 20;

/// Count: an ask was answered with rows.
pub const TOKEN_SERVED: &str = "mesh_device_list_served";
/// Count: an ask got the empty answer.
pub const TOKEN_EMPTY: &str = "mesh_device_list_empty";
/// Count: an ask or a notice that is not the shape.
pub const TOKEN_MALFORMED: &str = "mesh_device_list_malformed";
/// Count: the store could not answer one of the device list reads.
pub const TOKEN_UNAVAILABLE: &str = "mesh_device_list_unavailable";
/// The refusal name of a request that is not the shape.
pub const REFUSED_MALFORMED: &str = "device_list_malformed";

/// Where an ask goes on: a row, and a byte offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct After {
    /// The row.
    pub row: RowId,
    /// The offset of the next byte of it.
    pub offset: u64,
}

/// One ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The person whose list is asked for.
    pub person: PeerRef,
    /// The hash of the last whole list taken from this node.
    pub seen: Option<[u8; 32]>,
    /// Where to go on; `None` for the start.
    pub after: Option<After>,
}

/// Some bytes of one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// The row.
    pub row: RowId,
    /// The SHA-256 of the whole row's bytes.
    pub hash: [u8; 32],
    /// The whole row's length.
    pub total: usize,
    /// Where these bytes start.
    pub offset: usize,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// One answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// The hash of the whole list, in an answer that starts at its start.
    pub list: Option<[u8; 32]>,
    /// The pieces, in the list's order.
    pub pieces: Vec<Piece>,
    /// Where the next ask goes on; `None` when done.
    pub next: Option<After>,
}

fn opt32(v: Option<[u8; 32]>) -> Value {
    v.map_or(Value::Null, |b| Value::Bytes(b.to_vec()))
}

/// A field that is not what the wire says it is.
struct Malformed;

fn read_opt32(v: &Value) -> Result<Option<[u8; 32]>, Malformed> {
    match v {
        Value::Null => Ok(None),
        Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice())
            .map(Some)
            .map_err(|_| Malformed),
        _ => Err(Malformed),
    }
}

fn after_value(a: Option<After>) -> Value {
    a.map_or(Value::Null, |a| {
        Value::Array(vec![Value::Bytes(a.row.0.to_vec()), Value::Uint(a.offset)])
    })
}

fn read_after(v: &Value) -> Result<Option<After>, Malformed> {
    match v {
        Value::Null => Ok(None),
        Value::Array(a) => match a.as_slice() {
            [Value::Bytes(r), Value::Uint(offset)] => Ok(Some(After {
                row: RowId(<[u8; 32]>::try_from(r.as_slice()).map_err(|_| Malformed)?),
                offset: *offset,
            })),
            _ => Err(Malformed),
        },
        _ => Err(Malformed),
    }
}

/// An identity reference read from the wire.
fn read_person(text: &str) -> Option<PeerRef> {
    let p = PeerRef::new(text);
    peer_thumbprint(&p).map(|_| p)
}

/// The payload of an ask.
#[must_use]
pub fn encode_ask(a: &Ask) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Text(a.person.0.to_string()),
        opt32(a.seen),
        after_value(a.after),
    ]))
}

/// An ask read back; `None` for any other shape.
#[must_use]
pub fn decode_ask(payload: &[u8]) -> Option<Ask> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let [Value::Text(person), seen, after] = a.as_slice() else {
        return None;
    };
    Some(Ask {
        person: read_person(person)?,
        seen: read_opt32(seen).ok()?,
        after: read_after(after).ok()?,
    })
}

/// The payload of a notice.
#[must_use]
pub fn encode_notice(person: &PeerRef, list: Option<[u8; 32]>) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Text(person.0.to_string()),
        opt32(list),
    ]))
}

/// The person a notice names; `None` for any other shape.
#[must_use]
pub fn decode_notice(payload: &[u8]) -> Option<(PeerRef, Option<[u8; 32]>)> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    match a.as_slice() {
        [Value::Text(person)] => Some((read_person(person)?, None)),
        [Value::Text(person), list] => Some((read_person(person)?, read_opt32(list).ok()?)),
        _ => None,
    }
}

/// The payload of an answer.
#[must_use]
pub fn encode_answer(a: &Answer) -> Vec<u8> {
    let uint = |n: usize| Value::Uint(n as u64);
    let pieces = a
        .pieces
        .iter()
        .map(|p| {
            Value::Array(vec![
                Value::Bytes(p.row.0.to_vec()),
                Value::Bytes(p.hash.to_vec()),
                uint(p.total),
                uint(p.offset),
                Value::Bytes(p.bytes.clone()),
            ])
        })
        .collect();
    cde::encode(&Value::Array(vec![
        opt32(a.list),
        Value::Array(pieces),
        after_value(a.next),
    ]))
}

/// The one answer that says nothing: no list, no rows, nothing more.
#[must_use]
pub fn empty_answer() -> Vec<u8> {
    encode_answer(&Answer::default())
}

/// An answer read back; `None` for any other shape, an empty piece, one that
/// runs past its row, or a row over [`MAX_ROW_BYTES`].
#[must_use]
pub fn decode_answer(payload: &[u8]) -> Option<Answer> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let [list, Value::Array(ps), next] = a.as_slice() else {
        return None;
    };
    let mut pieces = Vec::with_capacity(ps.len());
    for p in ps {
        let Value::Array(p) = p else { return None };
        let [Value::Bytes(row), Value::Bytes(hash), Value::Uint(total), Value::Uint(offset), Value::Bytes(bytes)] =
            p.as_slice()
        else {
            return None;
        };
        let (total, offset) = (
            usize::try_from(*total).ok()?,
            usize::try_from(*offset).ok()?,
        );
        if bytes.is_empty()
            || total > MAX_ROW_BYTES
            || offset
                .checked_add(bytes.len())
                .is_none_or(|end| end > total)
        {
            return None;
        }
        pieces.push(Piece {
            row: RowId(<[u8; 32]>::try_from(row.as_slice()).ok()?),
            hash: <[u8; 32]>::try_from(hash.as_slice()).ok()?,
            total,
            offset,
            bytes: bytes.clone(),
        });
    }
    Some(Answer {
        list: read_opt32(list).ok()?,
        pieces,
        next: read_after(next).ok()?,
    })
}

/// A row's bytes on the wire: the CDE of its statements.
fn encode_row(voices: &[Arc<[u8]>]) -> Vec<u8> {
    cde::encode(&Value::Array(
        voices.iter().map(|v| Value::Bytes(v.to_vec())).collect(),
    ))
}

fn decode_row(bytes: &[u8]) -> Option<Vec<Arc<[u8]>>> {
    let Value::Array(a) = cde::decode(bytes).ok()? else {
        return None;
    };
    a.iter()
        .map(|v| match v {
            Value::Bytes(b) if !b.is_empty() => Some(Arc::from(b.as_slice())),
            _ => None,
        })
        .collect()
}

/// What a piece did to the row being put together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Took {
    /// The row is whole: its statements.
    Row(RowId, Vec<Arc<[u8]>>),
    /// More of it is to come.
    More,
    /// The piece does not continue what is here (the row changed, or an
    /// answer went missing): ask for this row from its start.
    Again(RowId),
    /// The whole row is not what its hash says, or is not a row.
    Bad,
}

/// Puts rows together from pieces, one row at a time.
#[derive(Debug, Clone, Default)]
pub struct Assembler {
    part: Option<Piece>,
}

impl Assembler {
    /// Take the next piece.
    pub fn take(&mut self, p: Piece) -> Took {
        let row = p.row;
        let part = match self.part.take() {
            _ if p.offset == 0 => p,
            Some(mut have)
                if have.row == p.row
                    && have.hash == p.hash
                    && have.total == p.total
                    && have.bytes.len() == p.offset =>
            {
                have.bytes.extend_from_slice(&p.bytes);
                have
            }
            _ => return Took::Again(row),
        };
        if part.bytes.len() < part.total {
            self.part = Some(part);
            return Took::More;
        }
        if <[u8; 32]>::from(Sha256::digest(&part.bytes)) != part.hash {
            return Took::Bad;
        }
        decode_row(&part.bytes).map_or(Took::Bad, |voices| Took::Row(row, voices))
    }
}

/// The hash of a whole list: every row with the ids of its held statements.
pub(crate) async fn list_hash(
    store: &dyn StorePort,
    rows: &[RowId],
) -> Result<[u8; 32], PortError> {
    let mut h = Sha256::new();
    h.update(b"ciris-edge device list v1");
    for row in rows {
        let mut ids = store.statements_of(row).await?;
        ids.sort();
        h.update(row.0);
        h.update((ids.len() as u64).to_be_bytes());
        for id in ids {
            h.update(id.0);
        }
    }
    Ok(h.finalize().into())
}

/// A row's statements as they travel, in id order. Read with the plain `get`:
/// [`StorePort::device_list_owed`] is the leave to send them.
async fn row_bytes(store: &dyn StorePort, row: &RowId) -> Result<Vec<u8>, PortError> {
    let mut ids = store.statements_of(row).await?;
    ids.sort();
    let mut voices = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(s) = store.get(&id).await? {
            voices.push(s.bytes);
        }
    }
    Ok(encode_row(&voices))
}

/// The answer to `ask` from `rows`, the whole list.
async fn page(store: &dyn StorePort, rows: &[RowId], ask: &Ask) -> Result<Answer, PortError> {
    let found = ask
        .after
        .and_then(|a| Some((rows.iter().position(|r| *r == a.row)?, a.offset)));
    // A row to go on from that is in the list no more: from the start, said
    // by the hash.
    let (start, mut offset, list) = match found {
        Some((i, offset)) => (i, usize::try_from(offset).unwrap_or(usize::MAX), None),
        None => (0, 0, Some(list_hash(store, rows).await?)),
    };
    if ask.after.is_none() && list.is_some() && list == ask.seen {
        return Ok(Answer::default());
    }
    let mut out = Answer {
        list,
        ..Answer::default()
    };
    let mut room = ANSWER_BYTES - ANSWER_OVERHEAD;
    for row in &rows[start..] {
        if room < PIECE_OVERHEAD + PIECE_MIN {
            out.next = Some(After {
                row: *row,
                offset: 0,
            });
            break;
        }
        let bytes = row_bytes(store, row).await?;
        // The row shrank under the asker: from its start.
        let at = if offset < bytes.len() { offset } else { 0 };
        offset = 0;
        let n = (bytes.len() - at).min(room - PIECE_OVERHEAD);
        out.pieces.push(Piece {
            row: *row,
            hash: Sha256::digest(&bytes).into(),
            total: bytes.len(),
            offset: at,
            bytes: bytes[at..at + n].to_vec(),
        });
        room -= PIECE_OVERHEAD + n;
        if at + n < bytes.len() {
            out.next = Some(After {
                row: *row,
                offset: (at + n) as u64,
            });
            break;
        }
    }
    Ok(out)
}

/// Answer one ask. `peer` is the link's attributed peer when its key signed
/// the request, else `None`. The token is for the node's counters.
///
/// Costs two store reads for any person, and for a peer that is owed the list
/// one read per row for the list's hash (first answer only) and one per
/// statement sent.
pub async fn serve(
    store: &dyn StorePort,
    peer: Option<&PeerRef>,
    payload: &[u8],
) -> (Status, Vec<u8>, &'static str) {
    let Some(ask) = decode_ask(payload) else {
        return (
            Status::Refused(REFUSED_MALFORMED.to_owned()),
            Vec::new(),
            TOKEN_MALFORMED,
        );
    };
    let empty = || (Status::Ok, empty_answer(), TOKEN_EMPTY);
    let busy = || (Status::Busy, Vec::new(), TOKEN_UNAVAILABLE);
    let Some(peer) = peer else {
        return empty();
    };
    // Both reads, always: neither the answer nor its cost says which failed.
    let own = store.own_device_list().await;
    let owed = store.device_list_owed(&ask.person, peer).await;
    let (Ok(own), Ok(rows)) = (own, owed) else {
        return busy();
    };
    if rows.is_empty() || own.is_none_or(|o| o.person != ask.person) {
        return empty();
    }
    match page(store, &rows, &ask).await {
        Ok(a) if a == Answer::default() => empty(),
        Ok(a) => (Status::Ok, encode_answer(&a), TOKEN_SERVED),
        Err(_) => busy(),
    }
}

#[cfg(test)]
#[path = "device_list/tests.rs"]
mod tests;
