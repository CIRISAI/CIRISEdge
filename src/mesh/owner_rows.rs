//! OWNER_ROWS: a node dialled by a `user` contact code hands the dialler the
//! rows that tie it to its person, so the dialler's store can know whose node
//! it reached (CIRISEdge#1104).
//!
//! A person who does not announce places the owner binding of their node at
//! `self`: no seat and no stranger ever holds it, and the rows the person
//! addressed to a contact are served only to a node the serving store can tie
//! to that contact. Two such people behind NAT, linked only through a
//! transport node, each waited on the other's binding for ever: nothing was
//! ever sealed between them. The code dial's owner step (`wire::anchor`, step
//! 3) was designed to break that and was never wired.
//!
//! **Served:** the person's key record and the owner binding of this node,
//! with every voice the store holds of it (the owner's and the node's). Only
//! on a link the asker dialled: a node that is reached at its own destination
//! was reached by someone who holds its code (an unannounced node's
//! destination is derived from the transport keys its code carries), CC 5.4.6
//! "reachable ... by whoever holds a code". A node never asks a link it
//! dialled itself, so a seat a node connects to is never served.
//!
//! **Asked:** by the dialling end of a `user`-code dial once the link is
//! attributed, and admitted through the code dial's owner check
//! (`StorePort::admit_contact_owner`, which refuses a record or binding that
//! is not the code's person's or not of the code's node).

use std::sync::Arc;

use ciris_verify_core::cde::{self, Value};

/// The request kind: `OWNR`.
pub const OWNER_ROWS_KIND: u32 = 0x4f57_4e52;

/// Served: the owner rows went to a dialler.
pub const TOKEN_SERVED: &str = "mesh_owner_rows_served";
/// Refused: the asker did not dial this node on that link.
pub const TOKEN_NOT_DIALLED: &str = "mesh_owner_rows_not_dialled";
/// Refused: this node has no owner it can name (no counted owner, or the
/// owner's key record is not held).
pub const TOKEN_NONE: &str = "mesh_owner_rows_none";
/// Refused: the store could not answer.
pub const TOKEN_UNAVAILABLE: &str = "mesh_owner_rows_unavailable";
/// A code dial asked the dialled node for its owner rows.
pub const TOKEN_ASKED: &str = "mesh_owner_rows_asked";
/// The owner rows a code dial got were admitted.
pub const TOKEN_ADMITTED: &str = "mesh_owner_rows_admitted";
/// The owner check refused what the dialled node sent: the link is closed.
pub const TOKEN_REFUSED: &str = "mesh_owner_rows_refused";
/// The dialled node did not answer with owner rows (refused, busy, timed
/// out, or a malformed answer) after every try.
pub const TOKEN_NOT_GOT: &str = "mesh_owner_rows_not_got";

/// The refusal names on the wire.
pub const REFUSED_NOT_DIALLED: &str = "owner_rows_not_dialled";
/// See [`TOKEN_NONE`].
pub const REFUSED_NONE: &str = "owner_rows_none";
/// See [`TOKEN_UNAVAILABLE`].
pub const REFUSED_UNAVAILABLE: &str = "owner_rows_unavailable";

/// Encode an answer: `[key_record, [voice, ...]]`.
#[must_use]
pub fn encode(key_record: &[u8], binding: &[Arc<[u8]>]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Bytes(key_record.to_vec()),
        Value::Array(binding.iter().map(|v| Value::Bytes(v.to_vec())).collect()),
    ]))
}

/// An answer: the key record and the binding's voices.
pub type Answer = (Arc<[u8]>, Vec<Arc<[u8]>>);

/// An answer read back; `None` for any other shape.
#[must_use]
pub fn decode(payload: &[u8]) -> Option<Answer> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let [Value::Bytes(record), Value::Array(voices)] = a.as_slice() else {
        return None;
    };
    let mut binding = Vec::with_capacity(voices.len());
    for v in voices {
        let Value::Bytes(b) = v else { return None };
        binding.push(Arc::from(b.as_slice()));
    }
    if record.is_empty() || binding.is_empty() {
        return None;
    }
    Some((Arc::from(record.as_slice()), binding))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches an answer that does not read back as it was written, and one
    /// with no record or no voice taken as owner rows.
    #[test]
    fn an_answer_reads_back_and_an_empty_one_is_not_owner_rows() {
        let voices: Vec<Arc<[u8]>> = vec![Arc::from(&b"owner"[..]), Arc::from(&b"node"[..])];
        let (r, b) = decode(&encode(b"record", &voices)).expect("reads back");
        assert_eq!(&*r, b"record");
        assert_eq!(b, voices);
        assert!(decode(&encode(b"", &voices)).is_none());
        assert!(decode(&encode(b"record", &[])).is_none());
        assert!(decode(b"\x01").is_none());
    }
}
