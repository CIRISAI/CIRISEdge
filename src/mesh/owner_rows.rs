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
//! An ANNOUNCED node is reached by anyone who heard of it, code or not. Where its
//! binding is not public it serves only who shows that it knows the person
//! ([`Knows`]), the person's own nodes, and whom the person added or accepted. Any
//! other hears what a node without an owner says.
//!
//! **Asked:** by the dialling end of a `user`-code dial once the link is
//! attributed, and admitted through the code dial's owner check
//! (`StorePort::admit_contact_owner`, which refuses a record or binding that
//! is not the code's person's or not of the code's node).

use std::sync::Arc;

use ciris_verify_core::cde::{self, Value};

use super::strangers::{LinkGate, Why};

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
/// The dialled node kept the owner rows its dialler sent of itself.
pub const TOKEN_TAKEN: &str = "mesh_owner_rows_taken";
/// The dialled node put back the owner rows its dialler sent of itself: the
/// limit on strangers' rows is reached. The dialler is told.
pub const TOKEN_PUT_BACK: &str = "mesh_owner_rows_put_back";
/// The dialled node refused the owner rows its dialler sent of itself.
pub const TOKEN_TAKEN_REFUSED: &str = "mesh_owner_rows_taken_refused";
/// A device occurrence that came with owner rows was not kept.
pub const TOKEN_OCCURRENCE_NOT_KEPT: &str = "mesh_owner_rows_occurrence_not_kept";
/// The dialler's own key record, carried by its request, was not kept by
/// the dialled node (refused, or the store could not answer). Its rows are
/// still offered: they wait until the record is held some other way.
pub const TOKEN_DIALLER_RECORD_NOT_KEPT: &str = "mesh_owner_rows_dialler_record_not_kept";
/// The owner check refused what the dialled node sent: the link is closed.
pub const TOKEN_REFUSED: &str = "mesh_owner_rows_refused";
/// The dialled node did not answer with owner rows (refused, busy, timed
/// out, or a malformed answer) after every try.
pub const TOKEN_NOT_GOT: &str = "mesh_owner_rows_not_got";

/// The refusal names on the wire.
pub const REFUSED_NOT_DIALLED: &str = "owner_rows_not_dialled";
/// See [`TOKEN_PUT_BACK`].
pub const REFUSED_PUT_BACK: &str = "owner_rows_put_back";
/// See [`TOKEN_NONE`].
pub const REFUSED_NONE: &str = "owner_rows_none";
/// See [`TOKEN_UNAVAILABLE`].
pub const REFUSED_UNAVAILABLE: &str = "owner_rows_unavailable";

/// Count: a node that anyone can reach did not say whose it is, to one who did not show
/// that it knows. The answer is that of a node without an owner.
pub const TOKEN_WITHHELD: &str = "mesh_owner_rows_withheld";

/// Shows that the asker knows the person whose node it asks, without naming them to a node
/// that is another's. Who has a contact code of a person knows them; who merely has a
/// node's address does not, and is not told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knows {
    /// Drawn anew for each ask.
    pub nonce: [u8; 16],
    /// SHA-256 over the nonce, the asker, the asked node and the person.
    pub proof: [u8; 32],
}

impl Knows {
    /// `asker` asks `node` for the rows of `person`: the 32 bytes of each one's identity.
    #[must_use]
    pub fn of(nonce: [u8; 16], asker: &[u8; 32], node: &[u8; 32], person: &[u8; 32]) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"ciris/owner-rows/knows/v1");
        h.update(nonce);
        for part in [asker, node, person] {
            h.update(part);
        }
        Self {
            nonce,
            proof: h.finalize().into(),
        }
    }
}

/// Encode a node's owner rows (a request's payload or an answer):
/// `[key_record, [binding voice, ...], [occurrence voice, ...]]`.
#[must_use]
pub fn encode(key_record: &[u8], binding: &[Arc<[u8]>], occurrences: &[Arc<[u8]>]) -> Vec<u8> {
    let list =
        |vs: &[Arc<[u8]>]| Value::Array(vs.iter().map(|v| Value::Bytes(v.to_vec())).collect());
    cde::encode(&Value::Array(vec![
        Value::Bytes(key_record.to_vec()),
        list(binding),
        list(occurrences),
    ]))
}

/// Owner rows read back: the key record, the binding's voices, and the
/// device occurrence's voices (empty from a node that sent none).
pub type Answer = (Arc<[u8]>, Vec<Arc<[u8]>>, Vec<Arc<[u8]>>);

/// An answer read back; `None` for any other shape.
#[must_use]
pub fn decode(payload: &[u8]) -> Option<Answer> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let (record, voices, occ) = match a.as_slice() {
        [Value::Bytes(r), Value::Array(v)] => (r, v, &[][..]),
        [Value::Bytes(r), Value::Array(v), Value::Array(o)] => (r, v, o.as_slice()),
        _ => return None,
    };
    let bytes = |vs: &[Value]| -> Option<Vec<Arc<[u8]>>> {
        vs.iter()
            .map(|v| match v {
                Value::Bytes(b) => Some(Arc::from(b.as_slice())),
                _ => None,
            })
            .collect()
    };
    let binding = bytes(voices)?;
    let occurrences = bytes(occ)?;
    if record.is_empty() || binding.is_empty() {
        return None;
    }
    Some((Arc::from(record.as_slice()), binding, occurrences))
}

/// The bytes of one part. Owner rows with hybrid signatures run to tens of
/// KiB, over the 8 KiB a request or answer payload may carry
/// ([`MAX_OPAQUE_PAYLOAD`](super::frame::MAX_OPAQUE_PAYLOAD)), so they go one
/// part per request.
pub const PART_BYTES: usize = 6 * 1024;
/// The most parts one node's owner rows may take (96 KiB).
pub const MAX_PARTS: usize = 16;
/// Refusal: a part that is not the request's shape, or out of bounds.
pub const REFUSED_BAD_PART: &str = "owner_rows_bad_part";
/// Count: a request or answer part that is not the shape or out of bounds.
pub const TOKEN_BAD_PART: &str = "mesh_owner_rows_bad_part";

/// What one OWNER_ROWS request asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Part `i` of the dialled node's owner rows. A node of a release before 47.10.1 knows
    /// the ask without [`Knows`] alone, and refuses the other as malformed.
    Get(usize, Option<Knows>),
    /// Part `i` of `n` of the dialler's own owner rows.
    Put {
        /// This part's index.
        i: usize,
        /// How many parts in all.
        n: usize,
        /// The part's bytes.
        bytes: Vec<u8>,
    },
}

/// Cut encoded owner rows into parts; `None` when they would take more than
/// [`MAX_PARTS`].
#[must_use]
pub fn parts(encoded: &[u8]) -> Option<Vec<Vec<u8>>> {
    let v: Vec<Vec<u8>> = encoded.chunks(PART_BYTES).map(<[u8]>::to_vec).collect();
    (!v.is_empty() && v.len() <= MAX_PARTS).then_some(v)
}

/// Encode an ask.
#[must_use]
pub fn encode_ask(ask: &Ask) -> Vec<u8> {
    let u = |x: usize| Value::Uint(x as u64);
    cde::encode(&match ask {
        Ask::Get(i, None) => Value::Array(vec![u(0), u(*i)]),
        Ask::Get(i, Some(k)) => Value::Array(vec![
            u(0),
            u(*i),
            Value::Bytes(k.nonce.to_vec()),
            Value::Bytes(k.proof.to_vec()),
        ]),
        Ask::Put { i, n, bytes } => {
            Value::Array(vec![u(1), u(*i), u(*n), Value::Bytes(bytes.clone())])
        }
    })
}

/// Read an ask; an empty payload asks for part 0. `None` for any other shape
/// or an index out of bounds.
#[must_use]
pub fn decode_ask(payload: &[u8]) -> Option<Ask> {
    if payload.is_empty() {
        return Some(Ask::Get(0, None));
    }
    let Value::Array(items) = cde::decode(payload).ok()? else {
        return None;
    };
    let index = |v: &Value| match v {
        Value::Uint(x) => usize::try_from(*x).ok().filter(|x| *x < MAX_PARTS),
        _ => None,
    };
    let count = |v: &Value| match v {
        Value::Uint(x) => usize::try_from(*x)
            .ok()
            .filter(|x| (1..=MAX_PARTS).contains(x)),
        _ => None,
    };
    match items.as_slice() {
        [Value::Uint(0), at] => Some(Ask::Get(index(at)?, None)),
        [Value::Uint(0), at, Value::Bytes(nonce), Value::Bytes(proof)] => {
            let knows = Knows {
                nonce: nonce.as_slice().try_into().ok()?,
                proof: proof.as_slice().try_into().ok()?,
            };
            Some(Ask::Get(index(at)?, Some(knows)))
        }
        [Value::Uint(1), at, total, Value::Bytes(part)] => {
            let (at, total) = (index(at)?, count(total)?);
            (at < total && part.len() <= PART_BYTES).then(|| Ask::Put {
                i: at,
                n: total,
                bytes: part.clone(),
            })
        }
        _ => None,
    }
}

/// Encode one answered part: `[n, bytes]`.
#[must_use]
pub fn encode_part(n: usize, bytes: &[u8]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Uint(n as u64),
        Value::Bytes(bytes.to_vec()),
    ]))
}

/// Read one answered part.
#[must_use]
pub fn decode_part(payload: &[u8]) -> Option<(usize, Vec<u8>)> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    match a.as_slice() {
        [Value::Uint(n), Value::Bytes(b)] => {
            let n = usize::try_from(*n)
                .ok()
                .filter(|x| (1..=MAX_PARTS).contains(x))?;
            (b.len() <= PART_BYTES).then(|| (n, b.clone()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches an answer that does not read back as it was written, and one
    /// with no record or no voice taken as owner rows.
    #[test]
    fn an_answer_reads_back_and_an_empty_one_is_not_owner_rows() {
        let voices: Vec<Arc<[u8]>> = vec![Arc::from(&b"owner"[..]), Arc::from(&b"node"[..])];
        let occ: Vec<Arc<[u8]>> = vec![Arc::from(&b"occurrence"[..])];
        let (r, b, o) = decode(&encode(b"record", &voices, &occ)).expect("reads back");
        assert_eq!(&*r, b"record");
        assert_eq!(b, voices);
        assert_eq!(o, occ);
        assert!(decode(&encode(b"", &voices, &occ)).is_none());
        assert!(decode(&encode(b"record", &[], &occ)).is_none());
        assert!(decode(b"\x01").is_none());
    }

    /// Catches owner rows over a payload's 8 KiB going out whole: every part
    /// and every ask fits a payload, and the parts join back to the rows.
    #[test]
    fn owner_rows_go_in_parts_that_each_fit_a_payload() {
        use crate::mesh::frame::MAX_OPAQUE_PAYLOAD;
        let big: Vec<Arc<[u8]>> = (0..6u8)
            .map(|k| Arc::from(vec![k; 5_000].as_slice()))
            .collect();
        let enc = encode(&[9; 7_500], &big[..2], &big[2..]);
        assert!(enc.len() > MAX_OPAQUE_PAYLOAD);
        let ps = parts(&enc).expect("within the part bound");
        let n = ps.len();
        let mut joined = Vec::new();
        for (i, p) in ps.iter().enumerate() {
            let put = encode_ask(&Ask::Put {
                i,
                n,
                bytes: p.clone(),
            });
            assert!(put.len() <= MAX_OPAQUE_PAYLOAD, "a put fits");
            assert_eq!(
                decode_ask(&put),
                Some(Ask::Put {
                    i,
                    n,
                    bytes: p.clone()
                })
            );
            let ans = encode_part(n, p);
            assert!(ans.len() <= MAX_OPAQUE_PAYLOAD, "an answer part fits");
            let (m, b) = decode_part(&ans).expect("reads back");
            assert_eq!(m, n);
            joined.extend(b);
        }
        assert_eq!(joined, enc);
        assert_eq!(decode_ask(&[]), Some(Ask::Get(0, None)));
        let ask = Ask::Get(3, Some(Knows::of([1; 16], &[2; 32], &[3; 32], &[4; 32])));
        assert_eq!(decode_ask(&encode_ask(&ask)), Some(ask));
        assert_eq!(
            decode_ask(&encode_ask(&Ask::Get(MAX_PARTS, None))),
            None,
            "index out of bounds"
        );
        assert!(parts(&vec![0; PART_BYTES * MAX_PARTS + 1]).is_none());
    }
}

/// What a dialled node did with the owner rows its dialler sent of itself.
#[derive(Debug)]
pub struct Taken {
    /// The tokens to count, in order.
    pub tokens: Vec<&'static str>,
    /// The device occurrence voices to keep, where the rows were admitted.
    pub occurrences: Option<Vec<Arc<[u8]>>>,
}

/// **The dialled node takes its dialler's owner rows** (`enc`, whole, from
/// the link's `peer`). The dialler's own key record goes in FIRST: the
/// request carried it (`dialler_record`) and its proof was checked under it,
/// so it is the dialler's own. Without it the node's voice of its owner
/// binding is no voice (persist 62.8: a key speaks only once its record is
/// held, CC 2.6.1.8 step 8), and the binding waits for a record that never
/// comes. The rows are then admitted for `peer` alone. All of them count
/// toward the limit on strangers' rows; where it has no room, none is kept.
pub async fn take_from_dialler(
    store: &dyn crate::store_port::StorePort,
    peer: &crate::store_port::PeerRef,
    dialler_record: &Arc<[u8]>,
    enc: &[u8],
    strangers: Option<&LinkGate>,
) -> Taken {
    use crate::store_port::{OwnerOutcome, PutOutcome};
    let mut tokens = Vec::new();
    let Some((record, binding, occurrences)) = decode(enc) else {
        tokens.push(TOKEN_BAD_PART);
        return Taken {
            tokens,
            occurrences: None,
        };
    };
    let mut permits = Vec::new();
    if let Some(g) = strangers {
        for row in [dialler_record, &record].into_iter().chain(&binding) {
            let Some(p) = g.admit(row, Why::OwnerRows).await else {
                tokens.push(TOKEN_PUT_BACK);
                return Taken {
                    tokens,
                    occurrences: None,
                };
            };
            permits.push(p);
        }
    }
    // The record is the first of them: what it took is given back below
    // unless the store kept it.
    let put = store.put(Arc::clone(dialler_record), None).await;
    if let (false, Ok(o)) = (permits.is_empty(), &put) {
        permits.remove(0).settle(o);
    }
    if !matches!(
        put,
        Ok(PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. })
    ) {
        tokens.push(TOKEN_DIALLER_RECORD_NOT_KEPT);
    }
    let occurrences = match store.admit_peer_owner(peer, &record, &binding).await {
        Ok(OwnerOutcome::Admitted { .. }) => {
            for p in &mut permits {
                p.keep();
            }
            tokens.push(TOKEN_TAKEN);
            Some(occurrences)
        }
        Ok(OwnerOutcome::Refused { token }) => {
            tokens.push(TOKEN_TAKEN_REFUSED);
            tokens.push(token);
            None
        }
        Ok(OwnerOutcome::Waiting(_)) | Err(_) => {
            tokens.push(TOKEN_TAKEN_REFUSED);
            None
        }
    };
    Taken {
        tokens,
        occurrences,
    }
}
