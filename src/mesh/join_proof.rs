//! The bytes a device-join request is signed over.
//!
//! The requester's node key signs the request's own fields AND the link's
//! handshake transcript hash as signing context, so a request cannot be
//! replayed onto another link. This module builds the one byte string that
//! is signed; it signs nothing.
//!
//! `preimage = cde::encode([label, request_id, kind, recipient, SHA-256(payload), transcript])`

use ciris_verify_core::cde::{self, Value};
use sha2::{Digest, Sha256};

/// The label that opens the encoded preimage. Edge's proposal, pending the
/// authors' confirmation; the only place it is written.
pub const JOIN_PROOF_LABEL: &str = "CEG-join-proof/1";

/// The body of a join request: the bytes that carry BOTH the key record and
/// the challenge, as the deterministic encoding of the array
/// `[Bytes(key_record), Bytes(challenge)]`. It is what [`join_proof_preimage`]
/// hashes as its `payload`. **This body encoding is edge's proposal**, pending
/// the authors' confirmation; it is defined here and nowhere else.
#[must_use]
pub fn join_body(key_record: &[u8], challenge: &[u8]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Bytes(key_record.to_vec()),
        Value::Bytes(challenge.to_vec()),
    ]))
}

/// The bytes to sign for a join request.
///
/// `request_id` is the request's 16-byte id, `kind` its numeric kind,
/// `recipient_key_id` the recipient's 32-byte key thumbprint, `payload` the
/// request body (hashed here) and `transcript` the link's handshake
/// transcript hash.
#[must_use]
pub fn join_proof_preimage(
    request_id: &[u8; 16],
    kind: u32,
    recipient_key_id: &[u8; 32],
    payload: &[u8],
    transcript: &[u8; 32],
) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Text(JOIN_PROOF_LABEL.into()),
        Value::Bytes(request_id.to_vec()),
        Value::Uint(u64::from(kind)),
        Value::Bytes(recipient_key_id.to_vec()),
        Value::Bytes(Sha256::digest(payload).to_vec()),
        Value::Bytes(transcript.to_vec()),
    ]))
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)] // small test indexes
mod tests {
    use super::*;

    fn run(start: u8) -> [u8; 32] {
        core::array::from_fn(|i| start + i as u8)
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut acc, x| {
            let _ = write!(acc, "{x:02x}");
            acc
        })
    }

    fn base() -> ([u8; 16], u32, [u8; 32], Vec<u8>, [u8; 32]) {
        let id: [u8; 16] = core::array::from_fn(|i| i as u8);
        (id, 2, run(0x10), run(0x30).to_vec(), run(0x50))
    }

    /// Changing any one input changes the output.
    #[test]
    fn any_one_input_changes_the_preimage() {
        let (id, kind, rcpt, payload, tr) = base();
        let want = join_proof_preimage(&id, kind, &rcpt, &payload, &tr);
        let mut id2 = id;
        id2[0] ^= 1;
        assert_ne!(join_proof_preimage(&id2, kind, &rcpt, &payload, &tr), want);
        assert_ne!(
            join_proof_preimage(&id, kind + 1, &rcpt, &payload, &tr),
            want
        );
        let mut r2 = rcpt;
        r2[31] ^= 1;
        assert_ne!(join_proof_preimage(&id, kind, &r2, &payload, &tr), want);
        let mut p2 = payload.clone();
        p2[0] ^= 1;
        assert_ne!(join_proof_preimage(&id, kind, &rcpt, &p2, &tr), want);
        let mut t2 = tr;
        t2[15] ^= 1;
        assert_ne!(join_proof_preimage(&id, kind, &rcpt, &payload, &t2), want);
    }

    /// The body is the encoded array of the two byte strings, and either one
    /// changing changes it; the boundary between them cannot move.
    #[test]
    fn join_body_is_the_encoded_pair_and_the_boundary_is_fixed() {
        assert_eq!(
            hex(&join_body(&[1, 2, 3], &[4, 5])),
            "82430102034204 05".replace(' ', "")
        );
        assert_ne!(
            join_body(&[1, 2], &[3, 4, 5]),
            join_body(&[1, 2, 3], &[4, 5])
        );
        assert_ne!(join_body(&[1], &[]), join_body(&[], &[1]));
    }

    /// The label is locked in one constant.
    #[test]
    fn the_label_is_one_constant() {
        assert_eq!(JOIN_PROOF_LABEL, "CEG-join-proof/1");
    }

    /// Known answer: request_id 0x00..0x0f, kind 2, recipient 0x10..0x2f,
    /// payload the 32 bytes 0x30..0x4f, transcript 0x50..0x6f.
    #[test]
    fn known_answer() {
        let (id, kind, rcpt, payload, tr) = base();
        assert_eq!(
            hex(&join_proof_preimage(&id, kind, &rcpt, &payload, &tr)),
            "86704345472d6a6f696e2d70726f6f662f3150000102030405060708090a0b0c0d0e0f025820101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f5820d9c2e699586b948f4022c7994ffe14c63a4e8e312ee2aee1ebe51bed85705cfd5820505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
        );
    }
}
