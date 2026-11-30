//! H-R1: the scoped address of one member node under one held room key.
//!
//! `address = derive_destination(k_destination(S), node_ref)` with
//! `S = HKDF-SHA256(ikm = room key, salt = empty, info = cde([label, room,
//! minter, epoch]), 32)`. Verify's two functions are reused unchanged; the
//! only new step is `S`, which replaces the MLS exporter (there is no MLS).
//!
//! **The storage and transport secrets stay apart.** `S` is derived under its
//! own label, `CEG-scope-dest/1`, which no other derivation from a room key
//! uses (the chat and stream labels differ), and `S` never leaves this
//! function: the caller gets only the 16-byte hash. A hash on the wire does
//! not reveal the key, and a key compromise of a content label does not give
//! the address.
//!
//! **`node_ref`** is the peer NODE's attributed key id, as the old code passed
//! (`derive_destination(k, member_key_id)`, `OLD scope_addressing.rs:1310-1317`):
//! the string a roster names the node by, so devices of one person have
//! distinct addresses. The `minter` in the key name is the WRITING DEVICE's
//! identity reference, a different thing, and only names the key.
//!
//! **Per-device keys.** A key is named `(room, minter, epoch)` and each
//! writing device mints its own, so a room holds several keys at once. The
//! name is in `info`, so every key gives its own `S` and its own address for
//! the same node: the table holds one address per node per held key.

use ciris_crypto::kdf::hkdf_sha256;
use ciris_crypto::scope_privacy::{derive_destination, k_destination, DESTINATION_HASH_LEN};
use ciris_verify_core::cde::{self, Value};
use zeroize::Zeroizing;

/// The label of the scope-address secret. ONE place: a change is one line.
pub const SCOPE_DEST_LABEL: &str = "CEG-scope-dest/1";

/// A derived address: Reticulum's truncated hash.
pub type ScopeHash = [u8; DESTINATION_HASH_LEN];

/// Why a derivation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeriveError {
    /// Epoch 0 is not a valid epoch.
    #[error("epoch must be at least 1")]
    EpochZero,
    /// The key derivation refused (unreachable for 32 bytes).
    #[error("kdf failed")]
    Kdf,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The HKDF info of `S`: the deterministic encoding of
/// `[label, room, minter, epoch]`.
#[must_use]
pub fn scope_dest_info(room: &str, minter: &str, epoch: u64) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        text(SCOPE_DEST_LABEL),
        text(room),
        text(minter),
        Value::Uint(epoch),
    ]))
}

/// The address of `node_ref` (its attributed key id) under the room key
/// named `(room, minter, epoch)`. Pure, synchronous, local; cold (once per
/// dial or per key change).
///
/// # Errors
/// [`DeriveError::EpochZero`] for epoch 0.
pub fn scope_address(
    key: &[u8; 32],
    room: &str,
    minter: &str,
    epoch: u64,
    node_ref: &str,
) -> Result<ScopeHash, DeriveError> {
    if epoch == 0 {
        return Err(DeriveError::EpochZero);
    }
    let info = scope_dest_info(room, minter, epoch);
    let s = hkdf_sha256(key, b"", &info, 32).map_err(|_| DeriveError::Kdf)?;
    let s: Zeroizing<[u8; 32]> = Zeroizing::new(s.try_into().map_err(|_| DeriveError::Kdf)?);
    let k = Zeroizing::new(k_destination(&s));
    Ok(derive_destination(&k, node_ref))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::try_from(i).expect("below 32");
        }
        k
    }

    fn hex(b: &[u8]) -> String {
        ::hex::encode(b)
    }

    /// Known answer: fixed inputs, checked independently in Python
    /// (`hidden_kat.txt`: hand-built CBOR, HMAC-based HKDF).
    #[test]
    fn the_scope_address_known_answer() {
        assert_eq!(
            hex(&scope_dest_info("room-kat", "minter-kat", 7)),
            "84704345472d73636f70652d646573742f3168726f6f6d2d6b61746a6d696e7465722d6b617407"
        );
        let a = scope_address(&key(), "room-kat", "minter-kat", 7, "node-kat").expect("derives");
        assert_eq!(hex(&a), "8571438b514c34c3a37a9d89a245f3df");
    }

    /// **`RotatesWithKey`**: an address changes with its key (and with the
    /// key's name), so a rotation on a removal moves every address. Every
    /// input is in the address: another node, key name part or key
    /// gives another address, so devices and keys never share one.
    #[test]
    fn each_input_moves_the_address() {
        let base = scope_address(&key(), "r", "m", 1, "n").expect("derives");
        let mut other = key();
        other[0] ^= 1;
        for a in [
            scope_address(&key(), "r", "m", 1, "n2"),
            scope_address(&key(), "r2", "m", 1, "n"),
            scope_address(&key(), "r", "m2", 1, "n"),
            scope_address(&key(), "r", "m", 2, "n"),
            scope_address(&other, "r", "m", 1, "n"),
        ] {
            assert_ne!(a.expect("derives"), base);
        }
        assert_eq!(scope_address(&key(), "r", "m", 1, "n"), Ok(base), "pure");
        assert_eq!(
            scope_address(&key(), "r", "m", 0, "n"),
            Err(DeriveError::EpochZero)
        );
    }

    /// The address is not the content derivation: the label keeps the
    /// transport secret apart from the storage ones.
    #[test]
    fn the_label_is_its_own() {
        assert_eq!(SCOPE_DEST_LABEL, "CEG-scope-dest/1");
        let info = scope_dest_info("r", "m", 1);
        assert!(info.windows(16).any(|w| w == SCOPE_DEST_LABEL.as_bytes()));
    }
}
