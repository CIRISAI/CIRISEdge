//! CC 3.3.6.2 — **the onion hop key**: its shape, its use-time check, and this
//! node's own hop key in custody.
//!
//! **Shape.** A hop key is one X-Wing public key (draft-connolly-cfrg-xwing-kem revision 11; libcrux names the algorithm `XWingKemDraft06`; `06` in `onion_xwing06...` is the identifier's name), `pk_M ‖ pk_X`,
//! 1,216 bytes, carried whole on the node's route row as
//! `onion_hop_xwing_pubkey` ([`HOP_KEY_MEMBER`]). This module never parses or
//! builds a row: a peer's hop key reaches the tier as bytes from the store
//! port (`StorePort::onion_relays`), and this node's own goes to the host as
//! bytes ([`OwnHopKey::route_row_bytes`]) for the host to put on its row.
//!
//! **Custody** (decided with the host, 2026-11-30). Edge holds the hop key
//! beside the transit key, the same way: [`crate::mesh::keys::NodeLinkKeys`]
//! has `onion_hop: Option<StaticKeySource>`, which is edge's sealed seed by
//! default ([`hop_seed_path`] beside the transit seed), a host-supplied
//! `Seed` (a seat imports its seed this way), or a host that keeps the secret
//! and decapsulates. The hop key is its own key with its own 32-byte X-Wing
//! seed: never derived from the transit key and never equal to it
//! ([`OwnHopKey::resolve`] refuses a hop key that shares either half with the
//! transit key, `onion_no_valid_hop_key`).

use std::path::{Path, PathBuf};

use super::packet::{HopKey, HopSecret, XWING_PK};
use super::tokens;
use crate::mesh::handshake::STATIC_PUBLIC_LEN;
use crate::mesh::keys::{KeyError, StaticKeySource};

const _: () = assert!(XWING_PK == STATIC_PUBLIC_LEN);
const _: () = assert!(XWING_PK == 1_216);

/// The route-row member that carries a node's hop key (CC 3.3.6.2). Named
/// here for the host and the docs; edge never reads or writes a row member.
pub const HOP_KEY_MEMBER: &str = "onion_hop_xwing_pubkey";

/// The ML-KEM-768 half's length inside a 1,216-byte X-Wing public key.
const PK_M: usize = ciris_crypto::ml_kem::ML_KEM_768_PUBKEY_LEN;

/// CC 3.3.6.2 — the use-time rule: a hop key equal to another key of the
/// node (whole, or either half) means the node carries no valid hop key.
/// `other_keys` are the node's other raw public keys: the transit X-Wing key
/// (1,216 bytes, compared half by half), the Reticulum X25519 and Ed25519
/// keys, and the signer's pinned keys.
#[must_use]
pub fn hop_key_valid(hop: &HopKey, other_keys: &[&[u8]]) -> bool {
    !other_keys.iter().any(|k| {
        *k == hop.x25519.as_slice()
            || *k == &hop.ml_kem_768[..]
            || (k.len() == XWING_PK
                && (k[..PK_M] == hop.ml_kem_768[..] || k[PK_M..] == hop.x25519[..]))
    })
}

/// Where edge's own custody keeps the hop seed: beside the transit seed, at
/// `<transit seed path>.onion-hop`. Its own file and its own seed, minted
/// once from the OS generator like the transit seed.
#[must_use]
pub fn hop_seed_path(transit_seed: &Path) -> PathBuf {
    let mut p = transit_seed.as_os_str().to_owned();
    p.push(".onion-hop");
    PathBuf::from(p)
}

/// Why this node's own hop key could not be taken into use.
#[derive(Debug, thiserror::Error)]
pub enum HopKeyError {
    /// The key source did not resolve (its own token).
    #[error("onion hop key: {0}")]
    Source(#[from] KeyError),
    /// The custody's public key is not a well-formed X-Wing key, or it shares
    /// a half with the transit key.
    #[error("onion hop key is not valid (onion_no_valid_hop_key)")]
    NotValid,
}

impl HopKeyError {
    /// The stable token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Source(e) => e.token(),
            Self::NotValid => tokens::NO_VALID_HOP_KEY,
        }
    }
}

/// This node's own hop key, resolved from custody and checked against the
/// transit key.
pub struct OwnHopKey {
    secret: HopSecret,
}

impl std::fmt::Debug for OwnHopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnHopKey { .. }")
    }
}

impl OwnHopKey {
    /// Resolve `source` (the `onion_hop` member of
    /// [`crate::mesh::keys::NodeLinkKeys`]) and check it against this node's
    /// transit public key: a hop key sharing either half with it is refused.
    ///
    /// # Errors
    /// [`HopKeyError`].
    pub fn resolve(
        source: StaticKeySource,
        transit_public: &[u8; STATIC_PUBLIC_LEN],
    ) -> Result<Self, HopKeyError> {
        let decap = source.resolve()?;
        let secret = HopSecret::from_decap(decap).map_err(|_| HopKeyError::NotValid)?;
        if !hop_key_valid(secret.public(), &[&transit_public[..]]) {
            return Err(HopKeyError::NotValid);
        }
        Ok(Self { secret })
    }

    /// The 1,216 bytes the host puts on this node's route row as
    /// [`HOP_KEY_MEMBER`].
    #[must_use]
    pub fn route_row_bytes(&self) -> [u8; XWING_PK] {
        let mut out = [0u8; XWING_PK];
        out.copy_from_slice(&self.secret.public().xwing_bytes());
        out
    }

    /// The hop secret, for the relay core.
    #[must_use]
    pub fn into_secret(self) -> HopSecret {
        self.secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn seed(n: u8) -> StaticKeySource {
        StaticKeySource::Seed(Zeroizing::new([n; 32]))
    }

    fn transit_of(n: u8) -> [u8; STATIC_PUBLIC_LEN] {
        seed(n).resolve().unwrap().public()
    }

    #[test]
    fn use_time_separation_refuses_a_hop_key_equal_to_another_key() {
        let s = HopSecret::from_xwing_seed(&[4; 32]).unwrap();
        let hop = s.public();
        let whole = hop.xwing_bytes();
        assert!(hop_key_valid(hop, &[&[1u8; 32], &[2u8; 32]]));
        assert!(!hop_key_valid(hop, &[&hop.x25519]));
        assert!(!hop_key_valid(hop, &[&hop.ml_kem_768[..]]));
        assert!(!hop_key_valid(hop, &[&whole[..]]));
        // A 1,216-byte key sharing only one half is refused too.
        let other = HopSecret::from_xwing_seed(&[5; 32]).unwrap();
        let mut half = other.public().xwing_bytes();
        half[PK_M..].copy_from_slice(&hop.x25519);
        assert!(!hop_key_valid(hop, &[&half[..]]));
        assert!(hop_key_valid(hop, &[&other.public().xwing_bytes()[..]]));
    }

    /// 1b: the same seed gives the same public key twice, and it is 1,216 bytes.
    #[test]
    fn the_same_hop_seed_gives_the_same_public_key_twice() {
        let transit = transit_of(1);
        let a = OwnHopKey::resolve(seed(9), &transit).unwrap();
        let b = OwnHopKey::resolve(seed(9), &transit).unwrap();
        assert_eq!(a.route_row_bytes(), b.route_row_bytes());
        assert_eq!(a.route_row_bytes().len(), 1_216);
        assert_ne!(
            a.route_row_bytes(),
            OwnHopKey::resolve(seed(10), &transit)
                .unwrap()
                .route_row_bytes()
        );
    }

    /// 1b: in edge custody the hop key has its own seed file beside the
    /// transit seed, minted once; it differs from the transit key of the
    /// same node, and resolves to the same key on the next start.
    #[test]
    fn the_hop_key_in_edge_custody_differs_from_the_transit_key() {
        let d = tempfile::tempdir().unwrap();
        let transit_path = d.path().join("link_seed");
        let transit = StaticKeySource::EdgeCustody {
            path: transit_path.clone(),
        }
        .resolve()
        .unwrap()
        .public();
        let hop_path = hop_seed_path(&transit_path);
        assert_ne!(hop_path, transit_path);
        let hop = || {
            OwnHopKey::resolve(
                StaticKeySource::EdgeCustody {
                    path: hop_path.clone(),
                },
                &transit,
            )
            .unwrap()
            .route_row_bytes()
        };
        let first = hop();
        assert_eq!(std::fs::read(&hop_path).unwrap().len(), 32);
        assert_ne!(
            std::fs::read(&hop_path).unwrap(),
            std::fs::read(&transit_path).unwrap()
        );
        assert_ne!(first, transit);
        assert_ne!(first[..PK_M], transit[..PK_M]);
        assert_ne!(first[PK_M..], transit[PK_M..]);
        assert_eq!(hop(), first, "minted once, read back");
    }

    /// 1b: a host that hands the transit seed in as the hop seed is refused
    /// by name; the hop key is never the transit key.
    #[test]
    fn a_hop_seed_equal_to_the_transit_seed_is_refused() {
        let e = OwnHopKey::resolve(seed(3), &transit_of(3)).unwrap_err();
        assert_eq!(e.token(), tokens::NO_VALID_HOP_KEY);
    }
}
