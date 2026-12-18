//! The tree's X-Wing `DeriveKeyPair` known answer (CC Q-CC-6).
//!
//! Inside the MLS tree, node keys come from RFC 9420 path secrets:
//! `node_secret = DeriveSecret(path_secret, "node")`, the node's key pair is
//! the ciphersuite's HPKE `DeriveKeyPair(node_secret)`, and the next path secret
//! is `DeriveSecret(path_secret, "path")`. For suite 0x004D the HPKE
//! `DeriveKeyPair` is X-Wing's (draft-connolly-cfrg-xwing-kem revision 11,
//! section 5.6), reached through the openmls fork's provider
//! (`derive_hpke_keypair`). This test replays Verify's independent known answers
//! (`vectors/mls_xwing_derive_keypair_v1.json`) through that exact path.
//!
//! Vendored from CIRISVerify tag `v23.12.0` (f146f9d0e266edfa2294a509313afbed464834a9;
//! the file is unchanged since 127d3b061e5b3afb8e3e7fd132ffc8780dd0ed90), path
//! `src/ciris-verify-core/tests/vectors/edition2/room/mls_xwing_derive_keypair_v1.json`.
//! A difference is a fleet-wide MLS break: nothing in the fork is changed here.

#[cfg(test)]
mod tests {
    use openmls::prelude::OpenMlsProvider;
    use openmls_libcrux_crypto::Provider;
    use openmls_traits::crypto::OpenMlsCrypto;
    use openmls_traits::types::HashType;
    use serde_json::Value as J;
    use sha2::{Digest, Sha256};

    use crate::rooms::mls::CIPHERSUITE;

    const FILE: &str = include_str!("vectors/mls_xwing_derive_keypair_v1.json");
    const FILE_SHA256: &str = "b536f3a1c001450849efa46d8a26fdcb8c7238d51b5b5d9e14d3f75dde6e438d";

    fn h(j: &J) -> Vec<u8> {
        hex::decode(j.as_str().unwrap()).unwrap()
    }

    /// The suite's HPKE `DeriveKeyPair`, as the tree calls it.
    fn derive(p: &Provider, ikm: &[u8]) -> Vec<u8> {
        p.crypto()
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), ikm)
            .expect("derive_hpke_keypair")
            .public
    }

    /// RFC 9420 section 8: `DeriveSecret(secret, label) =
    /// ExpandWithLabel(secret, label, "", Nh)`, with `KDFLabel = length u16 ||
    /// opaque label<V> || opaque context<V>` and `label = "MLS 1.0 " || label`.
    fn derive_secret(p: &Provider, secret: &[u8], label: &str) -> Vec<u8> {
        let full = format!("MLS 1.0 {label}");
        let mut info = 32u16.to_be_bytes().to_vec();
        info.push(u8::try_from(full.len()).unwrap()); // < 64: one-byte varint
        info.extend_from_slice(full.as_bytes());
        info.push(0); // empty context
        p.crypto()
            .hkdf_expand(HashType::Sha2_256, secret, &info, 32)
            .expect("hkdf_expand")
            .as_slice()
            .to_vec()
    }

    #[test]
    fn the_vendored_derive_key_pair_vectors_are_verifys_v23_12_0_file() {
        assert_eq!(hex::encode(Sha256::digest(FILE.as_bytes())), FILE_SHA256);
    }

    #[test]
    fn the_trees_xwing_derive_key_pair_matches_verifys_known_answer() {
        let d: J = serde_json::from_str(FILE).unwrap();
        let p = Provider::default();

        let cases = d["derive_key_pair"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let pk = derive(&p, &h(&c["ikm_hex"]));
            assert_eq!(
                hex::encode(&pk),
                c["pk_hex"].as_str().unwrap(),
                "derive_key_pair {id}"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&pk)),
                c["pk_sha256_hex"].as_str().unwrap(),
                "derive_key_pair {id}: sha256"
            );
        }

        // The seed is not the ikm: the key of seed S is not DeriveKeyPair(S).
        let s = &d["seed_is_not_ikm"];
        let derived = derive(&p, &h(&s["seed_hex"]));
        assert_eq!(
            hex::encode(&derived),
            s["pk_of_derive_hex"].as_str().unwrap()
        );
        assert_ne!(
            s["pk_of_seed_hex"], s["pk_of_derive_hex"],
            "the file itself separates the two"
        );
        assert_ne!(hex::encode(&derived), s["pk_of_seed_hex"].as_str().unwrap());

        let paths = d["mls_node_keys"].as_array().unwrap();
        assert_eq!(paths.len(), 3);
        for case in paths {
            let id = case["id"].as_str().unwrap();
            let levels = case["path"].as_array().unwrap();
            let mut path_secret = h(&levels[0]["path_secret_hex"]);
            for (i, lv) in levels.iter().enumerate() {
                assert_eq!(
                    h(&lv["path_secret_hex"]),
                    path_secret,
                    "{id} level {i}: path secret"
                );
                let node_secret = derive_secret(&p, &path_secret, "node");
                assert_eq!(
                    hex::encode(&node_secret),
                    lv["node_secret_hex"].as_str().unwrap(),
                    "{id} level {i}: node secret"
                );
                let pk = derive(&p, &node_secret);
                assert_eq!(
                    hex::encode(&pk),
                    lv["pk_hex"].as_str().unwrap(),
                    "{id} level {i}: pk"
                );
                assert_eq!(
                    hex::encode(Sha256::digest(&pk)),
                    lv["pk_sha256_hex"].as_str().unwrap(),
                    "{id} level {i}: pk sha256"
                );
                path_secret = derive_secret(&p, &path_secret, "path");
            }
        }
    }
}
