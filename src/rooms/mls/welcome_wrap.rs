//! The wrap of an MLS Welcome (CC 5.4.4).
//!
//! A Welcome row's `message` is the deterministic encoding of `[enc, ct]`: the
//! Welcome sealed to the joiner's static X-Wing key by HPKE `mode_base`
//! (RFC 9180 §5.1.1), KEM X-Wing (`0x647a`, draft-connolly-cfrg-xwing-kem
//! revision 11), HKDF-SHA256, AES-256-GCM, with
//!
//! ```text
//! info = CDE( ["CEG-mls-welcome/2", group_id, joiner] )    joiner = the row's `sub`
//! aad  = the row id of the Commit the Welcome row cites    (32 bytes)
//! ```
//!
//! `enc` is exactly 1120 bytes. X-Wing has no `AuthEncap`, so the sender is
//! authenticated by the Welcome row's own signature, not by anything in here:
//! this wrap carries no signature of its own. The static key is generated from
//! its 32-byte seed by X-Wing keygen, never by `DeriveKeyPair`.
//!
//! # Verify owns the wrap (J12)
//!
//! Every function here is a call to Verify's own (`mls_welcome_info`,
//! `mls_welcome_parts`, `seal_mls_welcome_with_rng`, `open_mls_welcome`, in
//! [`ciris_verify_core::edition2::room`]); edge keeps only its error and
//! token names. The tests run Verify's vendored vector file
//! (`vectors/mls_welcome_v1.json`, sha256 pinned) through these calls, the
//! same file the copied bodies passed before the switch.
//!
//! A Welcome that does not open under its own row's `info` and `aad` concludes
//! nothing at the joiner ([`MLS_WELCOME_UNOPENED`]): the row stays Valid for
//! every holder, so this is never a row refusal. A `message` that is not a
//! 2-array of byte strings, or whose `enc` is not 1120 bytes, is the same
//! outcome at the joiner; persist's door reads such a row as
//! `edition2_payload_invalid` ([`MLS_WELCOME_PAYLOAD_INVALID`], not decided
//! here).

use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey, XWING_ENCAPSULATION_RANDOMNESS_LEN};
use ciris_verify_core::edition2::room;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroizing;

/// The label of a Welcome's HPKE `info` (CC 5.4.4), Verify's.
pub const MLS_WELCOME_INFO_LABEL: &str = room::MLS_WELCOME_INFO_LABEL;

/// A Welcome that does not open at its joiner: kind `concludes_nothing`
/// (CC 5.4.4), Verify's token. Local to the joiner; nothing for a reader of
/// the store.
pub const MLS_WELCOME_UNOPENED: &str = room::MLS_WELCOME_UNOPENED;

/// A Welcome row whose `message` has no `[enc, ct]` shape, as persist's door
/// reads it (`edition2_payload_invalid`). Counted where edge reads one itself.
pub const MLS_WELCOME_PAYLOAD_INVALID: &str = "mls_welcome_payload_invalid";

/// Errors from the Welcome wrap.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum WelcomeError {
    /// The Welcome does not open at this joiner, under its own row's `info` and
    /// `aad`: opaque by design (a wrong key, group, joiner or commit, a flipped
    /// byte and a malformed `message` are not told apart).
    #[error("mls_welcome_unopened")]
    Unopened,
    /// The seal failed (the invitee's key is no X-Wing key, an AEAD fault, or
    /// the random-number health check).
    #[error("the Welcome could not be sealed")]
    Seal,
}

impl WelcomeError {
    /// The token to count the outcome under.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Unopened => MLS_WELCOME_UNOPENED,
            Self::Seal => "mls_welcome_seal_failed",
        }
    }
}

/// The HPKE `info` of an MLS Welcome (CC 5.4.4): Verify's
/// [`room::mls_welcome_info`].
#[must_use]
pub fn mls_welcome_info(group_id: &[u8; 32], joiner: &str) -> Vec<u8> {
    room::mls_welcome_info(group_id, joiner)
}

/// The `message` of an `mls:welcome:v1` row read as CC 5.4.4 shapes it:
/// Verify's [`room::mls_welcome_parts`].
#[must_use]
pub fn mls_welcome_parts(message: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    room::mls_welcome_parts(message)
}

/// Seal a Welcome to the invitee's static X-Wing key, with the encapsulation's
/// randomness from `rng` (known answers only; a real seal is [`wrap_welcome`]).
/// Returns the row's `message`, the deterministic encoding of `[enc, ct]`.
///
/// `invitee` is the joiner's static X-Wing public key: in a private room the
/// room key record's `kem_xwing_pubkey`; in a public room the KeyPackage row's
/// `kem_xwing_pubkey` (CC 5.4.4).
///
/// # Errors
/// [`WelcomeError::Seal`].
pub fn wrap_welcome_with_rng(
    invitee: &XWingPublicKey,
    group_id: &[u8; 32],
    joiner: &str,
    commit_row_id: &[u8; 32],
    welcome: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>, WelcomeError> {
    room::seal_mls_welcome_with_rng(
        invitee.as_bytes(),
        group_id,
        joiner,
        commit_row_id,
        welcome,
        rng,
    )
    .map_err(|_| WelcomeError::Seal)
}

/// The one draw of a real seal: the encapsulation's randomness, taken whole
/// from `ciris_crypto::random` (health-checked) before the seal starts, and
/// handed out in the order the seal asks for it.
struct Drawn(Zeroizing<Vec<u8>>);

impl RngCore for Drawn {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // The seal draws exactly XWING_ENCAPSULATION_RANDOMNESS_LEN bytes; a
        // draw past them is a change in the seal, refused rather than padded.
        assert!(
            dest.len() <= self.0.len(),
            "the Welcome seal drew more randomness than X-Wing encapsulation takes"
        );
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = Zeroizing::new(rest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        if dest.len() > self.0.len() {
            return Err(rand::Error::new(WelcomeError::Seal));
        }
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Drawn {}

/// Seal a Welcome to the invitee's static X-Wing key (CC 5.4.4): the row's
/// `message`, the deterministic encoding of `[enc, ct]`.
///
/// # Errors
/// [`WelcomeError::Seal`], including a failed random-number health check.
pub fn wrap_welcome(
    invitee: &XWingPublicKey,
    group_id: &[u8; 32],
    joiner: &str,
    commit_row_id: &[u8; 32],
    welcome: &[u8],
) -> Result<Vec<u8>, WelcomeError> {
    let seed = ciris_crypto::random::bytes(XWING_ENCAPSULATION_RANDOMNESS_LEN)
        .map_err(|_| WelcomeError::Seal)?;
    let mut rng = Drawn(Zeroizing::new(seed));
    wrap_welcome_with_rng(invitee, group_id, joiner, commit_row_id, welcome, &mut rng)
}

/// Open a Welcome at its joiner (CC 5.4.4), under the `info` and `aad` its own
/// row gives: Verify's [`room::open_mls_welcome`].
///
/// # Errors
/// [`WelcomeError::Unopened`], opaque.
pub fn unwrap_welcome(
    joiner_secret: &XWingSecretKey,
    group_id: &[u8; 32],
    joiner: &str,
    commit_row_id: &[u8; 32],
    message: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WelcomeError> {
    room::open_mls_welcome(joiner_secret, group_id, joiner, commit_row_id, message)
        .map_err(|_| WelcomeError::Unopened)
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use sha2::{Digest, Sha256};

    const FILE: &str = include_str!("vectors/mls_welcome_v1.json");
    const FILE_SHA256: &str = "4eaaf8ee6e3720c081323b1deedcbf369f1e1cf30b8811ba68e260ac482abad2";

    /// The seven refusals Verify v23.11.0's file lists, each with its own test
    /// below. A refusal added to a later file fails
    /// `every_published_welcome_refusal_is_tested_by_name` until it has one.
    const TESTED_REFUSALS: [&str; 7] = [
        "other_group",
        "other_joiner",
        "other_commit",
        "other_key",
        "ct_flipped",
        "enc_short",
        "not_an_array",
    ];

    /// An RNG that returns the bytes it was given, for known answers only. The
    /// order of the draws is the order `XWingPublicKey::encapsulate_with_rng`
    /// makes them in (ML-KEM's `m`, then the X25519 ephemeral secret), which
    /// is the order of `eseed_hex` (`gen_mls_welcome_v1.py:35-40`).
    struct Fixed(Vec<u8>);
    impl RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let rest = self.0.split_off(dest.len());
            dest.copy_from_slice(&self.0);
            self.0 = rest;
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Fixed {}

    fn doc() -> J {
        serde_json::from_str(FILE).unwrap()
    }
    fn h(j: &J) -> Vec<u8> {
        hex::decode(j.as_str().unwrap()).unwrap()
    }
    fn a32(j: &J) -> [u8; 32] {
        h(j).try_into().unwrap()
    }
    fn case(id: &str) -> J {
        doc()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("no case {id}"))
            .clone()
    }
    fn case_ids() -> Vec<String> {
        doc()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap().to_owned())
            .collect()
    }
    /// A refusal: its base case with the members the refusal overrides.
    fn refusal(id: &str) -> J {
        let d = doc();
        let r = d["refusals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("no refusal {id}"));
        let mut c = d["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == r["base"])
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        for (k, v) in r.as_object().unwrap() {
            if k != "id" && k != "base" {
                c.insert(k.clone(), v.clone());
            }
        }
        J::Object(c)
    }
    fn joiner_key(c: &J) -> XWingSecretKey {
        XWingSecretKey::from_seed(a32(&c["joiner_seed_hex"]))
    }
    fn open(c: &J) -> Result<Zeroizing<Vec<u8>>, WelcomeError> {
        unwrap_welcome(
            &joiner_key(c),
            &a32(&c["group_id_hex"]),
            c["joiner"].as_str().unwrap(),
            &a32(&c["commit_row_id_hex"]),
            &h(&c["message_hex"]),
        )
    }
    fn info_of(c: &J) -> Vec<u8> {
        mls_welcome_info(&a32(&c["group_id_hex"]), c["joiner"].as_str().unwrap())
    }
    fn seal_of(c: &J) -> Vec<u8> {
        wrap_welcome_with_rng(
            &joiner_key(c).public_key(),
            &a32(&c["group_id_hex"]),
            c["joiner"].as_str().unwrap(),
            &a32(&c["commit_row_id_hex"]),
            &h(&c["welcome_hex"]),
            &mut Fixed(h(&c["eseed_hex"])),
        )
        .unwrap()
    }
    fn refused(id: &str) {
        let c = refusal(id);
        let e = open(&c).expect_err(id);
        assert_eq!(e, WelcomeError::Unopened, "{id}");
        assert_eq!(e.token(), "mls_welcome_unopened", "{id}");
    }

    #[test]
    fn the_vendored_welcome_vectors_are_verifys_v23_11_0_file() {
        assert_eq!(hex::encode(Sha256::digest(FILE.as_bytes())), FILE_SHA256);
        assert_eq!(case_ids().len(), 2);
    }

    fn info_is_published(id: &str) {
        let c = case(id);
        assert_eq!(info_of(&c), h(&c["info_hex"]), "{id}");
    }
    fn seals_to_published(id: &str) {
        let c = case(id);
        let sk = joiner_key(&c);
        assert_eq!(
            sk.public_key().as_bytes().to_vec(),
            h(&c["joiner_pk_hex"]),
            "{id}"
        );
        assert_eq!(seal_of(&c), h(&c["message_hex"]), "{id}");
    }
    fn opens_to_published(id: &str) {
        let c = case(id);
        assert_eq!(open(&c).unwrap().to_vec(), h(&c["welcome_hex"]), "{id}");
    }

    fn chat_id() -> String {
        case_ids()
            .into_iter()
            .find(|i| !i.contains("call"))
            .unwrap()
    }
    fn call_id() -> String {
        case_ids().into_iter().find(|i| i.contains("call")).unwrap()
    }

    #[test]
    fn the_chat_group_welcome_info_is_the_published_bytes() {
        info_is_published(&chat_id());
    }
    #[test]
    fn the_call_group_long_welcome_info_is_the_published_bytes() {
        info_is_published(&call_id());
    }
    #[test]
    fn the_chat_group_welcome_seals_to_the_published_message() {
        seals_to_published(&chat_id());
    }
    #[test]
    fn the_call_group_long_welcome_seals_to_the_published_message() {
        seals_to_published(&call_id());
    }
    #[test]
    fn the_chat_group_welcome_opens_to_the_published_body() {
        opens_to_published(&chat_id());
    }
    #[test]
    fn the_call_group_long_welcome_opens_to_the_published_body() {
        opens_to_published(&call_id());
    }

    #[test]
    fn a_welcome_for_another_group_does_not_open() {
        refused("other_group");
    }
    #[test]
    fn a_welcome_for_another_joiner_does_not_open() {
        refused("other_joiner");
    }
    #[test]
    fn a_welcome_citing_another_commit_does_not_open() {
        refused("other_commit");
    }
    #[test]
    fn a_welcome_under_another_joiners_key_does_not_open() {
        refused("other_key");
    }
    #[test]
    fn a_welcome_with_a_flipped_ciphertext_does_not_open() {
        refused("ct_flipped");
    }
    #[test]
    fn a_welcome_with_a_short_enc_does_not_open() {
        refused("enc_short");
    }
    #[test]
    fn a_welcome_message_that_is_not_an_array_does_not_open() {
        refused("not_an_array");
    }

    #[test]
    fn every_published_welcome_refusal_is_tested_by_name() {
        let d = doc();
        let mut listed: Vec<&str> = d["refusals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        listed.sort_unstable();
        let mut tested = TESTED_REFUSALS.to_vec();
        tested.sort_unstable();
        assert_eq!(listed, tested);
    }

    /// A Welcome that does not open is the joiner's own outcome: it names no row
    /// outcome and carries no refusal a store could take. The type is the proof:
    /// the only error an open gives is [`WelcomeError::Unopened`], whose token is
    /// `concludes_nothing`, and this module never names a put outcome.
    #[test]
    fn a_welcome_that_does_not_open_is_not_a_row_refusal() {
        for id in TESTED_REFUSALS {
            let e = open(&refusal(id)).unwrap_err();
            assert_eq!(e.token(), MLS_WELCOME_UNOPENED);
            assert_ne!(e.token(), MLS_WELCOME_PAYLOAD_INVALID);
        }
        let src = include_str!("welcome_wrap.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(!code.contains("PutOutcome") && !code.contains("Refused"));
    }

    /// A real seal (no fixed RNG) opens at its joiner and only there.
    #[test]
    fn a_fresh_seal_round_trips() {
        let sk = XWingSecretKey::generate().unwrap();
        let (g, c) = ([7u8; 32], [9u8; 32]);
        let m = wrap_welcome(&sk.public_key(), &g, "joiner-a", &c, b"welcome bytes").unwrap();
        assert_eq!(
            unwrap_welcome(&sk, &g, "joiner-a", &c, &m)
                .unwrap()
                .to_vec(),
            b"welcome bytes"
        );
        assert_eq!(
            unwrap_welcome(&sk, &g, "joiner-b", &c, &m),
            Err(WelcomeError::Unopened)
        );
    }

    /// J12: the wrap is Verify's. Would catch: a copied HPKE or CDE body
    /// coming back beside Verify's functions.
    #[test]
    fn the_wrap_is_verifys_and_edge_seals_nothing_itself() {
        let src = include_str!("welcome_wrap.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(!code.contains("hpke::") && !code.contains("cde::"));
        assert_eq!(MLS_WELCOME_INFO_LABEL, "CEG-mls-welcome/2");
        assert_eq!(MLS_WELCOME_UNOPENED, "mls_welcome_unopened");
        // Two real seals of one Welcome differ (fresh randomness each time).
        let sk = XWingSecretKey::generate().unwrap();
        let seal = || wrap_welcome(&sk.public_key(), &[1; 32], "j", &[2; 32], b"w").unwrap();
        assert_ne!(seal(), seal());
    }
}
