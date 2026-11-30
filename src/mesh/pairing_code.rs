//! The matching code shown on both screens when a device is added.
//!
//! Two operators compare a short code out of band to confirm they are
//! talking to the right peer: a substituted key gives a different code. The
//! code commits to the unordered PAIR of two 32-byte values the caller
//! supplies, so neither side needs to know which one is "local".
//!
//! # Construction (the only one; lifted from the old SAS version 2)
//!
//! 1. Order the two values as 32-byte units: `min(a, b) || max(a, b)`
//!    (lexicographic compare of the whole value).
//! 2. Append the tag [`PAIRING_CODE_TAG`].
//! 3. SHA-256 the whole thing.
//! 4. Digits: the first 8 digest bytes as a big-endian `u64`, modulo
//!    `10^digits`, zero-padded. Words: the digest read 11 bits at a time as
//!    indexes into the 2048-word BIP-39 English list.
//!
//! The code is a pure function of the two values and the tag. The tag is
//! locked: changing it changes every code.

use sha2::{Digest, Sha256};

use super::pairing_wordlist::ENGLISH;

/// The tag mixed into the hash. Locked; a new construction takes `::v3`.
pub const PAIRING_CODE_TAG: &[u8] = b"ciris-edge::peer-sas::v2\0";

/// Default word count: five words of 11 bits is 55 bits.
pub const DEFAULT_WORDS: u8 = 5;
/// Fewest words accepted.
pub const MIN_WORDS: u8 = 1;
/// Most words accepted: 23 x 11 = 253 bits, within the 256-bit digest.
pub const MAX_WORDS: u8 = 23;
/// Default digit count: six digits is about 19.93 bits.
pub const DEFAULT_DIGITS: u8 = 6;
/// Fewest digits accepted.
pub const MIN_DIGITS: u8 = 1;
/// Most digits accepted: 19 decimal digits fit a `u64`.
pub const MAX_DIGITS: u8 = 19;

/// A request outside the accepted range.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCodeError {
    /// `words` outside `MIN_WORDS..=MAX_WORDS`.
    #[error("pairing code words must be in 1..=23, got {0}")]
    WordsOutOfRange(u8),
    /// `digits` outside `MIN_DIGITS..=MAX_DIGITS`.
    #[error("pairing code digits must be in 1..=19, got {0}")]
    DigitsOutOfRange(u8),
}

fn digest(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(lo);
    h.update(hi);
    h.update(PAIRING_CODE_TAG);
    h.finalize().into()
}

/// The code as `digits` decimal digits, zero-padded.
///
/// # Errors
/// [`PairingCodeError::DigitsOutOfRange`] outside `1..=19`.
pub fn pairing_digits(a: &[u8; 32], b: &[u8; 32], digits: u8) -> Result<String, PairingCodeError> {
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(PairingCodeError::DigitsOutOfRange(digits));
    }
    let d = digest(a, b);
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&d[..8]);
    let value = u64::from_be_bytes(raw) % 10u64.pow(u32::from(digits));
    Ok(format!("{value:0>width$}", width = usize::from(digits)))
}

/// The code as `words` words of the BIP-39 English list.
///
/// # Errors
/// [`PairingCodeError::WordsOutOfRange`] outside `1..=23`.
pub fn pairing_words(
    a: &[u8; 32],
    b: &[u8; 32],
    words: u8,
) -> Result<Vec<&'static str>, PairingCodeError> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&words) {
        return Err(PairingCodeError::WordsOutOfRange(words));
    }
    let d = digest(a, b);
    let mut out = Vec::with_capacity(usize::from(words));
    for i in 0..usize::from(words) {
        let bit_offset = i * 11;
        let byte = bit_offset / 8;
        // 23 words use 253 bits: the last read ends inside byte 31, so the
        // third byte of its window is past the digest and reads as zero (the
        // old code indexed it and panicked at 23 words).
        let at = |k: usize| u32::from(d.get(k).copied().unwrap_or(0));
        let chunk = (at(byte) << 16) | (at(byte + 1) << 8) | at(byte + 2);
        let shift = 24 - 11 - (bit_offset % 8);
        out.push(ENGLISH[((chunk >> shift) & 0x7FF) as usize]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pub_a() -> [u8; 32] {
        [0x11; 32]
    }
    fn pub_b() -> [u8; 32] {
        [0x22; 32]
    }

    /// Determinism: same inputs always produce the same words.
    #[test]
    fn peer_sas_deterministic_round_trip() {
        let w1 = pairing_words(&pub_a(), &pub_b(), 5).expect("5 words");
        let w2 = pairing_words(&pub_a(), &pub_b(), 5).expect("5 words again");
        assert_eq!(w1, w2);
    }

    /// Order independence: swapping the inputs yields the same code.
    #[test]
    fn peer_sas_order_independent() {
        let forward = pairing_words(&pub_a(), &pub_b(), 5).expect("forward");
        let reverse = pairing_words(&pub_b(), &pub_a(), 5).expect("reverse");
        assert_eq!(forward, reverse, "order-independent");
    }

    /// Default 5 words give 55 bits, all from the list.
    #[test]
    fn peer_sas_default_words_is_5_giving_55_bits() {
        let words = pairing_words(&pub_a(), &pub_b(), DEFAULT_WORDS).expect("default words");
        assert_eq!(words.len(), usize::from(DEFAULT_WORDS));
        assert_eq!(usize::from(DEFAULT_WORDS) * 11, 55);
        let list: std::collections::HashSet<&str> = ENGLISH.iter().copied().collect();
        for w in &words {
            assert!(list.contains(w), "word {w:?} must be in the list");
        }
    }

    /// Default 6-digit output is zero-padded decimal.
    #[test]
    fn peer_sas_digits_default_6_zero_padded() {
        let s = pairing_digits(&pub_a(), &pub_b(), DEFAULT_DIGITS).expect("default digits");
        assert_eq!(s.len(), usize::from(DEFAULT_DIGITS));
        assert!(s.chars().all(|c| c.is_ascii_digit()), "{s:?}");
    }

    /// Digits are order-independent too.
    #[test]
    fn peer_sas_digits_order_independent() {
        assert_eq!(
            pairing_digits(&pub_a(), &pub_b(), 6).expect("forward"),
            pairing_digits(&pub_b(), &pub_a(), 6).expect("reverse")
        );
    }

    /// Different inputs give a different code.
    #[test]
    fn peer_sas_different_keys_different_sas() {
        let ab = pairing_words(&pub_a(), &pub_b(), 5).expect("ab");
        let ac = pairing_words(&pub_a(), &[0x33; 32], 5).expect("ac");
        assert_ne!(ab, ac);
    }

    /// The tag is locked: changing it shifts every code.
    #[test]
    fn peer_sas_protocol_constant_v2_locked() {
        assert_eq!(
            PAIRING_CODE_TAG, b"ciris-edge::peer-sas::v2\0",
            "DO NOT change the tag: bump to v3 instead",
        );
        assert_eq!(PAIRING_CODE_TAG.len(), 25);
    }

    /// Symmetry at the digest, words and digits layers.
    #[test]
    fn peer_sas_v2_symmetric() {
        let (a, b) = (pub_a(), pub_b());
        assert_eq!(digest(&a, &b), digest(&b, &a));
        assert_eq!(
            pairing_words(&a, &b, 5).expect("fwd"),
            pairing_words(&b, &a, 5).expect("rev")
        );
        assert_eq!(
            pairing_digits(&a, &b, 6).expect("fwd"),
            pairing_digits(&b, &a, 6).expect("rev")
        );
    }

    /// The canonical recipe: `min || max || tag`, SHA-256.
    #[test]
    fn peer_sas_v2_matches_canonical_recipe() {
        let (a, b) = (pub_a(), pub_b());
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&lo);
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(PAIRING_CODE_TAG);
        let expected: [u8; 32] = Sha256::digest(&buf).into();
        assert_eq!(digest(&a, &b), expected);
    }

    /// Two DIFFERENT pairs with the same 64-byte multiset are told apart:
    /// the unit ordering commits to the pair.
    #[test]
    fn peer_sas_v2_distinguishes_byte_multiset_collision() {
        let a1 = [0x00u8; 32];
        let b1 = [0xffu8; 32];
        let mut a2 = [0x00u8; 32];
        a2[31] = 0xff;
        let mut b2 = [0xffu8; 32];
        b2[31] = 0x00;
        assert_ne!(digest(&a1, &b1), digest(&a2, &b2));
    }

    /// One flipped bit in either input changes the code.
    #[test]
    fn one_flipped_bit_changes_the_code() {
        let (a, b) = (pub_a(), pub_b());
        let base = digest(&a, &b);
        for byte in [0usize, 15, 31] {
            let mut a2 = a;
            a2[byte] ^= 1;
            assert_ne!(digest(&a2, &b), base);
            let mut b2 = b;
            b2[byte] ^= 0x80;
            assert_ne!(digest(&a, &b2), base);
        }
    }

    /// Out-of-range word counts are a typed error, at both edges.
    #[test]
    fn peer_sas_words_out_of_range_is_error() {
        assert_eq!(
            pairing_words(&pub_a(), &pub_b(), 0),
            Err(PairingCodeError::WordsOutOfRange(0))
        );
        assert_eq!(
            pairing_words(&pub_a(), &pub_b(), 24),
            Err(PairingCodeError::WordsOutOfRange(24))
        );
        assert_eq!(pairing_words(&pub_a(), &pub_b(), 1).map(|w| w.len()), Ok(1));
        assert_eq!(
            pairing_words(&pub_a(), &pub_b(), 23).map(|w| w.len()),
            Ok(23)
        );
    }

    /// Out-of-range digit counts are a typed error, at both edges.
    #[test]
    fn peer_sas_digits_out_of_range_is_error() {
        assert_eq!(
            pairing_digits(&pub_a(), &pub_b(), 0),
            Err(PairingCodeError::DigitsOutOfRange(0))
        );
        assert_eq!(
            pairing_digits(&pub_a(), &pub_b(), 20),
            Err(PairingCodeError::DigitsOutOfRange(20))
        );
        assert_eq!(
            pairing_digits(&pub_a(), &pub_b(), 1).map(|s| s.len()),
            Ok(1)
        );
        assert_eq!(
            pairing_digits(&pub_a(), &pub_b(), 19).map(|s| s.len()),
            Ok(19)
        );
    }

    /// Known answers for the two fixture keys (0x11 x 32 and 0x22 x 32),
    /// computed once from the construction above and pinned.
    #[test]
    fn known_answers() {
        assert_eq!(pairing_digits(&pub_a(), &pub_b(), 6).expect("d"), "770875");
        assert_eq!(
            pairing_words(&pub_a(), &pub_b(), 5).expect("w").join(" "),
            "borrow staff vague wheel option"
        );
    }
}
