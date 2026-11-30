//! The two seals of a chunk, and the hop key.
//!
//! **The inner seal** is AES-256-GCM of the media under the stream key, with the
//! STREAM nonce of CC 5.3.3.1 taken from the crypto library:
//! `av_inner_nonce(key, stream, epoch, chunk_seq, last)`. Nothing is transmitted:
//! every holder of the stream key recomputes it. The older
//! `SHA-256("CIRIS-AV-INNER-V1" ...)` nonce is gone. A relay never calls the
//! inner seal.
//!
//! **The outer hop seal** is AES-256-GCM of `inner ciphertext || trailer` under
//! the link's hop key, with the nonce of the older wire: the first 12 bytes of
//! `SHA-256("CIRIS-AV-OUTER-V1" || link_id || link_seq u64)`. `link_seq` is a
//! dense per-direction counter that is not on the wire. A receiver opens at the
//! first of a few candidate counters that authenticates
//! ([`hop_counter_candidates`]), steered by [`HopGap`].
//!
//! **The hop key** is `HKDF-SHA256(ikm = k_dir, salt = link_id, info =
//! "CIRIS-E1-HOP-SEAL-V1", L = 32)`, one per direction, where `k_dir` is the
//! link handshake's direction key for the current key phase. It is never the link
//! seal's own key. The caller holds the session keys and passes the right
//! direction key; it derives again when the phase changes.
//!
//! The chunk header is not an AEAD input in either seal. A changed header makes
//! the trailer signature fail.

use ciris_crypto::aes_gcm;
use ciris_crypto::kdf::hkdf_sha256;
use ciris_verify_core::substrate::av_chunk::{av_inner_nonce, outer_nonce};
use thiserror::Error;
use zeroize::Zeroizing;

use super::types::StreamId;

/// Bytes of a stream key or a hop key.
pub const KEY_LEN: usize = 32;
/// Bytes of an AEAD nonce.
pub const NONCE_LEN: usize = 12;
/// Bytes of the link id the hop key and the outer nonce bind to.
pub const LINK_ID_LEN: usize = 16;
/// Bytes an AEAD tag adds.
pub const TAG_LEN: usize = 16;
/// The most chunks sealed under one key: chunk numbers `0 .. 2^24`. The sealer
/// refuses the next one with [`SealError::EpochExhausted`]; the caller asks the
/// host for a new key. The last-flag terminator stays.
pub const MAX_CHUNKS_PER_KEY: u64 = 1 << 24;
/// The HKDF info of the hop key.
pub const HOP_KEY_INFO: &[u8] = b"CIRIS-E1-HOP-SEAL-V1";

/// A per-stream content key. 32 bytes, zeroized on drop, never printed.
///
/// The room-key store derives it. This type is the call's own copy of that
/// shape, so the seal names no store.
#[derive(Clone)]
pub struct StreamDek(Zeroizing<[u8; KEY_LEN]>);

impl StreamDek {
    /// Wrap 32 bytes.
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for StreamDek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamDek(..)")
    }
}

/// The key of one direction of one link's hop seal. Zeroized, never printed.
#[derive(Clone)]
pub struct HopKey(Zeroizing<[u8; KEY_LEN]>);

impl HopKey {
    /// Wrap 32 bytes. Production code uses [`hop_key`]; a witness may use this.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key bytes, for a known-answer witness.
    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for HopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HopKey(..)")
    }
}

/// Derive the hop key of one direction: `HKDF-SHA256(ikm = k_dir, salt = link_id,
/// info = "CIRIS-E1-HOP-SEAL-V1")`. Pass the sender's seal-direction key to seal
/// and the open-direction key to open.
pub fn hop_key(k_dir: &[u8; KEY_LEN], link_id: &[u8; LINK_ID_LEN]) -> HopKey {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    // HKDF-SHA256 of 32 bytes is far inside RFC 5869's bound, so this holds.
    if let Ok(v) = hkdf_sha256(k_dir, link_id, HOP_KEY_INFO, KEY_LEN) {
        let v = Zeroizing::new(v);
        if v.len() == KEY_LEN {
            out.copy_from_slice(&v);
        }
    }
    HopKey(out)
}

/// Why a seal or an open was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SealError {
    /// The chunk number does not fit the 32-bit STREAM counter. The epoch must
    /// roll before this, because a wrapped counter would reuse a nonce.
    #[error("chunk sequence is past the stream counter")]
    SeqPastCounter,
    /// The key has sealed [`MAX_CHUNKS_PER_KEY`] chunks. A new key is needed.
    #[error("the key is exhausted: ask the host for a new one")]
    EpochExhausted,
    /// The seal itself failed.
    #[error("chunk seal failed")]
    SealFailed,
    /// The inner ciphertext did not open under the key, stream, epoch and number.
    #[error("inner chunk does not open")]
    InnerOpenFailed,
    /// The outer ciphertext did not open at any candidate counter.
    #[error("hop seal does not open")]
    HopOpenFailed,
}

impl SealError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            SealError::SeqPastCounter => "call_inner_seq_past_counter",
            SealError::EpochExhausted => "call_epoch_exhausted",
            SealError::SealFailed => "call_seal_failed",
            SealError::InnerOpenFailed => "call_inner_open_failed",
            SealError::HopOpenFailed => "av_hop_open_failed",
        }
    }
}

// ------------------------------------------------------------ inner seal

/// The STREAM nonce for one chunk.
pub fn inner_nonce(
    key: &StreamDek,
    stream: StreamId,
    epoch: u64,
    seq: u64,
    last: bool,
) -> Result<[u8; NONCE_LEN], SealError> {
    av_inner_nonce(key.bytes(), &stream.0, epoch, seq, last).ok_or(SealError::SeqPastCounter)
}

/// Seal `plaintext` as chunk `seq` of `epoch`. Set `last` on the final chunk of
/// the epoch. The output is the ciphertext with its 16-byte tag.
pub fn seal_inner(
    key: &StreamDek,
    stream: StreamId,
    epoch: u64,
    seq: u64,
    last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    if seq >= MAX_CHUNKS_PER_KEY {
        return Err(SealError::EpochExhausted);
    }
    let n = inner_nonce(key, stream, epoch, seq, last)?;
    aes_gcm::encrypt(key.bytes(), &n, plaintext).map_err(|_| SealError::SealFailed)
}

/// What [`open_inner`] returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The media bytes.
    pub plaintext: Vec<u8>,
    /// The chunk was sealed as the final chunk of its epoch.
    pub last: bool,
}

/// Open chunk `seq` of `epoch`. The `last` flag is not in the header, so it tries
/// the not-last nonce, then the last one, and says which one opened. A chunk has
/// already passed the trailer check by now, so the second try is rare.
pub fn open_inner(
    key: &StreamDek,
    stream: StreamId,
    epoch: u64,
    seq: u64,
    ciphertext: &[u8],
) -> Result<Opened, SealError> {
    if seq >= MAX_CHUNKS_PER_KEY {
        return Err(SealError::EpochExhausted);
    }
    for last in [false, true] {
        let n = inner_nonce(key, stream, epoch, seq, last)?;
        if let Ok(plaintext) = aes_gcm::decrypt(key.bytes(), &n, ciphertext) {
            return Ok(Opened { plaintext, last });
        }
    }
    Err(SealError::InnerOpenFailed)
}

// ------------------------------------------------------------ outer hop seal

/// The outer nonce of `link_seq` on `link_id`.
pub fn hop_nonce(link_id: &[u8; LINK_ID_LEN], link_seq: u64) -> [u8; NONCE_LEN] {
    outer_nonce(link_id, link_seq)
}

/// Seal `inner_and_trailer` for one hop at `link_seq`. The output is the
/// ciphertext with its 16-byte tag.
pub fn seal_hop(
    key: &HopKey,
    link_id: &[u8; LINK_ID_LEN],
    link_seq: u64,
    inner_and_trailer: &[u8],
) -> Result<Vec<u8>, SealError> {
    aes_gcm::encrypt(&key.0, &hop_nonce(link_id, link_seq), inner_and_trailer)
        .map_err(|_| SealError::SealFailed)
}

/// Open the outer seal at exactly `link_seq`.
pub fn open_hop_at(
    key: &HopKey,
    link_id: &[u8; LINK_ID_LEN],
    link_seq: u64,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    aes_gcm::decrypt(&key.0, &hop_nonce(link_id, link_seq), sealed).ok()
}

/// Extra hop-counter values an open tries past the reported gap.
///
/// The reported gap is exact for drops the receiver made, but a counter can also
/// be burned on the send side without a frame. This slack recovers that many
/// beyond the gap.
pub const HOP_COUNTER_RESYNC_SLACK: u64 = 8;

/// The most AEAD opens one frame can cost, whatever the reported gap. A junk
/// frame after a burst of a thousand drops costs exactly this many.
pub const HOP_COUNTER_MAX_OPENS: u64 = HOP_COUNTER_RESYNC_SLACK + 2;

/// The hop counters an open tries for a frame, most likely first, never more than
/// [`HOP_COUNTER_MAX_OPENS`]:
///
/// 1. `skipped = next + dropped_before`, past the frames the receiver dropped;
/// 2. `next`, the expected counter, for a gap report that over-counted;
/// 3. `skipped + 1 ..= skipped + SLACK`, counters burned on the send side.
///
/// Counters strictly between `next` and `skipped` are not tried: they belong to
/// frames already gone. Never a counter below `next`, so a replay never opens.
pub fn hop_counter_candidates(next: u64, dropped_before: u64) -> impl Iterator<Item = u64> {
    let skipped = next.saturating_add(dropped_before);
    let expected = (skipped != next).then_some(next);
    std::iter::once(skipped)
        .chain(expected)
        .chain((1..=HOP_COUNTER_RESYNC_SLACK).map_while(move |k| skipped.checked_add(k)))
}

/// The drop report a hop has not yet resolved.
///
/// A receiver reports the frames it dropped once, on the next frame it queues.
/// If that frame cannot be opened, the report must survive it, or the next real
/// frame reports zero while the sender's counter is past the slack. So an open
/// folds each frame's report in here and spends it only when a frame
/// authenticates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HopGap {
    pending: u64,
}

impl HopGap {
    /// Fold in the drops reported with the frame just received; the gap to try
    /// this frame at.
    pub fn report(&mut self, dropped_before: u64) -> u64 {
        self.pending = self.pending.saturating_add(dropped_before);
        self.pending
    }

    /// A frame authenticated: the gap is resolved.
    pub fn resolved(&mut self) {
        self.pending = 0;
    }

    /// The gap still unresolved.
    pub const fn pending(&self) -> u64 {
        self.pending
    }
}

/// Run `open` at the first of the [`hop_counter_candidates`] that authenticates:
/// the counter it opened at and what `open` returned.
pub fn open_at_first_counter<T>(
    next_link_seq: u64,
    dropped_before: u64,
    mut open: impl FnMut(u64) -> Option<T>,
) -> Option<(u64, T)> {
    hop_counter_candidates(next_link_seq, dropped_before).find_map(|c| open(c).map(|t| (c, t)))
}

/// Open a hop's outer seal at the first candidate counter that authenticates.
/// Returns the counter it opened at and `inner ciphertext || trailer`. `None`
/// when none opens (a corrupt, foreign or replayed frame): the caller keeps its
/// counter.
pub fn open_hop(
    key: &HopKey,
    link_id: &[u8; LINK_ID_LEN],
    next_link_seq: u64,
    dropped_before: u64,
    sealed: &[u8],
) -> Option<(u64, Vec<u8>)> {
    open_at_first_counter(next_link_seq, dropped_before, |c| {
        open_hop_at(key, link_id, c, sealed)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn dek() -> StreamDek {
        StreamDek::new([0x42; 32])
    }

    fn sid(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    fn hop() -> HopKey {
        HopKey::from_bytes([0x77; 32])
    }

    const LINK: [u8; 16] = [0xA0; 16];

    /// Verify's own known answer (`av_inner_nonce_is_the_cc_5_3_3_1_stream_nonce`,
    /// derived there in Python): key `42` x32, stream `11` x32, epoch 1, seq 0.
    #[test]
    fn the_nonce_is_the_stream_nonce_of_verify_byte_for_byte() {
        let n = inner_nonce(&dek(), sid(0x11), 1, 0, false).unwrap();
        assert_eq!(hex::encode(n), "0a1620441296170000000000");
        let n = inner_nonce(&dek(), sid(0x11), 1, 0, true).unwrap();
        assert_eq!(n[11], 0x01, "the last flag is the final byte");
    }

    #[test]
    fn the_nonce_counter_is_the_chunk_sequence_and_the_stream_is_spelled_av_hex() {
        let n = inner_nonce(&dek(), sid(0x11), 1, 0x0102_0304, false).unwrap();
        assert_eq!(&n[7..11], &[1, 2, 3, 4]);
        let spelled = format!("av-{}", "11".repeat(32));
        let want =
            ciris_crypto::stream_seal::stream_nonce(&[0x42; 32], &spelled, 1, 0x0102_0304, false);
        assert_eq!(n, want);
    }

    #[test]
    fn a_sequence_past_the_counter_is_refused_and_never_truncated() {
        let max = u64::from(u32::MAX);
        assert!(inner_nonce(&dek(), sid(1), 1, max, true).is_ok());
        let e = inner_nonce(&dek(), sid(1), 1, max + 1, false).unwrap_err();
        assert_eq!(e, SealError::SeqPastCounter);
        assert_eq!(e.token(), "call_inner_seq_past_counter");
        assert!(seal_inner(&dek(), sid(1), 1, max + 1, false, b"x").is_err());
        assert!(open_inner(&dek(), sid(1), 1, max + 1, &[0u8; 20]).is_err());
    }

    #[test]
    fn a_key_seals_two_to_the_24_chunks_and_then_refuses_the_next() {
        let last_ok = MAX_CHUNKS_PER_KEY - 1;
        let ct = seal_inner(&dek(), sid(1), 1, last_ok, true, b"x").unwrap();
        assert!(open_inner(&dek(), sid(1), 1, last_ok, &ct).unwrap().last);
        let e = seal_inner(&dek(), sid(1), 1, MAX_CHUNKS_PER_KEY, false, b"x").unwrap_err();
        assert_eq!(e, SealError::EpochExhausted);
        assert_eq!(e.token(), "call_epoch_exhausted");
        assert_eq!(
            open_inner(&dek(), sid(1), 1, MAX_CHUNKS_PER_KEY, &ct).unwrap_err(),
            SealError::EpochExhausted
        );
    }

    #[test]
    fn a_chunk_seals_and_opens_and_adds_exactly_the_tag() {
        for pt in [&b""[..], b"kat-chunk-0", &[0xAB; 245]] {
            let ct = seal_inner(&dek(), sid(7), 5, 0, false, pt).unwrap();
            assert_eq!(ct.len(), pt.len() + TAG_LEN);
            let o = open_inner(&dek(), sid(7), 5, 0, &ct).unwrap();
            assert_eq!(o.plaintext, pt);
            assert!(!o.last);
        }
    }

    #[test]
    fn a_final_chunk_opens_and_says_it_is_final() {
        let ct = seal_inner(&dek(), sid(7), 5, 9, true, b"tail").unwrap();
        let o = open_inner(&dek(), sid(7), 5, 9, &ct).unwrap();
        assert!(o.last);
        assert_ne!(
            ct,
            seal_inner(&dek(), sid(7), 5, 9, false, b"tail").unwrap()
        );
    }

    #[test]
    fn nothing_opens_under_another_key_stream_epoch_or_number() {
        let ct = seal_inner(&dek(), sid(7), 5, 3, false, b"frame").unwrap();
        assert!(open_inner(&StreamDek::new([0x43; 32]), sid(7), 5, 3, &ct).is_err());
        assert!(open_inner(&dek(), sid(8), 5, 3, &ct).is_err());
        assert!(open_inner(&dek(), sid(7), 6, 3, &ct).is_err());
        assert!(open_inner(&dek(), sid(7), 5, 4, &ct).is_err());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        let e = open_inner(&dek(), sid(7), 5, 3, &bad).unwrap_err();
        assert_eq!(e, SealError::InnerOpenFailed);
        assert_eq!(e.token(), "call_inner_open_failed");
        assert!(open_inner(&dek(), sid(7), 5, 3, &ct[..10]).is_err());
    }

    #[test]
    fn the_stream_nonce_seal_known_answer() {
        let ct = seal_inner(&dek(), sid(0x11), 1, 0, false, b"kat-chunk-0").unwrap();
        // The same bytes from the library's primitives, with the library's nonce.
        let n = hex::decode("0a1620441296170000000000").unwrap();
        let n: [u8; 12] = n.try_into().unwrap();
        assert_eq!(
            ct,
            aes_gcm::encrypt(&[0x42; 32], &n, b"kat-chunk-0").unwrap()
        );
        assert_eq!(hex::encode(&ct), KAT_SEAL, "KAT_SEAL");
    }

    const KAT_SEAL: &str = "d4f3ecdf770e664104a189a0d019a98c32d4e82284764fa64fb8dd";

    // ---- hop key

    fn k_dir() -> [u8; 32] {
        std::array::from_fn(|i| u8::try_from(i).unwrap())
    }

    fn link_id() -> [u8; 16] {
        std::array::from_fn(|i| 0xA0 + u8::try_from(i).unwrap())
    }

    /// The inputs and outputs were derived independently in Python (RFC 5869
    /// HKDF-SHA256 from HMAC) and are in `hop_key_kat.txt`.
    #[test]
    fn the_hop_key_has_this_known_answer() {
        let k = hop_key(&k_dir(), &link_id());
        assert_eq!(
            hex::encode(k.as_bytes()),
            "eaa390793574ae9352a4c4df85c50bccea8e3e70a2987ff5f4cb42e916e0f473"
        );
        assert_eq!(
            hex::encode(hop_nonce(&link_id(), 1)),
            "01052bcd9d79716573f17a09"
        );
    }

    #[test]
    fn the_hop_key_is_never_the_link_seal_key_and_depends_on_every_input() {
        let seal_key = ciris_crypto::transit::link_seal_key(&k_dir(), &link_id());
        let k = hop_key(&k_dir(), &link_id());
        assert_ne!(k.as_bytes(), &*seal_key);
        // The same HKDF with the link seal's info gives the link seal key, so
        // the only difference is the info string.
        let via = hkdf_sha256(&k_dir(), &link_id(), b"CIRIS-E1-LINK-SEAL-V2", 32).unwrap();
        assert_eq!(via.as_slice(), &seal_key[..]);
        assert_eq!(
            hex::encode(&seal_key[..]),
            "b1d82000d3decb0b4e66e8b3dbf9f01fb1725166198e135fa127c87222bf7631"
        );
        let mut other_dir = k_dir();
        other_dir[0] ^= 1;
        assert_ne!(hop_key(&other_dir, &link_id()).as_bytes(), k.as_bytes());
        let mut other_link = link_id();
        other_link[0] ^= 1;
        assert_ne!(hop_key(&k_dir(), &other_link).as_bytes(), k.as_bytes());
        assert_eq!(format!("{k:?}"), "HopKey(..)");
        assert_eq!(format!("{:?}", dek()), "StreamDek(..)");
    }

    // ---- outer hop seal

    #[test]
    fn a_hop_seal_opens_at_its_counter_and_adds_the_tag() {
        let body = vec![0x5Au8; 100];
        let ct = seal_hop(&hop(), &LINK, 7, &body).unwrap();
        assert_eq!(ct.len(), body.len() + TAG_LEN);
        assert_eq!(open_hop_at(&hop(), &LINK, 7, &ct), Some(body));
        assert!(open_hop_at(&hop(), &LINK, 8, &ct).is_none());
        assert!(
            open_hop_at(&hop(), &[0xA1; 16], 7, &ct).is_none(),
            "bound to the link"
        );
        assert!(open_hop_at(&HopKey::from_bytes([1; 32]), &LINK, 7, &ct).is_none());
    }

    #[test]
    fn the_candidates_are_the_old_ones_and_bounded() {
        let c: Vec<u64> = hop_counter_candidates(10, 0).collect();
        assert_eq!(c, vec![10, 11, 12, 13, 14, 15, 16, 17, 18]);
        let c: Vec<u64> = hop_counter_candidates(10, 3).collect();
        assert_eq!(c, vec![13, 10, 14, 15, 16, 17, 18, 19, 20, 21]);
        for gap in [0u64, 1, 5, 1_000, u64::MAX] {
            assert!(hop_counter_candidates(10, gap).count() as u64 <= HOP_COUNTER_MAX_OPENS);
            assert!(hop_counter_candidates(10, gap).all(|c| c >= 10));
        }
        assert!(hop_counter_candidates(u64::MAX, 0).count() <= 1);
    }

    #[test]
    fn a_receiver_resyncs_past_dropped_and_burned_counters_and_never_opens_a_replay() {
        let mut next = 0u64;
        let mut gap = HopGap::default();
        let open = |sealed: &[u8], dropped: u64, next: &mut u64, gap: &mut HopGap| {
            let g = gap.report(dropped);
            let r = open_hop(&hop(), &LINK, *next, g, sealed);
            if let Some((c, _)) = &r {
                *next = c + 1;
                gap.resolved();
            }
            r.map(|(c, _)| c)
        };
        let f = |seq: u64| seal_hop(&hop(), &LINK, seq, b"x").unwrap();
        assert_eq!(open(&f(0), 0, &mut next, &mut gap), Some(0));
        // Counter 1 and 2 were dropped below the receiver, which says so.
        assert_eq!(open(&f(3), 2, &mut next, &mut gap), Some(3));
        // A counter burned on the send side is covered by the slack.
        assert_eq!(open(&f(6), 0, &mut next, &mut gap), Some(6));
        // A replay of an old frame opens nothing and keeps the counter.
        assert_eq!(open(&f(3), 0, &mut next, &mut gap), None);
        assert_eq!(next, 7);
        // A junk frame keeps the unspent drop report for the next real frame.
        assert_eq!(
            open(b"junk junk junk junk junk junk!!", 40, &mut next, &mut gap),
            None
        );
        assert_eq!(gap.pending(), 40);
        assert_eq!(open(&f(47), 0, &mut next, &mut gap), Some(47));
        assert_eq!(gap.pending(), 0);
    }
}
