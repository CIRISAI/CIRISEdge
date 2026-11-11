//! Realtime A/V mesh profile — direct Reticulum Links for low-latency
//! group communication (CIRISEdge#62, CEG 0.13 §10.5.8).
//!
//! Closes the missing transport profile for **realtime group
//! communication** — group video, voice, desktop/screen sharing. The
//! broadcast pull path (§10.5.5 E2) ships sealed A/V chunks at 1–10s
//! latency: unusable for interactive calls. This module is the
//! complementary low-latency profile that owns small/medium rooms via
//! direct RNS Links.
//!
//! The mesh is infeasible above `N_mesh_max(uplink, codec, layer)`
//! participants per CEG §10.5.8 / `docs/FEDERATION_SCALING_MODEL.md` §4.
//! For 720p30 on a typical consumer connection this is ~13; for the
//! BLINKING_DOT receiver-layer policy it is >200. Above the mesh cap a
//! stream crosses over to the SFU relay
//! ([`super::realtime_av_relay::RelayNode`]); the per-(stream_id,
//! epoch) DEK and chunk-seal layouts defined here are the same as
//! that surface, only the transport profile differs.
//!
//! ## Two-layer crypto
//!
//! Per CEG §10.5.5 E1, every realtime chunk is sealed twice:
//!
//! ```text
//! wire = OuterAEAD( OuterTransitKey, OuterNonce,
//!           InnerAEAD( EpochDek, InnerNonce, chunk_plaintext ) )
//! ```
//!
//! - **Inner (epoch DEK)** is per `(stream_id, epoch)` and shared
//!   across the whole mesh. End-to-end secrecy: even a relay or
//!   compromised hop cannot read plaintext.
//! - **Outer (transit key)** is per direct RNS Link, set up via the
//!   hybrid X25519+ML-KEM-768 KEX from [`crate::transport::federation_session`]
//!   (CIRISEdge#54). Hop authenticity + replay protection: a transit
//!   attacker cannot inject a chunk targeted at a participant they
//!   don't have a Link to.
//!
//! Both AEAD primitives are AES-256-GCM via `ring` (centralized in
//! `ciris_crypto::aes_gcm`). PQ posture: hybrid for transit (#54);
//! the epoch DEK is itself distributed via the [key-grant
//! wrap](https://github.com/CIRISAI/CIRISVerify) surface which is
//! already hybrid-PQC (X25519+ML-KEM-768 wrap), so the full path is
//! hybrid-PQC end-to-end.
//!
//! ## Fan-out — presence drives reach
//!
//! Realtime fan-out filters by **entitled ∧ reachable** per CEG
//! §10.5.6 D6. Entitlement (am I allowed to receive stream X?) is the
//! caller's responsibility (per-stream ACL via key_grant). Reachability
//! (is the participant actually reachable right now?) is queried from
//! the existing [`crate::reachability::ReachabilityTracker`]; for
//! realtime the relevant TTL drops from minutes to seconds, so this
//! module owns a tightened ratio threshold ([`REALTIME_MIN_RATIO`])
//! that callers can override.
//!
//! ## Fan-out optimization (inner-once / outer-N)
//!
//! Sending one frame to N mesh participants via [`seal_av_chunk`] N
//! times re-does the **inner** AEAD work N times, but the inner seal
//! is identical across the whole mesh (the inner nonce is
//! `(stream_id, epoch, chunk_seq)` only — no per-Link input — and the
//! epoch DEK is mesh-wide). [`seal_av_inner`] computes the inner half
//! once; [`seal_av_outer`] applies the per-Link outer seal N times.
//! Measured ~1.98× speedup at N=50, 16 KiB frames (CIRISEdge#122).
//!
//! Wire shape is byte-identical to N × [`seal_av_chunk`] — pure
//! sender-side optimization, no codec implication.
//!
//! ## What this module IS
//!
//! - Single-chunk seal / open ([`seal_av_chunk`], [`open_av_chunk`]).
//! - Fan-out seal split ([`seal_av_inner`] + [`seal_av_outer`], #122).
//! - Wire shape definitions ([`SealedAvChunk`], [`StreamId`], [`Epoch`],
//!   [`EpochDek`]).
//! - The mesh-participant filter ([`RealtimeFanout::plan`]) over the
//!   existing reachability tracker.
//!
//! ## What this module is NOT (separate work, well-scoped follow-ups)
//!
//! - **The RNS Link send/recv plumbing.** That code lives in
//!   `transport/reticulum.rs` and integrates the [`SealedAvChunk`]
//!   bytes into the existing `link_open` / outbound packet path. The
//!   [`SealedAvChunk::to_bytes`] / `from_bytes` codec is the contract.
//! - **The broadcast pull profile interop.** A stream with both pull
//!   viewers + mesh participants uses the same chunk-seal shape; the
//!   pull-path serializer is a separate surface that lifts the
//!   `(stream_id, epoch, chunk_seq, sealed_bytes)` tuple from this
//!   module into its own delivery wire. No re-encryption required.
//! - **Epoch rotation** (`(stream_id, epoch) → next_epoch`). The DEK
//!   distribution surface is `key_grant` + the broadcast-pull
//!   discovery; this module consumes the rotated DEK but does not
//!   drive the rotation.

use ciris_crypto::aes_gcm;
use zeroize::Zeroize;

use crate::reachability::ReachabilityTracker;
use crate::transport::TransportId;

/// Per-stream identity — 32 bytes, derived by callers as `sha256(stream_meta)`.
/// The exact derivation lives upstream (lens / agent UX); this module treats
/// it as an opaque key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub [u8; 32]);

/// THE spelling of a stream's id as a string: `av-` + the lowercase hex of its
/// 32 bytes (67 bytes of UTF-8). The one string the persist stream id, the
/// STREAM nonce (#846) and the per-stream DEK's info
/// (`av_call_key::stream_dek_info`, CC 5.1 rc8) all bind, so live and stored
/// never diverge. Not the bare hex: persist's chunk door refuses a bare 64-hex
/// stream id, which is reserved for an inline blob's one-leaf log (#953).
#[must_use]
pub fn stream_label(stream_id: StreamId) -> String {
    format!("av-{}", hex::encode(stream_id.0))
}

/// v45.1 — a string that is not an id's one spelling
/// ([`StreamId`]'s `av-` + 64 lowercase hex, `CallId`'s 64 lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a {what}: expected {expected}")]
pub struct IdParseError {
    /// Which id.
    pub what: &'static str,
    /// Its one spelling.
    pub expected: &'static str,
}

/// 32 bytes from exactly 64 LOWERCASE hex digits (one spelling: an upper-case
/// digit is refused, so an id has one string).
pub(crate) fn parse_lower_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// v45.1 — [`stream_label`]: the one spelling (`docs/design/45.1-call-recovery.md` §h B).
impl std::fmt::Display for StreamId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&stream_label(*self))
    }
}

/// v45.1 — exactly [`stream_label`]'s spelling, nothing else.
impl std::str::FromStr for StreamId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.strip_prefix("av-")
            .and_then(parse_lower_hex32)
            .map(Self)
            .ok_or(IdParseError {
                what: "stream id",
                expected: "av- and 64 lowercase hex digits",
            })
    }
}

// Not `serde::Serialize` here: `realtime_av_alm::capacity` already gives
// `StreamId` one (its 32 bytes, an advertisement's wire shape). A call
// event names a stream by its Display string through `serialize_with`.

/// Monotonic epoch counter per stream. Each epoch corresponds to one
/// `EpochDek`. Rotation cadence is per-stream policy (typical: every
/// 60s or every Nth chunk, whichever first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Epoch(pub u64);

/// 32-byte end-to-end DEK for a `(stream_id, epoch)` pair. Distributed
/// to entitled participants via the `key_grant` wrap surface
/// (X25519+ML-KEM-768 hybrid PQC at the wrap layer, AES-256-GCM at the
/// chunk layer once the DEK lands at the participant).
///
/// Zeroized on drop; `Debug` redacts.
pub struct EpochDek([u8; 32]);

impl EpochDek {
    /// Construct from caller-owned bytes (the key_grant unwrap output).
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// Borrow the raw bytes — for the AEAD path only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for EpochDek {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for EpochDek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochDek")
            .field("bytes", &"<redacted 32B>")
            .finish()
    }
}

/// Newtype around the chunk sequence number per `(stream_id, epoch)`: the
/// chunk's EPOCH-LOCAL index, which CC 5.3.3.2.5 makes the inner seal's
/// STREAM counter (CIRISEdge#846). `u64` on the wire; a seal refuses it above
/// `u32::MAX` (never truncates) and the sender rolls the epoch first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChunkSeq(pub u64);

// ─── CIRISEdge#128 — codec namespace + per-receiver layer policy ─────
//
// The chunk wire gains a 1-byte `codec_id` + 3-byte [`ChunkLayer`] block
// after the 48-byte header. Each axis of [`ChunkLayer`] is monotonic:
// layer 0 is the base — lowest fidelity along that axis, always required
// to reconstruct anything — and each increment doubles the bandwidth
// contribution of that axis. A chunk with `spatial = 2` IS the spatial
// layer-2 enhancement only; receivers reconstruct from the prefix
// `0..=max_spatial × 0..=max_temporal × 0..=max_quality`.
//
// SVC base-layer invariant: `ChunkLayer { 0, 0, 0 }` is the "blinking
// dot" — the minimum a receiver can subscribe to. AV1 SVC (the default
// codec in 2026 — Google Meet / Teams / WebRTC ship it) supports up to
// 3 spatial × 4 temporal × multiple SNR layers concurrently.

/// AV1 SVC — the production-grade scalable codec; default for realtime
/// mesh video (CIRISEdge#128).
pub const CODEC_AV1_SVC: u8 = 0x01;

/// JPEG XS layered — reserved for low-latency intra-only / broadcast use
/// cases. Not yet wired on edge.
pub const CODEC_JPEG_XS: u8 = 0x02;

/// Symmetric multiple-description coding — reserved for the future
/// HNDL fragment-loss-resilient research track.
pub const CODEC_MDC: u8 = 0x03;

/// Temporal-layered, one spatial layer (CC 5.3.3.2.1, rc17): H.264, VP8,
/// VP9 and the like. The id carries the LAYER semantics only, never the
/// codec, which the stream's binding names. A chunk of this class is
/// `ChunkLayer { 0, t, 0 }`: spatial and quality are always 0 (which
/// [`seal_av_inner`] enforces), `t = 0` is the base and every higher `t` an
/// enhancement, so prefix reconstruction stays monotonic and the base cell
/// `(0, 0, 0)` is what a standby, a shed leg and the blinking dot carry, as
/// for every other class.
pub const CODEC_TEMPORAL_LAYERED: u8 = 0x04;

/// Codec-opaque — v3.7.0 wire compatibility marker. A chunk with
/// `codec_id == CODEC_OPAQUE` carries no scalable-coding semantics; its
/// `layer` MUST be `ChunkLayer { 0, 0, 0 }` (CC 5.3.3.2.1), which
/// [`seal_av_inner`] enforces. Every `ReceiverLayerPolicy` admits the base
/// cell, so no receiver filters a conformant opaque chunk and no special case
/// is needed for one. This is the value the read-side stamps when parsing a
/// pre-#128 wire that lacks the trailing 4-byte block.
pub const CODEC_OPAQUE: u8 = 0xFF;

/// SVC layer descriptor — three monotonic axes addressing the
/// scalable-coding cell of a single chunk.
///
/// Each axis is encoded as a `u8` where 0 is the base layer for that
/// axis. Receivers reconstruct from the prefix
/// `0..=max_spatial × 0..=max_temporal × 0..=max_quality` of cells —
/// i.e. lower layers are *required* and higher layers are *additive*.
/// The "blinking dot" is `ChunkLayer { spatial: 0, temporal: 0,
/// quality: 0 }`: the lowest-fidelity keyframes at the lowest framerate
/// and SNR, the minimum a participant can subscribe to.
///
/// Wire shape: 3 bytes (spatial, temporal, quality), placed in the
/// chunk header immediately after the 1-byte `codec_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkLayer {
    /// SVC spatial layer (0 = base resolution; each increment doubles
    /// pixel count along the spatial axis).
    pub spatial: u8,
    /// SVC temporal layer (0 = base framerate; each increment doubles
    /// the framerate contribution).
    pub temporal: u8,
    /// SVC SNR / quality layer (0 = base quantizer; each increment
    /// refines the residual at the same resolution + framerate).
    pub quality: u8,
}

/// v45.1 — `[spatial, temporal, quality]`, the server's `layer` shape.
impl serde::Serialize for ChunkLayer {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&[self.spatial, self.temporal, self.quality], s)
    }
}

impl ChunkLayer {
    /// The base layer cell — `(0, 0, 0)`. Always required for any
    /// reconstruction; corresponds to the "blinking dot" UX.
    pub const BASE: Self = Self {
        spatial: 0,
        temporal: 0,
        quality: 0,
    };
}

/// Per-receiver layer-admission policy. A receiver advertises this over
/// the existing `federation_session` / `key_grant` entitlement surface
/// (not a new wire); the sender uses it to drop chunks above the policy
/// without re-encoding the stream.
///
/// Combines cleanly with the inner-once / outer-N fan-out optimization
/// (CIRISEdge#122): `seal_av_inner` runs once per chunk regardless of
/// receivers, and `seal_av_outer` runs only for the (receiver, chunk)
/// pairs the receiver's policy admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiverLayerPolicy {
    /// Maximum acceptable spatial layer. A chunk with `spatial >
    /// max_spatial` is dropped.
    pub max_spatial: u8,
    /// Maximum acceptable temporal layer.
    pub max_temporal: u8,
    /// Maximum acceptable quality (SNR) layer.
    pub max_quality: u8,
}

impl ReceiverLayerPolicy {
    /// "Blinking dot" — accepts only the base cell `(0, 0, 0)`. Lowest
    /// possible bandwidth and the user-facing extreme of dyadic
    /// degradation (CIRISEdge#128).
    pub const BLINKING_DOT: Self = Self {
        max_spatial: 0,
        max_temporal: 0,
        max_quality: 0,
    };

    /// Uncapped — admits every layer the codec produces. The default
    /// for non-bandwidth-constrained receivers.
    pub const UNCAPPED: Self = Self {
        max_spatial: u8::MAX,
        max_temporal: u8::MAX,
        max_quality: u8::MAX,
    };

    /// Return `true` iff `layer` is within this receiver's per-axis
    /// caps.
    ///
    /// Semantics — `admits` is purely the per-axis layer test, for every
    /// codec. A [`CODEC_OPAQUE`] chunk is `{ 0, 0, 0 }` (CC 5.3.3.2.1), the
    /// cell every policy admits, so it needs no short-circuit; one tagged
    /// otherwise is not conformant and is filtered like any other.
    #[must_use]
    pub fn admits(self, layer: ChunkLayer) -> bool {
        layer.spatial <= self.max_spatial
            && layer.temporal <= self.max_temporal
            && layer.quality <= self.max_quality
    }
}

/// The wire shape that lands on each RNS Link's payload. Same shape
/// the broadcast pull path serializes into its own delivery wire
/// (see module docs § "What this module is NOT").
///
/// CIRISEdge#128 adds the `codec_id` + `layer` block. Both are clear
/// metadata in the header, NOT inputs to the AEAD: a hop can drop a
/// chunk based on `(codec_id, layer)` without compromising the inner
/// DEK's end-to-end secrecy, and tampering with those fields just
/// causes the receiver to mis-decode or drop — it can't break crypto.
/// This is deliberate: layer-policy stripping at relay hops is the
/// architectural use case.
#[derive(Debug, Clone)]
pub struct SealedAvChunk {
    pub stream_id: StreamId,
    pub epoch: Epoch,
    pub chunk_seq: ChunkSeq,
    /// Codec discriminator — see [`CODEC_AV1_SVC`] / [`CODEC_JPEG_XS`]
    /// / [`CODEC_MDC`] / [`CODEC_OPAQUE`]. CIRISEdge#128.
    pub codec_id: u8,
    /// SVC layer descriptor. For `codec_id == CODEC_OPAQUE`, this MUST
    /// be `ChunkLayer { 0, 0, 0 }` and the chunk is admitted
    /// unconditionally by any [`ReceiverLayerPolicy`].
    pub layer: ChunkLayer,
    /// The double-sealed ciphertext: outer AEAD wraps inner AEAD wraps
    /// chunk plaintext. Both layers are AES-256-GCM (12B nonce + 16B
    /// tag, standard ring layout).
    pub double_sealed_ciphertext: Vec<u8>,
}

/// Length of the fixed-position chunk header (`stream_id` + `epoch` +
/// `chunk_seq`). Stable across v3.7.0 / v3.8.0.
pub const CHUNK_HEADER_LEN: usize = 48;

/// Length of the CIRISEdge#128 codec + layer block that follows the
/// fixed header on new wires. 1 byte `codec_id` + 3 bytes
/// [`ChunkLayer`] = 4 bytes. Absent on a v3.7.0 wire — the read side
/// defaults to `codec_id = CODEC_OPAQUE` + `layer = ChunkLayer::BASE`
/// when only the 48-byte header is present.
pub const CHUNK_CODEC_LAYER_LEN: usize = 4;

/// AES-256-GCM tag length: the 16 bytes `ciris_crypto::aes_gcm` appends to
/// every seal (`ciphertext || tag`). `ciris_crypto` names a tag length only
/// for XChaCha20-Poly1305 (`xchacha::TAG_LEN`), not for its AES-GCM module,
/// so it is named here and pinned against a live seal in the tests.
pub const AEAD_TAG_LEN: usize = 16;

/// The shortest `double_sealed_ciphertext` there is: the outer tag over an
/// inner ciphertext carrying its own tag (an empty plaintext). CC 5.3.3.2.3
/// (CIRISConstitution#173): a wire whose ciphertext cannot carry its tags is
/// malformed, and [`SealedAvChunk::from_bytes`] refuses it.
pub const MIN_DOUBLE_SEALED_LEN: usize = 2 * AEAD_TAG_LEN;

impl SealedAvChunk {
    /// Concrete wire encoding — fixed-shape header, codec + layer
    /// metadata, then ciphertext.
    ///
    /// ```text
    /// 0..32   stream_id
    /// 32..40  epoch        (big-endian u64)
    /// 40..48  chunk_seq    (big-endian u64)
    /// 48..49  codec_id     (CIRISEdge#128)
    /// 49..50  spatial      (CIRISEdge#128)
    /// 50..51  temporal     (CIRISEdge#128)
    /// 51..52  quality      (CIRISEdge#128)
    /// 52..    double_sealed_ciphertext
    /// ```
    ///
    /// New writes always include the 4-byte codec+layer block. The
    /// read side ([`Self::from_bytes`]) accepts the v3.7.0 wire shape
    /// (no trailing codec+layer bytes) by defaulting to
    /// `codec_id = CODEC_OPAQUE` + `layer = ChunkLayer::BASE`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN + self.double_sealed_ciphertext.len(),
        );
        out.extend_from_slice(&self.stream_id.0);
        out.extend_from_slice(&self.epoch.0.to_be_bytes());
        out.extend_from_slice(&self.chunk_seq.0.to_be_bytes());
        out.push(self.codec_id);
        out.push(self.layer.spatial);
        out.push(self.layer.temporal);
        out.push(self.layer.quality);
        out.extend_from_slice(&self.double_sealed_ciphertext);
        out
    }

    /// Inverse of [`Self::to_bytes`]. Returns `Err` if the input is
    /// shorter than the 52-byte header + codec+layer block, or if the
    /// ciphertext after it is shorter than [`MIN_DOUBLE_SEALED_LEN`] (too
    /// short for the outer and inner AEAD tags, CIRISConstitution#173).
    ///
    /// **v4.6.1 (Codex P1 fix)** — drops the prior length-only v3.7.0
    /// "backward-compat" branch. The branch was structurally unreachable
    /// for any real v3.7.0 wire (any AEAD-sealed chunk carries ≥16-byte
    /// GCM tag → ≥64-byte wire → always fell into the v3.8.0+ branch and
    /// misparsed 4 ciphertext bytes as `codec_id` + `ChunkLayer`). The
    /// "real-world v3.7.0 wires always carry the AES-GCM tag" caveat
    /// was correct; the branch was therefore dead code that misparsed
    /// every wire that wasn't synthetic-header-only.
    ///
    /// The substrate has been at v3.8.0+ for the entire CEWP-1.0 era
    /// (~6 months at v4.6.1); no production peers write the bare
    /// 48-byte header shape. Wires shorter than 52 bytes are now an
    /// explicit error.
    pub fn from_bytes(b: &[u8]) -> Result<Self, RealtimeAvError> {
        const WIRE_HEADER_LEN: usize = CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN;
        if b.len() < WIRE_HEADER_LEN {
            return Err(RealtimeAvError::WireTooShort {
                got: b.len(),
                need: WIRE_HEADER_LEN,
            });
        }
        let mut stream_id = [0u8; 32];
        stream_id.copy_from_slice(&b[0..32]);
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&b[32..40]);
        let epoch = Epoch(u64::from_be_bytes(epoch_bytes));
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&b[40..48]);
        let chunk_seq = ChunkSeq(u64::from_be_bytes(seq_bytes));

        // CIRISEdge#128 — codec+layer block at bytes 48..52, locked
        // since v3.8.0. Ciphertext is bytes 52..end.
        // CIRISConstitution#173 — a ciphertext too short for the outer and
        // inner tags is malformed: refused here, not left to the AEAD.
        if b.len() < WIRE_HEADER_LEN + MIN_DOUBLE_SEALED_LEN {
            return Err(RealtimeAvError::WireTooShort {
                got: b.len(),
                need: WIRE_HEADER_LEN + MIN_DOUBLE_SEALED_LEN,
            });
        }
        let codec_id = b[48];
        let layer = ChunkLayer {
            spatial: b[49],
            temporal: b[50],
            quality: b[51],
        };

        Ok(Self {
            stream_id: StreamId(stream_id),
            epoch,
            chunk_seq,
            codec_id,
            layer,
            double_sealed_ciphertext: b[WIRE_HEADER_LEN..].to_vec(),
        })
    }
}

/// Errors the realtime path can surface to callers.
#[derive(Debug, thiserror::Error)]
pub enum RealtimeAvError {
    #[error("inner AEAD failed: {0:?}")]
    InnerAead(ciris_crypto::CryptoError),
    /// CC 5.3.3.2.1 — an opaque chunk has no layers.
    #[error("CODEC_OPAQUE requires layer {{0,0,0}}, got {0:?}")]
    OpaqueWithLayer(ChunkLayer),
    /// CC 5.3.3.2.1 — a temporal-layered chunk has one spatial layer and no
    /// quality layers: `{0, t, 0}`.
    #[error("CODEC_TEMPORAL_LAYERED requires layer {{0,t,0}}, got {0:?}")]
    TemporalLayeredOffAxis(ChunkLayer),
    #[error("outer AEAD failed: {0:?}")]
    OuterAead(ciris_crypto::CryptoError),
    #[error("sealed wire too short: got {got} bytes, need at least {need}")]
    WireTooShort { got: usize, need: usize },
    /// The outer seal opened, but the inner ciphertext under it is too short
    /// to carry its own AEAD tag (CIRISConstitution#173). A relay refuses it
    /// rather than forwarding a chunk no subscriber can open.
    #[error("inner ciphertext too short for its AEAD tag: got {got} bytes, need at least {need}")]
    InnerTooShort { got: usize, need: usize },
    /// CIRISEdge#846 — `chunk_seq` is the STREAM counter, a `u32` within an
    /// epoch (CC 5.3.3.1); the sender rolls the epoch before it would pass
    /// `u32::MAX`. Refused, never truncated.
    #[error("chunk_seq {chunk_seq} is past the epoch's u32 counter space; roll the epoch")]
    ChunkSeqBeyondEpoch { chunk_seq: u64 },
}

/// CIRISEdge#846 — the STREAM counter for `chunk_seq`: its epoch-local
/// index as a `u32`, refused above `u32::MAX` (never truncated).
fn epoch_counter(chunk_seq: ChunkSeq) -> Result<u32, RealtimeAvError> {
    u32::try_from(chunk_seq.0).map_err(|_| RealtimeAvError::ChunkSeqBeyondEpoch {
        chunk_seq: chunk_seq.0,
    })
}

/// Derive the inner-AEAD nonce deterministically from `(stream_id,
/// epoch, chunk_seq)`. The nonce is 12 bytes (the AES-GCM standard).
/// Determinism lets a fresh listener join a stream mid-flight and
/// recover plaintext for any chunk it can fetch — no per-chunk
/// nonce delivery needed.
///
/// Construction: SHA-256(label || stream_id || epoch || chunk_seq)[..12]
/// where `label = b"CIRIS-AV-INNER-V1"`. The label binds the nonce
/// to this module's purpose so a future inner-nonce derivation for a
/// different surface cannot collide.
///
/// §19 re-export debt (CIRISEdge#359 F-4): the SHA-256 construction is
/// the §10.5.8 A/V nonce shape owned by
/// [`ciris_verify_core::substrate::av_chunk::inner_nonce`] (KAT-locked
/// there). This edge-newtyped wrapper delegates to it byte-for-byte —
/// `StreamId`/`Epoch`/`ChunkSeq` are edge-only newtypes so a plain
/// re-export is not type-compatible.
///
/// verify v20.0.0 deprecated `inner_nonce`: CIRISConstitution#140 rules the
/// inner seal is the CC 5.3.3.1 STREAM nonce (`av_inner_nonce`, which needs the
/// epoch DEK, the epoch-local counter and `last`). That switch changes the
/// sealed bytes and lands with the A/V spine (#805), not with a pin bump, so
/// this keeps the v19 construction byte-for-byte until then.
#[allow(deprecated)]
pub fn derive_inner_nonce(stream_id: StreamId, epoch: Epoch, chunk_seq: ChunkSeq) -> [u8; 12] {
    ciris_verify_core::substrate::av_chunk::inner_nonce(&stream_id.0, epoch.0, chunk_seq.0)
}

/// Derive the outer-AEAD nonce per Link from `(link_id, link_seq)`.
/// The `link_seq` is monotonic per RNS Link and prevents replay across
/// the transit hop. Construction follows the same shape as
/// [`derive_inner_nonce`] with a distinct label.
///
/// §19 re-export debt (CIRISEdge#359 F-4): delegates to the shared
/// §10.5.8 nonce owner
/// [`ciris_verify_core::substrate::av_chunk::outer_nonce`] byte-for-byte.
pub fn derive_outer_nonce(link_id: &[u8], link_seq: u64) -> [u8; 12] {
    ciris_verify_core::substrate::av_chunk::outer_nonce(link_id, link_seq)
}

/// The inner-sealed half of a chunk — E2E ciphertext shared across the
/// whole mesh, *before* the per-Link outer seal is applied. Produced by
/// [`seal_av_inner`] once per `(stream_id, epoch, chunk_seq)` and
/// consumed N times by [`seal_av_outer`] (one per mesh participant).
///
/// Carries the chunk header (`stream_id` / `epoch` / `chunk_seq`) so
/// the outer step can stamp it into the wire shape without re-threading
/// those values through the call site.
///
/// CIRISEdge#122 fan-out optimization — see module docs § "Fan-out
/// optimization (inner-once / outer-N)".
#[derive(Debug, Clone)]
pub struct InnerSealed {
    stream_id: StreamId,
    epoch: Epoch,
    chunk_seq: ChunkSeq,
    /// CIRISEdge#128 codec discriminator carried through to the outer
    /// seal so the resulting [`SealedAvChunk`] stamps the correct
    /// codec_id without re-threading it through the call site.
    codec_id: u8,
    /// CIRISEdge#128 layer descriptor — same flow-through purpose as
    /// `codec_id`.
    layer: ChunkLayer,
    /// Inner AES-256-GCM ciphertext: `AEAD(epoch_dek, inner_nonce, plaintext)`.
    inner_ciphertext: Vec<u8>,
}

impl InnerSealed {
    /// Read access for the stream identity header — callers occasionally
    /// route the inner-sealed ciphertext through application logic
    /// (e.g. caching, repartitioning) before applying the per-Link outer
    /// seal.
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    pub fn chunk_seq(&self) -> ChunkSeq {
        self.chunk_seq
    }
    /// CIRISEdge#128 — codec discriminator carried through to the
    /// outer seal.
    pub fn codec_id(&self) -> u8 {
        self.codec_id
    }
    /// CIRISEdge#128 — layer descriptor carried through to the outer
    /// seal.
    pub fn layer(&self) -> ChunkLayer {
        self.layer
    }
    /// Borrow the inner ciphertext. Still sealed under the epoch DEK —
    /// safe to ferry across the mesh.
    pub fn inner_ciphertext(&self) -> &[u8] {
        &self.inner_ciphertext
    }
}

/// Seal the **inner** AEAD layer only — E2E sealed under the epoch DEK,
/// independent of any Link. Produces an [`InnerSealed`] that can be
/// fed to [`seal_av_outer`] once per mesh participant. CIRISEdge#122
/// fan-out optimization: at room scale (N≈50) cuts sender CPU per
/// chunk roughly in half because the inner AEAD work is amortized
/// across the whole mesh instead of repeated per Link.
///
/// The inner nonce derivation is identical to [`seal_av_chunk`]'s
/// inner step, so the on-wire bytes are byte-identical to N calls to
/// `seal_av_chunk` with the same `(stream_id, epoch, chunk_seq,
/// codec_id, layer)` and per-link `(transit_key, link_id, link_seq)`
/// — fan-out optimization is a pure compute-side change, no
/// wire-format implication.
///
/// CIRISEdge#128 — `codec_id` + `layer` are clear-metadata only: they
/// flow through to the resulting [`SealedAvChunk`] header verbatim and
/// do NOT participate in the AEAD (`aad` is unchanged from v3.7.0).
/// This is deliberate: layer-policy stripping at relay hops doesn't
/// compromise the inner DEK's E2E secrecy, and tampering with those
/// fields just causes the receiver to mis-decode or drop — not break
/// crypto.
#[allow(clippy::too_many_arguments)]
pub fn seal_av_inner(
    plaintext: &[u8],
    epoch_dek: &EpochDek,
    stream_id: StreamId,
    epoch: Epoch,
    chunk_seq: ChunkSeq,
    codec_id: u8,
    layer: ChunkLayer,
) -> Result<InnerSealed, RealtimeAvError> {
    // CC 5.3.3.2.1: `0xFF` has no layers; `0x04` has the temporal axis only.
    if codec_id == CODEC_OPAQUE && layer != ChunkLayer::BASE {
        return Err(RealtimeAvError::OpaqueWithLayer(layer));
    }
    if codec_id == CODEC_TEMPORAL_LAYERED && (layer.spatial != 0 || layer.quality != 0) {
        return Err(RealtimeAvError::TemporalLayeredOffAxis(layer));
    }
    epoch_counter(chunk_seq)?;
    let inner_nonce = derive_inner_nonce(stream_id, epoch, chunk_seq);
    let inner_ciphertext = aes_gcm::encrypt(epoch_dek.as_bytes(), &inner_nonce, plaintext)
        .map_err(RealtimeAvError::InnerAead)?;
    Ok(InnerSealed {
        stream_id,
        epoch,
        chunk_seq,
        codec_id,
        layer,
        inner_ciphertext,
    })
}

/// Reconstruct an [`InnerSealed`] from its parts. Internal-shape
/// helper for cross-wheel PyO3 callers (CIRISEdge#123) — Python passes
/// the inner ciphertext bytes + header fields back through the FFI
/// boundary, and the outer-seal step rebuilds the handle here.
///
/// Rust callers should use [`seal_av_inner`] directly; this is the
/// bytes-in escape hatch for the published Python wheel.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn inner_sealed_from_parts(
    stream_id: StreamId,
    epoch: Epoch,
    chunk_seq: ChunkSeq,
    codec_id: u8,
    layer: ChunkLayer,
    inner_ciphertext: Vec<u8>,
) -> InnerSealed {
    InnerSealed {
        stream_id,
        epoch,
        chunk_seq,
        codec_id,
        layer,
        inner_ciphertext,
    }
}

/// CIRISEdge#866 — where each `(transit key, link_id)` pair's outer-seal
/// counter stopped, so a re-admission resumes it instead of restarting it.
///
/// The outer nonce is a function of `(link_id, link_seq)` alone
/// ([`derive_outer_nonce`]), and it is used under the transit key with
/// AES-256-GCM. Restarting `link_seq` at 0 for a pair that already sealed
/// repeats `(key, nonce)`, which leaks the XOR of the two plaintexts and
/// GCM's authentication key. It also lands below the receiver's replay
/// window on a live link. So the sender's counter belongs to the PAIR, not
/// to one admission of it: dropping a subscriber and admitting it again
/// with the same key and link continues from where it stopped.
///
/// The ledger keys on a domain-separated SHA-256 of the pair and never
/// holds the key. It grows by one entry per distinct pair retired over the
/// owner's life (one stream's dispatcher, one relay), so it is bounded by
/// admissions, not by traffic. Use [`Self::resume`] when a pair is
/// admitted, [`Self::retire`] when it stops sealing, and
/// [`Self::live_conflict`] to refuse a pair already live under another
/// admission.
#[derive(Debug, Default)]
pub struct LinkSeqLedger {
    retired: std::collections::HashMap<[u8; 32], u64>,
}

impl LinkSeqLedger {
    /// The ledger's key for a pair: SHA-256 over a domain tag, the
    /// length-prefixed `link_id`, and the transit key.
    #[must_use]
    pub fn pair_id(transit_key: &[u8; 32], link_id: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"CIRIS-AV-LINKSEQ-PAIR-V1");
        h.update(
            u64::try_from(link_id.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        h.update(link_id);
        h.update(transit_key);
        h.finalize().into()
    }

    /// The first `link_seq` a new admission of this pair may seal with:
    /// where the pair stopped, or 0 for a pair never retired here.
    pub fn resume(&mut self, transit_key: &[u8; 32], link_id: &[u8]) -> u64 {
        self.retired
            .remove(&Self::pair_id(transit_key, link_id))
            .unwrap_or(0)
    }

    /// Record that this pair stopped sealing with `next_link_seq` unused.
    /// Keeps the higher mark if the pair was retired before.
    pub fn retire(&mut self, transit_key: &[u8; 32], link_id: &[u8], next_link_seq: u64) {
        let mark = self
            .retired
            .entry(Self::pair_id(transit_key, link_id))
            .or_insert(0);
        *mark = (*mark).max(next_link_seq);
    }

    /// Whether admitting `(transit_key, link_id)` would run two live
    /// counters under one pair: true if any of `live` is the same pair.
    #[must_use]
    pub fn live_conflict<'a>(
        transit_key: &[u8; 32],
        link_id: &[u8],
        mut live: impl Iterator<Item = (&'a [u8; 32], &'a [u8])>,
    ) -> bool {
        let id = Self::pair_id(transit_key, link_id);
        live.any(|(k, l)| Self::pair_id(k, l) == id)
    }
}

/// Seal the **outer** AEAD layer for one Link, given a pre-computed
/// [`InnerSealed`]. The companion to [`seal_av_inner`].
///
/// Apply this once per mesh participant. The inner ciphertext is
/// shared across the whole mesh; only the outer nonce + transit key
/// differ per Link.
///
/// CIRISEdge#128 — the `codec_id` + `layer` carried on the
/// [`InnerSealed`] flow through to the resulting [`SealedAvChunk`]
/// unchanged. They are clear header metadata, NOT AEAD inputs.
pub fn seal_av_outer(
    inner: &InnerSealed,
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
) -> Result<SealedAvChunk, RealtimeAvError> {
    let outer_nonce = derive_outer_nonce(link_id, link_seq);
    let outer_sealed = aes_gcm::encrypt(transit_key, &outer_nonce, &inner.inner_ciphertext)
        .map_err(RealtimeAvError::OuterAead)?;
    Ok(SealedAvChunk {
        stream_id: inner.stream_id,
        epoch: inner.epoch,
        chunk_seq: inner.chunk_seq,
        codec_id: inner.codec_id,
        layer: inner.layer,
        double_sealed_ciphertext: outer_sealed,
    })
}

/// W27 (`45.1-wire-registry.md` §3.6) — the clear format byte ahead of a
/// chunk in hop layout v3. Bound as the outer AEAD's associated data.
pub const HOP_V3: u8 = 0x03;

/// W27 — what hop layout v3 adds to a chunk on the wire: the clear format
/// byte and the sealed `u16` delta.
pub const HOP_V3_OVERHEAD: usize = 3;

/// W27 — the delta that means "65535 or more" (no claim).
pub const HOP_V3_DELTA_FAR: u16 = 0xFFFF;

/// W27 — [`seal_av_outer`] in hop layout v3: `HOP_V3 ‖ clear header ‖
/// AEAD(transit_key, nonce, aad = HOP_V3, delta_be ‖ inner ciphertext)`.
/// `delta` is `chunk_seq` minus the `chunk_seq` of the last chunk of the
/// same `(stream, epoch)` this sender sent on this link (`0`: none, or no
/// claim; [`HOP_V3_DELTA_FAR`]: 65535 or more). It is under the link key
/// only: the hop sender's claim, never the publisher's.
///
/// # Errors
/// [`RealtimeAvError::OuterAead`] when the seal fails.
pub fn seal_av_outer_v3(
    inner: &InnerSealed,
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
    delta: u16,
) -> Result<Vec<u8>, RealtimeAvError> {
    let outer_nonce = derive_outer_nonce(link_id, link_seq);
    let mut plaintext = Vec::with_capacity(2 + inner.inner_ciphertext.len());
    plaintext.extend_from_slice(&delta.to_be_bytes());
    plaintext.extend_from_slice(&inner.inner_ciphertext);
    let outer_sealed = aes_gcm::encrypt_aad(transit_key, &outer_nonce, &[HOP_V3], &plaintext)
        .map_err(RealtimeAvError::OuterAead)?;
    let sealed = SealedAvChunk {
        stream_id: inner.stream_id,
        epoch: inner.epoch,
        chunk_seq: inner.chunk_seq,
        codec_id: inner.codec_id,
        layer: inner.layer,
        double_sealed_ciphertext: outer_sealed,
    };
    let mut wire = Vec::with_capacity(
        1 + CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN + plaintext.len() + AEAD_TAG_LEN,
    );
    wire.push(HOP_V3);
    wire.extend_from_slice(&sealed.to_bytes());
    Ok(wire)
}

/// W27 — the chunk in a hop-layout-v3 wire (`None` unless byte 0 is
/// [`HOP_V3`] and the rest parses). The caller decides the layout first
/// (registry §3.6: a stream id it holds at bytes 0..32 is the v45.0.0
/// layout); this never trial-opens.
#[must_use]
pub fn parse_hop_v3(b: &[u8]) -> Option<SealedAvChunk> {
    match b.split_first() {
        Some((&HOP_V3, rest)) => SealedAvChunk::from_bytes(rest).ok(),
        _ => None,
    }
}

/// W27 — [`open_av_outer`] for a hop-layout-v3 chunk: the inner chunk and
/// the hop sender's delta.
///
/// # Errors
/// [`RealtimeAvError::OuterAead`] when it does not open under `HOP_V3` as
/// associated data; [`RealtimeAvError::InnerTooShort`] when what opened
/// cannot hold a delta and an inner tag.
pub fn open_av_outer_v3(
    sealed: &SealedAvChunk,
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
) -> Result<(InnerSealed, u16), RealtimeAvError> {
    let outer_nonce = derive_outer_nonce(link_id, link_seq);
    let plaintext = aes_gcm::decrypt_aad(
        transit_key,
        &outer_nonce,
        &[HOP_V3],
        &sealed.double_sealed_ciphertext,
    )
    .map_err(RealtimeAvError::OuterAead)?;
    if plaintext.len() < 2 + AEAD_TAG_LEN {
        return Err(RealtimeAvError::InnerTooShort {
            got: plaintext.len().saturating_sub(2),
            need: AEAD_TAG_LEN,
        });
    }
    let delta = u16::from_be_bytes([plaintext[0], plaintext[1]]);
    Ok((
        InnerSealed {
            stream_id: sealed.stream_id,
            epoch: sealed.epoch,
            chunk_seq: sealed.chunk_seq,
            codec_id: sealed.codec_id,
            layer: sealed.layer,
            inner_ciphertext: plaintext[2..].to_vec(),
        },
        delta,
    ))
}

/// Seal a chunk for one mesh participant. Applies the two-layer
/// crypto in inside-out order: inner DEK seal first (E2E), then outer
/// transit-key seal (hop). Returns the on-wire bytes ready for the
/// RNS Link's outbound queue.
///
/// `link_id` + `link_seq` are caller-owned per-Link state — the
/// outer nonce binds the ciphertext to this exact Link, so a transit
/// attacker holding ciphertext from Link X cannot replay it onto
/// Link Y even if they have Link Y's transit key (different nonces
/// → AEAD rejects on decrypt).
///
/// For mesh fan-out (one frame → N participants) prefer
/// [`seal_av_inner`] + N × [`seal_av_outer`] — the inner AEAD work is
/// identical across the mesh and amortizes (~2× sender CPU win at
/// N=50, CIRISEdge#122). `seal_av_chunk` remains the right call for
/// N=1 paths and the wire-shape compose primitive.
///
/// CIRISEdge#128 — `codec_id` + `layer` are clear-metadata fields
/// stamped into the resulting [`SealedAvChunk`] header. They do NOT
/// participate in the AEAD (the inner DEK seal sees plaintext only,
/// the outer transit-key seal sees the inner ciphertext only). Pass
/// [`CODEC_OPAQUE`] + [`ChunkLayer::BASE`] for v3.7.0-compatible
/// codec-opaque chunks; pass [`CODEC_AV1_SVC`] + the encoder-emitted
/// `ChunkLayer` for AV1 SVC streams.
#[allow(clippy::too_many_arguments)]
pub fn seal_av_chunk(
    plaintext: &[u8],
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
    epoch_dek: &EpochDek,
    stream_id: StreamId,
    epoch: Epoch,
    chunk_seq: ChunkSeq,
    codec_id: u8,
    layer: ChunkLayer,
) -> Result<SealedAvChunk, RealtimeAvError> {
    let inner = seal_av_inner(
        plaintext, epoch_dek, stream_id, epoch, chunk_seq, codec_id, layer,
    )?;
    seal_av_outer(&inner, transit_key, link_id, link_seq)
}

/// Inverse of [`seal_av_chunk`]. Unwraps outer transit-key seal then
/// inner DEK seal; the receiver supplies both keys + the per-Link
/// `link_seq` it tracks in its own anti-replay window (typically the
/// [`crate::transport::addressing::ReplayWindow`] from #53).
#[allow(clippy::too_many_arguments)]
pub fn open_av_chunk(
    sealed: &SealedAvChunk,
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
    epoch_dek: &EpochDek,
) -> Result<Vec<u8>, RealtimeAvError> {
    let outer_nonce = derive_outer_nonce(link_id, link_seq);
    let inner_sealed =
        aes_gcm::decrypt(transit_key, &outer_nonce, &sealed.double_sealed_ciphertext)
            .map_err(RealtimeAvError::OuterAead)?;
    let inner_nonce = derive_inner_nonce(sealed.stream_id, sealed.epoch, sealed.chunk_seq);
    aes_gcm::decrypt(epoch_dek.as_bytes(), &inner_nonce, &inner_sealed)
        .map_err(RealtimeAvError::InnerAead)
}

/// CIRISEdge#805 item 5 — open the INNER (E2E) layer of a chunk whose outer
/// hop was already removed ([`open_av_outer`] / a relay's `open_hop_outer`):
/// the receiver half of [`seal_av_inner`]. A call's receiver opens the outer
/// per link and the inner per `(stream, epoch)` DEK, which it resolves from
/// the chunk's own header.
///
/// # Errors
/// [`RealtimeAvError::InnerAead`] when `epoch_dek` is not the chunk's.
pub fn open_av_inner(
    inner: &InnerSealed,
    epoch_dek: &EpochDek,
) -> Result<Vec<u8>, RealtimeAvError> {
    let inner_nonce = derive_inner_nonce(inner.stream_id, inner.epoch, inner.chunk_seq);
    aes_gcm::decrypt(epoch_dek.as_bytes(), &inner_nonce, &inner.inner_ciphertext)
        .map_err(RealtimeAvError::InnerAead)
}

/// CIRISEdge#805 item 5 (#720) — the bytes a chunk adds to its plaintext on
/// the wire: the clear header and codec/layer block plus the inner and the
/// outer AEAD tags. A link whose Channel carries `limit` bytes carries a
/// plaintext of at most `limit - AV_CHUNK_WIRE_OVERHEAD`.
pub const AV_CHUNK_WIRE_OVERHEAD: usize =
    CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN + 2 * AEAD_TAG_LEN;

/// Open ONLY the per-link outer AEAD, recovering the still-E2E-sealed
/// inner chunk. The relay holds no [`EpochDek`]; the inner layer is
/// never opened here — only the outer hop is removed.
///
/// This is the relay→relay primitive: an interior peer in a multi-tier
/// ALM tree receives a [`SealedAvChunk`] over its inbound link, opens
/// the outer AEAD with the inbound transit key, recovers the
/// [`InnerSealed`] (inner ciphertext + chunk header), then re-seals
/// with [`seal_av_outer`] for each downstream link.
///
/// The chunk header (`stream_id` / `epoch` / `chunk_seq`) and the
/// `codec_id` + `layer` clear-metadata block are carried through from
/// the inbound wire onto the recovered [`InnerSealed`] verbatim, so a
/// downstream [`seal_av_outer`] stamps an identical header — the
/// inner-once / outer-N composition (CIRISEdge#122) holds across
/// arbitrary relay hops.
///
/// # E2E invariant
///
/// The inner ciphertext bytes are NEVER mutated by this function. A
/// publisher's inner ciphertext is byte-identical through arbitrary
/// numbers of outer hops — relay→relay→relay→...→viewer. The inner
/// AEAD seal (under the epoch DEK) is opaque to this function; it is
/// the exact value [`InnerSealed::inner_ciphertext`] returns at the
/// publisher.
pub fn open_av_outer(
    sealed: &SealedAvChunk,
    transit_key: &[u8; 32],
    link_id: &[u8],
    link_seq: u64,
) -> Result<InnerSealed, RealtimeAvError> {
    let outer_nonce = derive_outer_nonce(link_id, link_seq);
    let inner_ciphertext =
        aes_gcm::decrypt(transit_key, &outer_nonce, &sealed.double_sealed_ciphertext)
            .map_err(RealtimeAvError::OuterAead)?;
    if inner_ciphertext.len() < AEAD_TAG_LEN {
        return Err(RealtimeAvError::InnerTooShort {
            got: inner_ciphertext.len(),
            need: AEAD_TAG_LEN,
        });
    }
    Ok(InnerSealed {
        stream_id: sealed.stream_id,
        epoch: sealed.epoch,
        chunk_seq: sealed.chunk_seq,
        codec_id: sealed.codec_id,
        layer: sealed.layer,
        inner_ciphertext,
    })
}

/// Default reachability ratio below which a participant is dropped
/// from the realtime fan-out. 0.5 = "succeeded at least half the time
/// over the last `window_seconds`". Realtime is bursty and packet-loss
/// sensitive; participants barely reachable should fall off rather
/// than receive a degraded stream.
pub const REALTIME_MIN_RATIO: f64 = 0.5;

/// A participant in a realtime mesh stream. The caller threads peer
/// identity + the per-Link transit key here; this module's fan-out
/// planner then filters by reachability without owning identity or
/// session state itself.
///
/// CIRISEdge#128 (Layer 2) — [`Self::layer_policy`] carries the
/// per-receiver layer-admission policy advertised by the participant.
/// The default ([`ReceiverLayerPolicy::UNCAPPED`]) preserves the
/// pre-#128 fan-out semantics: every reachable participant receives
/// every chunk regardless of `(codec_id, layer)`. Constructing this
/// struct via field-init shorthand will still need an explicit
/// `layer_policy` value; [`Self::new`] is provided as a convenience
/// that defaults to `UNCAPPED` for callers that don't care about
/// layer policy.
#[derive(Debug, Clone)]
pub struct MeshParticipant {
    pub peer_key_id: String,
    /// Bytes of the established RNS Link to this peer — the same
    /// `link_id` threaded into [`derive_outer_nonce`].
    pub link_id: Vec<u8>,
    /// CIRISEdge#128 — per-receiver layer-admission policy. Defaults
    /// to [`ReceiverLayerPolicy::UNCAPPED`] for compatibility with the
    /// pre-#128 fan-out path (every reachable participant gets every
    /// chunk).
    pub layer_policy: ReceiverLayerPolicy,
}

impl MeshParticipant {
    /// Construct a participant with the default
    /// [`ReceiverLayerPolicy::UNCAPPED`] policy. Equivalent to the
    /// pre-#128 two-field constructor.
    #[must_use]
    pub fn new(peer_key_id: String, link_id: Vec<u8>) -> Self {
        Self {
            peer_key_id,
            link_id,
            layer_policy: ReceiverLayerPolicy::UNCAPPED,
        }
    }
}

/// Stateless fan-out planner. Given the candidate participants for a
/// stream and the live reachability tracker, returns the subset that
/// is currently reachable above [`REALTIME_MIN_RATIO`].
pub struct RealtimeFanout;

impl RealtimeFanout {
    /// Filter `participants` to those whose `(peer_key_id,
    /// transport_id)` ratio is at least `min_ratio` in the
    /// reachability tracker's snapshot. Participants with no
    /// reachability history are EXCLUDED — a never-attempted peer is
    /// not "known reachable", and realtime is too latency-sensitive
    /// to ship to a cold peer.
    #[must_use]
    pub fn plan(
        participants: &[MeshParticipant],
        tracker: &ReachabilityTracker,
        transport_id: TransportId,
        min_ratio: f64,
    ) -> Vec<MeshParticipant> {
        participants
            .iter()
            .filter(|p| {
                let snap = tracker.snapshot(&p.peer_key_id);
                snap.get(&transport_id)
                    .is_some_and(|m| m.ratio() >= min_ratio)
            })
            .cloned()
            .collect()
    }

    /// CIRISEdge#128 (Layer 2) — layer-aware fan-out filter.
    ///
    /// Composes the reachability rule of [`Self::plan`] with the
    /// per-participant [`ReceiverLayerPolicy`] against the current
    /// chunk's [`ChunkLayer`]. A participant is admitted iff BOTH:
    ///
    /// 1. Their `(peer_key_id, transport_id)` snapshot in the
    ///    reachability tracker has a ratio at least `min_ratio` —
    ///    identical to [`Self::plan`]'s filter (participants with no
    ///    reachability history are EXCLUDED).
    /// 2. `participant.layer_policy.admits(chunk_layer)` is `true` —
    ///    the participant's policy accepts the chunk's
    ///    `(spatial, temporal, quality)` cell.
    ///
    /// This is additive — [`Self::plan`] is unchanged. Use this when
    /// fanning out scalable-codec chunks (AV1 SVC / JPEG XS layered /
    /// MDC). Use [`Self::plan`] when every participant should receive
    /// every chunk regardless of layer (e.g. CODEC_OPAQUE flows, or
    /// non-scalable codecs).
    ///
    /// # Compose with the inner-once / outer-N fan-out optimization
    ///
    /// The intended call site composes with [`seal_av_inner`] +
    /// [`seal_av_outer`] (CIRISEdge#122) — `seal_av_inner` runs once
    /// per chunk regardless of receivers, then `seal_av_outer` runs
    /// only for the participants this method admits:
    ///
    /// ```ignore
    /// use ciris_edge::transport::realtime_av::{
    ///     seal_av_inner, seal_av_outer, ChunkLayer, RealtimeFanout,
    ///     CODEC_AV1_SVC,
    /// };
    ///
    /// let layer = ChunkLayer { spatial: 1, temporal: 2, quality: 0 };
    /// // Seal once for the whole mesh.
    /// let inner = seal_av_inner(
    ///     plaintext, &epoch_dek, stream_id, epoch, chunk_seq,
    ///     CODEC_AV1_SVC, layer,
    /// )?;
    /// // Filter participants by reachability AND per-receiver policy.
    /// let admitted = RealtimeFanout::plan_layered(
    ///     &participants, layer, &tracker, transport_id, 0.5,
    /// );
    /// // Apply the per-Link outer seal only for admitted receivers.
    /// for p in &admitted {
    ///     let sealed = seal_av_outer(&inner, &transit_key(p), &p.link_id, link_seq(p))?;
    ///     node.link_handle(&p.link_id).try_send(&sealed).await?; // leviculum v0.10.0 idiom
    /// }
    /// # Ok::<(), ciris_edge::transport::realtime_av::RealtimeAvError>(())
    /// ```
    ///
    /// # CODEC_OPAQUE callers
    ///
    /// A chunk tagged with [`CODEC_OPAQUE`] carries no scalable-coding
    /// semantics and is always `ChunkLayer::BASE` per the module
    /// invariant. The `BASE` cell is admitted by every
    /// [`ReceiverLayerPolicy`] (including [`ReceiverLayerPolicy::BLINKING_DOT`]),
    /// so `plan_layered` is equivalent to [`Self::plan`] for opaque
    /// chunks — callers may use either method.
    #[must_use]
    pub fn plan_layered(
        participants: &[MeshParticipant],
        chunk_layer: ChunkLayer,
        tracker: &ReachabilityTracker,
        transport_id: TransportId,
        min_ratio: f64,
    ) -> Vec<MeshParticipant> {
        participants
            .iter()
            .filter(|p| {
                let snap = tracker.snapshot(&p.peer_key_id);
                let reachable = snap
                    .get(&transport_id)
                    .is_some_and(|m| m.ratio() >= min_ratio);
                reachable && p.layer_policy.admits(chunk_layer)
            })
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reachability::AttemptOutcome;

    fn dummy_stream() -> StreamId {
        StreamId([7u8; 32])
    }

    fn dummy_dek() -> EpochDek {
        EpochDek::from_bytes([3u8; 32])
    }

    /// CC 5.3.3.2.1: `0xFF` is `{ 0, 0, 0 }`, refused by name otherwise, and a
    /// layered codec keeps its layers.
    #[test]
    fn an_opaque_chunk_with_a_layer_is_refused_at_the_seal() {
        let enhanced = ChunkLayer {
            spatial: 1,
            temporal: 0,
            quality: 0,
        };
        let seal = |codec, layer| {
            seal_av_inner(
                b"frame",
                &dummy_dek(),
                dummy_stream(),
                Epoch(1),
                ChunkSeq(1),
                codec,
                layer,
            )
        };
        assert!(matches!(
            seal(CODEC_OPAQUE, enhanced),
            Err(RealtimeAvError::OpaqueWithLayer(_))
        ));
        assert!(seal(CODEC_OPAQUE, ChunkLayer::BASE).is_ok());
        assert!(seal(CODEC_AV1_SVC, enhanced).is_ok());
    }

    /// CC 5.3.3.2.1 (rc17) — `0x04` is `{0, t, 0}`: a spatial or quality
    /// layer is refused at the seal, every temporal layer seals, and `t = 0`
    /// is the base cell every receiver's floor admits.
    #[test]
    fn a_temporal_layered_chunk_is_temporal_only() {
        let seal = |layer| {
            seal_av_inner(
                b"frame",
                &dummy_dek(),
                dummy_stream(),
                Epoch(1),
                ChunkSeq(1),
                CODEC_TEMPORAL_LAYERED,
                layer,
            )
        };
        for (s, q) in [(1u8, 0u8), (0, 1), (2, 3)] {
            let off = ChunkLayer {
                spatial: s,
                temporal: 0,
                quality: q,
            };
            assert!(
                matches!(seal(off), Err(RealtimeAvError::TemporalLayeredOffAxis(l)) if l == off),
                "{off:?}"
            );
        }
        for t in 0..=3u8 {
            let l = ChunkLayer {
                spatial: 0,
                temporal: t,
                quality: 0,
            };
            assert!(seal(l).is_ok(), "{l:?}");
            assert_eq!(ReceiverLayerPolicy::BLINKING_DOT.admits(l), t == 0, "{l:?}");
        }
    }

    /// Every receiver opens `0xFF`, `0x01` and `0x04` chunks alike: the codec
    /// byte and the layer are clear metadata a receiver reads, never a gate
    /// on the open.
    #[test]
    fn every_registered_codec_class_opens() {
        let transit = dummy_transit();
        for (codec, layer) in [
            (CODEC_OPAQUE, ChunkLayer::BASE),
            (
                CODEC_AV1_SVC,
                ChunkLayer {
                    spatial: 1,
                    temporal: 2,
                    quality: 1,
                },
            ),
            (
                CODEC_TEMPORAL_LAYERED,
                ChunkLayer {
                    spatial: 0,
                    temporal: 2,
                    quality: 0,
                },
            ),
        ] {
            let sealed = seal_av_chunk(
                b"frame",
                &transit,
                b"link",
                1,
                &dummy_dek(),
                dummy_stream(),
                Epoch(1),
                ChunkSeq(1),
                codec,
                layer,
            )
            .expect("seals");
            let back = SealedAvChunk::from_bytes(&sealed.to_bytes()).expect("parses");
            assert_eq!((back.codec_id, back.layer), (codec, layer));
            assert_eq!(
                open_av_chunk(&back, &transit, b"link", 1, &dummy_dek()).expect("opens"),
                b"frame"
            );
        }
    }

    fn dummy_transit() -> [u8; 32] {
        [11u8; 32]
    }

    /// Acceptance criterion 1 — direct RNS Link chunk delivery
    /// (low-latency form). Verified by the seal/open round-trip — if
    /// the cipher round-trips, the on-link bytes round-trip.
    #[test]
    fn seal_open_round_trip() {
        let plaintext = b"a/v frame plaintext (e.g. opus encoded audio + vp9 video keyframe)";
        let dek = dummy_dek();
        let sealed = seal_av_chunk(
            plaintext,
            &dummy_transit(),
            b"link-0001",
            42,
            &dek,
            dummy_stream(),
            Epoch(1),
            ChunkSeq(100),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        let opened =
            open_av_chunk(&sealed, &dummy_transit(), b"link-0001", 42, &dek).expect("open");
        assert_eq!(opened, plaintext);
    }

    /// Acceptance criterion 2 — two-layer crypto verified by tampering
    /// each layer in isolation and confirming the AEAD refuses.
    #[test]
    fn wrong_transit_key_fails_outer_aead() {
        let dek = dummy_dek();
        let sealed = seal_av_chunk(
            b"x",
            &dummy_transit(),
            b"link",
            0,
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        let r = open_av_chunk(&sealed, &[99u8; 32], b"link", 0, &dek);
        assert!(matches!(r, Err(RealtimeAvError::OuterAead(_))));
    }

    /// Tamper the epoch DEK only — inner AEAD must refuse, outer
    /// AEAD will have already opened. This proves the two layers are
    /// genuinely independent (compromising the hop transit key
    /// without compromising the epoch DEK does NOT yield plaintext).
    #[test]
    fn wrong_epoch_dek_fails_inner_aead() {
        let dek_good = dummy_dek();
        let dek_bad = EpochDek::from_bytes([99u8; 32]);
        let sealed = seal_av_chunk(
            b"x",
            &dummy_transit(),
            b"link",
            0,
            &dek_good,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        let r = open_av_chunk(&sealed, &dummy_transit(), b"link", 0, &dek_bad);
        assert!(matches!(r, Err(RealtimeAvError::InnerAead(_))));
    }

    /// link_id replay: a chunk sealed for Link A cannot be opened on
    /// Link B even with Link B's transit key (different outer nonce
    /// derivation). Defense against a transit attacker shuffling
    /// frames across Links they control.
    #[test]
    fn link_id_change_fails_outer_aead() {
        let dek = dummy_dek();
        let sealed = seal_av_chunk(
            b"x",
            &dummy_transit(),
            b"link-A",
            0,
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        let r = open_av_chunk(&sealed, &dummy_transit(), b"link-B", 0, &dek);
        assert!(matches!(r, Err(RealtimeAvError::OuterAead(_))));
    }

    /// link_seq replay: a chunk sealed with link_seq=42 cannot be
    /// opened as link_seq=43. Defense against in-Link replay.
    #[test]
    fn link_seq_change_fails_outer_aead() {
        let dek = dummy_dek();
        let sealed = seal_av_chunk(
            b"x",
            &dummy_transit(),
            b"link",
            42,
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        let r = open_av_chunk(&sealed, &dummy_transit(), b"link", 43, &dek);
        assert!(matches!(r, Err(RealtimeAvError::OuterAead(_))));
    }

    /// Wire codec round-trips through bytes — header + body
    /// preserved. New (v3.8.0) wire shape including the codec+layer
    /// block.
    #[test]
    fn wire_round_trip() {
        let dek = dummy_dek();
        let sealed = seal_av_chunk(
            b"hello, mesh",
            &dummy_transit(),
            b"link",
            7,
            &dek,
            StreamId([0xAB; 32]),
            Epoch(0x1234_5678_9ABC_DEF0),
            ChunkSeq(0x7654_3210),
            CODEC_AV1_SVC,
            ChunkLayer {
                spatial: 2,
                temporal: 3,
                quality: 1,
            },
        )
        .expect("seal");
        let wire = sealed.to_bytes();
        let parsed = SealedAvChunk::from_bytes(&wire).expect("parse");
        assert_eq!(parsed.stream_id, sealed.stream_id);
        assert_eq!(parsed.epoch, sealed.epoch);
        assert_eq!(parsed.chunk_seq, sealed.chunk_seq);
        assert_eq!(parsed.codec_id, CODEC_AV1_SVC);
        assert_eq!(
            parsed.layer,
            ChunkLayer {
                spatial: 2,
                temporal: 3,
                quality: 1,
            }
        );
        assert_eq!(
            parsed.double_sealed_ciphertext,
            sealed.double_sealed_ciphertext
        );
        // And the parsed form opens identically.
        let opened = open_av_chunk(&parsed, &dummy_transit(), b"link", 7, &dek).expect("open");
        assert_eq!(opened, b"hello, mesh");
    }

    /// `AEAD_TAG_LEN` is what `ciris_crypto::aes_gcm` actually appends: an
    /// empty plaintext seals to exactly one tag, and a double seal of it to
    /// exactly `MIN_DOUBLE_SEALED_LEN`.
    #[test]
    fn aead_tag_len_matches_the_live_seal() {
        let inner = aes_gcm::encrypt(&[1u8; 32], &[2u8; 12], b"").expect("seal");
        assert_eq!(inner.len(), AEAD_TAG_LEN);
        let sealed = seal_av_chunk(
            b"",
            &dummy_transit(),
            b"link",
            0,
            &dummy_dek(),
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("seal");
        assert_eq!(sealed.double_sealed_ciphertext.len(), MIN_DOUBLE_SEALED_LEN);
        // The shortest genuine chunk parses and opens.
        let parsed = SealedAvChunk::from_bytes(&sealed.to_bytes()).expect("parse");
        assert!(open_av_chunk(&parsed, &dummy_transit(), b"link", 0, &dummy_dek()).is_ok());
    }

    /// CIRISConstitution#173 — a ciphertext shorter than the two tags is
    /// refused at parse, and a relay refuses an inner ciphertext shorter than
    /// one tag instead of forwarding it.
    #[test]
    fn tagless_ciphertext_refused_at_its_layer() {
        let header = CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN;
        for extra in [0, 1, MIN_DOUBLE_SEALED_LEN - 1] {
            let wire = vec![0u8; header + extra];
            assert!(matches!(
                SealedAvChunk::from_bytes(&wire),
                Err(RealtimeAvError::WireTooShort { need, .. })
                    if need == header + MIN_DOUBLE_SEALED_LEN
            ));
        }
        let short_inner = inner_sealed_from_parts(
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
            vec![0u8; AEAD_TAG_LEN - 1],
        );
        let sealed = seal_av_outer(&short_inner, &dummy_transit(), b"link", 0).expect("outer");
        assert!(matches!(
            open_av_outer(&sealed, &dummy_transit(), b"link", 0),
            Err(RealtimeAvError::InnerTooShort { got, need: AEAD_TAG_LEN })
                if got == AEAD_TAG_LEN - 1
        ));
    }

    /// Truncated wire input refused cleanly. v4.6.1 (Codex P1)
    /// requires the v3.8.0+ header+codec+layer shape — minimum 52
    /// bytes — so anything below that is now WireTooShort.
    #[test]
    fn wire_too_short_refused() {
        let r = SealedAvChunk::from_bytes(&[0u8; 47]);
        assert!(matches!(
            r,
            Err(RealtimeAvError::WireTooShort { got: 47, need: 52 })
        ));
        // Boundary: 51 bytes is also too short post v4.6.1.
        let r = SealedAvChunk::from_bytes(&[0u8; 51]);
        assert!(matches!(
            r,
            Err(RealtimeAvError::WireTooShort { got: 51, need: 52 })
        ));
    }

    /// Inner nonce determinism — same (stream, epoch, seq) → same
    /// nonce. This is the property that lets a fresh listener join
    /// mid-stream and decrypt cached chunks.
    #[test]
    fn inner_nonce_is_deterministic() {
        let n1 = derive_inner_nonce(StreamId([1; 32]), Epoch(5), ChunkSeq(99));
        let n2 = derive_inner_nonce(StreamId([1; 32]), Epoch(5), ChunkSeq(99));
        assert_eq!(n1, n2);
        // And different inputs → different nonces.
        let n3 = derive_inner_nonce(StreamId([1; 32]), Epoch(5), ChunkSeq(100));
        assert_ne!(n1, n3);
        let n4 = derive_inner_nonce(StreamId([2; 32]), Epoch(5), ChunkSeq(99));
        assert_ne!(n1, n4);
    }

    /// CIRISEdge#846 — `chunk_seq` past the epoch's `u32` counter space is
    /// refused, never truncated (the sender rolls the epoch first).
    #[test]
    fn chunk_seq_past_u32_is_refused_not_truncated() {
        let dek = dummy_dek();
        let past = ChunkSeq(u64::from(u32::MAX) + 1);
        let r = seal_av_inner(
            b"x",
            &dek,
            dummy_stream(),
            Epoch(0),
            past,
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        );
        assert!(
            matches!(r, Err(RealtimeAvError::ChunkSeqBeyondEpoch { chunk_seq }) if chunk_seq == past.0)
        );
        seal_av_inner(
            b"x",
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(u64::from(u32::MAX)),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("u32::MAX is in range");
    }

    /// EpochDek Debug output redacts the bytes — no accidental log leaks.
    #[test]
    fn epoch_dek_debug_redacted() {
        let dek = EpochDek::from_bytes([42u8; 32]);
        let s = format!("{dek:?}");
        assert!(s.contains("<redacted"), "DEK leaked in Debug: {s}");
    }

    /// Acceptance criterion 3 — reachability drives fan-out. A
    /// participant whose ratio falls below the threshold is dropped
    /// from the plan.
    #[test]
    fn fanout_drops_unreachable_participants() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        // Alice — clean reachable history (10/10 success).
        for _ in 0..10 {
            tracker.record_attempt("alice", transport_id, AttemptOutcome::SendSuccess);
        }
        // Bob — flaky (3/10 success).
        for _ in 0..3 {
            tracker.record_attempt("bob", transport_id, AttemptOutcome::SendSuccess);
        }
        for _ in 0..7 {
            tracker.record_attempt(
                "bob",
                transport_id,
                AttemptOutcome::SendFailure {
                    error_class: "timeout".into(),
                },
            );
        }
        // Carol — unknown (no recorded attempts).
        let participants = vec![
            MeshParticipant::new("alice".into(), b"link-A".to_vec()),
            MeshParticipant::new("bob".into(), b"link-B".to_vec()),
            MeshParticipant::new("carol".into(), b"link-C".to_vec()),
        ];
        let plan = RealtimeFanout::plan(&participants, &tracker, transport_id, REALTIME_MIN_RATIO);
        let ids: Vec<&str> = plan.iter().map(|p| p.peer_key_id.as_str()).collect();
        assert_eq!(ids, vec!["alice"], "only alice meets REALTIME_MIN_RATIO");
    }

    /// #122 fan-out split: composing `seal_av_inner` + `seal_av_outer`
    /// produces byte-identical wire to `seal_av_chunk` for the same
    /// inputs. Load-bearing — guarantees the optimization is a pure
    /// compute-side change with zero wire-format implication.
    #[test]
    fn inner_outer_split_matches_single_chunk_wire() {
        let plaintext = b"frame bytes";
        let dek = dummy_dek();
        let stream = dummy_stream();
        let epoch = Epoch(7);
        let cseq = ChunkSeq(99);
        let transit = dummy_transit();
        let link = b"link-A";
        let lseq = 42u64;
        let codec = CODEC_AV1_SVC;
        let layer = ChunkLayer {
            spatial: 1,
            temporal: 2,
            quality: 0,
        };

        let single = seal_av_chunk(
            plaintext, &transit, link, lseq, &dek, stream, epoch, cseq, codec, layer,
        )
        .expect("single");
        let inner =
            seal_av_inner(plaintext, &dek, stream, epoch, cseq, codec, layer).expect("inner");
        let split = seal_av_outer(&inner, &transit, link, lseq).expect("outer");

        assert_eq!(single.stream_id, split.stream_id);
        assert_eq!(single.epoch, split.epoch);
        assert_eq!(single.chunk_seq, split.chunk_seq);
        assert_eq!(single.codec_id, split.codec_id);
        assert_eq!(single.layer, split.layer);
        assert_eq!(
            single.double_sealed_ciphertext, split.double_sealed_ciphertext,
            "fan-out split changed the wire bytes"
        );
    }

    /// #122 fan-out: ONE `seal_av_inner` + N `seal_av_outer` calls for
    /// distinct Links each produce a sealed chunk that opens correctly
    /// on its own Link — exactly mirroring N independent
    /// `seal_av_chunk` calls.
    #[test]
    fn inner_once_outer_n_fanout_opens_per_link() {
        let plaintext = b"mesh frame";
        let dek = dummy_dek();
        let stream = dummy_stream();
        let epoch = Epoch(3);
        let cseq = ChunkSeq(10);
        let transit = dummy_transit();

        let inner = seal_av_inner(
            plaintext,
            &dek,
            stream,
            epoch,
            cseq,
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("inner");
        let links: Vec<(&[u8], u64)> = vec![
            (b"link-A", 100),
            (b"link-B", 200),
            (b"link-C", 300),
            (b"link-D", 400),
        ];
        for (link_id, link_seq) in links {
            let sealed = seal_av_outer(&inner, &transit, link_id, link_seq).expect("outer");
            // Each per-Link wire opens with the matching Link state.
            let opened = open_av_chunk(&sealed, &transit, link_id, link_seq, &dek).expect("open");
            assert_eq!(opened, plaintext);
            // And refuses on a different Link's state — outer nonce
            // is per-Link.
            let r = open_av_chunk(&sealed, &transit, b"link-X", link_seq, &dek);
            assert!(matches!(r, Err(RealtimeAvError::OuterAead(_))));
        }
    }

    /// #122 — the InnerSealed accessor surface preserves the chunk
    /// header so a caller can route the inner ciphertext through
    /// app-level logic (cache, repartition) before applying the
    /// per-Link outer seal.
    #[test]
    fn inner_sealed_header_accessors() {
        let dek = dummy_dek();
        let stream = StreamId([0xAB; 32]);
        let epoch = Epoch(0xDEAD_BEEF);
        let cseq = ChunkSeq(0x00C0_FFEE);
        let layer = ChunkLayer {
            spatial: 1,
            temporal: 2,
            quality: 3,
        };
        let inner =
            seal_av_inner(b"x", &dek, stream, epoch, cseq, CODEC_AV1_SVC, layer).expect("inner");
        assert_eq!(inner.stream_id(), stream);
        assert_eq!(inner.epoch(), epoch);
        assert_eq!(inner.chunk_seq(), cseq);
        assert_eq!(inner.codec_id(), CODEC_AV1_SVC);
        assert_eq!(inner.layer(), layer);
        assert!(!inner.inner_ciphertext().is_empty());
    }

    /// Threshold tunability — a stricter threshold (0.9) drops bob
    /// even if bob was at 0.5 exactly.
    #[test]
    fn fanout_threshold_tunable() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        // 5/10 success — exactly the default threshold.
        for _ in 0..5 {
            tracker.record_attempt("bob", transport_id, AttemptOutcome::SendSuccess);
        }
        for _ in 0..5 {
            tracker.record_attempt(
                "bob",
                transport_id,
                AttemptOutcome::SendFailure {
                    error_class: "x".into(),
                },
            );
        }
        let participants = vec![MeshParticipant::new("bob".into(), b"l".to_vec())];
        // At default threshold, bob is in.
        let plan_default =
            RealtimeFanout::plan(&participants, &tracker, transport_id, REALTIME_MIN_RATIO);
        assert_eq!(plan_default.len(), 1);
        // At 0.9, bob is out.
        let plan_strict = RealtimeFanout::plan(&participants, &tracker, transport_id, 0.9);
        assert!(plan_strict.is_empty());
    }

    // ─── CIRISEdge#128 — codec + per-receiver layer policy ───────

    /// **v4.6.1 (Codex P1 fix)** — replaces the prior
    /// `from_bytes_accepts_v3_7_0_wire_shape` test that asserted the
    /// dead-code length-only fallback. v3.7.0-shape header-only wires
    /// (<52 bytes total) are now rejected with `WireTooShort`. The
    /// v3.8.0+ wire (header + codec + layer block, 52+ bytes) is the
    /// only accepted shape.
    ///
    /// Rationale: the prior fallback was structurally unreachable for
    /// any real v3.7.0 wire — real wires carry AES-GCM tag (≥16
    /// bytes) → ≥64 bytes total → always hit the v3.8.0+ branch →
    /// misparsed the first 4 ciphertext bytes as `codec_id` + layer.
    ///
    /// Length disambiguation — the read side requires at least
    /// [`CHUNK_CODEC_LAYER_LEN`] trailing bytes to interpret the
    /// codec+layer block. Any wire with `48 <= len <
    /// 48 + CHUNK_CODEC_LAYER_LEN` is treated as a v3.7.0 header-only
    /// wire (`codec_id = CODEC_OPAQUE` + `layer = ChunkLayer::BASE`)
    /// and the bytes 48.. are the (possibly empty) ciphertext.
    ///
    #[test]
    fn from_bytes_rejects_v3_7_0_header_only_shape_post_codex_fix() {
        // v4.6.1: header-only wires (no codec+layer block) MUST be
        // rejected with WireTooShort. This is the inverse of the
        // dead-code v3.7.0 compat branch.
        let mut header_only = Vec::new();
        header_only.extend_from_slice(&[0x42; 32]); // stream_id
        header_only.extend_from_slice(&0xDEAD_BEEF_u64.to_be_bytes()); // epoch
        header_only.extend_from_slice(&0xC0FF_EE12_u64.to_be_bytes()); // chunk_seq
        assert_eq!(header_only.len(), CHUNK_HEADER_LEN);

        match SealedAvChunk::from_bytes(&header_only) {
            Err(RealtimeAvError::WireTooShort { got, need }) => {
                assert_eq!(got, CHUNK_HEADER_LEN);
                assert_eq!(need, CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN);
            }
            other => panic!("expected WireTooShort, got {other:?}"),
        }

        // 49..51 bytes also rejected.
        for partial_len in 1..CHUNK_CODEC_LAYER_LEN {
            let mut partial = header_only.clone();
            partial.extend(std::iter::repeat_n(0x99u8, partial_len));
            assert!(matches!(
                SealedAvChunk::from_bytes(&partial),
                Err(RealtimeAvError::WireTooShort { .. })
            ));
        }
    }

    /// New-shape (v3.8.0) wire round-trips: write new → read new
    /// preserves codec_id + layer + ciphertext.
    #[test]
    fn v3_8_0_wire_round_trip_new_to_new() {
        let dek = dummy_dek();
        let layer = ChunkLayer {
            spatial: 1,
            temporal: 2,
            quality: 3,
        };
        let sealed = seal_av_chunk(
            b"new-shape payload",
            &dummy_transit(),
            b"link-X",
            17,
            &dek,
            StreamId([0x55; 32]),
            Epoch(0x0123_4567_89AB_CDEF),
            ChunkSeq(0x7654_3210),
            CODEC_JPEG_XS,
            layer,
        )
        .expect("seal");
        // The new wire is 4 bytes longer than the v3.7.0 wire for the
        // same plaintext.
        let wire = sealed.to_bytes();
        assert_eq!(
            wire.len(),
            CHUNK_HEADER_LEN + CHUNK_CODEC_LAYER_LEN + sealed.double_sealed_ciphertext.len()
        );
        // codec_id at byte 48, layer at 49..52.
        assert_eq!(wire[48], CODEC_JPEG_XS);
        assert_eq!(wire[49], 1);
        assert_eq!(wire[50], 2);
        assert_eq!(wire[51], 3);
        let parsed = SealedAvChunk::from_bytes(&wire).expect("parse");
        assert_eq!(parsed.codec_id, CODEC_JPEG_XS);
        assert_eq!(parsed.layer, layer);
        let opened = open_av_chunk(&parsed, &dummy_transit(), b"link-X", 17, &dek).expect("open");
        assert_eq!(opened, b"new-shape payload");
    }

    /// `ReceiverLayerPolicy::admits` truth table — BLINKING_DOT
    /// accepts only the base cell; UNCAPPED accepts everything; a
    /// custom policy accepts the prefix-closed cube and rejects
    /// outside.
    #[test]
    fn receiver_layer_policy_admits_truth_table() {
        let base = ChunkLayer::BASE;
        let mid = ChunkLayer {
            spatial: 1,
            temporal: 2,
            quality: 0,
        };
        let high = ChunkLayer {
            spatial: 2,
            temporal: 3,
            quality: 1,
        };

        // BLINKING_DOT — only the base cell admitted.
        assert!(ReceiverLayerPolicy::BLINKING_DOT.admits(base));
        assert!(!ReceiverLayerPolicy::BLINKING_DOT.admits(mid));
        assert!(!ReceiverLayerPolicy::BLINKING_DOT.admits(high));

        // UNCAPPED — everything admitted.
        assert!(ReceiverLayerPolicy::UNCAPPED.admits(base));
        assert!(ReceiverLayerPolicy::UNCAPPED.admits(mid));
        assert!(ReceiverLayerPolicy::UNCAPPED.admits(high));
        assert!(ReceiverLayerPolicy::UNCAPPED.admits(ChunkLayer {
            spatial: u8::MAX,
            temporal: u8::MAX,
            quality: u8::MAX,
        }));

        // Custom policy — prefix-closed cube up to (1, 2, 0).
        let custom = ReceiverLayerPolicy {
            max_spatial: 1,
            max_temporal: 2,
            max_quality: 0,
        };
        assert!(custom.admits(base));
        assert!(custom.admits(mid)); // exactly on the bound
        assert!(!custom.admits(high)); // spatial=2 > max_spatial=1
        assert!(!custom.admits(ChunkLayer {
            spatial: 0,
            temporal: 3,
            quality: 0,
        })); // temporal=3 > max_temporal=2
        assert!(!custom.admits(ChunkLayer {
            spatial: 0,
            temporal: 0,
            quality: 1,
        })); // quality=1 > max_quality=0
    }

    /// `seal_av_chunk` propagates `codec_id` + `layer` to the
    /// resulting [`SealedAvChunk`] without modification. They are
    /// clear metadata, not AEAD inputs.
    #[test]
    fn seal_av_chunk_propagates_codec_id_and_layer() {
        let dek = dummy_dek();
        let layer = ChunkLayer {
            spatial: 2,
            temporal: 1,
            quality: 3,
        };
        let sealed = seal_av_chunk(
            b"x",
            &dummy_transit(),
            b"link",
            0,
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_AV1_SVC,
            layer,
        )
        .expect("seal");
        assert_eq!(sealed.codec_id, CODEC_AV1_SVC);
        assert_eq!(sealed.layer, layer);

        // The inner-once / outer-N split must propagate identically.
        let inner = seal_av_inner(
            b"x",
            &dek,
            dummy_stream(),
            Epoch(0),
            ChunkSeq(0),
            CODEC_MDC,
            ChunkLayer {
                spatial: 0,
                temporal: 0,
                quality: 1,
            },
        )
        .expect("inner");
        assert_eq!(inner.codec_id(), CODEC_MDC);
        assert_eq!(inner.layer().quality, 1);
        let outer = seal_av_outer(&inner, &dummy_transit(), b"link", 0).expect("outer");
        assert_eq!(outer.codec_id, CODEC_MDC);
        assert_eq!(outer.layer.quality, 1);
    }

    /// Codec namespace constants reflect the CEG §10.5.8 slotting
    /// proposed in CIRISEdge#128. Locking the wire-byte values down so
    /// a future refactor doesn't silently renumber.
    #[test]
    fn codec_id_namespace_values_locked() {
        assert_eq!(CODEC_AV1_SVC, 0x01);
        assert_eq!(CODEC_JPEG_XS, 0x02);
        assert_eq!(CODEC_MDC, 0x03);
        assert_eq!(CODEC_OPAQUE, 0xFF);
    }

    // ─── CIRISEdge#128 (Layer 2 task A) — layer-aware fan-out ───
    //
    // `RealtimeFanout::plan_layered` filters by BOTH reachability and
    // per-participant `ReceiverLayerPolicy` against the chunk's
    // `ChunkLayer`. The tests below pin each leg of that AND
    // independently, and then the joint case.

    /// Build a participant with an explicit `layer_policy` — the new
    /// field is what `plan_layered` consults.
    fn participant_with_policy(
        peer_key_id: &str,
        link_id: &[u8],
        policy: ReceiverLayerPolicy,
    ) -> MeshParticipant {
        MeshParticipant {
            peer_key_id: peer_key_id.into(),
            link_id: link_id.to_vec(),
            layer_policy: policy,
        }
    }

    /// Record N successful + M failed attempts so a given peer's ratio
    /// becomes `N / (N + M)` on the supplied transport.
    fn record_ratio(
        tracker: &ReachabilityTracker,
        peer: &str,
        transport: TransportId,
        successes: u32,
        failures: u32,
    ) {
        for _ in 0..successes {
            tracker.record_attempt(peer, transport, AttemptOutcome::SendSuccess);
        }
        for _ in 0..failures {
            tracker.record_attempt(
                peer,
                transport,
                AttemptOutcome::SendFailure {
                    error_class: "x".into(),
                },
            );
        }
    }

    /// Reachability leg in isolation — alice reachable, bob unreachable,
    /// both `UNCAPPED` so the policy leg is a no-op. Only alice
    /// admitted.
    #[test]
    fn fanout_layered_drops_unreachable() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        // Alice — 10/10 success.
        record_ratio(&tracker, "alice", transport_id, 10, 0);
        // Bob — 1/10 success, well below default 0.5.
        record_ratio(&tracker, "bob", transport_id, 1, 9);
        let participants = vec![
            participant_with_policy("alice", b"link-A", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("bob", b"link-B", ReceiverLayerPolicy::UNCAPPED),
        ];
        let chunk_layer = ChunkLayer {
            spatial: 2,
            temporal: 2,
            quality: 2,
        };
        let admitted = RealtimeFanout::plan_layered(
            &participants,
            chunk_layer,
            &tracker,
            transport_id,
            REALTIME_MIN_RATIO,
        );
        let ids: Vec<&str> = admitted.iter().map(|p| p.peer_key_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["alice"],
            "bob is unreachable so plan_layered must drop bob"
        );
    }

    /// Policy leg in isolation — both reachable, alice `UNCAPPED`,
    /// bob `BLINKING_DOT`; chunk above (0, 0, 0). Only alice admitted.
    #[test]
    fn fanout_layered_drops_by_policy() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        record_ratio(&tracker, "alice", transport_id, 10, 0);
        record_ratio(&tracker, "bob", transport_id, 10, 0);
        let participants = vec![
            participant_with_policy("alice", b"link-A", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("bob", b"link-B", ReceiverLayerPolicy::BLINKING_DOT),
        ];
        let chunk_layer = ChunkLayer {
            spatial: 2,
            temporal: 2,
            quality: 2,
        };
        let admitted = RealtimeFanout::plan_layered(
            &participants,
            chunk_layer,
            &tracker,
            transport_id,
            REALTIME_MIN_RATIO,
        );
        let ids: Vec<&str> = admitted.iter().map(|p| p.peer_key_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["alice"],
            "bob's BLINKING_DOT policy refuses spatial=2 chunk"
        );
    }

    /// Joint case — alice reachable + UNCAPPED, bob reachable but
    /// BLINKING_DOT, carol unreachable but UNCAPPED. Only alice
    /// admitted (the other two are dropped by exactly one leg each).
    #[test]
    fn fanout_layered_drops_by_both() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        record_ratio(&tracker, "alice", transport_id, 10, 0);
        record_ratio(&tracker, "bob", transport_id, 10, 0);
        // Carol — unreachable (no recorded attempts).
        let participants = vec![
            participant_with_policy("alice", b"link-A", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("bob", b"link-B", ReceiverLayerPolicy::BLINKING_DOT),
            participant_with_policy("carol", b"link-C", ReceiverLayerPolicy::UNCAPPED),
        ];
        let chunk_layer = ChunkLayer {
            spatial: 1,
            temporal: 1,
            quality: 0,
        };
        let admitted = RealtimeFanout::plan_layered(
            &participants,
            chunk_layer,
            &tracker,
            transport_id,
            REALTIME_MIN_RATIO,
        );
        let ids: Vec<&str> = admitted.iter().map(|p| p.peer_key_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["alice"],
            "joint reachability AND policy filter — only alice survives both legs"
        );
    }

    /// `ChunkLayer::BASE` (0, 0, 0) is admitted by every policy
    /// including `BLINKING_DOT` per the `admits` truth table. All
    /// reachable participants receive a BASE chunk, even those with
    /// the most restrictive policy.
    #[test]
    fn fanout_layered_blinking_dot_admitted_everywhere() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        record_ratio(&tracker, "alice", transport_id, 10, 0);
        record_ratio(&tracker, "bob", transport_id, 10, 0);
        record_ratio(&tracker, "carol", transport_id, 10, 0);
        let participants = vec![
            participant_with_policy("alice", b"link-A", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("bob", b"link-B", ReceiverLayerPolicy::BLINKING_DOT),
            participant_with_policy(
                "carol",
                b"link-C",
                ReceiverLayerPolicy {
                    max_spatial: 0,
                    max_temporal: 0,
                    max_quality: 0,
                },
            ),
        ];
        let admitted = RealtimeFanout::plan_layered(
            &participants,
            ChunkLayer::BASE,
            &tracker,
            transport_id,
            REALTIME_MIN_RATIO,
        );
        let ids: Vec<&str> = admitted.iter().map(|p| p.peer_key_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["alice", "bob", "carol"],
            "BASE chunk admitted by every policy (BLINKING_DOT included)"
        );
    }

    /// `ReceiverLayerPolicy::UNCAPPED` admits every layer the codec
    /// produces, so `plan_layered` with all participants UNCAPPED
    /// reduces to `plan` for the same reachability inputs — modulo
    /// `chunk_layer`, which is irrelevant when every policy is
    /// UNCAPPED.
    #[test]
    fn fanout_layered_uncapped_admits_everything() {
        let tracker = ReachabilityTracker::new(60);
        let transport_id = TransportId("reticulum");
        record_ratio(&tracker, "alice", transport_id, 10, 0);
        record_ratio(&tracker, "bob", transport_id, 1, 9); // below threshold
        record_ratio(&tracker, "dave", transport_id, 10, 0);
        // Erin — no history, must be excluded (cold peer rule).
        let participants = vec![
            participant_with_policy("alice", b"link-A", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("bob", b"link-B", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("dave", b"link-D", ReceiverLayerPolicy::UNCAPPED),
            participant_with_policy("erin", b"link-E", ReceiverLayerPolicy::UNCAPPED),
        ];

        // Walk a representative cross-section of layer cells; the
        // admitted set must be invariant in `chunk_layer` when every
        // participant is UNCAPPED.
        let layer_cells = [
            ChunkLayer::BASE,
            ChunkLayer {
                spatial: 2,
                temporal: 3,
                quality: 1,
            },
            ChunkLayer {
                spatial: u8::MAX,
                temporal: u8::MAX,
                quality: u8::MAX,
            },
        ];
        let plan_baseline =
            RealtimeFanout::plan(&participants, &tracker, transport_id, REALTIME_MIN_RATIO);
        let baseline_ids: Vec<&str> = plan_baseline
            .iter()
            .map(|p| p.peer_key_id.as_str())
            .collect();
        for chunk_layer in layer_cells {
            let admitted = RealtimeFanout::plan_layered(
                &participants,
                chunk_layer,
                &tracker,
                transport_id,
                REALTIME_MIN_RATIO,
            );
            let ids: Vec<&str> = admitted.iter().map(|p| p.peer_key_id.as_str()).collect();
            assert_eq!(
                ids, baseline_ids,
                "UNCAPPED-everywhere plan_layered must equal plan at layer {chunk_layer:?}"
            );
        }
    }
}
