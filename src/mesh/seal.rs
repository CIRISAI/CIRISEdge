//! The per-frame seal on a keyed link.
//!
//! This wraps verify's reference seal frame, version 0x02 with key phases
//! (`ciris_crypto::transit::{seal_frame, FrameOpener}`, v23.8.0), so the rest
//! of the library never touches a key. Nothing here is a new construction:
//! the frame layout, the nonce, the associated data, the key derivation and
//! the replay window are the upstream's.
//!
//! ```text
//! frame = 0x02 | phase | counter u64_be | AES-256-GCM(k, nonce, aad, pt) | tag
//! ```
//!
//! # What the upstream defines, and what this adds
//!
//! - **Lanes** are the upstream's five ([`Lane`]): Channel, Resource, Request,
//!   Response, Datagram. They are not this library's to define.
//! - **Counters.** The upstream leaves the send counter to the caller. This
//!   wrapper keeps one strictly increasing counter per lane, starting at 0. The
//!   counter **continues across the phase change**, as the upstream requires,
//!   so it is per lane, not per lane per phase. The value `u64::MAX` is never
//!   used: [`LinkSeal::seal`] refuses first with
//!   [`SealError::CounterExhausted`].
//! - **Replay** is the upstream's: a 128-frame window per lane, shared by both
//!   phases, updated only for a frame whose tag verified. The upstream does not
//!   tell a repeat from a frame older than the window, so both are
//!   [`SealError::Replayed`]. The window is 128, not larger, because that is
//!   what the peer and the known answers define.
//! - **Phases.** [`LinkSeal::rekey`] installs phase 1 once. Sending uses the
//!   newest phase. The receiver keeps phase 0 until phase 1 is seen on a lane
//!   or [`LinkSeal::retire_previous`] runs.
//! - **Sizes.** The upstream opens into a buffer as long as the frame, so this
//!   wrapper refuses a frame over a fixed bound before any work
//!   ([`SealError::FrameTooLarge`]). Nothing is allocated from a length the
//!   frame merely claims: the frame has no length field.
//!
//! # Errors
//!
//! Most refusals mean close the link: [`SealError::closes_link`]. A replayed
//! frame and a stale-phase frame do not. They are late or repeated, not
//! forged, and the link survives them. A bad tag has one token whatever the
//! cause, so a peer learns nothing from which byte was wrong.
//!
//! # Streams
//!
//! A stream does not pass this seal: it would be refused once 128 frames had
//! passed it. It has the stream seal ([`LinkSeal::open_stream`],
//! [`LinkSeal::accept_stream`]; module `stream`), keyed from the same
//! direction keys. Its phase 0 is retired apart from the lanes'
//! ([`LinkSeal::retire_previous_streams`]): a lane is ordered, so a phase-1
//! frame says every phase-0 frame of that lane has arrived, and streams are
//! not.
//!
//! # Order of use at a promotion
//!
//! Call [`LinkSeal::rekey`] when the new keys exist. The responder seals the
//! promotion message under the old keys first, then calls `rekey`. The
//! initiator calls `rekey` when the promotion message arrives, then seals its
//! confirmation under the new phase.

use ciris_crypto::transit::link_stream::{
    link_carrier_key_from_session_keys, LinkStreamAcceptor, LinkStreamSender,
};
use ciris_crypto::transit::{seal_frame, FrameError, FrameOpener, OpenOutcome, SEAL_OVERHEAD};
use zeroize::Zeroizing;

mod stream;

use stream::StreamSeal;
pub use stream::{
    AcceptedStream, StreamOpener, StreamSealError, StreamSealer, StreamUnit, STREAM_META_MAX,
    STREAM_META_OVERHEAD, STREAM_RECORD_OVERHEAD, STREAM_SEALED_META_MAX, STREAM_UNIT_MAX,
};

pub use ciris_crypto::transit::Lane;

use super::handshake::{LinkId, Role, SessionKeys};

/// The bytes a sealed frame adds to its plaintext: version, phase, counter and
/// tag.
pub const SEAL_FRAME_OVERHEAD: usize = SEAL_OVERHEAD;

/// The default largest frame accepted or produced, in bytes (4 MiB).
pub const DEFAULT_MAX_FRAME: usize = 4 * 1024 * 1024;

/// The key phase after a promotion.
pub const PHASE_PROMOTED: u8 = 1;

const LANES: usize = 5;

/// Every refusal of the seal. [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The frame is shorter than a header and a tag.
    #[error("link seal: frame truncated")]
    Truncated,
    /// A version 0x01 frame, refused after the cut.
    #[error("link seal: v1 frame refused")]
    V1Refused,
    /// A frame version other than 0x02.
    #[error("link seal: frame version unsupported")]
    VersionUnsupported,
    /// A phase byte of 2 or more.
    #[error("link seal: unknown key phase")]
    UnknownPhase,
    /// A phase-1 frame before this end was re-keyed.
    #[error("link seal: phase 1 before promotion")]
    PhaseBeforePromotion,
    /// The tag does not verify. One error for every cause.
    #[error("link seal: frame does not open")]
    OpenFailed,
    /// A second re-key. A link is promoted at most once.
    #[error("link seal: link already promoted")]
    AlreadyPromoted,
    /// A re-key to a phase other than 1.
    #[error("link seal: bad key phase")]
    BadPhase,
    /// The frame opened but repeats a counter in the window or is older.
    #[error("link seal: frame replayed")]
    Replayed,
    /// A phase-0 frame after phase 0 was retired. Late, not forged.
    #[error("link seal: stale key phase")]
    StalePhase,
    /// The lane's send counter is spent.
    #[error("link seal: counter exhausted")]
    CounterExhausted,
    /// A received frame over the size bound.
    #[error("link seal: frame too large")]
    FrameTooLarge,
    /// A plaintext that would seal to a frame over the size bound.
    #[error("link seal: plaintext too large")]
    PlaintextTooLarge,
}

impl SealError {
    /// The stable telemetry token, prefixed `seal_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Truncated => "seal_truncated",
            Self::V1Refused => "seal_v1_refused",
            Self::VersionUnsupported => "seal_version_unsupported",
            Self::UnknownPhase => "seal_unknown_phase",
            Self::PhaseBeforePromotion => "seal_phase_before_promotion",
            Self::OpenFailed => "seal_open_failed",
            Self::AlreadyPromoted => "seal_already_promoted",
            Self::BadPhase => "seal_bad_phase",
            Self::Replayed => "seal_replayed",
            Self::StalePhase => "seal_stale_phase",
            Self::CounterExhausted => "seal_counter_exhausted",
            Self::FrameTooLarge => "seal_frame_too_large",
            Self::PlaintextTooLarge => "seal_plaintext_too_large",
        }
    }

    /// Whether the caller closes the link on this error. A replayed frame, a
    /// stale-phase frame and an oversize plaintext leave it open.
    #[must_use]
    pub const fn closes_link(&self) -> bool {
        !matches!(
            self,
            Self::Replayed | Self::StalePhase | Self::PlaintextTooLarge
        )
    }
}

impl From<FrameError> for SealError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Truncated => Self::Truncated,
            FrameError::V1Refused => Self::V1Refused,
            FrameError::VersionUnsupported => Self::VersionUnsupported,
            FrameError::UnknownPhase => Self::UnknownPhase,
            FrameError::PhaseBeforePromotion => Self::PhaseBeforePromotion,
            FrameError::AlreadyPromoted => Self::AlreadyPromoted,
            // `OpenFailed`, and any refusal the upstream adds later, read the
            // same to a peer.
            _ => Self::OpenFailed,
        }
    }
}

/// HKDF info of the per-hop media seal key.
const HOP_SEAL_INFO: &[u8] = b"CIRIS-E1-HOP-SEAL-V1";

/// A 32-byte per-hop media seal key. Zeroized on drop; its bytes are never
/// printed.
#[derive(Clone, PartialEq, Eq)]
pub struct HopKey(Zeroizing<[u8; 32]>);

impl HopKey {
    /// `HKDF-SHA256(ikm = k_dir, salt = link_id, info = "CIRIS-E1-HOP-SEAL-V1",
    /// L = 32)`.
    fn derive(k_dir: &[u8; 32], link_id: &[u8; 16]) -> Self {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&link_id[..]), &k_dir[..]);
        let mut out = Zeroizing::new([0u8; 32]);
        // 32 bytes is within HKDF-SHA256's output bound, so this cannot fail.
        if hk.expand(HOP_SEAL_INFO, &mut out[..]).is_err() {
            out.fill(0);
        }
        Self(out)
    }

    /// The key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for HopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HopKey(..)")
    }
}

/// The per-hop media keys of one link at one phase. See
/// [`LinkSeal::hop_keys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopKeys {
    /// For what this end sends.
    pub seal: HopKey,
    /// For what this end receives.
    pub open: HopKey,
    /// The previous phase's open key, until retired.
    pub open_previous: Option<HopKey>,
    /// The key phase these keys belong to.
    pub phase: u8,
}

/// Why [`LinkSeal::seal_with`] did not send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealWithError<E> {
    /// The seal refused.
    Seal(SealError),
    /// The send closure refused. No counter was consumed.
    Send(E),
}

const fn lane_index(lane: Lane) -> usize {
    lane.as_u8() as usize - 1
}

/// The seal of one keyed link: both directions, all lanes, all phases.
pub struct LinkSeal {
    link_id: [u8; 16],
    send0: Zeroizing<[u8; 32]>,
    send1: Option<Zeroizing<[u8; 32]>>,
    /// The direction keys this end OPENS under, by phase. Kept only so the
    /// per-hop media key can be derived inside the seal.
    open0: Zeroizing<[u8; 32]>,
    open1: Option<Zeroizing<[u8; 32]>>,
    /// Whether phase 0's open key is still held after a promotion.
    open0_held: bool,
    role: Role,
    /// The next counter per lane, `None` once spent.
    next: [Option<u64>; LANES],
    opener: FrameOpener,
    /// The seal of the link's streams, both directions.
    streams: StreamSeal,
    /// The key the carrier puts under its own stream packets, of the newest
    /// phase ([`Self::stream_carrier_key`]).
    carrier: Zeroizing<[u8; 32]>,
    max_frame: usize,
}

impl std::fmt::Debug for LinkSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSeal")
            .field("role", &self.role)
            .field("phase", &self.phase())
            .finish_non_exhaustive()
    }
}

impl LinkSeal {
    /// Build the seal from the handshake's phase-0 keys.
    #[must_use]
    pub fn new(keys: &SessionKeys, role: Role, link_id: LinkId) -> Self {
        Self {
            link_id: link_id.0,
            send0: Zeroizing::new(*keys.seal_key(role)),
            send1: None,
            open0: Zeroizing::new(*keys.open_key(role)),
            open1: None,
            open0_held: true,
            role,
            next: [Some(0); LANES],
            opener: FrameOpener::from_session_keys(role, keys, &link_id.0),
            streams: StreamSeal::new(
                LinkStreamSender::from_session_keys(role, keys, &link_id.0),
                LinkStreamAcceptor::from_session_keys(role, keys, &link_id.0),
            ),
            carrier: link_carrier_key_from_session_keys(keys, &link_id.0),
            max_frame: DEFAULT_MAX_FRAME,
        }
    }

    /// A seal from known direction keys, for known-answer tests only: this
    /// end seals under `seal_dir` and opens under `open_dir`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_direction_keys_for_test(
        seal_dir: [u8; 32],
        open_dir: [u8; 32],
        link_id: LinkId,
    ) -> Self {
        let (i2r, r2i) = (seal_dir, open_dir);
        Self {
            link_id: link_id.0,
            send0: Zeroizing::new(seal_dir),
            send1: None,
            open0: Zeroizing::new(open_dir),
            open1: None,
            open0_held: true,
            role: Role::Initiator,
            next: [Some(0); LANES],
            opener: FrameOpener::new(Role::Initiator, &i2r, &r2i, &link_id.0),
            streams: StreamSeal::new(
                LinkStreamSender::new(Role::Initiator, &i2r, &r2i, &link_id.0),
                LinkStreamAcceptor::new(Role::Initiator, &i2r, &r2i, &link_id.0),
            ),
            carrier: ciris_crypto::transit::link_stream::link_carrier_key(&i2r, &r2i, &link_id.0),
            max_frame: DEFAULT_MAX_FRAME,
        }
    }

    /// Change the frame size bound (default [`DEFAULT_MAX_FRAME`]).
    #[must_use]
    pub fn with_max_frame(mut self, max_frame: usize) -> Self {
        self.max_frame = max_frame;
        self
    }

    /// The phase this end sends under: 0, or 1 after [`Self::rekey`].
    #[must_use]
    pub fn phase(&self) -> u8 {
        u8::from(self.send1.is_some())
    }

    /// Seal one frame on `lane` under the newest phase.
    ///
    /// # Errors
    /// [`SealError::CounterExhausted`] before a counter could wrap, and
    /// [`SealError::PlaintextTooLarge`].
    pub fn seal(&mut self, lane: Lane, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let (frame, counter) = self.build(lane, plaintext)?;
        self.next[lane_index(lane)] = Some(counter + 1);
        Ok(frame)
    }

    /// Seal one frame on `lane` and hand it to `send`, and consume the
    /// counter only if `send` succeeds.
    ///
    /// For a layer that numbers its own units (a datagram's sequence): when
    /// `send` refuses, the frame never left the node, so its counter is
    /// reused and nothing is skipped. The caller holds the seal across the
    /// whole call, so the counter and the layer's sequence advance together.
    /// `send` MUST NOT have put the frame on the wire when it returns `Err`.
    ///
    /// # Errors
    /// [`SealWithError::Seal`] as [`Self::seal`]; [`SealWithError::Send`] with
    /// `send`'s own error.
    pub fn seal_with<T, E>(
        &mut self,
        lane: Lane,
        plaintext: &[u8],
        send: impl FnOnce(&[u8]) -> Result<T, E>,
    ) -> Result<T, SealWithError<E>> {
        let (frame, counter) = self.build(lane, plaintext).map_err(SealWithError::Seal)?;
        let out = send(&frame).map_err(SealWithError::Send)?;
        self.next[lane_index(lane)] = Some(counter + 1);
        Ok(out)
    }

    /// The next frame on `lane`, and the counter it used. Consumes nothing.
    fn build(&mut self, lane: Lane, plaintext: &[u8]) -> Result<(Vec<u8>, u64), SealError> {
        if plaintext.len().saturating_add(SEAL_OVERHEAD) > self.max_frame {
            return Err(SealError::PlaintextTooLarge);
        }
        let i = lane_index(lane);
        let counter = match self.next[i] {
            // `u64::MAX` is never used, so the increment cannot wrap.
            Some(c) if c < u64::MAX => c,
            _ => {
                self.next[i] = None;
                return Err(SealError::CounterExhausted);
            }
        };
        let (key, phase) = match &self.send1 {
            Some(k) => (k, PHASE_PROMOTED),
            None => (&self.send0, 0),
        };
        Ok((
            seal_frame(key, &self.link_id, lane, phase, counter, plaintext),
            counter,
        ))
    }

    /// Open one frame received on `lane`.
    ///
    /// # Errors
    /// See [`SealError`] and [`SealError::closes_link`]. A bad tag is
    /// [`SealError::OpenFailed`] whatever the cause.
    pub fn open(&mut self, lane: Lane, frame: &[u8]) -> Result<Vec<u8>, SealError> {
        if frame.len() > self.max_frame {
            return Err(SealError::FrameTooLarge);
        }
        match self.opener.open(lane, frame)? {
            OpenOutcome::Plaintext(pt) => Ok(pt),
            OpenOutcome::DroppedStale => Err(SealError::StalePhase),
            OpenOutcome::DroppedReplay => Err(SealError::Replayed),
        }
    }

    /// Install the keys of a promotion as phase 1. Sending switches to them at
    /// once, counters continue, and phase 0 still opens until
    /// [`Self::retire_previous`] or until phase 1 is seen on a lane.
    ///
    /// # Errors
    /// [`SealError::BadPhase`] unless `phase` is 1, and
    /// [`SealError::AlreadyPromoted`] on a second call.
    pub fn rekey(&mut self, new_keys: &SessionKeys, phase: u8) -> Result<(), SealError> {
        if phase != PHASE_PROMOTED {
            return Err(SealError::BadPhase);
        }
        self.opener.promote_session_keys(new_keys)?;
        // The frame opener has just refused a second promotion, so this one is
        // the streams' first too.
        self.streams
            .promote(new_keys)
            .map_err(|_| SealError::AlreadyPromoted)?;
        self.send1 = Some(Zeroizing::new(*new_keys.seal_key(self.role)));
        self.open1 = Some(Zeroizing::new(*new_keys.open_key(self.role)));
        self.carrier = link_carrier_key_from_session_keys(new_keys, &self.link_id);
        Ok(())
    }

    /// The link's stream key: what the carrier puts under its own stream
    /// packets, beside its own key
    /// ([`LinkLayer::set_stream_key`](crate::mesh::link::LinkLayer::set_stream_key)).
    /// One key for both directions, made of both direction keys of the
    /// newest phase and the link's id (`CIRIS-E1-LINK-CARRIER-V1`), so it is the
    /// hybrid exchange's as this seal's own keys are. Both ends tell their
    /// carrier where this seal gets its keys: when the handshake's are
    /// installed and again at [`Self::rekey`], each time before a stream is
    /// opened or read.
    ///
    /// It keeps what the carrier says about a stream from a relay and from a
    /// forger: its number, how much of it came, its rank, that it was given
    /// up and the code. It is no seal of the contents: those are sealed
    /// here, one key a stream.
    #[must_use]
    pub fn stream_carrier_key(&self) -> Zeroizing<[u8; 32]> {
        self.carrier.clone()
    }

    /// Drop phase 0's open key on every lane. Call it when the handshake
    /// budget after a promotion has run out. Before a promotion it does
    /// nothing. It leaves the streams' phase 0: see
    /// [`Self::retire_previous_streams`].
    pub fn retire_previous(&mut self) {
        self.opener.retire_phase0();
        self.open0_held = false;
    }

    /// Seal the stream the carrier numbered `number`, which this end sends:
    /// its sealer, and its own meta `meta` sealed, to hand to the carrier as
    /// the stream's meta. It is sealed under the newest phase. A stream
    /// opened again is a new stream, with the carrier's new number.
    ///
    /// # Errors
    /// [`StreamSealError::OwnMetaTooLong`], which marks no number as used,
    /// and [`StreamSealError::NumberReused`]: the carrier gave a number this
    /// end sealed a stream under before.
    pub fn open_stream(
        &mut self,
        number: u64,
        meta: &[u8],
    ) -> Result<(StreamSealer, Vec<u8>), StreamSealError> {
        self.streams.open(number, meta)
    }

    /// Read the sealed meta of the stream the carrier numbered `number`,
    /// which the far end opened.
    ///
    /// # Errors
    /// See [`StreamSealError`] and [`StreamSealError::closes_link`]. A stream
    /// of a retired phase ([`StreamSealError::StalePhase`]) is dropped and
    /// the link lives on. A meta that names another number than `number`
    /// ([`StreamSealError::NumberMismatch`]) closes it.
    pub fn accept_stream(
        &mut self,
        number: u64,
        sealed_meta: &[u8],
    ) -> Result<AcceptedStream, StreamSealError> {
        self.streams.accept(number, sealed_meta)
    }

    /// Stop reading phase-0 streams. Call it one handshake budget after the
    /// promotion and not before: streams overtake one another, so a phase-1
    /// stream says nothing about the phase-0 streams still on their way.
    /// Before a promotion it does nothing.
    pub fn retire_previous_streams(&mut self) {
        self.streams.retire_previous();
    }

    /// Streams dropped as a stale phase.
    #[must_use]
    pub fn stream_stale_phase_count(&self) -> u64 {
        self.streams.stale_phase_count()
    }

    /// The per-hop media keys of this link, derived inside the seal so the
    /// direction keys never leave it. `seal` is for what this end sends, `open`
    /// for what it receives, both of the newest phase; `open_previous` is the
    /// previous phase's open key, held after a promotion until
    /// [`Self::retire_previous`], so chunks in flight across the promotion
    /// still open.
    #[must_use]
    pub fn hop_keys(&self) -> HopKeys {
        let (seal_dir, open_dir, phase) = match (&self.send1, &self.open1) {
            (Some(s), Some(o)) => (s, o, PHASE_PROMOTED),
            _ => (&self.send0, &self.open0, 0),
        };
        let open_previous = (self.open1.is_some() && self.open0_held)
            .then(|| HopKey::derive(&self.open0, &self.link_id));
        HopKeys {
            seal: HopKey::derive(seal_dir, &self.link_id),
            open: HopKey::derive(open_dir, &self.link_id),
            open_previous,
            phase,
        }
    }

    /// Frames dropped as a stale phase.
    #[must_use]
    pub fn stale_phase_count(&self) -> u64 {
        self.opener.seal_stale_phase()
    }

    /// Frames dropped by the replay window.
    #[must_use]
    pub fn replay_count(&self) -> u64 {
        self.opener.seal_dropped_replay()
    }
}

#[cfg(test)]
#[path = "seal/tests.rs"]
mod tests;
