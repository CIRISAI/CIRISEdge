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
//! # Order of use at a promotion
//!
//! Call [`LinkSeal::rekey`] when the new keys exist. The responder seals the
//! promotion message under the old keys first, then calls `rekey`. The
//! initiator calls `rekey` when the promotion message arrives, then seals its
//! confirmation under the new phase.

use ciris_crypto_v23::transit::{seal_frame, FrameError, FrameOpener, OpenOutcome, SEAL_OVERHEAD};
use zeroize::Zeroizing;

pub use ciris_crypto_v23::transit::Lane;

use super::handshake::{LinkId, Role, SessionKeys};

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
    /// The stable telemetry token, prefixed `link_seal_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Truncated => "link_seal_truncated",
            Self::V1Refused => "link_seal_v1_refused",
            Self::VersionUnsupported => "link_seal_version_unsupported",
            Self::UnknownPhase => "link_seal_unknown_phase",
            Self::PhaseBeforePromotion => "link_seal_phase_before_promotion",
            Self::OpenFailed => "link_seal_open_failed",
            Self::AlreadyPromoted => "link_seal_already_promoted",
            Self::BadPhase => "link_seal_bad_phase",
            Self::Replayed => "link_seal_replayed",
            Self::StalePhase => "link_seal_stale_phase",
            Self::CounterExhausted => "link_seal_counter_exhausted",
            Self::FrameTooLarge => "link_seal_frame_too_large",
            Self::PlaintextTooLarge => "link_seal_plaintext_too_large",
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

const fn lane_index(lane: Lane) -> usize {
    lane.as_u8() as usize - 1
}

/// The seal of one keyed link: both directions, all lanes, all phases.
pub struct LinkSeal {
    link_id: [u8; 16],
    send0: Zeroizing<[u8; 32]>,
    send1: Option<Zeroizing<[u8; 32]>>,
    role: Role,
    /// The next counter per lane, `None` once spent.
    next: [Option<u64>; LANES],
    opener: FrameOpener,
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
            role,
            next: [Some(0); LANES],
            opener: FrameOpener::from_session_keys(role, keys, &link_id.0),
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
        if plaintext.len().saturating_add(SEAL_OVERHEAD) > self.max_frame {
            return Err(SealError::PlaintextTooLarge);
        }
        let i = lane_index(lane);
        let counter = match self.next[i] {
            // `u64::MAX` is never used, so the increment below cannot wrap.
            Some(c) if c < u64::MAX => c,
            _ => {
                self.next[i] = None;
                return Err(SealError::CounterExhausted);
            }
        };
        self.next[i] = Some(counter + 1);
        let (key, phase) = match &self.send1 {
            Some(k) => (k, PHASE_PROMOTED),
            None => (&self.send0, 0),
        };
        Ok(seal_frame(
            key,
            &self.link_id,
            lane,
            phase,
            counter,
            plaintext,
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
        self.send1 = Some(Zeroizing::new(*new_keys.seal_key(self.role)));
        Ok(())
    }

    /// Drop phase 0's open key on every lane. Call it when the handshake
    /// budget after a promotion has run out. Before a promotion it does
    /// nothing.
    pub fn retire_previous(&mut self) {
        self.opener.retire_phase0();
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
