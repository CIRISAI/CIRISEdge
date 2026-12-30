//! The media port of one link: unreliable datagrams under the link's seal.
//!
//! Media rides the layer's datagram path ([`LinkLayer::try_send_datagram`]),
//! sealed on the seal's Datagram lane, beside the reliable path that carries
//! rows. This module is self-contained over [`super::seal`] and the link-layer
//! trait: the peer driver builds one [`media_endpoint`] per link and drives it
//! with a few calls (see "Hook points").
//!
//! # Rules
//!
//! - **R1. Numbering order is wire order.** The seal and the layer share one
//!   lock ([`SharedSeal`]). A datagram is sealed and handed to the layer in
//!   ONE hold of it ([`LinkSeal::seal_with`]), so the seal counter and the
//!   layer's sequence advance together, even under many senders. Datagrams go
//!   to the layer untagged, so its scheduler keeps them in send order.
//! - **R2. Overload never closes a link.** A full inbound queue and a
//!   congested layer drop and count. When the layer refuses a datagram,
//!   NOTHING left the node and no seal counter was consumed, so the caller
//!   may reuse its own counters.
//! - **R3. The gate.** No datagram is sent or accepted until the link is
//!   attributed, and none while a key promotion is in flight
//!   ([`GateState`]). A datagram refused or received in those states is
//!   dropped by name and the link survives. Without it a responder that
//!   re-keys right after sealing its promotion message could send phase-1
//!   datagrams that overtake that message; the initiator would open them
//!   before its own re-key.
//! - **R4. The call cuts chunks at the fixed base budget**, whatever the path
//!   ([`BASE_PLAINTEXT`]), never at the current link's limit: a relay forwards
//!   a chunk unchanged onto links of any size. A link whose limit is below it
//!   cannot carry a call, and is refused by name
//!   ([`MediaPort::check_base_budget`]), never cut smaller.
//! - **R5. No fallback.** Media never moves onto the reliable channel. A
//!   refusal is the answer.
//!
//! # Nothing on the datagram lane closes the link
//!
//! Upstream's seal says every frame error closes the link. That is right for
//! the reliable lane and wrong here. A datagram is lossy by nature and a bad
//! one is cheap to inject, so every failure to open one (a bad tag, a
//! truncated or foreign frame, an unknown phase, a replay, a stale phase) is
//! counted and dropped, and the link lives. The link is closed only by the
//! reliable lane or by the layer.
//!
//! # Hook points for link bring-up
//!
//! The owner of the link builds the endpoint when the link is keyed, with the
//! link's [`SharedSeal`] (the same one its reliable path uses, so both share
//! the counters), and then:
//!
//! 1. **Keyed link, gate shut.** [`media_endpoint`] starts at
//!    [`GateState::Closed`].
//! 2. **Attributed with no promotion pending** (mutual mode at `Ready`, or
//!    `Attribution::Initiator` after `confirm_promotion`):
//!    `gate.set(GateState::Open)`.
//! 3. **A promotion starts** (the responder calls `promote`, the initiator
//!    gets the first part of the promotion message): `gate.set(GateState::Promoting)`.
//!    Re-key the shared seal through [`SharedSeal::rekey`] where the reliable
//!    path re-keys it. When the promotion is confirmed (`confirm_promotion`
//!    at the responder, the confirmation sent at the initiator),
//!    `gate.set(GateState::Open)`.
//! 4. **Link closed:** `gate.set(GateState::Closed)`.
//!
//! The datagram arm of the event loop calls [`MediaSink::on_datagram`] for each
//! [`Datagram`] of that link and ignores the outcome except for counting.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{mpsc, watch};

use super::handshake::SessionKeys;
use super::link::{Datagram, DatagramError, DatagramKind, LinkHandle, LinkLayer};
use super::seal::{
    AcceptedStream, HopKeys, Lane, LinkSeal, SealError, SealWithError, StreamSealError,
    StreamSealer,
};

/// Refusal token: a datagram before the link is attributed.
pub const BEFORE_ATTRIBUTED: &str = "mesh_media_before_attributed";
/// Refusal token: a datagram while a key promotion is in flight.
pub const DURING_PROMOTION: &str = "mesh_media_during_promotion";
/// Drop token: a datagram whose tag does not verify.
pub const OPEN_FAILED: &str = "mesh_media_open_failed";
/// Drop token: a datagram that is not a well-formed sealed frame.
pub const MALFORMED: &str = "mesh_media_malformed";
/// Drop token: a datagram that repeats a counter or is older than the window.
pub const REPLAYED: &str = "mesh_media_replayed";
/// Drop token: a datagram of a retired key phase.
pub const STALE_PHASE: &str = "mesh_media_stale_phase";
/// Drop token: the inbound media queue was full.
pub const IN_SHED: &str = "mesh_media_queue_full";
/// Refusal token: the layer had no room and nothing was sent.
pub const CONGESTED: &str = "mesh_media_congested";

/// Capacity of the inbound media queue of one link: an eighth of a second at the
/// rate a large frame is spread at ([`super::pace::VIDEO_SPREAD_BYTES`]), so a
/// call that is not run for a moment loses none of it.
pub const MEDIA_IN_CAPACITY: usize = 1_024;

/// The plaintext one datagram carries on a base-MTU link (datagram limit 427
/// less the 26-byte seal). A call cuts every chunk to fit this whatever the
/// current path (rule R4).
pub const BASE_PLAINTEXT: usize = 401;

/// The link's seal behind one lock, shared by the reliable path and the
/// datagram path so both advance the same counters.
///
/// Every call is synchronous and short; the guard is never held across an
/// await.
#[derive(Clone)]
pub struct SharedSeal {
    seal: Arc<Mutex<LinkSeal>>,
    phase: Arc<watch::Sender<u8>>,
    /// When this end was re-keyed, for the streams' phase 0.
    promoted_at: Arc<std::sync::OnceLock<tokio::time::Instant>>,
}

/// How long after a promotion a phase-0 stream is still read: one handshake
/// budget (CC 5.3.3.10). Streams overtake one another, so nothing that
/// arrives says the phase-0 streams have all come.
pub const STREAM_PHASE0_KEPT: std::time::Duration =
    std::time::Duration::from_millis(super::peer::DEFAULT_PROMOTION_TIMEOUT_MS);

impl std::fmt::Debug for SharedSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSeal { .. }")
    }
}

impl SharedSeal {
    /// Share a seal.
    #[must_use]
    pub fn new(seal: LinkSeal) -> Self {
        let (phase, _) = watch::channel(seal.phase());
        Self {
            seal: Arc::new(Mutex::new(seal)),
            phase: Arc::new(phase),
            promoted_at: Arc::default(),
        }
    }

    /// Run `f` with the seal locked. Do not await inside `f`. A change of
    /// key phase made inside `f` is announced to [`Self::phase_watch`].
    pub fn with<R>(&self, f: impl FnOnce(&mut LinkSeal) -> R) -> R {
        let mut guard = self.guard();
        let out = f(&mut guard);
        let phase = guard.phase();
        drop(guard);
        if phase != 0 {
            self.promoted_at.get_or_init(tokio::time::Instant::now);
        }
        self.phase.send_if_modified(|p| {
            let changed = *p != phase;
            *p = phase;
            changed
        });
        out
    }

    /// Install the keys of a promotion as phase 1 (see
    /// [`LinkSeal::rekey`]).
    ///
    /// # Errors
    /// As [`LinkSeal::rekey`].
    pub fn rekey(&self, new_keys: &SessionKeys, phase: u8) -> Result<(), SealError> {
        self.with(|s| s.rekey(new_keys, phase))
    }

    /// Seal the stream the carrier numbered `number`, which this end sends
    /// (see [`LinkSeal::open_stream`]).
    ///
    /// # Errors
    /// As [`LinkSeal::open_stream`].
    pub fn open_stream(
        &self,
        number: u64,
        meta: &[u8],
    ) -> Result<(StreamSealer, Vec<u8>), StreamSealError> {
        self.guard().open_stream(number, meta)
    }

    /// The link's stream key now (see [`LinkSeal::stream_carrier_key`]).
    #[must_use]
    pub fn stream_carrier_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        self.guard().stream_carrier_key()
    }

    /// Read the sealed meta of the stream the carrier numbered `number`,
    /// which the far end opened (see [`LinkSeal::accept_stream`]). Phase-0
    /// streams are read for [`STREAM_PHASE0_KEPT`] after the promotion and
    /// dropped as stale after.
    ///
    /// # Errors
    /// As [`LinkSeal::accept_stream`].
    pub fn accept_stream(
        &self,
        number: u64,
        sealed_meta: &[u8],
    ) -> Result<AcceptedStream, StreamSealError> {
        let retire = self
            .promoted_at
            .get()
            .is_some_and(|at| at.elapsed() >= STREAM_PHASE0_KEPT);
        let mut seal = self.guard();
        if retire {
            seal.retire_previous_streams();
        }
        seal.accept_stream(number, sealed_meta)
    }

    /// The per-hop media keys of the link now (see [`LinkSeal::hop_keys`]).
    #[must_use]
    pub fn hop_keys(&self) -> HopKeys {
        self.guard().hop_keys()
    }

    /// The key phase, as it changes. A call re-reads [`Self::hop_keys`] when
    /// this fires.
    #[must_use]
    pub fn phase_watch(&self) -> watch::Receiver<u8> {
        self.phase.subscribe()
    }

    fn guard(&self) -> MutexGuard<'_, LinkSeal> {
        self.seal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether media may flow on a link (rule R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    /// Not attributed yet, or the link is closed: no datagram is sent or
    /// accepted.
    Closed,
    /// Attributed, no promotion in flight.
    Open,
    /// A key promotion is in flight: no datagram is sent or accepted.
    Promoting,
}

/// The gate of one link, set by whoever drives the link's bring-up.
#[derive(Clone, Debug)]
pub struct MediaGate(Arc<AtomicU8>);

impl Default for MediaGate {
    fn default() -> Self {
        Self(Arc::new(AtomicU8::new(0)))
    }
}

impl MediaGate {
    /// Set the state.
    pub fn set(&self, state: GateState) {
        let v = match state {
            GateState::Closed => 0,
            GateState::Open => 1,
            GateState::Promoting => 2,
        };
        self.0.store(v, Ordering::Release);
    }

    /// The state now.
    #[must_use]
    pub fn state(&self) -> GateState {
        match self.0.load(Ordering::Acquire) {
            1 => GateState::Open,
            2 => GateState::Promoting,
            _ => GateState::Closed,
        }
    }
}

/// Why a datagram was not sent. On `NotReady`, `Congested`, `TooLarge` and
/// `Closed` NOTHING left the node and no seal counter was consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MediaSendError {
    /// The gate is shut: the link is not attributed, or a promotion is in
    /// flight.
    #[error("media: link not ready")]
    NotReady,
    /// The layer had no room now. Drop the unit.
    #[error("media: congested")]
    Congested,
    /// Over what one datagram carries on this link now.
    #[error("media: too large (max {max})")]
    TooLarge {
        /// The plaintext limit now.
        max: usize,
    },
    /// The link is closed, or the layer carries no datagrams.
    #[error("media: link closed")]
    Closed,
    /// The seal refused (for example its counter is spent).
    #[error("media: seal refused: {0}")]
    Seal(SealError),
}

impl MediaSendError {
    /// The stable telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::NotReady => "mesh_media_not_ready",
            Self::Congested => CONGESTED,
            Self::TooLarge { .. } => "mesh_media_too_large",
            Self::Closed => "mesh_media_closed",
            Self::Seal(_) => "mesh_media_seal_refused",
        }
    }
}

/// What the media port counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MediaCounters {
    /// Datagrams sent.
    pub sent: u64,
    /// Sends refused by the gate, before attribution.
    pub send_before_attributed: u64,
    /// Sends refused by the gate, during a promotion.
    pub send_during_promotion: u64,
    /// Sends the layer had no room for.
    pub congested: u64,
    /// Datagrams delivered to the inbound queue.
    pub delivered: u64,
    /// Received before attribution (dropped).
    pub before_attributed: u64,
    /// Received during a promotion (dropped).
    pub during_promotion: u64,
    /// Received with a tag that does not verify (dropped).
    pub open_failed: u64,
    /// Received that were not well-formed sealed frames (dropped).
    pub malformed: u64,
    /// Received repeating a counter, or too old (dropped).
    pub replayed: u64,
    /// Received under a retired key phase (dropped).
    pub stale_phase: u64,
    /// Opened but the inbound queue was full (dropped).
    pub in_shed: u64,
}

#[derive(Default)]
struct Stats {
    sent: AtomicU64,
    send_before_attributed: AtomicU64,
    send_during_promotion: AtomicU64,
    congested: AtomicU64,
    delivered: AtomicU64,
    before_attributed: AtomicU64,
    during_promotion: AtomicU64,
    open_failed: AtomicU64,
    malformed: AtomicU64,
    replayed: AtomicU64,
    stale_phase: AtomicU64,
    in_shed: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// The send side of one link's media.
#[derive(Clone)]
pub struct MediaPort {
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    gate: MediaGate,
    stats: Arc<Stats>,
}

impl std::fmt::Debug for MediaPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaPort")
            .field("link", &self.link)
            .field("gate", &self.gate.state())
            .finish_non_exhaustive()
    }
}

impl MediaPort {
    /// The plaintext room in one datagram now: the layer's datagram limit
    /// less the seal's overhead. `None` once the link is closed or when the
    /// layer has no datagrams.
    #[must_use]
    pub fn max_plaintext(&self) -> Option<usize> {
        self.layer
            .datagram_mtu(self.link)
            .map(|m| m.saturating_sub(super::seal::SEAL_FRAME_OVERHEAD))
    }

    /// Whether this link can carry a call: its limit is at least the fixed
    /// base budget ([`BASE_PLAINTEXT`], rule R4). A link below it is refused
    /// by name, never cut smaller.
    ///
    /// # Errors
    /// [`MediaSendError::TooLarge`] with the limit now, or
    /// [`MediaSendError::Closed`].
    pub fn check_base_budget(&self) -> Result<(), MediaSendError> {
        match self.max_plaintext() {
            None => Err(MediaSendError::Closed),
            Some(max) if max < BASE_PLAINTEXT => Err(MediaSendError::TooLarge { max }),
            Some(_) => Ok(()),
        }
    }

    /// Seal `plaintext` on the Datagram lane and hand it to the layer, both
    /// under one hold of the seal. Never waits. Returns the layer's sequence
    /// number, which equals the seal counter of this datagram.
    ///
    /// # Errors
    /// [`MediaSendError`]. On every error but `Seal` nothing left the node
    /// and no counter was consumed.
    pub fn try_send(&self, plaintext: &[u8]) -> Result<u32, MediaSendError> {
        self.try_send_as(plaintext, DatagramKind::Plain)
    }

    /// [`Self::try_send`], said to be of `kind` for the link layer's queue.
    /// The seal is the same; the kind is this node's word to its own layer
    /// and is written nowhere.
    ///
    /// # Errors
    /// As [`Self::try_send`].
    pub fn try_send_as(&self, plaintext: &[u8], kind: DatagramKind) -> Result<u32, MediaSendError> {
        match self.gate.state() {
            GateState::Open => {}
            GateState::Closed => {
                bump(&self.stats.send_before_attributed);
                return Err(MediaSendError::NotReady);
            }
            GateState::Promoting => {
                bump(&self.stats.send_during_promotion);
                return Err(MediaSendError::NotReady);
            }
        }
        let Some(max) = self.max_plaintext() else {
            return Err(MediaSendError::Closed);
        };
        if plaintext.len() > max {
            return Err(MediaSendError::TooLarge { max });
        }
        let sent = self.seal.with(|seal| {
            seal.seal_with(Lane::Datagram, plaintext, |frame| {
                self.layer.try_send_datagram_as(self.link, frame, kind)
            })
        });
        match sent {
            Ok(seq) => {
                bump(&self.stats.sent);
                Ok(seq)
            }
            Err(SealWithError::Seal(e)) => Err(MediaSendError::Seal(e)),
            Err(SealWithError::Send(DatagramError::Congested)) => {
                bump(&self.stats.congested);
                Err(MediaSendError::Congested)
            }
            Err(SealWithError::Send(DatagramError::TooLarge { max })) => {
                Err(MediaSendError::TooLarge {
                    max: max.saturating_sub(super::seal::SEAL_FRAME_OVERHEAD),
                })
            }
            Err(SealWithError::Send(DatagramError::Closed | DatagramError::Unsupported)) => {
                Err(MediaSendError::Closed)
            }
        }
    }

    /// What this link's media counted.
    #[must_use]
    pub fn counters(&self) -> MediaCounters {
        let s = &self.stats;
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        MediaCounters {
            sent: g(&s.sent),
            send_before_attributed: g(&s.send_before_attributed),
            send_during_promotion: g(&s.send_during_promotion),
            congested: g(&s.congested),
            delivered: g(&s.delivered),
            before_attributed: g(&s.before_attributed),
            during_promotion: g(&s.during_promotion),
            open_failed: g(&s.open_failed),
            malformed: g(&s.malformed),
            replayed: g(&s.replayed),
            stale_phase: g(&s.stale_phase),
            in_shed: g(&s.in_shed),
        }
    }

    /// Install the keys of a promotion on the link's shared seal, as the
    /// reliable path does ([`SharedSeal::rekey`]).
    ///
    /// # Errors
    /// As [`LinkSeal::rekey`].
    pub fn rekey(&self, new_keys: &SessionKeys, phase: u8) -> Result<(), SealError> {
        self.seal.rekey(new_keys, phase)
    }

    /// The gate of this link.
    #[must_use]
    pub fn gate(&self) -> &MediaGate {
        &self.gate
    }
}

/// One opened datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaIn {
    /// The layer's sequence number of the datagram.
    pub link_seq: u32,
    /// The plaintext.
    pub bytes: Vec<u8>,
}

/// What became of one received datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaOutcome {
    /// Opened and queued for the consumer.
    Delivered,
    /// Dropped, for this named reason. The link is untouched.
    Dropped(&'static str),
}

/// The receive side of one link's media: the datagram arm of the event loop
/// feeds it. Opening happens under the seal lock and never waits.
#[derive(Clone)]
pub struct MediaSink {
    seal: SharedSeal,
    gate: MediaGate,
    tx: mpsc::Sender<MediaIn>,
    stats: Arc<Stats>,
}

impl std::fmt::Debug for MediaSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MediaSink { .. }")
    }
}

impl MediaSink {
    /// A datagram of this link arrived.
    ///
    /// Gate first: before attribution or during a promotion it is dropped
    /// unopened by name (opening it could demand a phase this end has not
    /// installed). Then it is opened on the Datagram lane. Nothing here
    /// closes the link.
    pub fn on_datagram(&self, d: &Datagram) -> MediaOutcome {
        match self.gate.state() {
            GateState::Open => {}
            GateState::Closed => {
                bump(&self.stats.before_attributed);
                return MediaOutcome::Dropped(BEFORE_ATTRIBUTED);
            }
            GateState::Promoting => {
                bump(&self.stats.during_promotion);
                return MediaOutcome::Dropped(DURING_PROMOTION);
            }
        }
        let opened = self.seal.with(|s| s.open(Lane::Datagram, &d.bytes));
        let bytes = match opened {
            Ok(b) => b,
            Err(e) => return self.dropped(e),
        };
        let item = MediaIn {
            link_seq: d.seq,
            bytes,
        };
        if self.tx.try_send(item).is_ok() {
            bump(&self.stats.delivered);
            MediaOutcome::Delivered
        } else {
            bump(&self.stats.in_shed);
            MediaOutcome::Dropped(IN_SHED)
        }
    }

    fn dropped(&self, e: SealError) -> MediaOutcome {
        let (counter, token) = match e {
            SealError::OpenFailed => (&self.stats.open_failed, OPEN_FAILED),
            SealError::Replayed => (&self.stats.replayed, REPLAYED),
            SealError::StalePhase => (&self.stats.stale_phase, STALE_PHASE),
            _ => (&self.stats.malformed, MALFORMED),
        };
        bump(counter);
        MediaOutcome::Dropped(token)
    }
}

/// Build the media endpoint of one link: the send port, the receive sink for
/// the event loop's datagram arm, and the queue the consumer reads. The gate
/// starts shut.
#[must_use]
pub fn media_endpoint(
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
) -> (MediaPort, MediaSink, mpsc::Receiver<MediaIn>) {
    media_endpoint_with(link, layer, seal, MEDIA_IN_CAPACITY)
}

/// [`media_endpoint`] with an inbound queue depth.
#[must_use]
pub fn media_endpoint_with(
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    capacity: usize,
) -> (MediaPort, MediaSink, mpsc::Receiver<MediaIn>) {
    media_endpoint_with_gate(link, layer, seal, capacity, MediaGate::default())
}

/// [`media_endpoint_with`] with a gate the caller made, so the bring-up
/// state machine can drive it (shut before a re-key) without holding the
/// endpoint.
#[must_use]
pub fn media_endpoint_with_gate(
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    capacity: usize,
    gate: MediaGate,
) -> (MediaPort, MediaSink, mpsc::Receiver<MediaIn>) {
    let stats = Arc::new(Stats::default());
    let (tx, rx) = mpsc::channel(capacity.max(1));
    (
        MediaPort {
            link,
            layer,
            seal: seal.clone(),
            gate: gate.clone(),
            stats: Arc::clone(&stats),
        },
        MediaSink {
            seal,
            gate,
            tx,
            stats,
        },
        rx,
    )
}

#[cfg(test)]
#[path = "media/tests.rs"]
mod tests;
