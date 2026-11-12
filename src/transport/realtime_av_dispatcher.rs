//! Layer-2 wire-driver for the realtime A/V publisher / relay / subscriber
//! paths (CIRISEdge#155, Gap 1).
//!
//! ## What this module closes
//!
//! The Layer-1 primitives ([`super::realtime_av`] +
//! [`super::realtime_av_relay`]) produce the per-subscriber sealed wire
//! bytes but stop at the byte boundary: `RelayNode::forward` returns
//! `Vec<RelayForwardOut>` and explicitly defers "the actual outbound
//! enqueue onto each subscriber's RNS Link" to Layer 2. Today a fabric
//! node consuming those primitives has to hand-roll the
//! publisher→relay→subscriber wire path itself.
//!
//! [`AvDispatcher`] is that wire path. It composes the existing seal /
//! open primitives with caller-supplied byte-stream send/recv handles,
//! drives the per-link `link_seq` counters, and surfaces reconstructed
//! plaintext chunks to the subscriber side. A fabric node *relays*
//! rather than *re-implements transport*.
//!
//! ## The transport seam
//!
//! The dispatcher does NOT depend on leviculum / reticulum-core. It
//! talks to the transport through two object-safe traits —
//! [`AvLinkSender`] + [`AvLinkReceiver`] — that the caller implements
//! over whatever async byte-stream their transport provides (an RNS
//! Link, an HTTP body channel, an in-memory mpsc in tests). This keeps
//! the dispatcher feature-agnostic: it compiles and runs identically
//! for the HTTP and Reticulum transports.
//!
//! ## Crypto invariant carried through
//!
//! The three roles map onto the Layer-1 crypto tiers exactly:
//!
//! - **Publisher** holds the [`EpochDek`]; it inner-seals once (caller
//!   side) and the dispatcher outer-seals per subscriber.
//! - **Relay** holds NO `EpochDek` — `epoch_dek` MUST be `None` for the
//!   relay role. It opens the inbound outer AEAD with the inbound
//!   transit key, recovers the still-E2E-sealed [`InnerSealed`], and
//!   re-seals per downstream subscriber. It never sees plaintext.
//! - **Subscriber** holds the `EpochDek`; it opens both AEAD layers and
//!   recovers plaintext.
//!
//! The relay's no-DEK posture is enforced at construction:
//! [`AvDispatcher::relay_chunk`] never consults `epoch_dek`, and a
//! `Relay`-role dispatcher constructed WITH an `epoch_dek` is a caller
//! error the publisher/subscriber paths still reject structurally (they
//! require the DEK).

use std::collections::{HashMap, HashSet, VecDeque};

use tokio::sync::mpsc;

use super::realtime_av::{
    open_av_chunk, open_av_outer, seal_av_outer, ChunkSeq, Epoch, EpochDek, InnerSealed,
    ReceiverLayerPolicy, SealedAvChunk, StreamId,
};

/// Federation-key identifier for a subscriber — the same identifier
/// space as [`super::realtime_av_relay::PeerKeyId`] (the federation
/// `key_id`, not the RNS identity hash). Defined here as an alias so
/// the dispatcher stays ungated: the relay module is behind the
/// `_reticulum-module` feature, but this Layer-2 wire-driver compiles
/// for every transport.
pub type PeerKeyId = String;

/// CIRISEdge#720 — an A/V wire frame larger than the link Channel will carry.
///
/// A link-Channel send accepts `link_mdu − CHANNEL_ENVELOPE_HEADER_SIZE`
/// bytes (the #716 six-byte margin: 425 on a base-MTU 500 link), and the
/// CC 5.3.3.5 E1 seal takes 25 of them, so a frame may carry 400. Anything
/// larger is refused by leviculum as `TooLarge` and folded into a generic
/// `LinkFailed` on the way out, which is how an oversized chunk used to
/// read as [`AvDispatcherError::SendFailed`]. A sender that knows its
/// link's limit checks BEFORE handing the bytes over and refuses with
/// this, so the producer learns the one thing it can act on — cut the
/// chunk smaller — instead of seeing a link failure that is not one.
///
/// Nothing was handed to the transport: the refusal is final for this
/// frame and says nothing about the link's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkTooLarge {
    /// The wire frame the caller tried to send (sealed chunk, both AEAD
    /// layers, header included).
    pub frame_bytes: usize,
    /// The most this link's Channel carries in one message.
    pub channel_limit: usize,
}

impl std::fmt::Display for ChunkTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "A/V frame of {} bytes exceeds the link Channel's {}-byte payload limit \
             (link MDU minus the Channel envelope header, CIRISEdge#720/#716) — cut the \
             chunk smaller; it was NOT sent",
            self.frame_bytes, self.channel_limit
        )
    }
}

/// Errors the dispatcher surface can return.
#[derive(thiserror::Error, Debug)]
pub enum AvDispatcherError {
    /// A caller-supplied [`AvLinkSender::send`] failed. Carries the
    /// transport's own error string — the dispatcher is transport-blind
    /// so it cannot type the underlying cause.
    #[error("transport send failed: {0}")]
    SendFailed(String),
    /// CIRISEdge#591 / leviculum#66 — the link REFUSED the bytes because it
    /// is applying backpressure (leviculum's `Busy` / `PacingDelay`, which
    /// is Reticulum's `Channel.is_ready_to_send()` surfaced as an error).
    ///
    /// **This is not a failure and must not be handled as one.** Nothing
    /// was handed to the transport, nothing was lost, and nothing is wrong
    /// with the frame — the caller is expected to defer via
    /// [`crate::transport::av_backpressure::PeerBackoff`] rather than
    /// retry at rate or drop. Conflating it with [`Self::SendFailed`] is
    /// how a producer ends up generating into a peer that is shedding
    /// everything it sends, which is the field failure #591 opens with.
    ///
    /// Carries no timing deliberately. leviculum's `PacingDelay` reports a
    /// `ready_at_ms` on ITS monotonic clock, and edge has no access to that
    /// clock's `now` — comparing it against edge's own `Instant` would be a
    /// cross-clock bug that reads as a tuning problem. The schedule is
    /// edge's, computed from Reticulum's curve.
    #[error("link is applying backpressure (leviculum#66); defer, do not retry at rate")]
    Congested,
    /// CIRISEdge#720 — the frame is larger than the link's Channel carries.
    /// Refused before the transport saw it; see [`ChunkTooLarge`]. Like
    /// [`Self::Congested`] and unlike [`Self::SendFailed`], nothing left
    /// the process.
    #[error("{0}")]
    ChunkTooLarge(ChunkTooLarge),
    /// A caller-supplied [`AvLinkReceiver::recv`] failed.
    #[error("transport recv failed: {0}")]
    RecvFailed(String),
    /// CIRISEdge#866 — the `(transit key, link_id)` pair is already live
    /// under another subscriber. Two live counters under one pair would
    /// repeat outer nonces, so the admission is refused and nothing
    /// changes. See [`crate::transport::realtime_av::LinkSeqLedger`].
    #[error(
        "transit key + link_id already live for another subscriber ({0}); refused (CIRISEdge#866)"
    )]
    TransitPairInUse(PeerKeyId),
    /// An AEAD open failed — either the inbound outer layer (relay /
    /// subscriber) or the inner layer (subscriber). Most commonly a
    /// wrong transit key or a `link_seq` desync.
    #[error("AEAD open failed: {0}")]
    OpenFailed(String),
    /// The outer re-seal failed during fan-out.
    #[error("relay forward failed: {0}")]
    ForwardFailed(String),
    /// CIRISEdge#805 item 8 — the link is gone (closed by its peer or
    /// reaped): nothing was sent and nothing ever will be on it. Distinct from
    /// [`Self::SendFailed`] so a fan-out can PRUNE the subscriber rather than
    /// fail every later chunk on it (a subscriber that dropped its relay leg
    /// closes the link on purpose).
    #[error("the link is gone: {0}")]
    LinkGone(String),
    /// An endpoint role (publisher or subscriber) was constructed
    /// without an `epoch_dek`. Structural guard for the relay-vs-
    /// endpoint role split: endpoints inner-seal / inner-open under
    /// the DEK; a subscriber with no DEK silently black-holes every
    /// received frame, which v4.6.2 (Codex P2.1) rejects at
    /// construction. The error name preserves backward source
    /// compatibility; it now applies to both endpoint roles.
    #[error("endpoint role (publisher/subscriber) requires epoch_dek; none provided")]
    PublisherMissingEpochDek,
    /// A subscriber-tier mutation referenced a subscriber the dispatcher
    /// has no downstream link for.
    #[error("subscriber not found: {0:?}")]
    SubscriberNotFound(PeerKeyId),
}

/// CIRISEdge#867 — how many frames a link may fail to open, from its FIRST
/// frame on, before it is judged to run under a different `link_id` than
/// the one this end seals and opens with.
pub const LINK_ID_MISMATCH_FRAMES: u32 = 8;

/// CIRISEdge#867 — tells a link sealed under another `link_id` from a link
/// with a bad frame or two.
///
/// leviculum (Codeberg #66, CIRISAI/leviculum#86) can report a stale
/// `link_id` on the initiator after a link-establishment retry: the wire id
/// changed, the handle kept the original. The outer nonce, and the coming
/// per-hop transit key, are bound to `link_id`, so every frame on such a
/// link fails its tag. Without this guard that is silent, unbounded media
/// loss. The signature is exact: a link that has NEVER opened a frame and
/// has now failed [`LINK_ID_MISMATCH_FRAMES`] in a row. A link that opened
/// even one frame shares this end's `link_id`, and a later failure there
/// is a bad frame, never a mismatch.
///
/// The receive loop ends the link's subscription on a mismatch. On the
/// leg path, that is the relay leg ending, and leg choice asks the host to
/// rejoin (re-dial), which gets a new link and a new id. The real fix
/// reads the WIRE id from leviculum (`wire_link_id`, leviculum v0.32).
#[derive(Debug, Default)]
pub struct LinkIdGuard {
    opened: bool,
    unopened: u32,
}

impl LinkIdGuard {
    /// A frame opened: this link shares our `link_id` for good.
    pub fn opened(&mut self) {
        self.opened = true;
    }

    /// A frame failed to open at every candidate counter. Returns `true`
    /// when that makes the link a `link_id` mismatch.
    pub fn unopened(&mut self) -> bool {
        if self.opened {
            return false;
        }
        self.unopened = self.unopened.saturating_add(1);
        self.unopened >= LINK_ID_MISMATCH_FRAMES
    }

    /// Frames failed so far without a single open.
    #[must_use]
    pub fn unopened_count(&self) -> u32 {
        self.unopened
    }

    /// Log (and count, where `metrics` is in reach) the end of a link judged
    /// a `link_id` mismatch. `role` names the loop that ended it.
    pub(crate) fn report_mismatch(
        &self,
        role: &str,
        link_id: &[u8],
        metrics: Option<&crate::observability::EdgeMetrics>,
    ) {
        if let Some(m) = metrics {
            m.inc_av_plane(crate::observability::AV_LINK_ID_MISMATCH);
        }
        tracing::error!(
            role,
            link = %hex::encode(link_id),
            unopened = self.unopened,
            "AV: no frame on this link has ever opened — link_id mismatch \
             (leviculum#86); the link is ENDED so it is re-dialled (history: CIRISEdge#867)"
        );
    }
}

/// Open a hop's outer AEAD at the first counter in
/// [`hop_counter_candidates`] that authenticates, returning the counter
/// it opened at and the still-E2E-sealed inner chunk. `None` when no
/// candidate opens (a corrupt, foreign or replayed frame): the caller
/// skips the frame and keeps its counter.
#[must_use]
/// W27 — [`open_hop_outer`] for a chunk in hop layout v3: the counter it
/// opened at, the inner chunk, and the hop sender's delta.
pub fn open_hop_outer_v3(
    sealed: &SealedAvChunk,
    transit_key: &[u8; 32],
    link_id: &[u8],
    next_link_seq: u64,
    dropped_before: u64,
) -> Option<(u64, (InnerSealed, u16))> {
    open_at_first_counter(next_link_seq, dropped_before, |c| {
        crate::transport::realtime_av::open_av_outer_v3(sealed, transit_key, link_id, c).ok()
    })
}

pub fn open_hop_outer(
    sealed: &SealedAvChunk,
    transit_key: &[u8; 32],
    link_id: &[u8],
    next_link_seq: u64,
    dropped_before: u64,
) -> Option<(u64, InnerSealed)> {
    open_at_first_counter(next_link_seq, dropped_before, |c| {
        open_av_outer(sealed, transit_key, link_id, c).ok()
    })
}

/// The role a dispatcher instance plays in the A/V wire path. Selects
/// which Layer-1 crypto tier the inbound/outbound paths drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvRole {
    /// Holds the [`EpochDek`]; inner-seals (caller) then outer-seals per
    /// subscriber. Drives [`AvDispatcher::publish_inner`].
    Publisher,
    /// Holds NO `EpochDek`; opens the inbound outer AEAD and re-seals
    /// per downstream subscriber. Drives [`AvDispatcher::relay_chunk`].
    Relay,
    /// Holds the `EpochDek`; opens both AEAD layers to recover
    /// plaintext. Drives [`AvDispatcher::spawn_subscriber_loop`].
    Subscriber,
}

/// The async byte-stream send half the caller plugs in over their
/// Reticulum Link (or any transport). Object-safe so the dispatcher can
/// hold a heterogeneous roster of `Box<dyn AvLinkSender>`.
#[async_trait::async_trait]
pub trait AvLinkSender: Send + Sync + 'static {
    /// Enqueue `bytes` onto the outbound link.
    ///
    /// Returns [`AvDispatcherError::SendFailed`] on transport error, and
    /// [`AvDispatcherError::Congested`] when the link refused the bytes
    /// under backpressure — a distinction the caller MUST preserve
    /// (CIRISEdge#591). An implementation over a transport that offers both
    /// a refusing and an absorbing send is required to use the refusing
    /// one: absorbing the condition here makes it unobservable to every
    /// layer above, which is exactly the defect leviculum#66 documents.
    async fn send(&self, bytes: &[u8]) -> Result<(), AvDispatcherError>;

    /// ALM C5 — send one MEDIA chunk. A sender that can give it a deadline
    /// does (leviculum's timed Channel frames, so a stale frame is never
    /// retransmitted or delivered late); the default is [`Self::send`].
    /// Control frames (binding parts, C3) always go through [`Self::send`].
    async fn send_media(&self, bytes: &[u8]) -> Result<(), AvDispatcherError> {
        self.send(bytes).await
    }

    /// The most one message on this link carries, when the transport knows
    /// it. Control frames that span several messages (a call's stream key
    /// binding) are sized to it. `None` by default.
    fn message_limit(&self) -> Option<usize> {
        None
    }
}

/// The async byte-stream recv half the caller plugs in. `recv` resolves
/// to the next inbound wire frame, or [`AvDispatcherError::RecvFailed`]
/// on transport error / closed link.
#[async_trait::async_trait]
pub trait AvLinkReceiver: Send + Sync + 'static {
    /// Pull the next inbound wire frame.
    async fn recv(&self) -> Result<Vec<u8>, AvDispatcherError>;

    /// Pull the next inbound wire frame together with how many frames the
    /// transport DROPPED on this link immediately before it.
    ///
    /// A hop's outer nonce is a dense per-link counter that is not on the
    /// wire, so a frame dropped below the dispatcher (an overflowing
    /// inbound queue — CIRISEdge#805's never-block drop policy) would
    /// otherwise desync every later frame on the hop. A receiver that
    /// drops reports the count here and the open loops skip the counter
    /// past it ([`hop_counter_candidates`]). The default reports no gap,
    /// which is exact for a receiver that never drops.
    async fn recv_frame(&self) -> Result<InboundWireFrame, AvDispatcherError> {
        Ok(InboundWireFrame {
            dropped_before: 0,
            bytes: self.recv().await?,
            queued_at: None,
        })
    }
}

/// One inbound wire frame and the drops that preceded it (see
/// [`AvLinkReceiver::recv_frame`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundWireFrame {
    /// Frames the transport dropped on this link since the previous frame
    /// it delivered.
    pub dropped_before: u64,
    /// The frame.
    pub bytes: Vec<u8>,
    /// When the transport queued it (ALM C5: a consumer drops media older
    /// than its budget by AGE, oldest first). `None` from a seam that does
    /// not stamp.
    pub queued_at: Option<std::time::Instant>,
}

/// Extra hop-counter values an open loop tries PAST the reported gap.
///
/// The reported gap is exact for drops the receiver made, but a counter
/// can also be burned on the SEND side without a frame (a relay leg whose
/// caller's send was refused after `RelayNode::forward` advanced it). This
/// slack recovers up to this many such burned counters beyond the gap.
pub const HOP_COUNTER_RESYNC_SLACK: u64 = 8;

/// The most AEAD opens one frame can cost, WHATEVER the reported gap: the
/// counter past the gap, the expected counter, and the slack past the gap
/// ([`hop_counter_candidates`]). A junk frame after a burst of a thousand
/// drops costs exactly this many opens, not a thousand.
pub const HOP_COUNTER_MAX_OPENS: u64 = HOP_COUNTER_RESYNC_SLACK + 2;

/// The hop counters an open loop tries for a frame, most likely first, and
/// never more than [`HOP_COUNTER_MAX_OPENS`] of them:
///
/// 1. `skipped = next + dropped_before` — the counter past the frames the
///    receiver itself dropped;
/// 2. `next` — the expected counter, for a gap report that over-counted (a
///    dropped JUNK frame never took a counter, so the next real frame is
///    still at `next`);
/// 3. `skipped + 1 ..= skipped + SLACK` — counters burned on the send side.
///
/// The counters strictly between `next` and `skipped` are NOT tried: they
/// belong to frames the receiver dropped, which are gone and never come
/// back. Never a counter below `next`, so a replayed frame never opens.
pub fn hop_counter_candidates(next: u64, dropped_before: u64) -> impl Iterator<Item = u64> {
    let skipped = next.saturating_add(dropped_before);
    let expected = (skipped != next).then_some(next);
    std::iter::once(skipped)
        .chain(expected)
        .chain((1..=HOP_COUNTER_RESYNC_SLACK).map_while(move |k| skipped.checked_add(k)))
}

/// The drop report a hop has not yet resolved (Codex on #813).
///
/// A receiver reports the frames it dropped ONCE, on the next frame it
/// queues, and then resets its own count. If that frame cannot be parsed or
/// opened — a junk frame from the peer, a corrupt one — the report must
/// survive it: discarding it leaves the next real frame reporting zero while
/// the sender's counter is past the slack, and every later frame on the hop
/// then fails authentication. So an open loop folds each frame's report in
/// here and spends it only when a frame authenticates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HopGap {
    pending: u64,
}

impl HopGap {
    /// Fold in the drops reported with the frame just received; the gap to
    /// try this frame at.
    pub fn report(&mut self, dropped_before: u64) -> u64 {
        self.pending = self.pending.saturating_add(dropped_before);
        self.pending
    }

    /// A frame authenticated: the gap is resolved.
    pub fn resolved(&mut self) {
        self.pending = 0;
    }

    /// The gap still unresolved.
    #[must_use]
    pub const fn pending(&self) -> u64 {
        self.pending
    }
}

/// Open a frame at the first of its [`hop_counter_candidates`] that
/// authenticates: the counter it opened at and what `open` returned. The
/// one place both open loops (subscriber, relay) pick a counter, so the
/// [`HOP_COUNTER_MAX_OPENS`] bound holds for both.
pub fn open_at_first_counter<T>(
    next_link_seq: u64,
    dropped_before: u64,
    mut open: impl FnMut(u64) -> Option<T>,
) -> Option<(u64, T)> {
    hop_counter_candidates(next_link_seq, dropped_before).find_map(|c| open(c).map(|t| (c, t)))
}

/// One downstream subscriber link the dispatcher fans out onto. The
/// `transit_key` + `link_id` are the per-(subscriber, stream) outer-AEAD
/// state; on the live node `transit_key` is this end's SEAL key from the
/// link's transit KEX (`av_transit_handshake::LinkTransit::seal_key`,
/// CIRISEdge#805). The dispatcher owns the monotonic `link_seq` counter
/// internally.
pub struct AvSubscriberLink {
    /// Federation `key_id` of the subscriber — same identifier space as
    /// [`super::realtime_av_relay::PeerKeyId`].
    pub subscriber: PeerKeyId,
    /// Per-link outer-AEAD transit key (32B AES-256-GCM key).
    pub transit_key: [u8; 32],
    /// The `link_id` fed to [`super::realtime_av::derive_outer_nonce`].
    /// Convention matches the relay surface: the subscriber's `key_id`
    /// bytes.
    pub link_id: Vec<u8>,
    /// Caller-plugged outbound byte-stream handle.
    pub outbound_send: Box<dyn AvLinkSender>,
}

/// One inbound link the dispatcher pulls from. The `transit_key` +
/// `link_id` are the per-link outer-AEAD state for THIS hop — for a
/// relay, the upstream transit key; for a subscriber, the
/// relay→subscriber (or publisher→subscriber) transit key. On the live node
/// it is this end's OPEN key from the link's transit KEX
/// (`av_transit_handshake::LinkTransit::open_key`, CIRISEdge#805).
pub struct AvInboundLink {
    /// Per-link inbound outer-AEAD transit key (32B).
    pub transit_key: [u8; 32],
    /// `link_id` for the inbound outer-nonce derivation.
    pub link_id: Vec<u8>,
    /// Caller-plugged inbound byte-stream handle.
    pub inbound_recv: Box<dyn AvLinkReceiver>,
}

/// Construction config for an [`AvDispatcher`].
pub struct AvDispatcherConfig {
    /// The stream this dispatcher drives.
    pub stream_id: StreamId,
    /// The role this instance plays — selects the crypto tier.
    pub local_role: AvRole,
    /// The epoch DEK. `Some` for [`AvRole::Publisher`] /
    /// [`AvRole::Subscriber`]; MUST be `None` for [`AvRole::Relay`]
    /// (the relay holds no DEK — structural invariant).
    pub epoch_dek: Option<[u8; 32]>,
    /// Downstream subscriber links the dispatcher fans out onto
    /// (publisher / relay roles). Empty for a pure subscriber.
    pub initial_subscribers: Vec<AvSubscriberLink>,
    /// Inbound links the dispatcher pulls from (relay / subscriber
    /// roles). Empty for a pure publisher.
    pub inbound_links: Vec<AvInboundLink>,
}

/// A plaintext chunk reconstructed on the subscriber side, surfaced over
/// the [`AvDispatcher::spawn_subscriber_loop`] channel.
#[derive(Debug, Clone)]
pub struct ReconstructedChunk {
    pub stream_id: StreamId,
    pub epoch: Epoch,
    pub chunk_seq: ChunkSeq,
    pub plaintext: Vec<u8>,
}

/// Per-downstream-subscriber outbound state held by the dispatcher.
struct OutboundState {
    transit_key: [u8; 32],
    link_id: Vec<u8>,
    next_link_seq: u64,
    sender: Box<dyn AvLinkSender>,
    /// CIRISEdge#805 item 5 — the subscriber's layer cap: a chunk above it is
    /// not sent on this leg (and consumes no counter).
    policy: ReceiverLayerPolicy,
    /// CIRISEdge#805 — until when the leg is SETTLING after a control burst
    /// (a call's stream key binding, several Channel messages): a chunk the
    /// link refuses as congested is retried briefly instead of dropped, so
    /// the burst does not cost the chunks right behind it. `None` outside a
    /// burst: a congested chunk is dropped at once (#591).
    settle_until: Option<std::time::Instant>,
    /// ALM C5 — when this leg last carried a chunk: one idle for
    /// [`MEDIA_IDLE`] restarts at the Channel's floor window (see
    /// [`MEDIA_RAMP`]).
    last_media: Option<std::time::Instant>,
    /// v45.1 §e.1 — counters burned on this leg since its last sent chunk
    /// ([`AvDispatcher::burn_counter`]); held under [`MAX_BURNS`] so the
    /// receiver's open loop ([`HOP_COUNTER_RESYNC_SLACK`]) always finds the
    /// next frame.
    burns: u64,
    /// W27 — this leg's chunks go in hop layout v3 (its peer said CAPS bit
    /// 11), carrying the delta to the last `chunk_seq` sent here.
    hop_v3: bool,
    /// W27 — the last `chunk_seq` sent on this leg per `(stream, epoch)`.
    last_sent: HashMap<(StreamId, u64), u64>,
    /// R13 — what this leg is owed, in order: control parts (bindings) the
    /// link refused as congested, and the chunks KEYED by a binding still
    /// owed here (they never go ahead of it).
    owed: VecDeque<Owed>,
    /// R13 — chunks refused as congested while the leg settles, under a key
    /// the leg already holds: sent again from the drain, audio first, never
    /// behind the owed control.
    retry: VecDeque<OwedChunk>,
    /// R13 — since when the head of this leg's owed work has made no
    /// progress (`None` when nothing is owed).
    owed_since: Option<std::time::Instant>,
}

/// R13 — the key a binding delivers: chunks of `stream` at `epoch` from
/// `from_seq` on are opened under it. A chunk it keys never reaches a leg
/// ahead of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwedKey {
    /// The stream.
    pub stream: StreamId,
    /// The epoch.
    pub epoch: u64,
    /// The first `chunk_seq` it keys (0 for an epoch's first binding; an
    /// in-epoch upgrade's first sequence).
    pub from_seq: u64,
}

impl OwedKey {
    fn keys(&self, inner: &InnerSealed) -> bool {
        inner.stream_id() == self.stream
            && inner.epoch().0 == self.epoch
            && inner.chunk_seq().0 >= self.from_seq
    }
}

/// R13 — what the drain takes next: a control part (and its key) or a chunk.
type DrainItem = Result<(Vec<u8>, Option<OwedKey>), OwedChunk>;

/// R13 — one chunk owed to a leg.
struct OwedChunk {
    inner: InnerSealed,
    at: std::time::Instant,
    audio: bool,
}

/// R13 — one item of a leg's owed queue.
enum Owed {
    /// A control frame (a binding part), and the key its binding delivers.
    Control {
        frame: Vec<u8>,
        key: Option<OwedKey>,
    },
    /// A chunk keyed by a binding ahead of it in the queue.
    Chunk(OwedChunk),
}

/// R13 — the most chunks one leg is owed (queued behind its binding plus
/// waiting to retry): the receiver's per-link hold bound (frame-auth §6.2),
/// so a leg is never owed more than its receiver would hold.
pub const OWED_MAX_CHUNKS: usize = 256;

/// R13 — the owed queues' gauge (cumulative but `legs` and `chunks`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwedGauge {
    /// Legs owed anything now.
    pub legs: usize,
    /// Chunks owed now, all legs.
    pub chunks: usize,
    /// The most chunks one leg was ever owed.
    pub high_water: usize,
    /// Video chunks dropped from an owed queue (full or aged past the
    /// receiver's stale budget).
    pub dropped_video: u64,
    /// Audio chunks dropped from an owed queue.
    pub dropped_audio: u64,
    /// Owed work dropped because its leg's member left.
    pub dropped_departed: u64,
    /// Owed chunks the drain sent.
    pub drained: u64,
}

/// R13 — what one drain did.
#[derive(Default)]
pub struct DrainReport {
    /// Each chunk the drain sent, with the leg, counter and wire bytes.
    pub sent: Vec<(InnerSealed, PeerKeyId, u64, u64)>,
    /// Video chunks dropped: `(leg, stream, codec_id, layer)` (the leg needs
    /// a switch point there).
    pub dropped_video: Vec<(
        PeerKeyId,
        StreamId,
        u8,
        crate::transport::realtime_av::ChunkLayer,
    )>,
    /// Legs whose owed head made no progress for the stalled-leg rule
    /// (`direct_path::direct_leg_stalled`).
    pub stalled: Vec<PeerKeyId>,
    /// Legs that are gone (pruned).
    pub gone: Vec<PeerKeyId>,
    /// Whether anything is still owed.
    pub pending: bool,
}

/// W27 — most `(stream, epoch)` entries one leg tracks for its delta (past
/// it the map starts again: the next chunk of each says "no claim").
const MAX_HOP_V3_KEYS: usize = 64;

impl OutboundState {
    /// R13 — whether a binding still owed here keys `inner`.
    fn owed_key_for(&self, inner: &InnerSealed) -> bool {
        self.owed.iter().any(|o| match o {
            Owed::Control { key: Some(k), .. } => k.keys(inner),
            _ => false,
        })
    }

    /// R13 — chunks owed here now.
    fn owed_chunks(&self) -> usize {
        self.retry.len()
            + self
                .owed
                .iter()
                .filter(|o| matches!(o, Owed::Chunk(_)))
                .count()
    }

    fn is_owed(&self) -> bool {
        !self.owed.is_empty() || !self.retry.is_empty()
    }

    /// R13 — make room for one more owed chunk: drop video before audio,
    /// oldest first. What was dropped, if anything.
    fn shed_one(&mut self) -> Option<OwedChunk> {
        let video_retry = self.retry.iter().position(|c| !c.audio);
        let video_owed = self
            .owed
            .iter()
            .position(|o| matches!(o, Owed::Chunk(c) if !c.audio));
        let pick_retry = match (video_retry, video_owed) {
            (Some(r), Some(o)) => {
                let (Some(rc), Some(Owed::Chunk(oc))) = (self.retry.get(r), self.owed.get(o))
                else {
                    return None;
                };
                Some(rc.at <= oc.at)
            }
            (Some(_), None) => Some(true),
            (None, Some(_)) => Some(false),
            (None, None) => None,
        };
        match pick_retry {
            Some(true) => video_retry.and_then(|r| self.retry.remove(r)),
            Some(false) => video_owed.and_then(|o| match self.owed.remove(o) {
                Some(Owed::Chunk(c)) => Some(c),
                _ => None,
            }),
            None => {
                // Audio only: the oldest.
                let a_retry = self.retry.front().map(|c| c.at);
                let a_owed = self.owed.iter().find_map(|o| match o {
                    Owed::Chunk(c) => Some(c.at),
                    Owed::Control { .. } => None,
                });
                match (a_retry, a_owed) {
                    (Some(r), Some(o)) if o < r => {
                        let i = self.owed.iter().position(|o| matches!(o, Owed::Chunk(_)))?;
                        match self.owed.remove(i) {
                            Some(Owed::Chunk(c)) => Some(c),
                            _ => None,
                        }
                    }
                    (Some(_), _) => self.retry.pop_front(),
                    (None, Some(_)) => {
                        let i = self.owed.iter().position(|o| matches!(o, Owed::Chunk(_)))?;
                        match self.owed.remove(i) {
                            Some(Owed::Chunk(c)) => Some(c),
                            _ => None,
                        }
                    }
                    (None, None) => None,
                }
            }
        }
    }

    /// W27 — the delta for `inner` on this leg (0 when it is the first of
    /// its `(stream, epoch)` here or not past the last: no claim).
    fn delta_for(&self, inner: &InnerSealed, unsent: Option<u64>) -> u16 {
        let seq = inner.chunk_seq().0;
        // v45.1 (lead's R1) — a chunk overtaking its stream's paced chunks
        // (sealed, not yet sent here) claims nothing: they WILL be sent.
        if unsent.is_some_and(|u| seq > u) {
            return 0;
        }
        match self.last_sent.get(&(inner.stream_id(), inner.epoch().0)) {
            Some(last) if seq > *last => {
                u16::try_from(seq - last).unwrap_or(crate::transport::realtime_av::HOP_V3_DELTA_FAR)
            }
            _ => 0,
        }
    }

    /// W27 — `inner` went out on this leg.
    fn note_sent(&mut self, inner: &InnerSealed) {
        if !self.hop_v3 {
            return;
        }
        let key = (inner.stream_id(), inner.epoch().0);
        let seq = inner.chunk_seq().0;
        if !self.last_sent.contains_key(&key) && self.last_sent.len() >= MAX_HOP_V3_KEYS {
            self.last_sent.clear();
        }
        let last = self.last_sent.entry(key).or_insert(seq);
        *last = (*last).max(seq);
    }

    /// The wire for `inner` at `link_seq`: hop layout v3 on a v3 leg (and
    /// `true`), else the v45.0.0 layout.
    fn wire_for(
        &self,
        inner: &InnerSealed,
        link_seq: u64,
        unsent: Option<u64>,
    ) -> Result<(Vec<u8>, bool), AvDispatcherError> {
        if self.hop_v3 {
            let w = crate::transport::realtime_av::seal_av_outer_v3(
                inner,
                &self.transit_key,
                &self.link_id,
                link_seq,
                self.delta_for(inner, unsent),
            )
            .map_err(|e| AvDispatcherError::ForwardFailed(e.to_string()))?;
            return Ok((w, true));
        }
        Self::wire_v45(&self.transit_key, &self.link_id, inner, link_seq).map(|w| (w, false))
    }

    fn wire_v45(
        transit_key: &[u8; 32],
        link_id: &[u8],
        inner: &InnerSealed,
        link_seq: u64,
    ) -> Result<Vec<u8>, AvDispatcherError> {
        seal_av_outer(inner, transit_key, link_id, link_seq)
            .map(|s| s.to_bytes())
            .map_err(|e| AvDispatcherError::ForwardFailed(e.to_string()))
    }
}

/// v45.1 §e.1 — the most counters burned on one leg between two chunks sent
/// on it: half the receiver's resync slack.
pub const MAX_BURNS: u64 = HOP_COUNTER_RESYNC_SLACK / 2;

/// ALM C5 — a leg with no media for this long counts as idle.
pub const MEDIA_IDLE: std::time::Duration = std::time::Duration::from_secs(1);
/// ALM C5 — how long a leg resuming from idle settles. The Channel opens at a
/// window of 2 and grows on acks, so the first chunks of a call, or of a
/// stream after a mute, outrun it on any path whose RTT exceeds the frame
/// interval. That is ramp-up, not congestion: they retry (bounded, one
/// resume) instead of being dropped. Sustained backpressure is untouched: a
/// leg past its ramp drops at once (#591).
pub const MEDIA_RAMP: std::time::Duration = std::time::Duration::from_millis(400);

/// CIRISEdge#805 — how long a leg settles after a control burst.
pub const CONTROL_SETTLE: std::time::Duration = std::time::Duration::from_millis(150);
/// ALM C3 — how long a leg settles after one control frame. The Channel opens
/// at a window of 2 and offers run at 1 Hz, so without it the chunk right
/// behind an offer is refused and lost. Short, because a congested chunk
/// retries under the fan-out: this bounds what a C3 frame can cost other legs.
pub const C3_SETTLE: std::time::Duration = std::time::Duration::from_millis(50);
/// CIRISEdge#805 — the pause between retries of a settling leg's chunk.
const SETTLE_RETRY: std::time::Duration = std::time::Duration::from_millis(5);

/// CIRISEdge#805 item 5 — what one fan-out did on one downstream leg.
#[derive(Debug)]
pub enum LegSend {
    /// The link's Channel accepted the frame.
    Sent,
    /// The chunk's layer is above this subscriber's policy: not sent.
    FilteredByPolicy,
    /// The link was gone; the subscriber was pruned.
    Gone,
    /// The send failed (`Congested`, `ChunkTooLarge`, or a send error).
    Failed(AvDispatcherError),
    /// R13 — owed to the leg: behind a binding it is still owed, or retried
    /// from the drain after a congested refusal while it settles. Neither
    /// sent nor lost (no loss window or meter reads it).
    Queued,
}

/// Wire-driver for realtime A/V publisher / relay / subscriber paths.
///
/// Owns:
/// - the per-link outbound state (transit key + `link_id` + monotonic
///   `link_seq` + the caller's [`AvLinkSender`]) for each downstream
///   subscriber
/// - the inbound links (relay / subscriber roles)
/// - the stream's `EpochDek` (publisher / subscriber roles only — never
///   the relay)
///
/// An async receiver loop ([`Self::spawn_subscriber_loop`]) pumps
/// inbound bytes through `open_av_chunk` and surfaces reconstructed
/// chunks; the publisher / relay paths
/// ([`Self::publish_inner`] / [`Self::relay_chunk`]) pump outbound.
///
/// CIRISEdge#155 closure. Fabric nodes use this directly instead of
/// re-implementing the wire path.
pub struct AvDispatcher {
    stream_id: StreamId,
    local_role: AvRole,
    epoch_dek: Option<EpochDek>,
    /// Downstream subscriber roster, keyed by `key_id`. Insertion order
    /// is irrelevant — fan-out visits every entry.
    subscribers: HashMap<PeerKeyId, OutboundState>,
    /// Inbound links, consumed by [`Self::spawn_subscriber_loop`].
    inbound_links: Vec<AvInboundLink>,
    /// CIRISEdge#866 — where each retired `(transit key, link_id)` pair's
    /// counter stopped; a re-admission resumes it, never restarts it.
    link_seqs: crate::transport::realtime_av::LinkSeqLedger,
    /// v45.1 §e.1 — the counter each leg the last fan-out sent on used, and
    /// the wire bytes it carried ([`Self::take_sent_counters`]).
    sent_counters: Vec<(PeerKeyId, u64, u64)>,
    /// v45.1 (lead's R1) — per `(stream, epoch)`, the lowest `chunk_seq`
    /// sealed but not yet sent while a paced frame waits: a later chunk of
    /// the stream that goes out first claims no hop-v3 delta.
    unsent: HashMap<(StreamId, u64), u64>,
    /// R13 — whether a congested chunk or control part is owed to its leg
    /// (and sent from [`Self::drain_owed`]) instead of waited out with a
    /// sleep in the send loop. Off unless the owner drains.
    owed_mode: bool,
    /// R13 — the owed queues' cumulative counts.
    owed_gauge: OwedGauge,
    /// R13 test seam — legs whose every send reads as congested.
    test_congested: HashSet<PeerKeyId>,
    /// R13 — video the fan-out dropped from a full owed queue, for
    /// [`Self::take_owed_video_drops`].
    owed_video_drops: Vec<(
        PeerKeyId,
        StreamId,
        u8,
        crate::transport::realtime_av::ChunkLayer,
    )>,
}

impl AvDispatcher {
    /// R13 — owe congested work to its leg instead of sleeping on it in the
    /// send loop; the owner then runs [`Self::drain_owed`].
    pub fn set_owed_mode(&mut self, on: bool) {
        self.owed_mode = on;
    }

    /// R13 test seam — every send on `subscriber`'s leg reads as congested
    /// (`on`), or not.
    #[doc(hidden)]
    pub fn set_congested_for_test(&mut self, subscriber: &PeerKeyId, on: bool) {
        if on {
            self.test_congested.insert(subscriber.clone());
        } else {
            self.test_congested.remove(subscriber);
        }
    }

    /// R13 — the owed queues now and their cumulative counts.
    #[must_use]
    pub fn owed_gauge(&self) -> OwedGauge {
        let mut g = self.owed_gauge;
        g.legs = self.subscribers.values().filter(|s| s.is_owed()).count();
        g.chunks = self
            .subscribers
            .values()
            .map(OutboundState::owed_chunks)
            .sum();
        g
    }

    /// R14 — whether any leg is still owed a binding for `(stream, epoch)`.
    #[must_use]
    pub fn owes_key(&self, stream: StreamId, epoch: u64) -> bool {
        self.subscribers.values().any(|st| {
            st.owed.iter().any(|o| {
                matches!(o, Owed::Control { key: Some(k), .. } if k.stream == stream && k.epoch == epoch)
            })
        })
    }

    /// R13 — the legs owed anything now.
    #[must_use]
    pub fn owed_legs(&self) -> Vec<PeerKeyId> {
        self.subscribers
            .iter()
            .filter(|(_, st)| st.is_owed())
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// R13 — whether any leg is owed anything.
    #[must_use]
    pub fn has_owed(&self) -> bool {
        self.subscribers.values().any(OutboundState::is_owed)
    }

    /// R13 — owe `chunk` to `state`, keeping the leg within
    /// [`OWED_MAX_CHUNKS`]: video goes before audio, oldest first. A
    /// dropped video chunk is reported (its leg needs a switch point).
    fn owe_chunk(
        gauge: &mut OwedGauge,
        dropped_video: &mut Vec<(
            PeerKeyId,
            StreamId,
            u8,
            crate::transport::realtime_av::ChunkLayer,
        )>,
        who: &PeerKeyId,
        state: &mut OutboundState,
        chunk: OwedChunk,
        behind_key: bool,
    ) {
        while state.owed_chunks() >= OWED_MAX_CHUNKS {
            let Some(d) = state.shed_one() else { break };
            Self::count_drop(gauge, dropped_video, who, &d);
        }
        if behind_key {
            state.owed.push_back(Owed::Chunk(chunk));
        } else {
            state.retry.push_back(chunk);
        }
        state.owed_since.get_or_insert_with(std::time::Instant::now);
        gauge.high_water = gauge.high_water.max(state.owed_chunks());
    }

    fn count_drop(
        gauge: &mut OwedGauge,
        dropped_video: &mut Vec<(
            PeerKeyId,
            StreamId,
            u8,
            crate::transport::realtime_av::ChunkLayer,
        )>,
        who: &PeerKeyId,
        d: &OwedChunk,
    ) {
        if d.audio {
            gauge.dropped_audio += 1;
        } else {
            gauge.dropped_video += 1;
            dropped_video.push((
                who.clone(),
                d.inner.stream_id(),
                d.inner.codec_id(),
                d.inner.layer(),
            ));
        }
    }

    /// R13 — video chunks the fan-out dropped from a full owed queue since
    /// the last call, taken: `(leg, stream, codec_id, layer)`.
    pub fn take_owed_video_drops(
        &mut self,
    ) -> Vec<(
        PeerKeyId,
        StreamId,
        u8,
        crate::transport::realtime_av::ChunkLayer,
    )> {
        std::mem::take(&mut self.owed_video_drops)
    }

    /// R13 — send control frames to every leg but `except`, never waiting:
    /// a leg already owed anything gets them queued behind it; otherwise
    /// each part goes now, and from the first the link refuses as congested
    /// on, the rest are owed to the leg (with `key`, so the chunks it keys
    /// wait behind it). A gone leg is pruned.
    pub async fn send_control_owed(
        &mut self,
        except: &[PeerKeyId],
        frames_for: &(dyn Fn(Option<usize>) -> Vec<Vec<u8>> + Send + Sync),
        key: Option<OwedKey>,
    ) -> Vec<(PeerKeyId, LegSend)> {
        let mut report = Vec::with_capacity(self.subscribers.len());
        let mut gone = Vec::new();
        for (subscriber, state) in &mut self.subscribers {
            if except.contains(subscriber) {
                continue;
            }
            let frames = frames_for(state.sender.message_limit());
            if frames.is_empty() {
                continue;
            }
            state.settle_until = Some(std::time::Instant::now() + CONTROL_SETTLE);
            let congested = self.test_congested.contains(subscriber);
            let mut leg = LegSend::Sent;
            let mut owe_from = None;
            if state.owed.is_empty() {
                for (i, frame) in frames.iter().enumerate() {
                    let sent = if congested {
                        Err(AvDispatcherError::Congested)
                    } else {
                        state.sender.send(frame).await
                    };
                    match sent {
                        Ok(()) => {}
                        Err(AvDispatcherError::Congested) => {
                            owe_from = Some(i);
                            break;
                        }
                        Err(AvDispatcherError::LinkGone(_)) => {
                            gone.push(subscriber.clone());
                            leg = LegSend::Gone;
                            break;
                        }
                        Err(e) => {
                            leg = LegSend::Failed(e);
                            break;
                        }
                    }
                }
            } else {
                owe_from = Some(0);
            }
            if let Some(from) = owe_from {
                for frame in frames.into_iter().skip(from) {
                    state.owed.push_back(Owed::Control { frame, key });
                }
                state.owed_since.get_or_insert_with(std::time::Instant::now);
                leg = LegSend::Queued;
            }
            report.push((subscriber.clone(), leg));
        }
        for subscriber in &gone {
            self.subscribers.remove(subscriber);
        }
        report
    }

    /// R13 — send what each leg is owed, never waiting: per leg, owed audio
    /// retries, then the owed queue in order (control parts and the chunks
    /// they key), then owed video retries, each tried once, stopping at the
    /// leg's first congested refusal. A chunk older than `stale` is dropped
    /// unsent (the receiver would drop it by age). A leg whose member
    /// `is_member` no longer names is cut, unsent. A leg whose owed head made
    /// no progress for the stalled-leg rule is reported.
    #[allow(clippy::too_many_lines)] // one round over every owed leg, in order, in one place
    pub async fn drain_owed(
        &mut self,
        stale: std::time::Duration,
        is_member: &(dyn Fn(&PeerKeyId) -> bool + Send + Sync),
    ) -> DrainReport {
        let mut report = DrainReport::default();
        let now = std::time::Instant::now();
        for (subscriber, state) in &mut self.subscribers {
            if !state.is_owed() {
                continue;
            }
            // The roll cuts a departed member's queue under the lock; this
            // is the drain's own check, before every send.
            if !is_member(subscriber) {
                let n = state.owed.len() + state.retry.len();
                state.owed.clear();
                state.retry.clear();
                state.owed_since = None;
                self.owed_gauge.dropped_departed += n as u64;
                continue;
            }
            // Age first: what the receiver would drop is not sent.
            let mut dv = Vec::new();
            let gauge = &mut self.owed_gauge;
            state.retry.retain(|c| {
                let keep = now.duration_since(c.at) <= stale;
                if !keep {
                    Self::count_drop(gauge, &mut dv, subscriber, c);
                }
                keep
            });
            state.owed.retain(|o| match o {
                Owed::Chunk(c) => {
                    let keep = now.duration_since(c.at) <= stale;
                    if !keep {
                        Self::count_drop(gauge, &mut dv, subscriber, c);
                    }
                    keep
                }
                Owed::Control { .. } => true,
            });
            report.dropped_video.extend(dv);
            let congested_seam = self.test_congested.contains(subscriber);
            let mut progressed = false;
            let mut blocked = false;
            let mut gone = false;
            // Audio retries first, then the owed queue, then video retries.
            let mut order: Vec<u8> = vec![0, 1, 2];
            for phase in order.drain(..) {
                if blocked || gone {
                    break;
                }
                loop {
                    let item: Option<DrainItem> = match phase {
                        0 => {
                            let i = state.retry.iter().position(|c| c.audio);
                            i.and_then(|i| state.retry.remove(i)).map(Err)
                        }
                        1 => {
                            // A chunk whose key no control still owed here
                            // delivers is ready: it goes before the rest of
                            // the controls (a v1 copy behind a v2 holds it
                            // no longer than the v2).
                            // The keys still owed (a handful), read once:
                            // one pass over the queue, never one per chunk.
                            let owed_keys: Vec<OwedKey> = state
                                .owed
                                .iter()
                                .filter_map(|o| match o {
                                    Owed::Control { key: Some(k), .. } => Some(*k),
                                    _ => None,
                                })
                                .collect();
                            let ready = state.owed.iter().position(|o| match o {
                                Owed::Chunk(c) => !owed_keys.iter().any(|k| k.keys(&c.inner)),
                                Owed::Control { .. } => false,
                            });
                            match ready {
                                Some(i) => match state.owed.remove(i) {
                                    Some(Owed::Chunk(c)) => Some(Err(c)),
                                    _ => None,
                                },
                                None => state.owed.pop_front().map(|o| match o {
                                    Owed::Control { frame, key } => Ok((frame, key)),
                                    Owed::Chunk(c) => Err(c),
                                }),
                            }
                        }
                        _ => state.retry.pop_front().map(Err),
                    };
                    let Some(item) = item else { break };
                    match item {
                        Ok((frame, key)) => {
                            let sent = if congested_seam {
                                Err(AvDispatcherError::Congested)
                            } else {
                                state.sender.send(&frame).await
                            };
                            match sent {
                                Err(AvDispatcherError::Congested) => {
                                    // Back at the head, key and all.
                                    blocked = true;
                                    state.owed.push_front(Owed::Control { frame, key });
                                    break;
                                }
                                Err(AvDispatcherError::LinkGone(_)) => {
                                    gone = true;
                                    break;
                                }
                                // Sent, or failed for good: either way it is
                                // no longer owed.
                                Ok(()) | Err(_) => progressed = true,
                            }
                        }
                        Err(chunk) => {
                            let link_seq = state.next_link_seq;
                            let unsent = self
                                .unsent
                                .get(&(chunk.inner.stream_id(), chunk.inner.epoch().0))
                                .copied();
                            let Ok((mut wire, v3)) = state.wire_for(&chunk.inner, link_seq, unsent)
                            else {
                                continue;
                            };
                            let mut sent = if congested_seam {
                                Err(AvDispatcherError::Congested)
                            } else {
                                state.sender.send_media(&wire).await
                            };
                            if v3 && matches!(sent, Err(AvDispatcherError::ChunkTooLarge(_))) {
                                if let Ok(w) = OutboundState::wire_v45(
                                    &state.transit_key,
                                    &state.link_id,
                                    &chunk.inner,
                                    link_seq,
                                ) {
                                    wire = w;
                                    sent = state.sender.send_media(&wire).await;
                                }
                            }
                            match sent {
                                Ok(()) => {
                                    progressed = true;
                                    state.note_sent(&chunk.inner);
                                    state.next_link_seq = state.next_link_seq.wrapping_add(1);
                                    state.burns = 0;
                                    state.last_media = Some(now);
                                    self.owed_gauge.drained += 1;
                                    report.sent.push((
                                        chunk.inner,
                                        subscriber.clone(),
                                        link_seq,
                                        wire.len() as u64,
                                    ));
                                }
                                Err(AvDispatcherError::Congested) => {
                                    blocked = true;
                                    match phase {
                                        1 => state.owed.push_front(Owed::Chunk(chunk)),
                                        _ => state.retry.push_front(chunk),
                                    }
                                    break;
                                }
                                Err(AvDispatcherError::LinkGone(_)) => {
                                    gone = true;
                                    break;
                                }
                                Err(AvDispatcherError::ChunkTooLarge(_)) => {}
                                Err(_) => {
                                    state.next_link_seq = state.next_link_seq.wrapping_add(1);
                                }
                            }
                        }
                    }
                }
            }
            if gone {
                report.gone.push(subscriber.clone());
                continue;
            }
            if !state.is_owed() {
                state.owed_since = None;
            } else if progressed {
                state.owed_since = Some(now);
            } else if state.owed_since.is_some_and(|since| {
                crate::transport::direct_path::direct_leg_stalled(0, now.duration_since(since))
            }) {
                report.stalled.push(subscriber.clone());
            }
        }
        for subscriber in &report.gone {
            self.subscribers.remove(subscriber);
        }
        report.pending = self.has_owed();
        report
    }
    /// v45.1 (lead's R1) — mark `(stream, epoch)`'s chunks from `from` on
    /// as sealed and not yet sent (`None`: all sent).
    pub fn set_unsent(&mut self, stream: StreamId, epoch: u64, from: Option<u64>) {
        match from {
            Some(f) => {
                self.unsent.insert((stream, epoch), f);
            }
            None => {
                self.unsent.remove(&(stream, epoch));
            }
        }
    }

    /// v45.1 (lead's R1) — whether every leg takes hop layout v3, so a
    /// chunk sent ahead of paced ones can say it claims nothing.
    #[must_use]
    pub fn all_legs_v3(&self) -> bool {
        !self.subscribers.is_empty() && self.subscribers.values().all(|s| s.hop_v3)
    }

    /// Build a dispatcher from its config.
    ///
    /// # Errors
    ///
    /// Returns [`AvDispatcherError::PublisherMissingEpochDek`] if a
    /// [`AvRole::Publisher`] OR [`AvRole::Subscriber`] is constructed
    /// without an `epoch_dek` — the publisher path cannot inner-seal
    /// without the DEK, and a subscriber without a DEK silently
    /// black-holes every received frame in `spawn_subscriber_loop`
    /// (the inner-open call would fail and the frame would be skipped
    /// per the per-frame resilience policy). v4.6.2 (Codex P2.1)
    /// surfaces this at construction so the misconfiguration is
    /// caught immediately instead of producing a silently-dropping
    /// stream.
    ///
    /// A [`AvRole::Relay`] with an `epoch_dek` is accepted but the
    /// DEK is dropped on construction: the relay never holds one,
    /// structurally (the field stays `None`).
    pub fn new(config: AvDispatcherConfig) -> Result<Self, AvDispatcherError> {
        if matches!(config.local_role, AvRole::Publisher | AvRole::Subscriber)
            && config.epoch_dek.is_none()
        {
            return Err(AvDispatcherError::PublisherMissingEpochDek);
        }
        // Structural invariant: the relay never holds a DEK. Even if the
        // caller passed one, drop it on the floor — `relay_chunk` never
        // reads it, and keeping it would weaken the no-plaintext story.
        let epoch_dek = match config.local_role {
            AvRole::Relay => None,
            AvRole::Publisher | AvRole::Subscriber => config.epoch_dek.map(EpochDek::from_bytes),
        };

        let mut subscribers: HashMap<PeerKeyId, OutboundState> =
            HashMap::with_capacity(config.initial_subscribers.len());
        for link in config.initial_subscribers {
            // CIRISEdge#866 — two initial subscribers on one pair would run
            // two counters from 0 under one key.
            if crate::transport::realtime_av::LinkSeqLedger::live_conflict(
                &link.transit_key,
                &link.link_id,
                subscribers
                    .iter()
                    .filter(|(who, _)| **who != link.subscriber)
                    .map(|(_, st)| (&st.transit_key, st.link_id.as_slice())),
            ) {
                return Err(AvDispatcherError::TransitPairInUse(link.subscriber));
            }
            subscribers.insert(
                link.subscriber,
                OutboundState {
                    transit_key: link.transit_key,
                    link_id: link.link_id,
                    next_link_seq: 0,
                    sender: link.outbound_send,
                    policy: ReceiverLayerPolicy::UNCAPPED,
                    settle_until: None,
                    last_media: None,
                    burns: 0,
                    hop_v3: false,
                    last_sent: HashMap::new(),
                    owed: VecDeque::new(),
                    retry: VecDeque::new(),
                    owed_since: None,
                },
            );
        }

        Ok(Self {
            stream_id: config.stream_id,
            local_role: config.local_role,
            epoch_dek,
            subscribers,
            inbound_links: config.inbound_links,
            link_seqs: crate::transport::realtime_av::LinkSeqLedger::default(),
            sent_counters: Vec::new(),
            unsent: HashMap::new(),
            owed_mode: false,
            owed_gauge: OwedGauge::default(),
            test_congested: HashSet::new(),
            owed_video_drops: Vec::new(),
        })
    }

    /// The stream this dispatcher drives.
    #[must_use]
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    /// The role this dispatcher plays.
    #[must_use]
    pub fn role(&self) -> AvRole {
        self.local_role
    }

    /// Number of downstream subscriber links currently registered.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Publisher path: outer-seal a caller-supplied (already inner-
    /// sealed) chunk per subscriber and enqueue each onto its outbound
    /// link.
    ///
    /// The `inner` is the publisher's E2E-sealed chunk (produced by the
    /// caller via [`super::realtime_av::seal_av_inner`] under the epoch
    /// DEK). For each downstream subscriber the dispatcher calls
    /// [`seal_av_outer`] with that subscriber's per-link transit key +
    /// monotonic `link_seq`, then sends the resulting [`SealedAvChunk`]
    /// wire bytes via the subscriber's [`AvLinkSender`].
    ///
    /// The per-link `link_seq` advances only after a successful seal —
    /// a send failure does NOT roll the counter back (the bytes were
    /// sealed and may have hit the wire), but a seal failure leaves the
    /// counter idle so the next attempt reuses the same `link_seq`
    /// without a nonce-reuse hazard.
    ///
    /// # Errors
    ///
    /// - [`AvDispatcherError::ForwardFailed`] if [`seal_av_outer`]
    ///   fails for any subscriber.
    /// - [`AvDispatcherError::SendFailed`] (propagated) if a transport
    ///   send fails. Every subscriber is attempted first; the first
    ///   error is returned after the whole roster (CIRISEdge#805 item 8).
    ///   A subscriber whose link is gone ([`AvDispatcherError::LinkGone`])
    ///   is pruned from the roster, not reported.
    pub async fn publish_inner(&mut self, inner: InnerSealed) -> Result<(), AvDispatcherError> {
        self.fan_out(&inner).await
    }

    /// Relay path: open the inbound outer AEAD with the inbound link's
    /// transit key, recover the still-E2E-sealed [`InnerSealed`], then
    /// fan out per downstream subscriber.
    ///
    /// The relay holds NO `EpochDek`; this method works at the outer-AEAD
    /// layer only. The inner ciphertext is byte-identical from the
    /// inbound wire through to each downstream [`SealedAvChunk`] — the
    /// relay never sees plaintext.
    ///
    /// `inbound_link_id` + `inbound_link_seq` are the per-link state for
    /// the UPSTREAM hop the chunk arrived on — the caller tracks these
    /// against the inbound link it received `sealed` from.
    ///
    /// # Errors
    ///
    /// - [`AvDispatcherError::OpenFailed`] if [`open_av_outer`] fails
    ///   (wrong inbound transit key / `link_seq` desync / tampered
    ///   ciphertext).
    /// - [`AvDispatcherError::ForwardFailed`] / `SendFailed` on the
    ///   downstream fan-out, as [`Self::publish_inner`].
    pub async fn relay_chunk(
        &mut self,
        sealed: SealedAvChunk,
        inbound_transit_key: &[u8; 32],
        inbound_link_id: &[u8],
        inbound_link_seq: u64,
    ) -> Result<(), AvDispatcherError> {
        let inner = open_av_outer(
            &sealed,
            inbound_transit_key,
            inbound_link_id,
            inbound_link_seq,
        )
        .map_err(|e| AvDispatcherError::OpenFailed(e.to_string()))?;
        self.fan_out(&inner).await
    }

    /// Relay path for a chunk whose outer layer the caller already opened
    /// ([`open_hop_outer`]): fan the recovered [`InnerSealed`] out to every
    /// downstream subscriber. Split from [`Self::relay_chunk`] so a pump can
    /// advance its inbound counter on the OPEN, independent of whether the
    /// downstream fan-out then succeeds — an opened frame consumed its
    /// counter whatever happens after.
    ///
    /// # Errors
    ///
    /// As [`Self::publish_inner`].
    pub async fn relay_inner(&mut self, inner: InnerSealed) -> Result<(), AvDispatcherError> {
        self.fan_out(&inner).await
    }

    /// Shared outer-seal-and-send fan-out used by both the publisher and
    /// relay paths. Visits every downstream subscriber, seals with its
    /// per-link state, advances its `link_seq`, and sends.
    async fn fan_out(&mut self, inner: &InnerSealed) -> Result<(), AvDispatcherError> {
        let mut first_err: Option<AvDispatcherError> = None;
        for (_, leg) in self.fan_out_report(inner, &[]).await? {
            if let LegSend::Failed(e) = leg {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// CIRISEdge#805 item 5 — [`Self::publish_inner`], reporting what
    /// happened on EVERY downstream leg (a `Call`'s `PublishReport`).
    ///
    /// # Errors
    /// [`AvDispatcherError::ForwardFailed`] when the outer seal itself fails.
    pub async fn publish_inner_report(
        &mut self,
        inner: &InnerSealed,
    ) -> Result<Vec<(PeerKeyId, LegSend)>, AvDispatcherError> {
        self.fan_out_report(inner, &[]).await
    }

    /// CIRISEdge#805 item 5 — fan a chunk this node RELAYS out to every
    /// downstream leg except `except` (the publisher it came from), with the
    /// per-leg report. The inner layer is never opened here.
    ///
    /// # Errors
    /// As [`Self::publish_inner_report`].
    pub async fn relay_inner_report(
        &mut self,
        inner: &InnerSealed,
        except: &[PeerKeyId],
    ) -> Result<Vec<(PeerKeyId, LegSend)>, AvDispatcherError> {
        self.fan_out_report(inner, except).await
    }

    /// CIRISEdge#805 — send control frames (not chunks) to every downstream
    /// leg except `except`: `frames_for(limit)` gives the frames for a leg
    /// whose messages carry at most `limit` bytes, sent in order. A control
    /// frame takes no outer A/V seal and no `link_seq` (the link seal still
    /// covers it), and no layer policy applies. A congested leg is retried
    /// briefly; a leg that stays congested gives up the rest of its frames.
    /// A leg whose link is gone is pruned.
    pub async fn send_control_report(
        &mut self,
        except: &[PeerKeyId],
        frames_for: &(dyn Fn(Option<usize>) -> Vec<Vec<u8>> + Send + Sync),
    ) -> Vec<(PeerKeyId, LegSend)> {
        self.send_control_tries(except, frames_for, 20).await
    }

    /// R13 — [`Self::send_control_report`] with no wait: a congested leg is
    /// reported `Failed(Congested)` at once, so a caller holding the
    /// publisher lock can let it go before it tries that leg again (a
    /// fresh leg's full window otherwise stalls every publish behind it).
    pub async fn send_control_once(
        &mut self,
        except: &[PeerKeyId],
        frames_for: &(dyn Fn(Option<usize>) -> Vec<Vec<u8>> + Send + Sync),
    ) -> Vec<(PeerKeyId, LegSend)> {
        self.send_control_tries(except, frames_for, 0).await
    }

    async fn send_control_tries(
        &mut self,
        except: &[PeerKeyId],
        frames_for: &(dyn Fn(Option<usize>) -> Vec<Vec<u8>> + Send + Sync),
        congested_retries: u32,
    ) -> Vec<(PeerKeyId, LegSend)> {
        const CONGESTED_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
        let mut report = Vec::with_capacity(self.subscribers.len());
        let mut gone = Vec::new();
        for (subscriber, state) in &mut self.subscribers {
            if except.contains(subscriber) {
                continue;
            }
            let frames = frames_for(state.sender.message_limit());
            state.settle_until = Some(std::time::Instant::now() + CONTROL_SETTLE);
            let mut leg = LegSend::Sent;
            'frames: for frame in &frames {
                let mut tries = 0;
                loop {
                    match state.sender.send(frame).await {
                        Ok(()) => break,
                        Err(AvDispatcherError::Congested) if tries < congested_retries => {
                            tries += 1;
                            tokio::time::sleep(CONGESTED_PAUSE).await;
                        }
                        Err(AvDispatcherError::LinkGone(_)) => {
                            gone.push(subscriber.clone());
                            leg = LegSend::Gone;
                            break 'frames;
                        }
                        Err(e) => {
                            leg = LegSend::Failed(e);
                            break 'frames;
                        }
                    }
                }
            }
            report.push((subscriber.clone(), leg));
        }
        for subscriber in &gone {
            self.subscribers.remove(subscriber);
        }
        report
    }

    /// ALM stage 2 — send one control frame (C3) to ONE subscriber's leg,
    /// retrying brief backpressure, and settle the leg for [`C3_SETTLE`] so
    /// the frame does not cost the chunk behind it. `None` when `subscriber`
    /// has no leg.
    pub async fn send_control_to(
        &mut self,
        subscriber: &PeerKeyId,
        frame: &[u8],
    ) -> Option<LegSend> {
        self.send_control_to_tries(subscriber, frame, 5).await
    }

    /// R13 — [`Self::send_control_to`] with no wait: a congested leg is
    /// `Failed(Congested)` at once, so a caller holding the publisher lock
    /// lets it go before trying again.
    pub async fn send_control_to_once(
        &mut self,
        subscriber: &PeerKeyId,
        frame: &[u8],
    ) -> Option<LegSend> {
        self.send_control_to_tries(subscriber, frame, 0).await
    }

    async fn send_control_to_tries(
        &mut self,
        subscriber: &PeerKeyId,
        frame: &[u8],
        retries: u32,
    ) -> Option<LegSend> {
        const PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
        let state = self.subscribers.get_mut(subscriber)?;
        let mut tries = 0;
        loop {
            match state.sender.send(frame).await {
                Ok(()) => {
                    let until = std::time::Instant::now() + C3_SETTLE;
                    state.settle_until = Some(state.settle_until.map_or(until, |u| u.max(until)));
                    return Some(LegSend::Sent);
                }
                Err(AvDispatcherError::Congested) if tries < retries => {
                    tries += 1;
                    tokio::time::sleep(PAUSE).await;
                }
                Err(AvDispatcherError::LinkGone(_)) => {
                    self.subscribers.remove(subscriber);
                    return Some(LegSend::Gone);
                }
                Err(e) => return Some(LegSend::Failed(e)),
            }
        }
    }

    /// CIRISEdge#805 — mark `subscriber`'s leg SETTLING for
    /// [`CONTROL_SETTLE`]: the caller just sent it a control burst on the
    /// link directly (a call's binding on a fresh leg). Returns whether the
    /// subscriber is on the roster.
    pub fn settle(&mut self, subscriber: &PeerKeyId) -> bool {
        match self.subscribers.get_mut(subscriber) {
            Some(state) => {
                state.settle_until = Some(std::time::Instant::now() + CONTROL_SETTLE);
                true
            }
            None => false,
        }
    }

    /// CIRISEdge#805 item 5 — cap `subscriber`'s leg at `policy`: chunks
    /// whose layer is above it are not sent to it (the relay-side layer
    /// policy). Returns whether the subscriber is on the roster.
    pub fn set_layer_policy(
        &mut self,
        subscriber: &PeerKeyId,
        policy: ReceiverLayerPolicy,
    ) -> bool {
        match self.subscribers.get_mut(subscriber) {
            Some(state) => {
                state.policy = policy;
                true
            }
            None => false,
        }
    }

    /// Whether `subscriber` has a downstream leg.
    #[must_use]
    pub fn has_subscriber(&self, subscriber: &PeerKeyId) -> bool {
        self.subscribers.contains_key(subscriber)
    }

    /// The downstream subscribers' ids.
    #[must_use]
    pub fn subscriber_ids(&self) -> Vec<PeerKeyId> {
        self.subscribers.keys().cloned().collect()
    }

    #[allow(clippy::too_many_lines)] // one fan-out: policy, owed key, send, settle, outcome
    async fn fan_out_report(
        &mut self,
        inner: &InnerSealed,
        except: &[PeerKeyId],
    ) -> Result<Vec<(PeerKeyId, LegSend)>, AvDispatcherError> {
        // CIRISEdge#805 item 8 — EVERY subscriber is attempted. This
        // loop used to return on the first refusal, so one congested or closed
        // downstream link starved every subscriber after it in (random)
        // HashMap order. A subscriber whose link is GONE is pruned.
        let mut report: Vec<(PeerKeyId, LegSend)> = Vec::with_capacity(self.subscribers.len());
        let mut gone: Vec<PeerKeyId> = Vec::new();
        self.sent_counters.clear();
        for (subscriber, state) in &mut self.subscribers {
            if except.contains(subscriber) {
                continue;
            }
            if !state.policy.admits(inner.layer()) {
                report.push((subscriber.clone(), LegSend::FilteredByPolicy));
                continue;
            }
            // R13 — a chunk keyed by a binding this leg is still owed never
            // goes ahead of it.
            if self.owed_mode && state.owed_key_for(inner) {
                Self::owe_chunk(
                    &mut self.owed_gauge,
                    &mut self.owed_video_drops,
                    subscriber,
                    state,
                    OwedChunk {
                        inner: inner.clone(),
                        at: std::time::Instant::now(),
                        audio: inner.codec_id() == crate::transport::realtime_av::CODEC_OPAQUE,
                    },
                    true,
                );
                report.push((subscriber.clone(), LegSend::Queued));
                continue;
            }
            let link_seq = state.next_link_seq;
            let unsent = self
                .unsent
                .get(&(inner.stream_id(), inner.epoch().0))
                .copied();
            let (mut wire, v3) = state.wire_for(inner, link_seq, unsent)?;
            // The counter advances iff the bytes may have reached the wire.
            // A seal failure (above) and a send the link REFUSED before
            // taking anything — backpressure (#591) or a frame larger than
            // its Channel (#720) — leave it idle: the refused ciphertext
            // never left the process, so re-using its nonce for the next
            // frame discloses nothing, and burning it would desync the
            // receiver's dense counter for the rest of the hop. A send that
            // failed any other way is ambiguous (the bytes may be out), so
            // its counter is spent — a nonce that might have been emitted is
            // never used twice.
            let now = std::time::Instant::now();
            if state
                .last_media
                .is_none_or(|t| now.duration_since(t) > MEDIA_IDLE)
            {
                let until = now + MEDIA_RAMP;
                state.settle_until = Some(state.settle_until.map_or(until, |u| u.max(until)));
            }
            state.last_media = Some(now);
            let mut sent = if self.test_congested.contains(subscriber) {
                Err(AvDispatcherError::Congested)
            } else {
                state.sender.send_media(&wire).await
            };
            let settling = |st: &OutboundState| {
                st.settle_until
                    .is_some_and(|until| std::time::Instant::now() < until)
            };
            if self.owed_mode {
                // R13 — a settling leg's congested chunk is owed to it and
                // sent from the drain: nothing sleeps in the send loop.
                if matches!(sent, Err(AvDispatcherError::Congested)) && settling(state) {
                    Self::owe_chunk(
                        &mut self.owed_gauge,
                        &mut self.owed_video_drops,
                        subscriber,
                        state,
                        OwedChunk {
                            inner: inner.clone(),
                            at: now,
                            audio: inner.codec_id() == crate::transport::realtime_av::CODEC_OPAQUE,
                        },
                        false,
                    );
                    report.push((subscriber.clone(), LegSend::Queued));
                    continue;
                }
            } else {
                while matches!(sent, Err(AvDispatcherError::Congested)) && settling(state) {
                    tokio::time::sleep(SETTLE_RETRY).await;
                    sent = state.sender.send_media(&wire).await;
                }
            }
            // W27 — a v3 chunk the leg cannot carry (3 bytes over its limit,
            // a frame cut before the leg turned v3) goes in the v45.0.0
            // layout at the same counter: the refused bytes never left.
            if v3 && matches!(sent, Err(AvDispatcherError::ChunkTooLarge(_))) {
                wire =
                    OutboundState::wire_v45(&state.transit_key, &state.link_id, inner, link_seq)?;
                sent = state.sender.send_media(&wire).await;
            }
            if state
                .settle_until
                .is_some_and(|until| std::time::Instant::now() >= until)
            {
                state.settle_until = None;
            }
            let leg = match sent {
                Ok(()) => {
                    state.note_sent(inner);
                    self.sent_counters
                        .push((subscriber.clone(), link_seq, wire.len() as u64));
                    state.next_link_seq = state.next_link_seq.wrapping_add(1);
                    state.burns = 0;
                    LegSend::Sent
                }
                Err(AvDispatcherError::LinkGone(why)) => {
                    tracing::info!(
                        subscriber = %subscriber,
                        why = %why,
                        "AV fan-out: a subscriber's link is gone — pruned (CIRISEdge#805 item 8)"
                    );
                    gone.push(subscriber.clone());
                    LegSend::Gone
                }
                Err(e @ (AvDispatcherError::Congested | AvDispatcherError::ChunkTooLarge(_))) => {
                    LegSend::Failed(e)
                }
                Err(e) => {
                    state.next_link_seq = state.next_link_seq.wrapping_add(1);
                    LegSend::Failed(e)
                }
            };
            report.push((subscriber.clone(), leg));
        }
        for subscriber in &gone {
            self.subscribers.remove(subscriber);
        }
        Ok(report)
    }

    /// v45.1 §e.1 — the counter each leg the last fan-out
    /// ([`Self::publish_inner_report`], [`Self::relay_inner_report`]) sent
    /// its chunk on, taken.
    pub fn take_sent_counters(&mut self) -> Vec<(PeerKeyId, u64, u64)> {
        std::mem::take(&mut self.sent_counters)
    }

    /// v45.1 §e.1 — resend `inner` to `subscriber` alone, sealed at a NEW
    /// counter on its leg (an outer nonce is never reused), so the receiver's
    /// counter stays dense and the resend is an ordinary chunk to it. The
    /// counter it took, or why not; `None` when `subscriber` has no leg. The
    /// leg's layer policy is not applied: only a chunk it was already sent is
    /// ever resent.
    ///
    /// # Errors
    /// As one leg of [`Self::publish_inner_report`].
    pub async fn resend_to(
        &mut self,
        subscriber: &PeerKeyId,
        inner: &InnerSealed,
    ) -> Option<Result<(u64, u64), AvDispatcherError>> {
        let state = self.subscribers.get_mut(subscriber)?;
        let link_seq = state.next_link_seq;
        // A resend is behind the leg's last chunk: its v3 delta is 0 (no
        // claim), and it moves nothing.
        let (wire, v3) = match state.wire_for(inner, link_seq, None) {
            Ok(w) => w,
            Err(e) => return Some(Err(e)),
        };
        let mut sent = state.sender.send_media(&wire).await;
        let mut bytes = wire.len() as u64;
        if v3 && matches!(sent, Err(AvDispatcherError::ChunkTooLarge(_))) {
            match OutboundState::wire_v45(&state.transit_key, &state.link_id, inner, link_seq) {
                Ok(w) => {
                    bytes = w.len() as u64;
                    sent = state.sender.send_media(&w).await;
                }
                Err(e) => return Some(Err(e)),
            }
        }
        Some(match sent {
            Ok(()) => {
                state.next_link_seq = state.next_link_seq.wrapping_add(1);
                state.burns = 0;
                Ok((link_seq, bytes))
            }
            Err(AvDispatcherError::LinkGone(why)) => {
                self.subscribers.remove(subscriber);
                Err(AvDispatcherError::LinkGone(why))
            }
            Err(e @ (AvDispatcherError::Congested | AvDispatcherError::ChunkTooLarge(_))) => Err(e),
            Err(e) => {
                state.next_link_seq = state.next_link_seq.wrapping_add(1);
                Err(e)
            }
        })
    }

    /// v45.1 (RECV) — the next hop counter on `subscriber`'s leg: nothing at
    /// or past it was ever sent there.
    #[must_use]
    pub fn next_counter(&self, subscriber: &PeerKeyId) -> Option<u64> {
        self.subscribers.get(subscriber).map(|s| s.next_link_seq)
    }

    /// W27 — send `subscriber`'s chunks in hop layout v3 (its peer said
    /// CAPS bit 11) or not. Returns whether it has a leg.
    pub fn set_hop_v3(&mut self, subscriber: &PeerKeyId, on: bool) -> bool {
        match self.subscribers.get_mut(subscriber) {
            Some(state) => {
                if !on {
                    state.last_sent.clear();
                }
                state.hop_v3 = on;
                true
            }
            None => false,
        }
    }

    /// v45.1 §e.1 — burn one counter on `subscriber`'s leg (advance it,
    /// sending nothing): the receiver then sees a one-counter gap, holds its
    /// window as recovering, and NACKs it. The counter burned, or `None` when
    /// there is no leg or [`MAX_BURNS`] are already outstanding on it.
    pub fn burn_counter(&mut self, subscriber: &PeerKeyId) -> Option<u64> {
        let state = self.subscribers.get_mut(subscriber)?;
        if state.burns >= MAX_BURNS {
            return None;
        }
        let c = state.next_link_seq;
        state.next_link_seq = state.next_link_seq.wrapping_add(1);
        state.burns += 1;
        Some(c)
    }

    /// Subscriber-side receive loop. Spawns an async task per inbound
    /// link that pulls wire frames, decodes the [`SealedAvChunk`], opens
    /// both AEAD layers via [`open_av_chunk`] (outer transit key + inner
    /// epoch DEK), and surfaces each reconstructed plaintext chunk over
    /// the returned mpsc receiver.
    ///
    /// The loop is resilient to per-frame errors: a transport recv
    /// failure or an AEAD open failure on one frame is skipped (the
    /// chunk is dropped, not propagated) and the loop continues. The
    /// loop terminates only when the inbound link is permanently closed
    /// — surfaced as a recv error after the channel receiver is itself
    /// dropped, or when the mpsc receiver the caller holds is dropped
    /// (the `send` then fails and the task exits).
    ///
    /// The subscriber tracks its own per-link anti-replay `link_seq`,
    /// incremented once per successfully-opened chunk (mirrors the
    /// relay's dense admitted-only counter).
    ///
    /// Returns an empty receiver immediately if this dispatcher holds no
    /// `epoch_dek` (a relay-role dispatcher has no subscriber path) —
    /// the spawned tasks are still created but every frame fails to open
    /// and is skipped.
    pub fn spawn_subscriber_loop(&mut self) -> mpsc::Receiver<ReconstructedChunk> {
        self.spawn_subscriber_loop_counted(None)
    }

    /// [`Self::spawn_subscriber_loop`], counting a `link_id` mismatch
    /// ([`LinkIdGuard`], CIRISEdge#867) on `metrics`.
    pub(crate) fn spawn_subscriber_loop_counted(
        &mut self,
        metrics: Option<&crate::observability::EdgeMetrics>,
    ) -> mpsc::Receiver<ReconstructedChunk> {
        let (tx, rx) = mpsc::channel::<ReconstructedChunk>(64);
        // Take ownership of the inbound links — the loop consumes them.
        let inbound = std::mem::take(&mut self.inbound_links);
        let dek_bytes = self.epoch_dek.as_ref().map(|d| *d.as_bytes());

        for link in inbound {
            let tx = tx.clone();
            let metrics = metrics.cloned();
            tokio::spawn(async move {
                let dek = dek_bytes.map(EpochDek::from_bytes);
                let mut next_link_seq: u64 = 0;
                let mut gap = HopGap::default();
                let mut guard = LinkIdGuard::default();
                loop {
                    // A permanently-closed link surfaces as a recv error;
                    // exit the loop. A transient error also lands here —
                    // the resilient contract is "drop the frame and stop
                    // pulling from a dead link", since the caller's
                    // transport owns reconnection.
                    let Ok(frame) = link.inbound_recv.recv_frame().await else {
                        break;
                    };
                    // The drop report rides THIS frame; it is kept until a
                    // frame authenticates, whatever happens to this one.
                    let dropped_before = gap.report(frame.dropped_before);
                    // Malformed wire — skip this frame, keep pulling.
                    let Ok(sealed) = SealedAvChunk::from_bytes(&frame.bytes) else {
                        continue;
                    };
                    let Some(dek) = dek.as_ref() else {
                        // No DEK in scope (relay role mis-driven as a
                        // subscriber). Skip — nothing to open with.
                        continue;
                    };
                    // AEAD open failed at every candidate counter — skip
                    // this frame WITHOUT advancing the anti-replay counter,
                    // so a single corrupt / duplicate frame doesn't desync
                    // the keystream for subsequent good frames. A frame the
                    // transport dropped before this one moves the counter
                    // past it (CIRISEdge#805), never below `next_link_seq`.
                    let Some((used, plaintext)) =
                        open_at_first_counter(next_link_seq, dropped_before, |c| {
                            open_av_chunk(&sealed, &link.transit_key, &link.link_id, c, dek).ok()
                        })
                    else {
                        if guard.unopened() {
                            // CIRISEdge#867 — never opened a frame: this
                            // link runs under another link_id. End it so
                            // the leg is re-dialled instead of starving.
                            guard.report_mismatch("subscriber", &link.link_id, metrics.as_ref());
                            break;
                        }
                        continue;
                    };
                    guard.opened();
                    next_link_seq = used.wrapping_add(1);
                    gap.resolved();
                    let chunk = ReconstructedChunk {
                        stream_id: sealed.stream_id,
                        epoch: sealed.epoch,
                        chunk_seq: sealed.chunk_seq,
                        plaintext,
                    };
                    // If the caller dropped the receiver, the stream is
                    // over — exit the task.
                    if tx.send(chunk).await.is_err() {
                        break;
                    }
                }
            });
        }

        rx
    }

    /// Add a downstream subscriber mid-stream. Idempotent on `subscriber`:
    /// re-adding replaces the outbound state.
    ///
    /// CIRISEdge#866 — the `link_seq` counter belongs to the
    /// `(transit key, link_id)` pair, not to this admission. A pair this
    /// dispatcher sealed under before (dropped, or replaced, and admitted
    /// again) resumes where it stopped. A new pair starts at 0. Restarting
    /// a used pair at 0 would repeat outer nonces under one GCM key.
    ///
    /// # Errors
    ///
    /// [`AvDispatcherError::TransitPairInUse`] if the pair is already live
    /// under ANOTHER subscriber; nothing changes.
    pub fn add_subscriber(&mut self, link: AvSubscriberLink) -> Result<(), AvDispatcherError> {
        if crate::transport::realtime_av::LinkSeqLedger::live_conflict(
            &link.transit_key,
            &link.link_id,
            self.subscribers
                .iter()
                .filter(|(who, _)| **who != link.subscriber)
                .map(|(_, st)| (&st.transit_key, st.link_id.as_slice())),
        ) {
            return Err(AvDispatcherError::TransitPairInUse(link.subscriber));
        }
        if let Some(old) = self.subscribers.remove(&link.subscriber) {
            self.link_seqs
                .retire(&old.transit_key, &old.link_id, old.next_link_seq);
        }
        let next_link_seq = self.link_seqs.resume(&link.transit_key, &link.link_id);
        self.subscribers.insert(
            link.subscriber,
            OutboundState {
                transit_key: link.transit_key,
                link_id: link.link_id,
                next_link_seq,
                sender: link.outbound_send,
                policy: ReceiverLayerPolicy::UNCAPPED,
                settle_until: None,
                last_media: None,
                burns: 0,
                hop_v3: false,
                last_sent: HashMap::new(),
                owed: VecDeque::new(),
                retry: VecDeque::new(),
                owed_since: None,
            },
        );
        Ok(())
    }

    /// Remove a downstream subscriber mid-stream. Drops its outbound
    /// state (transit key + sender) and keeps only where its pair's
    /// counter stopped, as a hash (CIRISEdge#866). No-op if the subscriber
    /// was not registered.
    pub fn remove_subscriber(&mut self, subscriber: &PeerKeyId) {
        if let Some(old) = self.subscribers.remove(subscriber) {
            // CIRISEdge#866 — remember where the pair stopped.
            self.link_seqs
                .retire(&old.transit_key, &old.link_id, old.next_link_seq);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn stream(seed: u8) -> StreamId {
        StreamId([seed; 32])
    }

    fn dek_bytes() -> [u8; 32] {
        [0x77u8; 32]
    }

    #[test]
    fn relay_role_drops_supplied_epoch_dek() {
        // A Relay constructed WITH a DEK must not retain it — the
        // structural no-plaintext invariant.
        let d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(1),
            local_role: AvRole::Relay,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![],
            inbound_links: vec![],
        })
        .expect("relay ctor");
        assert!(d.epoch_dek.is_none(), "relay must not hold an EpochDek");
    }

    #[test]
    fn publisher_without_dek_errors() {
        let r = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(1),
            local_role: AvRole::Publisher,
            epoch_dek: None,
            initial_subscribers: vec![],
            inbound_links: vec![],
        });
        assert!(matches!(
            r,
            Err(AvDispatcherError::PublisherMissingEpochDek)
        ));
    }

    /// **v4.6.2 (Codex P2.1)** — a subscriber with no `epoch_dek` would
    /// have silently black-holed every received frame in the loop
    /// (inner-open fails → per-frame resilience skips it). v4.6.2
    /// rejects this at construction time.
    #[test]
    fn subscriber_without_dek_errors() {
        let r = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(1),
            local_role: AvRole::Subscriber,
            epoch_dek: None,
            initial_subscribers: vec![],
            inbound_links: vec![],
        });
        assert!(matches!(
            r,
            Err(AvDispatcherError::PublisherMissingEpochDek)
        ));
    }

    // ── CIRISEdge#805 / #720 — the hop counter around refusals and drops ──

    use crate::transport::realtime_av::{seal_av_inner, ChunkLayer, CODEC_OPAQUE};

    /// A sender with a Channel limit: refuses larger frames as
    /// `ChunkTooLarge` (nothing sent), forwards the rest.
    struct LimitedSender {
        limit: usize,
        tx: mpsc::UnboundedSender<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl AvLinkSender for LimitedSender {
        async fn send(&self, bytes: &[u8]) -> Result<(), AvDispatcherError> {
            if bytes.len() > self.limit {
                return Err(AvDispatcherError::ChunkTooLarge(ChunkTooLarge {
                    frame_bytes: bytes.len(),
                    channel_limit: self.limit,
                }));
            }
            self.tx
                .send(bytes.to_vec())
                .map_err(|e| AvDispatcherError::SendFailed(e.to_string()))
        }
    }

    fn inner(dek: &EpochDek, seq: u64, len: usize) -> InnerSealed {
        seal_av_inner(
            &vec![0x42; len],
            dek,
            stream(7),
            Epoch(1),
            ChunkSeq(seq),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("inner seal")
    }

    /// #720 at the 500-byte MTU: a frame over the 425-byte Channel limit is
    /// refused by NAME, and it burns no hop counter — the next frame that
    /// fits opens at link_seq 0, so the subscriber's dense counter never
    /// desyncs over a refusal.
    #[tokio::test]
    async fn an_oversized_frame_is_refused_by_name_and_burns_no_counter() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let transit = [0x21u8; 32];
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(7),
            local_role: AvRole::Publisher,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![AvSubscriberLink {
                subscriber: "sub".to_owned(),
                transit_key: transit,
                link_id: b"sub".to_vec(),
                outbound_send: Box::new(LimitedSender { limit: 425, tx }),
            }],
            inbound_links: vec![],
        })
        .expect("publisher");
        match d.publish_inner(inner(&dek, 0, 400)).await {
            Err(AvDispatcherError::ChunkTooLarge(r)) => {
                assert_eq!(r.channel_limit, 425);
                assert!(r.frame_bytes > 425, "{r:?}");
            }
            other => panic!("expected ChunkTooLarge, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "nothing was sent");
        d.publish_inner(inner(&dek, 1, 64)).await.expect("fits");
        let wire = rx.try_recv().expect("sent");
        let sealed = SealedAvChunk::from_bytes(&wire).expect("parse");
        assert!(
            open_av_chunk(&sealed, &transit, b"sub", 0, &dek).is_ok(),
            "the first frame that went out is link_seq 0"
        );
    }

    /// A sender that always refuses with `err`.
    struct RefusingSender {
        err: fn() -> AvDispatcherError,
    }

    #[async_trait::async_trait]
    impl AvLinkSender for RefusingSender {
        async fn send(&self, _bytes: &[u8]) -> Result<(), AvDispatcherError> {
            Err((self.err)())
        }
    }

    fn publisher_over(subscribers: Vec<AvSubscriberLink>) -> AvDispatcher {
        AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(8),
            local_role: AvRole::Publisher,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: subscribers,
            inbound_links: vec![],
        })
        .expect("publisher")
    }

    fn healthy(name: &str, tx: mpsc::UnboundedSender<Vec<u8>>) -> AvSubscriberLink {
        AvSubscriberLink {
            subscriber: name.to_owned(),
            transit_key: [0x31; 32],
            link_id: name.as_bytes().to_vec(),
            outbound_send: Box::new(LimitedSender { limit: 4096, tx }),
        }
    }

    fn refusing(name: &str, err: fn() -> AvDispatcherError) -> AvSubscriberLink {
        AvSubscriberLink {
            subscriber: name.to_owned(),
            transit_key: [0x32; 32],
            link_id: name.as_bytes().to_vec(),
            outbound_send: Box::new(RefusingSender { err }),
        }
    }

    /// R13 — a chunk of `stream` at epoch 1, `codec`, `seq`.
    fn chunk_of(dek: &EpochDek, stream_id: StreamId, codec: u8, seq: u64) -> InnerSealed {
        seal_av_inner(
            &[0x42; 32],
            dek,
            stream_id,
            Epoch(1),
            ChunkSeq(seq),
            codec,
            ChunkLayer::BASE,
        )
        .expect("inner seal")
    }

    fn owed_pair() -> (
        AvDispatcher,
        mpsc::UnboundedReceiver<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (tx_x, rx_x) = mpsc::unbounded_channel();
        let (tx_y, rx_y) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("x", tx_x), healthy("y", tx_y)]);
        d.set_owed_mode(true);
        (d, rx_x, rx_y)
    }

    fn drained(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Ok(f) = rx.try_recv() {
            v.push(f);
        }
        v
    }

    const BINDING_PART: &[u8] = b"PART-OF-THE-BINDING";

    /// R13 — on a congested leg a binding is OWED, never waited out, and
    /// only the chunks it keys wait behind it: a chunk of another stream (a
    /// share's binding is owed, the camera's audio is not keyed by it) goes
    /// out as today (retried from the drain while the leg settles, audio
    /// first), and the uncongested leg gets everything at once. On the
    /// congested leg the binding arrives before any chunk it keys.
    #[tokio::test]
    async fn only_what_a_binding_keys_waits_behind_it_on_a_congested_leg() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (mut d, mut rx_x, mut rx_y) = owed_pair();
        let share = stream(9);
        let camera = stream(8);
        let key = OwedKey {
            stream: share,
            epoch: 1,
            from_seq: 0,
        };
        d.set_congested_for_test(&"x".to_owned(), true);
        let r = d
            .send_control_owed(&[], &|_| vec![BINDING_PART.to_vec(); 3], Some(key))
            .await;
        for (who, leg) in &r {
            match who.as_str() {
                "x" => assert!(matches!(leg, LegSend::Queued), "x is owed it"),
                _ => assert!(matches!(leg, LegSend::Sent), "y got it"),
            }
        }
        // The share's video is keyed by the owed binding: queued on x.
        let video = chunk_of(&dek, share, 0x04, 0);
        let r = d.publish_inner_report(&video).await.expect("fan-out");
        assert!(r
            .iter()
            .any(|(w, l)| w == "x" && matches!(l, LegSend::Queued)));
        // The camera's audio is not keyed by it: tried now (congested, the
        // leg settles), owed as a retry, never behind the binding.
        let audio = chunk_of(&dek, camera, CODEC_OPAQUE, 0);
        let r = d.publish_inner_report(&audio).await.expect("fan-out");
        assert!(r
            .iter()
            .any(|(w, l)| w == "x" && matches!(l, LegSend::Queued)));
        assert_eq!(
            drained(&mut rx_y).len(),
            3 + 2,
            "y: the binding and both chunks"
        );
        assert!(drained(&mut rx_x).is_empty(), "x: nothing yet");
        let g = d.owed_gauge();
        assert_eq!((g.legs, g.chunks), (1, 2));
        // Congestion clears: the drain sends the audio retry FIRST, then the
        // binding, then the chunk it keys.
        d.set_congested_for_test(&"x".to_owned(), false);
        let rep = d.drain_owed(Duration::from_millis(800), &|_| true).await;
        assert!(!rep.pending);
        let got = drained(&mut rx_x);
        assert_eq!(got.len(), 5);
        let opened = |w: &[u8], c: u64| {
            let sealed = SealedAvChunk::from_bytes(w).expect("a chunk");
            crate::transport::realtime_av::open_av_outer(&sealed, &[0x31; 32], b"x", c)
                .expect("opens")
                .stream_id()
        };
        assert_eq!(opened(&got[0], 0), camera, "audio first");
        assert!(
            got[1..4].iter().all(|f| f == BINDING_PART),
            "then the binding"
        );
        assert_eq!(opened(&got[4], 1), share, "then the chunk it keys");
        assert_eq!(d.owed_gauge().drained, 2);
    }

    /// R13 — the drain checks membership before every send: a leg whose
    /// member left is cut, unsent, counted. Mutation (no check): x gets the
    /// binding and the chunk.
    #[tokio::test]
    async fn the_drain_never_sends_a_departed_members_owed_work() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (mut d, mut rx_x, _rx_y) = owed_pair();
        let key = OwedKey {
            stream: stream(8),
            epoch: 1,
            from_seq: 0,
        };
        d.set_congested_for_test(&"x".to_owned(), true);
        let _ = d
            .send_control_owed(&[], &|_| vec![BINDING_PART.to_vec()], Some(key))
            .await;
        let _ = d
            .publish_inner_report(&chunk_of(&dek, stream(8), 0x04, 0))
            .await
            .expect("fan-out");
        d.set_congested_for_test(&"x".to_owned(), false);
        let rep = d
            .drain_owed(Duration::from_millis(800), &|m: &String| m != "x")
            .await;
        assert!(!rep.pending);
        assert!(
            drained(&mut rx_x).is_empty(),
            "nothing reaches a departed member"
        );
        assert_eq!(d.owed_gauge().dropped_departed, 2);
    }

    /// R13 — an owed queue is bounded by count and age: full, it drops video
    /// before audio, oldest first, and reports the video (its leg needs a
    /// switch point); a chunk past the receiver's stale budget is dropped
    /// unsent.
    #[tokio::test]
    async fn an_owed_queue_drops_video_before_audio_and_stale_before_sending() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (mut d, mut rx_x, _rx_y) = owed_pair();
        let key = OwedKey {
            stream: stream(8),
            epoch: 1,
            from_seq: 0,
        };
        d.set_congested_for_test(&"x".to_owned(), true);
        let _ = d
            .send_control_owed(&[], &|_| vec![BINDING_PART.to_vec()], Some(key))
            .await;
        // One video, then audio to the bound: the video goes first.
        let _ = d
            .publish_inner_report(&chunk_of(&dek, stream(8), 0x04, 0))
            .await
            .expect("fan-out");
        for seq in 1..=OWED_MAX_CHUNKS as u64 {
            let _ = d
                .publish_inner_report(&chunk_of(&dek, stream(8), CODEC_OPAQUE, seq))
                .await
                .expect("fan-out");
        }
        let g = d.owed_gauge();
        assert_eq!(g.chunks, OWED_MAX_CHUNKS);
        assert_eq!((g.dropped_video, g.dropped_audio), (1, 0));
        let drops = d.take_owed_video_drops();
        assert_eq!(drops.len(), 1);
        assert_eq!(drops[0].0, "x");
        // One more: now the oldest audio goes.
        let _ = d
            .publish_inner_report(&chunk_of(&dek, stream(8), CODEC_OPAQUE, 999))
            .await
            .expect("fan-out");
        assert_eq!(d.owed_gauge().dropped_audio, 1);
        // Stale: past the budget, nothing is sent but the binding.
        d.set_congested_for_test(&"x".to_owned(), false);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let rep = d.drain_owed(Duration::from_millis(1), &|_| true).await;
        assert!(!rep.pending);
        let got = drained(&mut rx_x);
        assert_eq!(got, vec![BINDING_PART.to_vec()], "only the binding went");
        assert_eq!(
            d.owed_gauge().dropped_audio,
            1 + OWED_MAX_CHUNKS as u64,
            "every owed audio aged out"
        );
    }

    /// W27 — a v3 leg's chunks open only as hop layout v3 (the format byte
    /// is the outer AAD), and each carries the delta to the last chunk of
    /// its (stream, epoch) on the leg: 0 for the first, the skip for a
    /// filtered one, 0 (no claim) for a resend behind the last. A chunk the
    /// leg cannot carry in v3 goes in the v45.0.0 layout at the same counter.
    #[tokio::test]
    async fn a_v3_leg_says_how_far_back_its_last_chunk_was() {
        use crate::transport::realtime_av::{parse_hop_v3, HOP_V3};
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("v3", tx)]);
        assert!(d.set_hop_v3(&"v3".to_owned(), true));
        let open = |wire: &[u8], c: u64| {
            assert_eq!(wire[0], HOP_V3);
            let sealed = parse_hop_v3(wire).expect("v3 parses");
            assert!(
                crate::transport::realtime_av::open_av_outer(&sealed, &[0x31; 32], b"v3", c)
                    .is_err(),
                "never opens without the format byte as AAD"
            );
            let (i, delta) =
                crate::transport::realtime_av::open_av_outer_v3(&sealed, &[0x31; 32], b"v3", c)
                    .expect("opens");
            (i.chunk_seq().0, delta)
        };
        for seq in [0u64, 1, 4] {
            d.publish_inner(inner(&dek, seq, 64)).await.expect("sent");
        }
        let got: Vec<(u64, u16)> = (0..3u64)
            .map(|c| open(&rx.try_recv().expect("a chunk"), c))
            .collect();
        assert_eq!(got, vec![(0, 0), (1, 1), (4, 3)]);
        let r = d
            .resend_to(&"v3".to_owned(), &inner(&dek, 2, 64))
            .await
            .expect("a leg")
            .expect("sent");
        assert_eq!(r.0, 3, "a resend takes the next counter");
        assert_eq!(open(&rx.try_recv().expect("resend"), 3), (2, 0), "no claim");
        d.publish_inner(inner(&dek, 5, 64)).await.expect("sent");
        assert_eq!(open(&rx.try_recv().expect("next"), 4), (5, 1));

        // A leg that can carry 3 bytes less than the v3 chunk.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let probe = seal_av_outer(&inner(&dek, 0, 64), &[0x33; 32], b"tight", 0)
            .expect("seal")
            .to_bytes()
            .len();
        let mut d = publisher_over(vec![AvSubscriberLink {
            subscriber: "tight".to_owned(),
            transit_key: [0x33; 32],
            link_id: b"tight".to_vec(),
            outbound_send: Box::new(LimitedSender { limit: probe, tx }),
        }]);
        d.set_hop_v3(&"tight".to_owned(), true);
        d.publish_inner(inner(&dek, 0, 64)).await.expect("sent");
        let wire = rx.try_recv().expect("sent in the old layout");
        assert_eq!(wire.len(), probe);
        let sealed = SealedAvChunk::from_bytes(&wire).expect("v45 layout");
        assert!(
            crate::transport::realtime_av::open_av_outer(&sealed, &[0x33; 32], b"tight", 0).is_ok()
        );
    }

    /// §e.1 — a burned counter is skipped by the receiver's open loop: at
    /// most `MAX_BURNS` outstanding on a leg, reset by the next chunk sent;
    /// the sent counters of a fan-out are reported once.
    #[tokio::test]
    async fn burned_counters_stay_inside_the_receivers_slack() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("c", tx)]);
        let c = "c".to_owned();
        let burned: Vec<u64> = (0..10).filter_map(|_| d.burn_counter(&c)).collect();
        assert_eq!(burned, (0..MAX_BURNS).collect::<Vec<_>>());
        d.publish_inner(inner(&dek, 0, 64)).await.expect("sent");
        let sent = d.take_sent_counters();
        assert_eq!(
            sent.iter()
                .map(|(p, n, _)| (p.clone(), *n))
                .collect::<Vec<_>>(),
            vec![(c.clone(), MAX_BURNS)]
        );
        assert!(d.take_sent_counters().is_empty(), "taken once");
        let sealed = SealedAvChunk::from_bytes(&rx.try_recv().expect("chunk")).expect("parses");
        let opened = open_hop_outer(&sealed, &[0x31; 32], b"c", 0, 0).expect("in the slack");
        assert_eq!(opened.0, MAX_BURNS);
        assert_eq!(d.burn_counter(&c), Some(MAX_BURNS + 1), "reset by the send");
        assert_eq!(d.burn_counter(&"nobody".to_owned()), None);
    }

    /// CIRISEdge#805 item 8 — a subscriber whose link is gone is
    /// pruned, and the others still get every chunk, in any roster order.
    #[tokio::test]
    async fn a_gone_link_is_pruned_and_starves_nobody() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![
            refusing("gone", || AvDispatcherError::LinkGone("closed".to_owned())),
            healthy("ok", tx),
        ]);
        d.publish_inner(inner(&dek, 0, 64))
            .await
            .expect("a pruned link is no error");
        assert!(rx.try_recv().is_ok(), "the healthy subscriber got it");
        assert_eq!(d.subscriber_count(), 1, "the gone one was pruned");
        d.publish_inner(inner(&dek, 1, 64)).await.expect("again");
        assert!(rx.try_recv().is_ok());
    }

    /// CIRISEdge#805 item 8 — one congested subscriber does not stop the
    /// fan-out: every other subscriber gets the chunk, and the refusal is
    /// still reported. Order-proof: the roster is a HashMap, so a regression
    /// to return-on-first-error is caught only when the congested one is not
    /// iterated last; sixteen fresh rosters of eight healthy subscribers each
    /// (each with its own hash seed) make a lucky green negligible.
    #[tokio::test]
    async fn one_congested_subscriber_does_not_starve_the_rest() {
        let dek = EpochDek::from_bytes(dek_bytes());
        for _ in 0..16 {
            let mut receivers = Vec::new();
            let mut roster = vec![refusing("busy", || AvDispatcherError::Congested)];
            for i in 0..8 {
                let (tx, rx) = mpsc::unbounded_channel();
                roster.push(healthy(&format!("ok-{i}"), tx));
                receivers.push(rx);
            }
            let mut d = publisher_over(roster);
            assert!(matches!(
                d.publish_inner(inner(&dek, 0, 64)).await,
                Err(AvDispatcherError::Congested)
            ));
            for rx in &mut receivers {
                assert!(rx.try_recv().is_ok(), "every healthy subscriber got it");
            }
            assert_eq!(d.subscriber_count(), 9, "congestion prunes nobody");
        }
    }

    #[test]
    fn hop_counter_candidates_try_the_reported_gap_first_and_never_go_back() {
        let c: Vec<u64> = hop_counter_candidates(10, 3).collect();
        assert_eq!(c[0], 13, "past the reported drops first");
        assert_eq!(c[1], 10, "then the expected counter");
        assert!(
            !c.contains(&11) && !c.contains(&12),
            "the dropped frames' counters are gone"
        );
        assert!(c.iter().all(|x| *x >= 10), "never below next: no replay");
        assert_eq!(
            *c.iter().max().expect("non-empty"),
            13 + HOP_COUNTER_RESYNC_SLACK
        );
        let z: Vec<u64> = hop_counter_candidates(4, 0).collect();
        assert_eq!(z[0], 4);
        assert_eq!(
            z.len(),
            usize::try_from(HOP_COUNTER_RESYNC_SLACK).expect("small") + 1
        );
    }

    /// The review's bound (#813): after a burst of 1000 reported drops, a JUNK
    /// frame (opens at no counter) costs at most `SLACK + 2` AEAD opens —
    /// never one per dropped frame — and the legitimate post-gap frame still
    /// opens, on the first try, through the seam both open loops use.
    #[test]
    fn a_junk_frame_after_a_thousand_drops_costs_at_most_slack_plus_two_opens() {
        let mut opens = 0u64;
        let junk = open_at_first_counter(5, 1000, |_| {
            opens += 1;
            None::<()>
        });
        assert!(junk.is_none());
        assert!(opens <= HOP_COUNTER_MAX_OPENS, "{opens} opens");
        assert_eq!(opens, HOP_COUNTER_MAX_OPENS);

        let dek = EpochDek::from_bytes(dek_bytes());
        let transit = [0x41u8; 32];
        let sealed = seal_av_outer(&inner(&dek, 9, 32), &transit, b"me", 1005).expect("outer");
        let mut opens = 0u64;
        let legit = open_at_first_counter(5, 1000, |c| {
            opens += 1;
            open_av_chunk(&sealed, &transit, b"me", c, &dek).ok()
        });
        assert_eq!(legit.map(|(c, _)| c), Some(1005), "opens past the gap");
        assert_eq!(opens, 1, "the first candidate");
    }

    /// A receiver that replays scripted frames, each with its drop report.
    struct Scripted {
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<InboundWireFrame>>,
    }

    #[async_trait::async_trait]
    impl AvLinkReceiver for Scripted {
        async fn recv(&self) -> Result<Vec<u8>, AvDispatcherError> {
            self.recv_frame().await.map(|f| f.bytes)
        }
        async fn recv_frame(&self) -> Result<InboundWireFrame, AvDispatcherError> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| AvDispatcherError::RecvFailed("closed".into()))
        }
    }

    /// CIRISEdge#805 — the never-block inbound policy drops frames; the
    /// subscriber skips its hop counter past a REPORTED drop, and past a
    /// small unreported one (a counter burned on the send side), instead of
    /// failing every later frame on the hop.
    #[tokio::test]
    async fn the_subscriber_resyncs_past_dropped_frames() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let transit = [0x31u8; 32];
        let wire = |chunk_seq: u64, link_seq: u64| {
            seal_av_outer(&inner(&dek, chunk_seq, 32), &transit, b"me", link_seq)
                .expect("outer")
                .to_bytes()
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(7),
            local_role: AvRole::Subscriber,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![],
            inbound_links: vec![AvInboundLink {
                transit_key: transit,
                link_id: b"me".to_vec(),
                inbound_recv: Box::new(Scripted {
                    rx: tokio::sync::Mutex::new(rx),
                }),
            }],
        })
        .expect("subscriber");
        let mut out = d.spawn_subscriber_loop();
        // link_seq 0; then 1–2 dropped by the transport and REPORTED; then
        // 4 with no report (3 burned on the send side).
        for (chunk_seq, link_seq, dropped_before) in [(0, 0, 0), (3, 3, 2), (5, 5, 0)] {
            tx.send(InboundWireFrame {
                dropped_before,
                bytes: wire(chunk_seq, link_seq),
                queued_at: None,
            })
            .expect("feed");
        }
        for want in [0u64, 3, 5] {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
                .await
                .expect("in time")
                .expect("open");
            assert_eq!(got.chunk_seq, ChunkSeq(want));
        }
    }

    /// Codex on #813: the drop report rides ONE frame. If that frame is junk
    /// — unparseable, or parseable but opening at no counter — the report
    /// must survive it, or the next real frame (reporting zero) is past the
    /// slack and the hop fails authentication forever. Both junk shapes,
    /// each carrying a gap larger than the slack reaches.
    #[tokio::test]
    async fn a_junk_frame_does_not_swallow_the_drop_report() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let transit = [0x51u8; 32];
        let wire = |chunk_seq: u64, link_seq: u64| {
            seal_av_outer(&inner(&dek, chunk_seq, 32), &transit, b"me", link_seq)
                .expect("outer")
                .to_bytes()
        };
        let big_gap = HOP_COUNTER_RESYNC_SLACK + 4;
        // Parseable (header-sized) but sealed under nothing this hop knows.
        let opaque_junk = vec![0xEE; 200];
        let (tx, rx) = mpsc::unbounded_channel();
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(7),
            local_role: AvRole::Subscriber,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![],
            inbound_links: vec![AvInboundLink {
                transit_key: transit,
                link_id: b"me".to_vec(),
                inbound_recv: Box::new(Scripted {
                    rx: tokio::sync::Mutex::new(rx),
                }),
            }],
        })
        .expect("subscriber");
        let mut out = d.spawn_subscriber_loop();
        let after_first = 1 + big_gap;
        let after_second = after_first + 1 + big_gap;
        for (dropped_before, bytes) in [
            (0, wire(0, 0)),
            // 12 dropped, reported on an UNPARSEABLE frame.
            (big_gap, b"junk".to_vec()),
            (0, wire(1, after_first)),
            // 12 more, reported on a parseable frame that opens nowhere.
            (big_gap, opaque_junk),
            (0, wire(2, after_second)),
        ] {
            tx.send(InboundWireFrame {
                dropped_before,
                bytes,
                queued_at: None,
            })
            .expect("feed");
        }
        for want in 0..3u64 {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
                .await
                .unwrap_or_else(|_| panic!("chunk {want}: the hop lost its drop report"))
                .expect("open");
            assert_eq!(got.chunk_seq, ChunkSeq(want));
        }
    }

    #[test]
    fn a_hop_gap_accumulates_until_resolved() {
        let mut g = HopGap::default();
        assert_eq!(g.report(3), 3);
        assert_eq!(g.report(0), 3, "a frame with no report keeps the old one");
        assert_eq!(g.report(2), 5);
        g.resolved();
        assert_eq!(g.pending(), 0);
    }

    /// Subscriber WITH a DEK still constructs (the inverse of the
    /// rejection test — pin the happy path).
    #[test]
    fn subscriber_with_dek_constructs() {
        let r = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(1),
            local_role: AvRole::Subscriber,
            epoch_dek: Some([0x44u8; 32]),
            initial_subscribers: vec![],
            inbound_links: vec![],
        });
        assert!(r.is_ok());
    }

    /// The `link_seq` a wire frame was sealed under, found by opening it.
    fn sealed_at(wire: &[u8], key: &[u8; 32], link_id: &[u8], dek: &EpochDek) -> u64 {
        let sealed = SealedAvChunk::from_bytes(wire).expect("parse");
        (0..64)
            .find(|c| open_av_chunk(&sealed, key, link_id, *c, dek).is_ok())
            .expect("the frame opens at some link_seq under its key and link")
    }

    /// CIRISEdge#866 — re-admitting a subscriber with the same transit key
    /// and link (after a remove, and by a replacing add) resumes its outer
    /// counter: across three admissions no `(key, link_id, link_seq)` is
    /// ever sealed twice, and the sequence the receiver sees stays dense.
    #[tokio::test]
    async fn readmission_on_the_same_pair_never_repeats_an_outer_nonce_866() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("sub", tx.clone())]);
        let key = [0x31u8; 32];
        let mut seen = std::collections::BTreeSet::new();
        let mut chunk = 0u64;
        for round in 0..3 {
            match round {
                1 => {
                    d.remove_subscriber(&"sub".to_owned());
                    d.add_subscriber(healthy("sub", tx.clone()))
                        .expect("re-admit after a remove");
                }
                2 => d
                    .add_subscriber(healthy("sub", tx.clone()))
                    .expect("re-admit by a replacing add"),
                _ => {}
            }
            for _ in 0..3 {
                d.publish_inner(inner(&dek, chunk, 64))
                    .await
                    .expect("publish");
                chunk += 1;
                let wire = rx.try_recv().expect("sent");
                let at = sealed_at(&wire, &key, b"sub", &dek);
                assert!(
                    seen.insert(at),
                    "round {round}: link_seq {at} sealed twice under one key and link"
                );
            }
        }
        assert_eq!(seen, (0..9).collect(), "dense across re-admissions");
    }

    /// CIRISEdge#866 — a NEW transit key on the same link is a new pair and
    /// starts at 0.
    #[tokio::test]
    async fn a_new_key_on_the_same_link_starts_its_own_counter_866() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("sub", tx.clone())]);
        d.publish_inner(inner(&dek, 0, 64)).await.expect("publish");
        let _ = rx.try_recv().expect("sent");
        d.remove_subscriber(&"sub".to_owned());
        let mut fresh = healthy("sub", tx);
        fresh.transit_key = [0x55; 32];
        d.add_subscriber(fresh).expect("a new key");
        d.publish_inner(inner(&dek, 1, 64)).await.expect("publish");
        let wire = rx.try_recv().expect("sent");
        assert_eq!(sealed_at(&wire, &[0x55; 32], b"sub", &dek), 0);
    }

    /// CIRISEdge#866 — the same pair live under two subscribers is refused,
    /// at an add and at construction, and the roster is unchanged.
    #[test]
    fn a_pair_live_under_another_subscriber_is_refused_866() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let twin = |tx: mpsc::UnboundedSender<Vec<u8>>| {
            let mut l = healthy("b", tx);
            l.link_id = b"a".to_vec();
            l
        };
        let mut d = publisher_over(vec![healthy("a", tx.clone())]);
        assert!(matches!(
            d.add_subscriber(twin(tx.clone())),
            Err(AvDispatcherError::TransitPairInUse(who)) if who == "b"
        ));
        assert_eq!(d.subscriber_count(), 1, "nothing changed");
        let built = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(8),
            local_role: AvRole::Publisher,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![healthy("a", tx.clone()), twin(tx)],
            inbound_links: vec![],
        });
        assert!(matches!(built, Err(AvDispatcherError::TransitPairInUse(_))));
    }

    /// A subscriber loop over one scripted link that opens with `link_id`.
    fn scripted_subscriber(
        link_id: &[u8],
    ) -> (
        mpsc::UnboundedSender<InboundWireFrame>,
        mpsc::Receiver<ReconstructedChunk>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: stream(7),
            local_role: AvRole::Subscriber,
            epoch_dek: Some(dek_bytes()),
            initial_subscribers: vec![],
            inbound_links: vec![AvInboundLink {
                transit_key: [0x31; 32],
                link_id: link_id.to_vec(),
                inbound_recv: Box::new(Scripted {
                    rx: tokio::sync::Mutex::new(rx),
                }),
            }],
        })
        .expect("subscriber");
        (tx, d.spawn_subscriber_loop())
    }

    fn frame_on(link_id: &[u8], chunk_seq: u64, link_seq: u64) -> InboundWireFrame {
        let dek = EpochDek::from_bytes(dek_bytes());
        InboundWireFrame {
            dropped_before: 0,
            bytes: seal_av_outer(&inner(&dek, chunk_seq, 32), &[0x31; 32], link_id, link_seq)
                .expect("outer")
                .to_bytes(),
            queued_at: None,
        }
    }

    /// CIRISEdge#867 — the guard: a link that never opened is a mismatch at
    /// exactly `LINK_ID_MISMATCH_FRAMES` failures; a link that opened once
    /// never is.
    #[test]
    fn a_link_that_never_opens_is_a_link_id_mismatch_867() {
        let mut g = LinkIdGuard::default();
        for _ in 1..LINK_ID_MISMATCH_FRAMES {
            assert!(!g.unopened());
        }
        assert!(
            g.unopened(),
            "the Nth unopened frame from the first is a mismatch"
        );
        let mut g = LinkIdGuard::default();
        g.opened();
        for _ in 0..10 * LINK_ID_MISMATCH_FRAMES {
            assert!(!g.unopened(), "a link that opened once shares our link_id");
        }
    }

    /// CIRISEdge#867 — the peer seals under the WIRE link_id while this end
    /// holds a stale one (leviculum#86): no frame opens, and the loop ENDS
    /// the link after `LINK_ID_MISMATCH_FRAMES` instead of starving forever.
    #[tokio::test]
    async fn a_stale_link_id_ends_the_link_instead_of_starving_867() {
        let (tx, mut out) = scripted_subscriber(b"stale");
        for i in 0..u64::from(LINK_ID_MISMATCH_FRAMES) {
            tx.send(frame_on(b"wire", i, i)).expect("feed");
        }
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
            .await
            .expect("the loop answers in time");
        assert!(ended.is_none(), "the link is ended, not left silent");
    }

    /// CIRISEdge#867 — a link that opened a frame shares our link_id: any
    /// number of foreign frames after that are dropped one by one, and the
    /// link keeps delivering.
    #[tokio::test]
    async fn junk_after_a_good_frame_never_ends_the_link_867() {
        let (tx, mut out) = scripted_subscriber(b"me");
        tx.send(frame_on(b"me", 0, 0)).expect("feed");
        for i in 0..4 * u64::from(LINK_ID_MISMATCH_FRAMES) {
            tx.send(frame_on(b"other", 100 + i, i)).expect("feed");
        }
        tx.send(frame_on(b"me", 1, 1)).expect("feed");
        for want in [0u64, 1] {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
                .await
                .expect("in time")
                .expect("still open");
            assert_eq!(got.chunk_seq, ChunkSeq(want));
        }
    }

    /// CIRISEdge#867 item 3 — `link_seq` is edge's own u64 per direction,
    /// never a Channel u16 sequence: the counter runs past 65535 and the
    /// frames open there.
    #[tokio::test]
    async fn link_seq_is_a_u64_past_the_u16_boundary_867() {
        let dek = EpochDek::from_bytes(dek_bytes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut d = publisher_over(vec![healthy("sub", tx)]);
        d.subscribers.get_mut("sub").expect("sub").next_link_seq = u64::from(u16::MAX);
        for chunk in 0..2 {
            d.publish_inner(inner(&dek, chunk, 64))
                .await
                .expect("publish");
        }
        let key = [0x31u8; 32];
        let first = SealedAvChunk::from_bytes(&rx.try_recv().expect("sent")).expect("parse");
        let second = SealedAvChunk::from_bytes(&rx.try_recv().expect("sent")).expect("parse");
        assert!(open_av_chunk(&first, &key, b"sub", u64::from(u16::MAX), &dek).is_ok());
        assert!(
            open_av_chunk(&second, &key, b"sub", u64::from(u16::MAX) + 1, &dek).is_ok(),
            "65536, not a wrap to 0"
        );
        assert!(open_av_chunk(&second, &key, b"sub", 0, &dek).is_err());
    }
}
