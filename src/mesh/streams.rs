//! Sealed streams on a keyed link.
//!
//! A stream is something large that goes beside a link's frames: a file, a
//! long message, one picture of a call. The link layer moves its bytes
//! ([`LinkLayer::open_stream`]); this module seals them, so a stream is
//! covered as a frame is (CC 5.3.3.10, E1) and the layers above never see a
//! key.
//!
//! # Rules
//!
//! - **S1. Only on an attributed link.** A stream is opened, and one from the
//!   far end is read, only while the link's gate is open: the handshake is
//!   over, the link is attributed, no promotion is in flight. It is the gate
//!   media uses ([`MediaGate`]). A stream that arrives at any other time is
//!   refused unread and the link lives on.
//! - **S2. Only to an end that reads them.** An older node accepts every
//!   stream and reads none, without an error. So the layer above opens one
//!   only to a peer that has said it reads streams. How a peer says it is
//!   the layer above's; it tells the port ([`StreamPort::set_peer_reads`]),
//!   and [`StreamPort::open`] opens nothing before.
//! - **S3. What a stream is, is in its own meta.** The meta given to
//!   [`StreamPort::open`] is sealed. A reader learns what a stream is from
//!   [`SealedIn::meta`] alone, never from which carrier stream it came on.
//! - **S4. Nothing a relay must not learn goes to the carrier.** The carrier
//!   is given the sealed meta, sealed records and [`StreamOptions`]. The
//!   options stay at this node: they order what it sends.
//! - **S5. A stream is whole only at its last record.** [`SealedIn::next`]
//!   gives each unit as it opens and `None` once the last has. Units before
//!   that are authentic and in order, and the stream may still be cut short:
//!   whoever uses a part needs its own proof that the whole arrived (a file
//!   has its digest; a frame in a stream of frames is whole by its own
//!   length and checked by itself; a chunk of a call's picture is signed by
//!   its publisher and checked by itself, and its picture is whole by the
//!   chunks' own count).
//! - **S6. The carrier's word is the far end's, and it is not this seal's.**
//!   That a stream was refused or given up, and its code, come from the
//!   carrier, under the link's stream key (S8): a relay cannot say it and
//!   cannot read it. A stream that was late here may still have arrived
//!   whole there, so one opened again may arrive twice: what it carries must
//!   be safe to receive twice.
//! - **S7. A forged stream closes the link**, as a forged frame does: a meta
//!   or a record that does not open, a meta that names another number than
//!   the carrier's, a length out of bounds, bytes after the last record.
//! - **S8. The carrier numbers the streams, under the link's stream key.**
//!   A stream's key is bound to the carrier's number of it, the same at both
//!   ends and never twice on a link. The meta is sealed once the carrier has
//!   said the number ([`StreamPort::open`]), and it is opened under the
//!   number the stream came with ([`StreamSink::on_stream`]). This end keeps
//!   no window of numbers: that each comes once is the carrier's, and the
//!   carrier's stream packets are sealed under a key of this link's hybrid
//!   exchange ([`LinkLayer::set_stream_key`]), told to it at both ends
//!   before the gate first opens and again where the link's keys change. A
//!   layer told no key carries no stream.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use super::link::{
    LinkHandle, LinkLayer, StreamError, StreamIn, StreamMeta, StreamOptions, StreamOut, StreamRank,
};
use super::media::{GateState, MediaGate, SharedSeal};
use super::seal::{
    StreamOpener, StreamSealError, StreamSealer, StreamUnit, STREAM_META_MAX, STREAM_UNIT_MAX,
};

pub mod frames;

/// Streams of one link that wait for their reader, at most.
pub const STREAMS_IN_CAPACITY: usize = 64;

/// The code a reader gives for a stream on a link whose gate is shut (S1).
pub const REFUSED_NOT_READY: u32 = 0x4352_0001;
/// The code for a stream whose seal closes the link (S7).
pub const REFUSED_SEAL: u32 = 0x4352_0002;
/// The code for a stream of a retired phase.
pub const REFUSED_STALE: u32 = 0x4352_0003;
/// The code for a stream this node has no room to queue.
pub const REFUSED_BUSY: u32 = 0x4352_0004;
/// The code for a stream nothing here reads.
pub const REFUSED_NO_READER: u32 = 0x4352_0005;
/// The code a writer gives when it ends a stream to start it elsewhere.
pub const GIVEN_UP_REPLACED: u32 = 0x4352_0006;
/// The code of a reader that has the last record and waits no longer for the
/// stream's end.
pub const DONE_READING: u32 = 0x4352_0007;
/// The code a writer gives for a stream it could not seal: the carrier gave
/// it a number this end had sealed a stream under.
pub const GIVEN_UP_UNSEALED: u32 = 0x4352_0008;

/// A stream refused at arrival because the link's gate is shut.
pub const IN_NOT_READY: &str = "mesh_stream_in_not_ready";
/// A stream refused at arrival because the queue of its link is full.
pub const IN_SHED: &str = "mesh_stream_in_shed";
/// A stream that arrived for a link whose reader is gone.
pub const IN_NO_READER: &str = "mesh_stream_in_no_reader";

/// Why a stream was not opened or not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamSendError {
    /// The gate is shut: the link is not attributed, or a promotion is in
    /// flight. Nothing left the node.
    #[error("stream: link not ready")]
    NotReady,
    /// The peer has not said it reads streams (S2). Nothing left the node.
    #[error("stream: the peer has not said it reads streams")]
    NotSaid,
    /// The seal refused.
    #[error("stream: seal refused: {0}")]
    Seal(StreamSealError),
    /// The link layer's reason: the link closed, the far end refused or gave
    /// the stream up, it came late. Not this seal's (S6).
    #[error("stream: {0}")]
    Carrier(StreamError),
}

impl StreamSendError {
    /// The stable telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::NotReady => "mesh_stream_not_ready",
            Self::NotSaid => "mesh_stream_not_said",
            Self::Seal(_) => "mesh_stream_seal_refused",
            Self::Carrier(StreamError::Closed) => "mesh_stream_link_closed",
            Self::Carrier(StreamError::Unsupported) => "mesh_stream_unsupported",
            Self::Carrier(StreamError::GivenUp(_)) => "mesh_stream_refused_by_peer",
            Self::Carrier(StreamError::Late) => "mesh_stream_late",
            Self::Carrier(StreamError::NoKey) => "mesh_stream_no_key",
            Self::Carrier(StreamError::Failed) => "mesh_stream_failed",
        }
    }
}

/// Why a stream was not read to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamRecvError {
    /// The stream ended before its last record. Nothing says it is whole; the
    /// link lives on.
    #[error("stream: cut short")]
    CutShort,
    /// The seal refused and the link was closed (S7).
    #[error("stream: seal refused: {0}")]
    Seal(StreamSealError),
    /// The far end gave it up, or the link layer failed. Not this seal's (S6).
    #[error("stream: {0}")]
    Carrier(StreamError),
}

impl StreamRecvError {
    /// The stable telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::CutShort => "mesh_stream_cut_short",
            Self::Seal(e) => e.token(),
            Self::Carrier(StreamError::GivenUp(_)) => "mesh_stream_given_up",
            Self::Carrier(_) => "mesh_stream_carrier_failed",
        }
    }
}

/// What one link's streams counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamCounters {
    /// Streams opened here.
    pub opened: u64,
    /// Opens refused by the gate.
    pub not_ready: u64,
    /// Streams from the far end handed to the reader.
    pub accepted: u64,
    /// Streams from the far end refused at arrival, for any reason.
    pub refused: u64,
}

#[derive(Default)]
struct Stats {
    opened: AtomicU64,
    not_ready: AtomicU64,
    accepted: AtomicU64,
    refused: AtomicU64,
}

/// Opens sealed streams on one link.
#[derive(Clone)]
pub struct StreamPort {
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    gate: MediaGate,
    stats: Arc<Stats>,
    /// The peer has said it reads streams (S2). Shared by the port's clones.
    peer_reads: Arc<AtomicBool>,
}

impl std::fmt::Debug for StreamPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamPort")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl StreamPort {
    /// The link.
    #[must_use]
    pub fn link(&self) -> LinkHandle {
        self.link
    }

    /// Whether a stream may be opened now (S1).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.gate.state() == GateState::Open
    }

    /// The link's peer has said it reads streams (S2). Not taken back while
    /// the link is up.
    pub fn set_peer_reads(&self) {
        self.peer_reads.store(true, Ordering::Relaxed);
    }

    /// Whether the link's peer has said it reads streams (S2).
    #[must_use]
    pub fn peer_reads(&self) -> bool {
        self.peer_reads.load(Ordering::Relaxed)
    }

    /// The key this link's seal gives the carrier now (S8), for a test that
    /// compares it with what the carrier was told.
    #[cfg(all(test, feature = "transport-reticulum"))]
    pub(crate) fn carrier_key_for_test(&self) -> [u8; 32] {
        *self.seal.stream_carrier_key()
    }

    /// Whether [`Self::open`] would open a stream now (S1 and S2).
    #[must_use]
    pub fn may_open(&self) -> bool {
        self.peer_reads() && self.is_ready()
    }

    /// This port for another kind of stream, which the peer says apart that
    /// it reads (S2): the same link, gate and seal, and nothing said yet. A
    /// peer that reads one kind has not said it reads another.
    #[must_use]
    pub fn apart(&self) -> Self {
        Self {
            peer_reads: Arc::new(AtomicBool::new(false)),
            ..self.clone()
        }
    }

    /// Open a stream whose own meta is `meta` (sealed here, S3). `options`
    /// order it among what this node sends and stay here (S4).
    ///
    /// The meta is sealed when the link layer has numbered the stream (S8),
    /// which may be after a wait for the far end to take one more: so it is
    /// sealed under the keys the link has then, and a stream that waited is
    /// no older to its reader than one that did not.
    ///
    /// # Errors
    /// [`StreamSendError::NotSaid`] and [`StreamSendError::NotReady`] with
    /// nothing sent; the seal's refusal of
    /// a meta over [`STREAM_META_MAX`], with
    /// nothing sent; the link layer's. A layer that gives a number this end
    /// has sealed a stream under gets no second stream under it
    /// ([`StreamSealError::NumberReused`]): that stream goes with an empty
    /// meta and is given up, and a far end that reads the empty meta closes
    /// the link (S7).
    pub async fn open(
        &self,
        meta: &[u8],
        options: StreamOptions,
    ) -> Result<SealedOut, StreamSendError> {
        if !self.peer_reads() {
            return Err(StreamSendError::NotSaid);
        }
        if !self.is_ready() {
            self.stats.not_ready.fetch_add(1, Ordering::Relaxed);
            return Err(StreamSendError::NotReady);
        }
        if meta.len() > STREAM_META_MAX {
            return Err(StreamSendError::Seal(StreamSealError::OwnMetaTooLong));
        }
        let made: Arc<Mutex<Option<Result<StreamSealer, StreamSealError>>>> = Arc::default();
        let (seal, own, kept) = (self.seal.clone(), meta.to_vec(), Arc::clone(&made));
        let sealed_meta: StreamMeta = Box::new(move |number| {
            let (sealer, wire) = match seal.open_stream(number, &own) {
                Ok((sealer, wire)) => (Ok(sealer), wire),
                Err(e) => (Err(e), Vec::new()),
            };
            *kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sealer);
            wire
        });
        let out = self
            .layer
            .open_stream(self.link, options, sealed_meta)
            .await
            .map_err(StreamSendError::Carrier)?;
        let made = made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let sealer = match made {
            Some(Ok(sealer)) => sealer,
            Some(Err(e)) => {
                out.give_up(GIVEN_UP_UNSEALED);
                return Err(StreamSendError::Seal(e));
            }
            // A layer that opened a stream and never asked what it begins
            // with: there is no seal on it.
            None => {
                out.give_up(GIVEN_UP_UNSEALED);
                return Err(StreamSendError::Carrier(StreamError::Failed));
            }
        };
        self.stats.opened.fetch_add(1, Ordering::Relaxed);
        Ok(SealedOut { out, sealer })
    }

    /// What this link's streams counted.
    #[must_use]
    pub fn counters(&self) -> StreamCounters {
        StreamCounters {
            opened: self.stats.opened.load(Ordering::Relaxed),
            not_ready: self.stats.not_ready.load(Ordering::Relaxed),
            accepted: self.stats.accepted.load(Ordering::Relaxed),
            refused: self.stats.refused.load(Ordering::Relaxed),
        }
    }
}

/// A sealed stream on its way out. Dropping it unfinished gives it up.
pub struct SealedOut {
    out: Box<dyn StreamOut>,
    sealer: StreamSealer,
}

impl std::fmt::Debug for SealedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedOut")
            .field("sealer", &self.sealer)
            .finish_non_exhaustive()
    }
}

impl SealedOut {
    /// Seal `unit` as the stream's next record and hand it to the link layer.
    /// Waits while the path holds as much as it can use. `last` marks the
    /// stream's last record.
    ///
    /// # Errors
    /// The seal's (a unit over [`STREAM_UNIT_MAX`], a record after the last)
    /// and the link layer's. After an error the stream is over.
    pub async fn write(&mut self, unit: &[u8], last: bool) -> Result<(), StreamSendError> {
        let record = self
            .sealer
            .seal(unit, last)
            .map_err(StreamSendError::Seal)?;
        self.out
            .write(record)
            .await
            .map_err(StreamSendError::Carrier)
    }

    /// Write all of `bytes`, cut into units, the last of them marked as the
    /// stream's last. Empty `bytes` is one empty last record.
    ///
    /// # Errors
    /// As [`Self::write`].
    pub async fn write_last(&mut self, bytes: &[u8]) -> Result<(), StreamSendError> {
        let mut units = bytes.chunks(STREAM_UNIT_MAX).peekable();
        if units.peek().is_none() {
            return self.write(&[], true).await;
        }
        while let Some(unit) = units.next() {
            self.write(unit, units.peek().is_none()).await?;
        }
        Ok(())
    }

    /// Nothing more comes. If the last record has not been written, an empty
    /// one is. Returns once the far node has all of it, by the link layer's
    /// word (S6).
    ///
    /// # Errors
    /// As [`Self::write`].
    pub async fn finish(mut self) -> Result<(), StreamSendError> {
        if !self.sealer.is_finished() {
            self.write(&[], true).await?;
        }
        self.out.finish().await.map_err(StreamSendError::Carrier)
    }

    /// The handle for its rank, to keep apart from it: with it the rank
    /// moves while a write waits. Stays at this node.
    #[must_use]
    pub fn rank(&self) -> StreamRank {
        self.out.rank()
    }

    /// Give it up: what has not been sent is not sent. The reader sees a
    /// stream cut short and learns `code` from the carrier (S6).
    pub fn give_up(self, code: u32) {
        self.out.give_up(code);
    }
}

/// A stream the far end opened, with its meta opened.
pub struct SealedIn {
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    number: u64,
    meta: Vec<u8>,
    stream: Option<Box<dyn StreamIn>>,
    opener: StreamOpener,
    ready: VecDeque<StreamUnit>,
}

impl std::fmt::Debug for SealedIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedIn")
            .field("link", &self.link)
            .field("number", &self.number)
            .field("meta_len", &self.meta.len())
            .finish_non_exhaustive()
    }
}

impl SealedIn {
    /// The link it came on.
    #[must_use]
    pub fn link(&self) -> LinkHandle {
        self.link
    }

    /// The stream's number on its link, for logs and tests.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The stream's own meta: what it is (S3).
    #[must_use]
    pub fn meta(&self) -> &[u8] {
        &self.meta
    }

    /// The next unit, in order; `Ok(None)` once the last record has opened
    /// and the stream is whole (S5).
    ///
    /// # Errors
    /// [`StreamRecvError::CutShort`] when it ended early: drop it.
    /// [`StreamRecvError::Seal`] when it was forged: this call has closed the
    /// link (S7). [`StreamRecvError::Carrier`] with the link layer's reason.
    pub async fn next(&mut self) -> Result<Option<StreamUnit>, StreamRecvError> {
        loop {
            if let Some(unit) = self.ready.pop_front() {
                return Ok(Some(unit));
            }
            if self.opener.is_finished() {
                // The last record opened: the stream is whole (S5). The
                // carrier's stream is read to its end, so that bytes after
                // the last record are seen and the writer's finish returns.
                // How the carrier ends it changes nothing, and a writer that
                // does not end it is not waited for.
                let end = tokio::time::Instant::now() + AFTER_LAST_WAIT;
                while let Some(stream) = self.stream.as_mut() {
                    match tokio::time::timeout_at(end, stream.next()).await {
                        Ok(Ok(Some(bytes))) if bytes.is_empty() => {}
                        Ok(Ok(Some(_))) => {
                            return Err(self.breach(StreamSealError::AfterLast).await);
                        }
                        Ok(Ok(None) | Err(_)) => self.stream = None,
                        Err(_) => {
                            if let Some(stream) = self.stream.take() {
                                stream.refuse(DONE_READING);
                            }
                        }
                    }
                }
                return Ok(None);
            }
            let Some(stream) = self.stream.as_mut() else {
                return Err(StreamRecvError::CutShort);
            };
            match stream.next().await {
                Ok(Some(bytes)) => {
                    let mut units = Vec::new();
                    let pushed = self.opener.push(&bytes, &mut units);
                    self.ready.extend(units);
                    if let Err(e) = pushed {
                        // What opened before the forged bytes is not used.
                        self.ready.clear();
                        return Err(self.breach(e).await);
                    }
                }
                Ok(None) => {
                    self.stream = None;
                    return match self.opener.end() {
                        Ok(()) => Ok(None),
                        Err(StreamSealError::CutShort) => Err(StreamRecvError::CutShort),
                        Err(e) => Err(self.breach(e).await),
                    };
                }
                Err(e) => {
                    self.stream = None;
                    return Err(StreamRecvError::Carrier(e));
                }
            }
        }
    }

    /// Read every unit to the last and give the bytes, if they are at most
    /// `max`. For what is used only when whole. It returns when the last
    /// record has opened; the carrier's end is read after that, apart, and
    /// bytes after the last record still close the link.
    ///
    /// # Errors
    /// As [`Self::next`]; a stream over `max` is refused with
    /// [`REFUSED_BUSY`] and reads as [`StreamRecvError::CutShort`].
    pub async fn read_whole(mut self, max: usize) -> Result<Vec<u8>, StreamRecvError> {
        let mut whole = Vec::new();
        while let Some(unit) = self.next().await? {
            if whole.len() + unit.bytes.len() > max {
                self.refuse(REFUSED_BUSY);
                return Err(StreamRecvError::CutShort);
            }
            whole.extend_from_slice(&unit.bytes);
            if unit.last {
                tokio::spawn(async move {
                    let _ = self.next().await;
                });
                break;
            }
        }
        Ok(whole)
    }

    /// Read no more of it. The writer learns `code` from the carrier (S6).
    pub fn refuse(mut self, code: u32) {
        if let Some(stream) = self.stream.take() {
            stream.refuse(code);
        }
    }

    /// A forged stream: refuse the rest and close the link.
    async fn breach(&mut self, e: StreamSealError) -> StreamRecvError {
        if let Some(stream) = self.stream.take() {
            stream.refuse(REFUSED_SEAL);
        }
        if e.closes_link() {
            self.layer.close(self.link).await;
        }
        StreamRecvError::Seal(e)
    }
}

/// The request kind of the streams statement, ASCII `CSTR`: how a node says
/// it reads sealed streams (see `mesh::node::streams`).
pub const STREAMS_STATEMENT_KIND: u32 = 0x4353_5452;

/// How long a reader waits, after the last record, for the carrier to end the
/// stream.
pub const AFTER_LAST_WAIT: Duration = Duration::from_secs(5);

/// What [`StreamSink::on_stream`] did with a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamOutcome {
    /// Handed to the link's reader.
    Delivered,
    /// Refused unread; the link lives on. The token says why.
    Dropped(&'static str),
    /// Its sealed meta was forged: the caller closes the link (S7).
    Close(&'static str),
}

/// The arriving side of one link's streams. The event loop calls it and
/// never waits.
#[derive(Clone)]
pub struct StreamSink {
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    gate: MediaGate,
    tx: mpsc::Sender<SealedIn>,
    stats: Arc<Stats>,
}

impl std::fmt::Debug for StreamSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamSink { .. }")
    }
}

impl StreamSink {
    /// Take a stream the far end opened on this sink's link.
    pub fn on_stream(&self, stream: Box<dyn StreamIn>) -> StreamOutcome {
        let refused = |stream: Box<dyn StreamIn>, code: u32| {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            stream.refuse(code);
        };
        if self.gate.state() != GateState::Open {
            refused(stream, REFUSED_NOT_READY);
            return StreamOutcome::Dropped(IN_NOT_READY);
        }
        let accepted = match self.seal.accept_stream(stream.number(), stream.meta()) {
            Ok(a) => a,
            Err(e) if e.closes_link() => {
                refused(stream, REFUSED_SEAL);
                return StreamOutcome::Close(e.token());
            }
            Err(e) => {
                refused(stream, REFUSED_STALE);
                return StreamOutcome::Dropped(e.token());
            }
        };
        let sealed = SealedIn {
            link: stream.link(),
            layer: Arc::clone(&self.layer),
            number: accepted.number,
            meta: accepted.meta,
            stream: Some(stream),
            opener: accepted.opener,
            ready: VecDeque::new(),
        };
        match self.tx.try_send(sealed) {
            Ok(()) => {
                self.stats.accepted.fetch_add(1, Ordering::Relaxed);
                StreamOutcome::Delivered
            }
            Err(mpsc::error::TrySendError::Full(s)) => {
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                s.refuse(REFUSED_BUSY);
                StreamOutcome::Dropped(IN_SHED)
            }
            Err(mpsc::error::TrySendError::Closed(s)) => {
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                s.refuse(REFUSED_NO_READER);
                StreamOutcome::Dropped(IN_NO_READER)
            }
        }
    }
}

/// The stream side of one keyed link, handed up with the link.
#[derive(Debug)]
pub struct LinkStreams {
    /// Opens streams on this link.
    pub port: StreamPort,
    /// Streams the far end opened, their meta opened. The event loop feeds it
    /// and never waits: a full queue refuses the stream and counts.
    pub inbound: mpsc::Receiver<SealedIn>,
}

/// One link's stream endpoint on `seal`, behind `gate`: the port that opens
/// streams, the sink the event loop feeds, and the queue of streams that
/// arrived.
#[must_use]
pub fn stream_endpoint(
    link: LinkHandle,
    layer: Arc<dyn LinkLayer>,
    seal: SharedSeal,
    capacity: usize,
    gate: MediaGate,
) -> (StreamPort, StreamSink, mpsc::Receiver<SealedIn>) {
    let stats = Arc::new(Stats::default());
    let (tx, rx) = mpsc::channel(capacity.max(1));
    (
        StreamPort {
            link,
            layer: Arc::clone(&layer),
            seal: seal.clone(),
            gate: gate.clone(),
            stats: Arc::clone(&stats),
            peer_reads: Arc::new(AtomicBool::new(false)),
        },
        StreamSink {
            layer,
            seal,
            gate,
            tx,
            stats,
        },
        rx,
    )
}

#[cfg(test)]
#[path = "streams/tests.rs"]
pub(crate) mod tests;
