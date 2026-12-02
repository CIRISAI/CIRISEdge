//! The blob plane connected to the runtime: the serve and pull cores, the
//! driver that runs them, and the host handle ([`Blobs`]).
//!
//! The cores ([`crate::blob::serve::ServeBook`], [`crate::blob::pull::PullBook`])
//! are pure; this file runs them. One task owns both books. It takes blob
//! frames from the demux, link facts from the runtime, the store's marks and
//! the pacer's completions, and it executes what the books ask against the
//! store port, the links and the pacer.
//!
//! # Rules this file keeps
//!
//! * **The receive path never waits on the store.** A frame is `try_send`
//!   into one bounded inbox (1,024); full is a shed and a count
//!   (`mesh_blob_in_shed`), never a closed link: an asker heals a gap by
//!   re-wanting, a puller by its silence rule. Every store call runs as a job
//!   in a set of at most 16 and reports back through the same inbox.
//! * **A wait is never a refusal.** A store that answers
//!   [`PortError::Unavailable`] (every blob verb does, on the real adapter,
//!   today) is never read as an answer: a plan becomes
//!   `PlanStep::Waiting`, the holders `Holders::Waiting`, an adopt a
//!   `Defer`, a serve ask `MayServe::Waiting`, all named
//!   [`STORE_UNAVAILABLE`]. A pull parks on it (the host sees
//!   `ParkCause::Waiting(Other("store_unavailable"))`) and re-asks on the
//!   store's mark and on its backoff. Everything runs on `MemStore`.
//! * **Only the node's own store ends a pull** (the pull core's rule); this
//!   file adds nothing that can.
//! * **Pieces ride the pacer as `Class::Blob`**, one ticket from the
//!   [`PieceGate`] each, so the pacer's own blob queue is never reached; the
//!   serve core's caps (8 per link, 32 per node) equal the gate's. A
//!   ticketed unit's completion ([`PaceDone`]) is the serve core's `Sent`.
//!   The unit carries the PLAINTEXT frame bytes (the pacer's wire cost adds
//!   the seal); the runtime's [`PaceSink`](crate::mesh::pace::PaceSink)
//!   turns a `Class::Blob` unit back into a frame with [`unit_frame`] and
//!   queues it on the link's `frames_out`, where the link task seals it.
//! * Requests, misses and cancels are small and go straight to the link's
//!   `frames_out` (the control class); a full queue counts and drops, and the
//!   asker's rules heal it.
//!
//! # RUNTIME HOOKUP
//!
//! Nothing below is applied; the runtime owner does it.
//!
//! **1. `MeshConfig` gains** `pub blob: Option<BlobWireConfig>` (`None`: no
//! blob plane; blob frames are then counted and ignored as today).
//!
//! **2. `MeshHandle` gains** `pub fn blobs(&self) -> Option<Blobs>`, the host
//! handle: `publish`, `pull`, `reader`, `received_by`.
//!
//! **3. `Mesh::start`**, after the pacer exists (the egress-budget task owns
//! its construction; it must build `PacerTask::with_gate(port, sink,
//! Some(gate), Some(done_tx))` with `gate = PieceGate::new()` and
//! `(done_tx, done_rx) = mpsc::channel(256)`; the gate and `done_rx` are for
//! blob pieces only, because only pieces carry tickets):
//! ```ignore
//! let hub: Arc<dyn BlobHub> = Arc::new(RuntimeHub { sh: sh.clone() });
//! let (wire, blobs, task) = BlobWire::new(
//!     cfg.blob?, hub, store.clone(), clock.clone(), pacer_handle.clone(),
//!     gate.clone(), done_rx, count_fn, shutdown_tx.subscribe(), me.clone());
//! sh.spawn(task.run());
//! sh.blob = Some(Arc::new(wire)); // and keep `blobs` for `MeshHandle::blobs`
//! ```
//! `RuntimeHub` implements [`BlobHub`] over `Shared`:
//! * `link_to(peer)`: the attributed link in `Inner.links` whose state is
//!   `Attributed { peer }`, with `LinkFacts { path_rank, piece_max:
//!   blob::wire::piece_max(layer.part_size(link)), shaped }`. `path_rank` is
//!   direct 0, roster relay 1, other 2, seat only 3 (from the direct-link
//!   notices and the roster); `shaped` is the shaper's answer for the link.
//! * `out(link)`: `Inner.links[link].out.clone()` (the link's `frames_out`).
//! * `want_link(peer, room)`: dial the peer's destination (the dialler's
//!   `WantPeer`) over the identity link, or over the scoped carrier for
//!   `room` when it is a scoped group; when the link is attributed the
//!   runtime calls `blob.link_up` (hook 5).
//!
//! **4. Inbound demux**, `node.rs::route_inbound`, before the replication
//! `_ =>` arm:
//! ```ignore
//! Frame::Blob(b) => match &sh.blob {
//!     Some(w) => w.on_frame(link, peer, b),
//!     None => sh.rec.count("mesh_blob_unrouted", sh.scope_of(link)),
//! },
//! ```
//! (`peer` is `Inbound.peer`; `peer.rs` already refuses blob frames on an
//! unattributed link, and `on_frame` refuses them again.)
//!
//! **5. Link facts.** When a link becomes attributed (`link_task::on_state`):
//! `blob.link_up(link, peer.clone(), facts)`; when it closes (end of
//! `link_task`): `blob.link_down(link, peer)`; when its part size falls (a
//! [`DirectNotice::Reprofile`](crate::mesh::wire::direct::DirectNotice)) or
//! its path or shaping changes: `blob.link_up(link, peer, new_facts)` again
//! (the books take new facts for a known link). A shaped link carries no blob
//! frames: `shaped: true` makes `on_frame` drop and count
//! `mesh_blob_on_shaped_link`.
//!
//! **6. Store mark.** Wherever the runtime wakes replication on a store
//! change: `blob.store_changed()` (re-asks every parked pull once and scans
//! `owed_blobs`).
//!
//! **7. Pacer sink.** The runtime's `PaceSink::send` for a unit of
//! `Class::Blob`:
//! ```ignore
//! if let (Some(frame), Some(out)) = (unit_frame(&item), hub.out(item.link)) {
//!     let _ = out.try_send(frame); // PaceDone::Sent follows either way
//! }
//! ```
//! A unit of another class is the pacer owner's.
//!
//! **8. Store port verbs used (all 14 exist; they answer `Unavailable` on the
//! real adapter today, and the handle then reports the named wait):**
//! `blob_plan`, `plan_chunks`, `holders_of`, `has_blobs`, `may_serve_blob`,
//! `get_blob`, `adopt_blobs`, `owed_blobs`, `read_plain`, `begin_blob`,
//! `write_part`, `finish_blob`, `abort_blob`, `received_by`.
//!
//! **9. Telemetry** (no names, addresses or paths): every token here is a
//! constant with the `blob_wire_` or `mesh_blob_` prefix.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::SeekFrom;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::blob::pull::{Origin, PullBook, PullConfig, PullEvent, PullIn, PullOut};
use crate::blob::serve::{ServeBook, ServeConfig, ServeIn, ServeOut};
use crate::blob::wire::BlobFrame;
use crate::blob::{LinkFacts, RoomRef};
use crate::mesh::driver::Clock;
use crate::mesh::frame::Frame;
use crate::mesh::link::LinkHandle;
use crate::mesh::pace::{Class, Lane, PaceDone, PacerHandle, PieceGate, Queued};
use crate::store_port::{
    AdoptItem, AdoptOutcome, BlobId, Holders, MayServe, PeerRef, PlanStep, PortError, Published,
    ReadAnswer, RefusalName, RowId, StorePort, WaitKind, WriteOutcome, MAX_HAS_BLOBS,
    MAY_SERVE_NOT_HELD,
};

/// The sink for a count: the runtime passes its recorder.
pub type CountFn = Arc<dyn Fn(&'static str) + Send + Sync>;

/// The name of the wait a store that cannot answer is read as.
pub const STORE_UNAVAILABLE: &str = "store_unavailable";
/// A frame shed because the inbox was full.
pub const IN_SHED: &str = "mesh_blob_in_shed";
/// A pull ended at a shaped-only node: the file is over its bound.
pub const FILE_TOO_LARGE: &str = "mesh_shape_file_too_large";
/// A frame dropped because its link carries no blob frames (shaped).
pub const ON_SHAPED_LINK: &str = "mesh_blob_on_shaped_link";
/// A frame dropped because its link is not attributed.
pub const UNATTRIBUTED: &str = "mesh_peer_unattributed_frame";
/// A frame for a link the wire was never told is up.
pub const LINK_UNKNOWN: &str = "blob_wire_link_unknown";
/// A control frame that could not be queued on its link.
pub const SEND_FAILED: &str = "blob_wire_send_failed";
/// A piece waited for a gate ticket.
pub const GATE_WAIT: &str = "blob_wire_gate_wait";
/// A piece refused at the pacer's door.
pub const PACER_REFUSED: &str = "blob_wire_pacer_refused";
/// A store question read as a wait because the store was unavailable.
pub const STORE_WAIT: &str = "blob_wire_store_unavailable";
/// A pull event the host's channel had no room for.
pub const EVENT_LOST: &str = "blob_wire_event_lost";
/// A host command or link fact that needed a task to queue.
pub const INBOX_SPILL: &str = "blob_wire_inbox_spill";

const PART_BYTES: usize = 256 * 1024;
const READ_CHUNK: u32 = 64 * 1024;
const OWED_PAGE: usize = 64;
const OWED_PAGES: usize = 8;
const ASK_TRIES: u32 = 3;
/// How many linked peers a candidate scan asks the store about at once.
pub const CANDIDATE_ASKS_AT_ONCE: usize = 4;
/// The most linked peers a candidate scan considers per ask.
pub const MAX_CANDIDATES: usize = 64;
/// The wait a pull parks on when the store lists no holder and no linked
/// peer is both in the row's audience and askable now.
pub const NO_CANDIDATE: &str = "blob_no_candidate_holder";
/// A candidate scan found no linked peer to ask.
pub const CANDIDATE_NO_LINK: &str = "blob_wire_candidate_no_link";
/// A candidate scan could not read the row's plan.
pub const CANDIDATE_PLAN_WAIT: &str = "blob_wire_candidate_plan_wait";
/// A scan asked the store about a peer and it was in the row's audience.
pub const CANDIDATE_YES: &str = "blob_wire_candidate_in_audience";
/// A scan asked the store about a peer and it was outside the audience.
pub const CANDIDATE_NO: &str = "blob_wire_candidate_outside_audience";
/// A scan asked the store about a peer and the store could not say yet.
pub const CANDIDATE_WAIT: &str = "blob_wire_candidate_undecided";
/// A holder list the store could not give, replaced by the linked peers the
/// row's own audience allows.
pub const CANDIDATE_SCAN: &str = "blob_wire_candidate_scan";
const UNAVAILABLE_ADOPT_RETRY_MS: u32 = 5_000;

/// The wire's settings.
#[derive(Debug, Clone)]
pub struct BlobWireConfig {
    /// The serve core's limits.
    pub serve: ServeConfig,
    /// The pull core's limits.
    pub pull: PullConfig,
    /// Depth of the one inbound queue.
    pub inbox: usize,
    /// Store jobs running at once.
    pub store_jobs: usize,
    /// How long `publish` waits out a store `Defer` before it fails `Busy`.
    pub publish_defer_ms: u64,
    /// Seed of the pull core's tie-breaks.
    pub seed: u64,
}

impl Default for BlobWireConfig {
    fn default() -> Self {
        Self {
            // A pull has up to `chunks_in_flight` wants out to one holder (8);
            // a server that served fewer at once would miss the rest, and a
            // miss is read as "this holder lacks it". So the serve side takes
            // as many per link as a puller sends.
            serve: ServeConfig {
                per_link_serving: 8,
                ..ServeConfig::default()
            },
            pull: PullConfig::default(),
            inbox: 1_024,
            store_jobs: 16,
            publish_defer_ms: 120_000,
            seed: 0x5EED_0B10,
        }
    }
}

/// What the runtime offers the blob plane.
pub trait BlobHub: Send + Sync + 'static {
    /// The attributed link to `peer` and its facts, if there is one.
    fn link_to(&self, peer: &PeerRef) -> Option<(LinkHandle, LinkFacts)>;
    /// The queue of frames the link task seals and sends on `link`.
    fn out(&self, link: LinkHandle) -> Option<mpsc::Sender<Frame>>;
    /// Ask for a link to `peer` (the identity link, or the scoped carrier for
    /// `room`). The outcome arrives as [`BlobWire::link_up`].
    fn want_link(&self, peer: &PeerRef, room: Option<RoomRef>);
    /// The largest file this node may access: a shaped-only node's bound (the
    /// shaped tier carries rows only, and a file over this is refused by name
    /// with `mesh_shape_file_too_large`). `None`: no bound.
    fn shaped_file_max(&self) -> Option<u64> {
        None
    }
    /// No bulk link will ever come up to `peer`: its pull on a shaped link
    /// ends by name instead of waiting. The default (a bulk link may still
    /// come up): `false`.
    fn bulk_never(&self, _peer: &PeerRef) -> bool {
        false
    }
}

/// A `Class::Blob` unit, back as the frame it carries, for the pacer's sink.
#[must_use]
pub fn unit_frame(unit: &Queued) -> Option<Frame> {
    if unit.class != Class::Blob {
        return None;
    }
    Frame::decode(&unit.bytes).ok()
}

// ------------------------------------------------------------ host types

/// Progress of one pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// Chunks held.
    pub chunks_held: u32,
    /// Chunks in the file.
    pub chunks: u32,
    /// Stored bytes held.
    pub bytes_held: u64,
    /// The plaintext length.
    pub plain_len: u64,
}

/// How a pull ended. A wait is never an end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullEnd {
    /// Every chunk is held.
    Complete {
        /// The address of the root blob.
        root: BlobId,
    },
    /// This node's own store said no.
    Refused(RefusalName),
    /// The host cancelled it.
    Cancelled,
}

/// Why a pull could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PullError {
    /// `max_parked` pulls are held.
    #[error("blob: too many pulls")]
    Busy,
    /// The blob plane has stopped.
    #[error("blob: stopped")]
    Stopped,
    /// New pulls are paused while the node sheds load (the ladder's top tier).
    /// A wait: ask again; a pull already running is not affected.
    #[error("blob: new pulls are paused under load")]
    Paused,
}

/// Why a publish did not complete.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The reader gave another count than declared. Nothing is published.
    #[error("blob: declared {declared} bytes, the reader gave {read}")]
    DeclaredLengthMismatch {
        /// The count declared.
        declared: u64,
        /// The count read (one past the declared one means "more").
        read: u64,
    },
    /// The reader failed.
    #[error("blob: reader: {0}")]
    Reader(std::io::Error),
    /// The store refused the blob.
    #[error("blob: refused: {0}")]
    Refused(RefusalName),
    /// The store deferred for longer than `publish_defer_ms`. Not a refusal.
    #[error("blob: store busy")]
    Busy,
    /// The store could not answer: a named wait, the caller may try again.
    #[error("blob: store: {0}")]
    Store(PortError),
}

enum Cmd {
    Pull {
        row: RowId,
        room: Option<RoomRef>,
        reply: oneshot::Sender<Result<Pull, PullError>>,
    },
    Cancel {
        row: RowId,
    },
    Prioritize {
        row: RowId,
        seqs: std::ops::Range<u32>,
    },
}

/// A running pull, as the host holds it.
pub struct Pull {
    row: RowId,
    events: Option<mpsc::Receiver<PullEvent>>,
    progress: watch::Receiver<Progress>,
    end: watch::Receiver<Option<PullEnd>>,
    cmd: mpsc::Sender<Cmd>,
}

impl Pull {
    /// The events, taken once: planned, parked (with its cause), resumed,
    /// progress, complete. Bounded; progress is dropped first when the host
    /// is slow. [`Self::done`] is the reliable end.
    pub fn events(&mut self) -> Option<mpsc::Receiver<PullEvent>> {
        self.events.take()
    }

    /// The progress, current.
    #[must_use]
    pub fn progress(&self) -> watch::Receiver<Progress> {
        self.progress.clone()
    }

    /// Wait for the end. A parked pull does not end.
    pub async fn done(mut self) -> PullEnd {
        loop {
            if let Some(e) = self.end.borrow().clone() {
                return e;
            }
            if self.end.changed().await.is_err() {
                return self.end.borrow().clone().unwrap_or(PullEnd::Cancelled);
            }
        }
    }

    /// Cancel the pull.
    pub fn cancel(self) {
        let _ = self.cmd.try_send(Cmd::Cancel { row: self.row });
    }
}

/// The host handle.
#[derive(Clone)]
pub struct Blobs {
    store: Arc<dyn StorePort>,
    cmd: mpsc::Sender<Cmd>,
    publish_defer: Duration,
    me: PeerRef,
    /// The load ladder holds new pulls off (shared with the task).
    pulls_held: Arc<std::sync::atomic::AtomicBool>,
}

impl Blobs {
    /// Hold new pulls off (`true`) or let them start (`false`): the load
    /// ladder's lever. Pulls already running, and joins to them, go on.
    pub(crate) fn hold_pulls(&self, on: bool) {
        self.pulls_held
            .store(on, std::sync::atomic::Ordering::Release);
    }

    /// Read `declared_len` bytes from `reader`, one store chunk at a time,
    /// into the store. At most one chunk (256 KiB) is held in memory. A reader
    /// that yields another count is
    /// [`PublishError::DeclaredLengthMismatch`] and everything written is
    /// aborted. A store `Defer` waits and retries up to `publish_defer_ms`,
    /// then fails [`PublishError::Busy`]; it is never reported as refused. A
    /// store that cannot answer is [`PublishError::Store`].
    ///
    /// # Errors
    /// [`PublishError`].
    pub async fn publish<R: AsyncRead + Unpin + Send>(
        &self,
        ctx: Vec<u8>,
        declared_len: u64,
        mut reader: R,
    ) -> Result<Published, PublishError> {
        let w = match self.store.begin_blob(&ctx, declared_len).await {
            Ok(Ok(w)) => w,
            Ok(Err(name)) => return Err(PublishError::Refused(name)),
            Err(e) => return Err(PublishError::Store(e)),
        };
        let mut buf = vec![0u8; PART_BYTES];
        let mut read_total: u64 = 0;
        let mut seq: u32 = 0;
        let started = Instant::now();
        loop {
            let left = declared_len.saturating_sub(read_total);
            let want = usize::try_from(left.min(PART_BYTES as u64)).unwrap_or(PART_BYTES);
            if want == 0 {
                break;
            }
            let got = match read_full(&mut reader, &mut buf[..want]).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.store.abort_blob(w).await;
                    return Err(PublishError::Reader(e));
                }
            };
            if got == 0 {
                break;
            }
            loop {
                match self.store.write_part(w, seq, &buf[..got]).await {
                    Ok(WriteOutcome::Ok) => break,
                    Ok(WriteOutcome::Defer { retry_after_ms }) => {
                        if started.elapsed() > self.publish_defer {
                            let _ = self.store.abort_blob(w).await;
                            return Err(PublishError::Busy);
                        }
                        tokio::time::sleep(Duration::from_millis(u64::from(
                            retry_after_ms.clamp(10, 5_000),
                        )))
                        .await;
                    }
                    Ok(WriteOutcome::Refused(name)) => {
                        let _ = self.store.abort_blob(w).await;
                        return Err(PublishError::Refused(name));
                    }
                    Err(e) => {
                        let _ = self.store.abort_blob(w).await;
                        return Err(PublishError::Store(e));
                    }
                }
            }
            read_total += got as u64;
            seq += 1;
            if got < want {
                break;
            }
        }
        // One more byte must not exist.
        let mut probe = [0u8; 1];
        let extra = match reader.read(&mut probe).await {
            Ok(n) => n as u64,
            Err(e) => {
                let _ = self.store.abort_blob(w).await;
                return Err(PublishError::Reader(e));
            }
        };
        if read_total != declared_len || extra != 0 {
            let _ = self.store.abort_blob(w).await;
            return Err(PublishError::DeclaredLengthMismatch {
                declared: declared_len,
                read: read_total + extra,
            });
        }
        match self.store.finish_blob(w).await {
            Ok(Ok(p)) => Ok(p),
            Ok(Err(name)) => Err(PublishError::Refused(name)),
            Err(e) => {
                let _ = self.store.abort_blob(w).await;
                Err(PublishError::Store(e))
            }
        }
    }

    /// Start (or join) the pull of this row's bytes. Idempotent per row.
    ///
    /// # Errors
    /// [`PullError::Busy`] when `max_parked` pulls are held;
    /// [`PullError::Stopped`] when the plane has stopped.
    pub async fn pull(&self, row: RowId, room: Option<RoomRef>) -> Result<Pull, PullError> {
        let (reply, rx) = oneshot::channel();
        self.cmd
            .send(Cmd::Pull { row, room, reply })
            .await
            .map_err(|_| PullError::Stopped)?;
        rx.await.map_err(|_| PullError::Stopped)?
    }

    /// Read the row's plaintext with seek, for `viewer`. A range not held yet
    /// starts or joins the pull, moves those chunks to the front, and waits
    /// on progress.
    #[must_use]
    pub fn reader(&self, row: RowId, viewer: PeerRef) -> BlobReader {
        BlobReader::new(Arc::clone(&self.store), self.cmd.clone(), row, viewer)
    }

    /// The reader for this node's own viewing.
    #[must_use]
    pub fn own_reader(&self, row: RowId) -> BlobReader {
        self.reader(row, self.me.clone())
    }

    /// The nodes whose receipts of `row` the store holds.
    ///
    /// # Errors
    /// The store's.
    pub async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.store.received_by(row).await
    }
}

async fn read_full<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut at = 0;
    while at < buf.len() {
        let n = r.read(&mut buf[at..]).await?;
        if n == 0 {
            break;
        }
        at += n;
    }
    Ok(at)
}

// ----------------------------------------------------------------- reader

type ReadFut = Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>>;
type LenFut = Pin<Box<dyn Future<Output = std::io::Result<u64>> + Send>>;

/// A seekable reader over a row's plaintext. Reads go to the store
/// (`read_plain`); a range the store does not hold yet starts the pull,
/// prioritizes those chunks and waits.
pub struct BlobReader {
    store: Arc<dyn StorePort>,
    cmd: mpsc::Sender<Cmd>,
    row: RowId,
    viewer: PeerRef,
    pos: u64,
    buf: Vec<u8>,
    buf_at: usize,
    read_fut: Option<ReadFut>,
    len: Option<u64>,
    len_fut: Option<LenFut>,
    seek: Option<SeekFrom>,
}

impl BlobReader {
    fn new(store: Arc<dyn StorePort>, cmd: mpsc::Sender<Cmd>, row: RowId, viewer: PeerRef) -> Self {
        Self {
            store,
            cmd,
            row,
            viewer,
            pos: 0,
            buf: Vec::new(),
            buf_at: 0,
            read_fut: None,
            len: None,
            len_fut: None,
            seek: None,
        }
    }

    /// The reader's position.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.pos
    }
}

fn make_read(
    store: Arc<dyn StorePort>,
    cmd: mpsc::Sender<Cmd>,
    row: RowId,
    viewer: PeerRef,
    pos: u64,
) -> ReadFut {
    Box::pin(async move {
        loop {
            match store.read_plain(&row, &viewer, pos, READ_CHUNK).await {
                Ok(ReadAnswer::Bytes(b)) => return Ok(b),
                Ok(ReadAnswer::Absent { seqs }) => {
                    // Start or join the pull and move these chunks first, then
                    // wait on progress.
                    let _ = cmd.send(Cmd::Prioritize { row, seqs }).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(ReadAnswer::Waiting(_)) | Err(PortError::Unavailable(_)) => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Ok(ReadAnswer::No(name)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        name.to_string(),
                    ));
                }
                Err(PortError::Corrupt(m)) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, m));
                }
            }
        }
    })
}

fn make_len(store: Arc<dyn StorePort>, row: RowId) -> LenFut {
    Box::pin(async move {
        loop {
            match store.blob_plan(&row).await {
                Ok(PlanStep::Ready(head)) => return Ok(head.plain_len),
                Ok(PlanStep::No(name)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        name.to_string(),
                    ));
                }
                Ok(PlanStep::Fetch(_) | PlanStep::Waiting(_) | PlanStep::Defer { .. })
                | Err(PortError::Unavailable(_)) => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(PortError::Corrupt(m)) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, m));
                }
            }
        }
    })
}

fn offset(base: u64, delta: i64) -> std::io::Result<u64> {
    base.checked_add_signed(delta).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "seek before the start of the file",
        )
    })
}

impl AsyncRead for BlobReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.buf_at < this.buf.len() {
                let n = out.remaining().min(this.buf.len() - this.buf_at);
                out.put_slice(&this.buf[this.buf_at..this.buf_at + n]);
                this.buf_at += n;
                this.pos += n as u64;
                return Poll::Ready(Ok(()));
            }
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.read_fut.is_none() {
                this.read_fut = Some(make_read(
                    Arc::clone(&this.store),
                    this.cmd.clone(),
                    this.row,
                    this.viewer.clone(),
                    this.pos,
                ));
            }
            let Some(fut) = this.read_fut.as_mut() else {
                return Poll::Pending;
            };
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.read_fut = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(b)) => {
                    this.read_fut = None;
                    if b.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.buf = b;
                    this.buf_at = 0;
                }
            }
        }
    }
}

impl AsyncSeek for BlobReader {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> std::io::Result<()> {
        let this = &mut *self;
        if this.seek.is_some() {
            return Err(std::io::Error::other("a seek is already in progress"));
        }
        this.buf.clear();
        this.buf_at = 0;
        this.read_fut = None;
        this.seek = Some(position);
        Ok(())
    }

    fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<u64>> {
        let this = &mut *self;
        let Some(to) = this.seek else {
            return Poll::Ready(Ok(this.pos));
        };
        let target = match to {
            SeekFrom::Start(n) => n,
            SeekFrom::Current(d) => match offset(this.pos, d) {
                Ok(t) => t,
                Err(e) => {
                    this.seek = None;
                    return Poll::Ready(Err(e));
                }
            },
            SeekFrom::End(d) => {
                let len = if let Some(l) = this.len {
                    l
                } else {
                    if this.len_fut.is_none() {
                        this.len_fut = Some(make_len(Arc::clone(&this.store), this.row));
                    }
                    let Some(f) = this.len_fut.as_mut() else {
                        return Poll::Pending;
                    };
                    match f.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            this.len_fut = None;
                            this.seek = None;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(l)) => {
                            this.len_fut = None;
                            this.len = Some(l);
                            l
                        }
                    }
                };
                match offset(len, d) {
                    Ok(t) => t,
                    Err(e) => {
                        this.seek = None;
                        return Poll::Ready(Err(e));
                    }
                }
            }
        };
        this.pos = target;
        this.seek = None;
        Poll::Ready(Ok(target))
    }
}

// ----------------------------------------------------------- the runtime

enum BlobIn {
    Frame {
        link: LinkHandle,
        peer: PeerRef,
        frame: BlobFrame,
    },
    LinkUp {
        link: LinkHandle,
        peer: PeerRef,
        facts: LinkFacts,
    },
    LinkDown {
        link: LinkHandle,
        peer: PeerRef,
    },
    StoreChanged,
    ServeAnswer {
        ask: u32,
        may: MayServe,
    },
    ServeRead {
        read: u32,
        bytes: Option<Arc<[u8]>>,
    },
    Plan {
        row: RowId,
        step: PlanStep,
    },
    Chunks {
        row: RowId,
        from_seq: u32,
        entries: Vec<crate::store_port::ChunkEntry>,
    },
    Holders {
        row: RowId,
        answer: Holders,
    },
    Has {
        row: RowId,
        held: Vec<(BlobId, bool)>,
    },
    Adopted {
        batch: u32,
        outcomes: Vec<AdoptOutcome>,
    },
    Owed(Vec<RowId>),
    PieceSent {
        ticket: u64,
    },
    PeerUnreachable {
        peer: PeerRef,
    },
}

/// What the runtime calls. Every method is synchronous and never waits.
pub struct BlobWire {
    tx: mpsc::Sender<BlobIn>,
    count: CountFn,
}

impl BlobWire {
    /// The wire, the host handle and the task that runs both. Spawn
    /// [`BlobWireTask::run`] on the runtime's task set.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: BlobWireConfig,
        hub: Arc<dyn BlobHub>,
        store: Arc<dyn StorePort>,
        clock: Arc<dyn Clock>,
        pacer: PacerHandle,
        gate: Arc<PieceGate>,
        done: mpsc::Receiver<PaceDone>,
        count: CountFn,
        shutdown: watch::Receiver<bool>,
        me: PeerRef,
    ) -> (Self, Blobs, BlobWireTask) {
        let (tx, rx) = mpsc::channel(cfg.inbox.max(1));
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let cancel_tx = cmd_tx.clone();
        let pulls_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blobs = Blobs {
            store: Arc::clone(&store),
            cmd: cmd_tx,
            publish_defer: Duration::from_millis(cfg.publish_defer_ms),
            me,
            pulls_held: Arc::clone(&pulls_held),
        };
        let task = BlobWireTask {
            quiet: crate::mesh::pressure::never_quiet(),
            pulls_held,
            serve: ServeBook::new(cfg.serve),
            pull: PullBook::new(cfg.pull, cfg.seed),
            store_jobs: cfg.store_jobs.max(1),
            hub,
            store,
            clock,
            pacer,
            gate,
            rx,
            tx: tx.clone(),
            cmd_rx,
            cancel_tx,
            done,
            shutdown,
            count: Arc::clone(&count),
            jobs: JoinSet::new(),
            queued_jobs: VecDeque::new(),
            local: VecDeque::new(),
            links: HashMap::new(),
            link_of: HashMap::new(),
            piece_tickets: HashMap::new(),
            waiting_pieces: VecDeque::new(),
            hosts: HashMap::new(),
            scanning: false,
        };
        (Self { tx, count }, blobs, task)
    }

    fn put(&self, input: BlobIn) {
        if let Err(e) = self.tx.try_send(input) {
            // A frame is shed; a link fact or a mark must not be lost, so it
            // waits for room in a short task.
            match e {
                mpsc::error::TrySendError::Full(i) | mpsc::error::TrySendError::Closed(i) => {
                    if matches!(i, BlobIn::Frame { .. }) {
                        (self.count)(IN_SHED);
                    } else {
                        (self.count)(INBOX_SPILL);
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let _ = tx.send(i).await;
                        });
                    }
                }
            }
        }
    }

    /// A blob frame arrived on `link` (the demux). `peer` is the link's
    /// attribution; `None` is refused here too.
    pub fn on_frame(&self, link: LinkHandle, peer: Option<PeerRef>, frame: BlobFrame) {
        let Some(peer) = peer else {
            (self.count)(UNATTRIBUTED);
            return;
        };
        self.put(BlobIn::Frame { link, peer, frame });
    }

    /// A link is attributed (or its facts changed): the books take them.
    pub fn link_up(&self, link: LinkHandle, peer: PeerRef, facts: LinkFacts) {
        self.put(BlobIn::LinkUp { link, peer, facts });
    }

    /// A link closed.
    pub fn link_down(&self, link: LinkHandle, peer: PeerRef) {
        self.put(BlobIn::LinkDown { link, peer });
    }

    /// The store's change mark moved.
    pub fn store_changed(&self) {
        self.put(BlobIn::StoreChanged);
    }
}

struct Host {
    subs: Vec<mpsc::Sender<PullEvent>>,
    progress: watch::Sender<Progress>,
    end: watch::Sender<Option<PullEnd>>,
}

#[derive(Clone, Copy)]
struct LinkRec {
    link: LinkHandle,
    shaped: bool,
    facts: LinkFacts,
}

/// The task that owns both books. See [`BlobWire::new`].
pub struct BlobWireTask {
    /// True while the node is suspended: no timer runs.
    quiet: watch::Receiver<bool>,
    /// The load ladder holds new pulls off.
    pulls_held: Arc<std::sync::atomic::AtomicBool>,
    serve: ServeBook,
    pull: PullBook,
    store_jobs: usize,
    hub: Arc<dyn BlobHub>,
    store: Arc<dyn StorePort>,
    clock: Arc<dyn Clock>,
    pacer: PacerHandle,
    gate: Arc<PieceGate>,
    rx: mpsc::Receiver<BlobIn>,
    tx: mpsc::Sender<BlobIn>,
    cmd_rx: mpsc::Receiver<Cmd>,
    cancel_tx: mpsc::Sender<Cmd>,
    done: mpsc::Receiver<PaceDone>,
    shutdown: watch::Receiver<bool>,
    count: CountFn,
    jobs: JoinSet<()>,
    queued_jobs: VecDeque<Job>,
    local: VecDeque<BlobIn>,
    /// Links by handle, for inbound frames.
    links: HashMap<LinkHandle, (PeerRef, LinkRec)>,
    /// Links by peer, for outbound frames.
    link_of: HashMap<PeerRef, LinkRec>,
    /// Gate ticket to the serve core's ticket.
    piece_tickets: HashMap<u64, u64>,
    /// Pieces waiting for a gate ticket.
    waiting_pieces: VecDeque<(LinkHandle, u64, BlobFrame)>,
    hosts: HashMap<RowId, Host>,
    scanning: bool,
}

enum Job {
    Ask {
        ask: u32,
        peer: PeerRef,
        row: RowId,
        id: BlobId,
    },
    Read {
        read: u32,
        id: BlobId,
    },
    Plan(RowId),
    Chunks {
        row: RowId,
        from_seq: u32,
        limit: u32,
    },
    Holders {
        row: RowId,
        /// The attributed linked peers, the candidates when the store lists none.
        linked: Vec<PeerRef>,
    },
    Has {
        row: RowId,
        ids: Vec<BlobId>,
    },
    Adopt {
        batch: u32,
        row: RowId,
        items: Vec<AdoptItem>,
    },
    Owed,
}

fn wait_unavailable() -> WaitKind {
    WaitKind::Other(Arc::from(STORE_UNAVAILABLE))
}

fn is_wait(e: &PortError) -> bool {
    matches!(e, PortError::Unavailable(_) | PortError::Corrupt(_))
}

impl BlobWireTask {
    /// Park the task's timer while `quiet` is true (the node is suspended).
    pub fn set_quiet(&mut self, quiet: watch::Receiver<bool>) {
        self.quiet = quiet;
    }

    /// Run until shutdown.
    pub async fn run(mut self) {
        // The first scan: rows the store says are owed.
        self.start_owed_scan();
        loop {
            let sleep = match self.pull.poll_timeout() {
                Some(at) => Duration::from_millis(at.saturating_sub(self.clock.now_ms())),
                None => Duration::from_hours(1),
            };
            tokio::select! {
                r = self.shutdown.changed() => {
                    if r.is_err() || *self.shutdown.borrow() {
                        return;
                    }
                }
                inb = self.rx.recv() => match inb {
                    None => return,
                    Some(i) => self.local.push_back(i),
                },
                cmd = self.cmd_rx.recv() => {
                    if let Some(c) = cmd {
                        self.command(c);
                    }
                }
                d = self.done.recv() => {
                    if let Some(d) = d {
                        self.piece_done(d);
                    }
                }
                () = crate::mesh::pressure::sleep_unless_quiet(sleep, &self.quiet) => {
                    let outs = self.pull_in(PullIn::Tick);
                    self.run_pull(outs);
                }
            }
            while let Some(i) = self.local.pop_front() {
                self.handle(i);
            }
            self.pump_jobs();
        }
    }

    fn count(&self, t: &'static str) {
        (self.count)(t);
    }

    fn pull_in(&mut self, input: PullIn<'_>) -> Vec<PullOut> {
        let mut outs = Vec::new();
        self.pull.handle(self.clock.now_ms(), input, &mut outs);
        outs
    }

    fn serve_in(&mut self, input: ServeIn<'_>) -> Vec<ServeOut> {
        let mut outs = Vec::new();
        self.serve.handle(input, &mut outs);
        outs
    }

    // ---- inputs

    fn handle(&mut self, input: BlobIn) {
        match input {
            BlobIn::Frame { link, peer, frame } => self.frame(link, &peer, frame),
            BlobIn::LinkUp { link, peer, facts } => {
                let rec = LinkRec {
                    link,
                    shaped: facts.shaped,
                    facts,
                };
                self.links.insert(link, (peer.clone(), rec));
                // A shaped link carries no blob frames: it never takes the
                // peer from an unshaped link the books already use (the bulk
                // link beside a shaped identity link).
                let keep_current = rec.shaped
                    && self
                        .link_of
                        .get(&peer)
                        .is_some_and(|cur| cur.link != link && !cur.shaped);
                if !keep_current {
                    self.link_of.insert(peer.clone(), rec);
                }
                let s = self.serve_in(ServeIn::Link {
                    link,
                    up: Some(facts),
                });
                self.run_serve(s);
                let p = self.pull_in(PullIn::Link {
                    peer,
                    up: Some(facts),
                });
                self.run_pull(p);
            }
            BlobIn::LinkDown { link, peer } => self.link_down(link, peer),
            BlobIn::StoreChanged => {
                let p = self.pull_in(PullIn::StoreChanged);
                self.run_pull(p);
                self.start_owed_scan();
            }
            BlobIn::ServeAnswer { ask, may } => {
                let s = self.serve_in(ServeIn::Answer { ask, may });
                self.run_serve(s);
            }
            BlobIn::ServeRead { read, bytes } => {
                let s = self.serve_in(ServeIn::Read { read, bytes });
                self.run_serve(s);
            }
            BlobIn::Plan { row, step } => {
                let p = self.pull_in(PullIn::Plan { row, step });
                self.run_pull(p);
            }
            BlobIn::Chunks {
                row,
                from_seq,
                entries,
            } => {
                let p = self.pull_in(PullIn::Chunks {
                    row,
                    from_seq,
                    entries,
                });
                self.run_pull(p);
            }
            BlobIn::Holders { row, answer } => {
                let p = self.pull_in(PullIn::Holders { row, answer });
                self.run_pull(p);
            }
            BlobIn::Has { row, held } => {
                let p = self.pull_in(PullIn::Has { row, held });
                self.run_pull(p);
            }
            BlobIn::Adopted { batch, outcomes } => {
                let p = self.pull_in(PullIn::Adopted { batch, outcomes });
                self.run_pull(p);
            }
            BlobIn::PieceSent { ticket } => self.sent_to_serve(ticket),
            BlobIn::PeerUnreachable { peer } => {
                let p = self.pull_in(PullIn::Link { peer, up: None });
                self.run_pull(p);
            }
            BlobIn::Owed(rows) => {
                self.scanning = false;
                for row in rows {
                    let p = self.pull_in(PullIn::Start {
                        row,
                        room: None,
                        origin: Origin::Owed,
                    });
                    // A refused owed pull is simply not started: the next scan
                    // tries again.
                    self.run_pull(p);
                }
            }
        }
    }

    fn link_down(&mut self, link: LinkHandle, peer: PeerRef) {
        self.links.remove(&link);
        let s = self.serve_in(ServeIn::Link { link, up: None });
        self.run_serve(s);
        self.waiting_pieces.retain(|(l, _, _)| *l != link);
        // A peer can hold more than one link (identity, scoped, call).
        // Only the closing of the one the books use ends the peer; when
        // another is up, the peer moves to it (newest first) and its
        // tags on the dead one are released.
        if self.link_of.get(&peer).is_some_and(|r| r.link == link) {
            self.link_of.remove(&peer);
            let alt = self
                .links
                .iter()
                .filter(|(_, (p, _))| *p == peer)
                .max_by_key(|(h, _)| h.0)
                .map(|(_, (_, rec))| *rec);
            let p = self.pull_in(PullIn::Link {
                peer: peer.clone(),
                up: None,
            });
            self.run_pull(p);
            if let Some(rec) = alt {
                self.link_of.insert(peer.clone(), rec);
                let p = self.pull_in(PullIn::Link {
                    peer,
                    up: Some(rec.facts),
                });
                self.run_pull(p);
            }
        }
    }

    fn frame(&mut self, link: LinkHandle, peer: &PeerRef, frame: BlobFrame) {
        let Some((_, rec)) = self.links.get(&link) else {
            self.count(LINK_UNKNOWN);
            return;
        };
        if rec.shaped {
            self.count(ON_SHAPED_LINK);
            return;
        }
        match frame {
            BlobFrame::Want { row_id, wants } => {
                let s = self.serve_in(ServeIn::Want {
                    from: peer.clone(),
                    link,
                    row: row_id,
                    wants: &wants,
                });
                self.run_serve(s);
            }
            BlobFrame::Cancel { tags } => {
                let s = self.serve_in(ServeIn::Cancel { link, tags: &tags });
                self.run_serve(s);
            }
            BlobFrame::Piece {
                tag,
                offset,
                total,
                bytes,
            } => {
                let p = self.pull_in(PullIn::Piece {
                    from: peer.clone(),
                    tag,
                    offset,
                    total,
                    bytes: &bytes,
                });
                self.run_pull(p);
            }
            BlobFrame::Miss {
                tags,
                retry_after_ms,
            } => {
                let p = self.pull_in(PullIn::Miss {
                    from: peer.clone(),
                    tags: &tags,
                    retry_after_ms,
                });
                self.run_pull(p);
            }
        }
    }

    fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Pull { row, room, reply } => {
                if let Some(h) = self.hosts.get_mut(&row) {
                    // Joined: its events start from now; progress and end are shared.
                    let (ev_tx, ev_rx) = mpsc::channel(64);
                    h.subs.push(ev_tx);
                    let pull = Pull {
                        row,
                        events: Some(ev_rx),
                        progress: h.progress.subscribe(),
                        end: h.end.subscribe(),
                        cmd: self.cancel_tx.clone(),
                    };
                    let _ = reply.send(Ok(pull));
                    return;
                }
                if self.pulls_held.load(std::sync::atomic::Ordering::Acquire) {
                    // The ladder's top tier: a new pull waits (the host asks
                    // again); counted by name.
                    (self.count)(crate::mesh::pressure::TOKEN_BLOB_PULL_PAUSED);
                    let _ = reply.send(Err(PullError::Paused));
                    return;
                }
                let (ev_tx, ev_rx) = mpsc::channel(64);
                let (progress_tx, progress_rx) = watch::channel(Progress::default());
                let (end_tx, end_rx) = watch::channel(None);
                let outs = self.pull_in(PullIn::Start {
                    row,
                    room,
                    origin: Origin::Host,
                });
                if outs
                    .iter()
                    .any(|o| matches!(o, PullOut::Busy(r) if *r == row))
                {
                    let _ = reply.send(Err(PullError::Busy));
                    self.run_pull(outs);
                    return;
                }
                self.hosts.insert(
                    row,
                    Host {
                        subs: vec![ev_tx],
                        progress: progress_tx,
                        end: end_tx,
                    },
                );
                let _ = reply.send(Ok(Pull {
                    row,
                    events: Some(ev_rx),
                    progress: progress_rx,
                    end: end_rx,
                    cmd: self.cancel_tx.clone(),
                }));
                self.run_pull(outs);
            }
            Cmd::Cancel { row } => {
                let outs = self.pull_in(PullIn::Cancel { row });
                self.run_pull(outs);
                if let Some(h) = self.hosts.remove(&row) {
                    // An end already named (a file over a shaped-only node's
                    // bound) is kept: a cancel does not rename it.
                    if h.end.borrow().is_none() {
                        let _ = h.end.send(Some(PullEnd::Cancelled));
                    }
                }
            }
            Cmd::Prioritize { row, seqs } => {
                // A reader wants these chunks: make sure a pull exists.
                let start = self.pull_in(PullIn::Start {
                    row,
                    room: None,
                    origin: Origin::Host,
                });
                self.run_pull(start);
                let outs = self.pull_in(PullIn::Prioritize { row, seqs });
                self.run_pull(outs);
            }
        }
    }

    // ---- store jobs

    fn start_owed_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.job(Job::Owed);
    }

    fn job(&mut self, j: Job) {
        while self.jobs.try_join_next().is_some() {}
        if self.jobs.len() < self.store_jobs {
            self.spawn_job(j);
        } else {
            self.queued_jobs.push_back(j);
        }
    }

    fn pump_jobs(&mut self) {
        while self.jobs.try_join_next().is_some() {}
        while self.jobs.len() < self.store_jobs {
            let Some(j) = self.queued_jobs.pop_front() else {
                break;
            };
            self.spawn_job(j);
        }
    }

    fn spawn_job(&mut self, j: Job) {
        let store = Arc::clone(&self.store);
        let tx = self.tx.clone();
        let count = Arc::clone(&self.count);
        self.jobs.spawn(async move {
            let out = run_job(store, j, &count).await;
            let _ = tx.send(out).await;
        });
    }

    // ---- executing the books' outputs

    fn run_serve(&mut self, outs: Vec<ServeOut>) {
        for o in outs {
            match o {
                ServeOut::AskMayServe { ask, peer, row, id } => self.job(Job::Ask {
                    ask,
                    peer,
                    row: RowId(row.0),
                    id,
                }),
                ServeOut::Read { read, id } => self.job(Job::Read { read, id }),
                ServeOut::Offer {
                    link,
                    ticket,
                    frame,
                } => self.offer_piece(link, ticket, frame),
                ServeOut::Send { link, frame } => self.send_link(link, frame),
                ServeOut::Count(t) => self.count(t),
            }
        }
    }

    fn send_link(&self, link: LinkHandle, frame: BlobFrame) {
        let sent = self
            .hub
            .out(link)
            .is_some_and(|out| out.try_send(Frame::Blob(frame)).is_ok());
        if !sent {
            self.count(SEND_FAILED);
        }
    }

    fn offer_piece(&mut self, link: LinkHandle, ticket: u64, frame: BlobFrame) {
        let Some(gate_ticket) = self.gate.try_acquire(link) else {
            self.count(GATE_WAIT);
            self.waiting_pieces.push_back((link, ticket, frame));
            return;
        };
        let Ok(encoded) = frame.encode() else {
            self.gate.release(gate_ticket);
            self.local.push_back(BlobIn::PieceSent { ticket });
            return;
        };
        let bytes: Arc<[u8]> = Arc::from(encoded);
        let unit =
            Queued::new(Class::Blob, link, bytes, Lane::Channel, None).with_ticket(gate_ticket);
        self.piece_tickets.insert(gate_ticket, ticket);
        if self.pacer.offer(unit).is_err() {
            // The gate ticket went back with the refused unit.
            self.piece_tickets.remove(&gate_ticket);
            self.count(PACER_REFUSED);
            self.local.push_back(BlobIn::PieceSent { ticket });
        }
    }

    fn sent_to_serve(&mut self, ticket: u64) {
        let s = self.serve_in(ServeIn::Sent { ticket });
        self.run_serve(s);
    }

    fn piece_done(&mut self, d: PaceDone) {
        let (PaceDone::Sent { ticket } | PaceDone::Dropped { ticket, .. }) = d;
        if let Some(serve_ticket) = self.piece_tickets.remove(&ticket) {
            self.sent_to_serve(serve_ticket);
        }
        // A freed gate ticket may let a waiting piece go.
        let waiting: Vec<_> = self.waiting_pieces.drain(..).collect();
        for (link, t, frame) in waiting {
            self.offer_piece(link, t, frame);
        }
    }

    fn run_pull(&mut self, outs: Vec<PullOut>) {
        for o in outs {
            match o {
                PullOut::AskPlan(row) => self.job(Job::Plan(row)),
                PullOut::AskChunks {
                    row,
                    from_seq,
                    limit,
                } => self.job(Job::Chunks {
                    row,
                    from_seq,
                    limit,
                }),
                PullOut::AskHolders(row) => {
                    let mut linked: Vec<PeerRef> = self.link_of.keys().cloned().collect();
                    linked.sort();
                    linked.truncate(MAX_CANDIDATES);
                    self.job(Job::Holders { row, linked });
                }
                PullOut::AskHas { row, ids } => self.job(Job::Has { row, ids }),
                PullOut::WantLink { peer, room } => match self.hub.link_to(&peer) {
                    Some((link, facts)) => {
                        self.local.push_back(BlobIn::LinkUp { link, peer, facts });
                    }
                    None => self.hub.want_link(&peer, room),
                },
                PullOut::Send { to, frame } => {
                    let Some(rec) = self.link_of.get(&to).copied() else {
                        // No link: the book treats the holder as unreachable.
                        self.count(SEND_FAILED);
                        self.local.push_back(BlobIn::PeerUnreachable { peer: to });
                        continue;
                    };
                    if rec.shaped {
                        // A shaped link carries no blob frames. A file over
                        // the shaped tier's bound is refused by name here, the
                        // pull ending; a smaller one is counted and waits.
                        if let BlobFrame::Want { row_id, .. } = &frame {
                            let row = RowId(row_id.0);
                            if self.end_if_file_too_large(row) {
                                continue;
                            }
                            // No bulk link can ever come up (a shaped-only end,
                            // or a peer that declined the bulk statement): the
                            // pull ends by name, it does not wait for one.
                            if self.hub.bulk_never(&to) {
                                self.count(ON_SHAPED_LINK);
                                self.end_pull_by_name(row, ON_SHAPED_LINK);
                                continue;
                            }
                        }
                        self.count(ON_SHAPED_LINK);
                        continue;
                    }
                    self.send_link(rec.link, frame);
                }
                PullOut::Adopt { batch, row, items } => {
                    self.job(Job::Adopt { batch, row, items });
                }
                PullOut::Event { row, ev } => self.host_event(row, &ev),
                PullOut::Busy(_) | PullOut::WakeAt(_) => {}
                PullOut::Count(t) => self.count(t),
            }
        }
    }

    /// End the pull of `row` by name: the file is over the shaped tier's bound.
    fn end_file_too_large(&mut self, row: RowId) {
        (self.count)(FILE_TOO_LARGE);
        self.end_pull_by_name(row, crate::mesh::shape::book::TOKEN_FILE_TOO_LARGE);
    }

    /// End the pull of `row` with `name` and cancel it.
    fn end_pull_by_name(&mut self, row: RowId, name: &'static str) {
        if let Some(h) = self.hosts.get(&row) {
            let _ = h
                .end
                .send(Some(PullEnd::Refused(RefusalName(Arc::from(name)))));
            let _ = self.cancel_tx.try_send(Cmd::Cancel { row });
        }
    }

    /// Whether the pull of `row` is for a file over the shaped tier's bound
    /// (its size is known); if so it is ended by name.
    fn end_if_file_too_large(&mut self, row: RowId) -> bool {
        let big = self.hosts.get(&row).is_some_and(|h| {
            crate::store_port::plane::bytes_refused_on_shaped(h.progress.borrow().plain_len)
        });
        if big {
            self.end_file_too_large(row);
        }
        big
    }

    fn host_event(&mut self, row: RowId, ev: &PullEvent) {
        let mut too_large = false;
        let Some(h) = self.hosts.get_mut(&row) else {
            return;
        };
        match ev {
            PullEvent::Progress {
                chunks_held,
                chunks,
                bytes_held,
                plain_len,
            } => {
                let _ = h.progress.send(Progress {
                    chunks_held: *chunks_held,
                    chunks: *chunks,
                    bytes_held: *bytes_held,
                    plain_len: *plain_len,
                });
            }
            PullEvent::Planned { chunks, plain_len } => {
                h.progress.send_modify(|p| {
                    p.chunks = *chunks;
                    p.plain_len = *plain_len;
                });
                // A shaped-only node may not access a file over its bound: the
                // pull ends by name, here, where the size is first known.
                too_large = self.hub.shaped_file_max().is_some_and(|m| *plain_len > m);
            }
            PullEvent::Complete { root } => {
                let _ = h.end.send(Some(PullEnd::Complete { root: *root }));
            }
            PullEvent::Ended(name) => {
                let _ = h.end.send(Some(PullEnd::Refused(name.clone())));
            }
            PullEvent::Parked(_) | PullEvent::Resumed => {}
        }
        let progress = matches!(ev, PullEvent::Progress { .. });
        let mut lost = 0u32;
        h.subs.retain(|s| match s.try_send(ev.clone()) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                if !progress {
                    lost += 1;
                }
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        for _ in 0..lost {
            (self.count)(EVENT_LOST);
        }
        if matches!(ev, PullEvent::Complete { .. } | PullEvent::Ended(_)) {
            self.hosts.remove(&row);
        }
        if too_large {
            self.end_file_too_large(row);
        }
    }
}

/// Which linked peers may be asked for `row`'s bytes: each is put to OUR
/// store as `may_serve_blob(peer, row, root)`; a `Yes` is a candidate, a `No`
/// is never asked, a wait is asked again on the next scan. Bounded to
/// [`CANDIDATE_ASKS_AT_ONCE`] store asks at a time.
async fn candidates(
    store: &Arc<dyn StorePort>,
    row: &RowId,
    linked: Vec<PeerRef>,
    count: &CountFn,
) -> Holders {
    if linked.is_empty() {
        count(CANDIDATE_NO_LINK);
    }
    // The blob the row cites: the root of an inline file, else the first
    // chunk the plan lists (a row cites its chunks, not a derived root).
    let root = match store.blob_plan(row).await {
        Ok(PlanStep::Ready(head)) if head.chunks <= 1 => head.root,
        Ok(PlanStep::Ready(head)) => match store.plan_chunks(row, 0, 1).await {
            Ok(first) => first.first().map_or(head.root, |c| c.id),
            Err(_) => head.root,
        },
        _ => {
            count(CANDIDATE_PLAN_WAIT);
            return Holders::Waiting(WaitKind::Other(Arc::from(NO_CANDIDATE)));
        }
    };
    let mut answers: Vec<(PeerRef, MayServe)> = Vec::with_capacity(linked.len());
    for batch in linked.chunks(CANDIDATE_ASKS_AT_ONCE) {
        let asks = batch.iter().map(|peer| {
            let store = Arc::clone(store);
            let peer = peer.clone();
            let row = *row;
            async move {
                let may = match store.may_serve_blob(&peer, &row, &root).await {
                    Ok(m) => m,
                    Err(_) => MayServe::Waiting(wait_unavailable()),
                };
                (peer, may)
            }
        });
        answers.extend(futures::future::join_all(asks).await);
    }
    for (_, m) in &answers {
        count(match m {
            m if in_audience(m) => CANDIDATE_YES,
            MayServe::No(_) => CANDIDATE_NO,
            _ => CANDIDATE_WAIT,
        });
    }
    holders_of_answers(&answers)
}

/// Whether the store's answer puts the peer in the row's audience: `Yes`, or
/// the wait that says the audience allows it and the bytes are not held here.
fn in_audience(m: &MayServe) -> bool {
    match m {
        MayServe::Yes { .. } => true,
        MayServe::Waiting(WaitKind::Other(t)) => &**t == MAY_SERVE_NOT_HELD,
        _ => false,
    }
}

/// The holder answer for what the store said about each linked peer: those
/// answered `Yes`, in order; with none, the named wait.
pub fn holders_of_answers(answers: &[(PeerRef, MayServe)]) -> Holders {
    let yes: Vec<PeerRef> = answers
        .iter()
        .filter(|(_, m)| in_audience(m))
        .map(|(p, _)| p.clone())
        .collect();
    if yes.is_empty() {
        Holders::Waiting(WaitKind::Other(Arc::from(NO_CANDIDATE)))
    } else {
        Holders::Peers(yes)
    }
}

/// Run one store question. A store that cannot answer is a wait, never an
/// answer: asks and reads are retried a few times, then read as `Waiting` /
/// absent; the pull's questions become the named wait.
#[allow(clippy::too_many_lines)] // one match over the job kinds
async fn run_job(store: Arc<dyn StorePort>, job: Job, count: &CountFn) -> BlobIn {
    match job {
        Job::Ask { ask, peer, row, id } => {
            for n in 0..ASK_TRIES {
                match store.may_serve_blob(&peer, &row, &id).await {
                    Ok(may) => return BlobIn::ServeAnswer { ask, may },
                    Err(e) if is_wait(&e) => {
                        count(STORE_WAIT);
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(n + 1))).await;
                    }
                    Err(_) => break,
                }
            }
            BlobIn::ServeAnswer {
                ask,
                may: MayServe::Waiting(wait_unavailable()),
            }
        }
        Job::Read { read, id } => {
            for n in 0..ASK_TRIES {
                match store.get_blob(&id).await {
                    Ok(bytes) => return BlobIn::ServeRead { read, bytes },
                    Err(e) if is_wait(&e) => {
                        count(STORE_WAIT);
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(n + 1))).await;
                    }
                    Err(_) => break,
                }
            }
            BlobIn::ServeRead { read, bytes: None }
        }
        Job::Plan(row) => {
            let step = match store.blob_plan(&row).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = e;
                    count(STORE_WAIT);
                    PlanStep::Waiting(wait_unavailable())
                }
            };
            BlobIn::Plan { row, step }
        }
        Job::Chunks {
            row,
            from_seq,
            limit,
        } => {
            let entries = if let Ok(e) = store.plan_chunks(&row, from_seq, limit).await {
                e
            } else {
                count(STORE_WAIT);
                Vec::new()
            };
            BlobIn::Chunks {
                row,
                from_seq,
                entries,
            }
        }
        Job::Holders { row, linked } => {
            // The store's list rules when it gives one. When it cannot (a
            // wait) or lists nobody, the candidates are the linked peers the
            // row's own audience allows.
            let answer = match store.holders_of(&row).await {
                Ok(Holders::Peers(list)) if !list.is_empty() => Holders::Peers(list),
                other => {
                    if other.is_err() {
                        count(STORE_WAIT);
                    }
                    count(CANDIDATE_SCAN);
                    candidates(&store, &row, linked, count).await
                }
            };
            BlobIn::Holders { row, answer }
        }
        Job::Has { row, ids } => {
            let mut held = Vec::with_capacity(ids.len());
            for part in ids.chunks(MAX_HAS_BLOBS) {
                if let Ok(v) = store.has_blobs(part).await {
                    held.extend(part.iter().copied().zip(v));
                } else {
                    // Unknown is "not held": adopt answers AlreadyHeld.
                    count(STORE_WAIT);
                    held.extend(part.iter().map(|i| (*i, false)));
                }
            }
            BlobIn::Has { row, held }
        }
        Job::Adopt { batch, row, items } => {
            let outcomes = if let Ok(o) = store.adopt_blobs(&row, &items).await {
                o
            } else {
                count(STORE_WAIT);
                items
                    .iter()
                    .map(|_| AdoptOutcome::Defer {
                        retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
                    })
                    .collect()
            };
            BlobIn::Adopted { batch, outcomes }
        }
        Job::Owed => {
            let mut rows = Vec::new();
            let mut after = None;
            for _ in 0..OWED_PAGES {
                match store.owed_blobs(after, OWED_PAGE).await {
                    Ok(page) if !page.is_empty() => {
                        after = page.last().copied();
                        let full = page.len() == OWED_PAGE;
                        rows.extend(page);
                        if !full {
                            break;
                        }
                    }
                    Ok(_) => break,
                    Err(_) => {
                        count(STORE_WAIT);
                        break;
                    }
                }
            }
            BlobIn::Owed(rows)
        }
    }
}

#[cfg(test)]
#[path = "blob/tests.rs"]
mod tests;
