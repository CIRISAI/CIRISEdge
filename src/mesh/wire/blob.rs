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
//!   [`PortError::Unavailable`] is never read as an answer: a plan becomes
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
//! change: `blob.store_changed()` (re-asks every parked pull once; the scan
//! of `owed_blobs` runs at most once per `owed_scan_every_ms`, 30 s, store
//! changes inside it coalesced into one scan when it is up, plus one at once
//! when a new peer links; each scan reads from where the last stopped, with
//! the node's size bound, [`OwedMax`]).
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
//! **8. Store port verbs used (all 14 exist; the real adapter serves them on
//! persist 62.2.0; a verb that answers `Unavailable` is read as the named
//! wait):**
//! `blob_plan`, `plan_chunks`, `holders_of`, `has_blobs`, `may_serve_blob`,
//! `get_blob`, `adopt_blobs`, `owed_blobs`, `read_plain`, `begin_blob`,
//! `write_part`, `finish_blob`, `abort_blob`, `received_by`.
//!
//! **9. Telemetry** (no names, addresses or paths): every token here is a
//! constant with the `blob_wire_` or `mesh_blob_` prefix.
//!
//! # The receipt gates (CC 3.1.3.3, 5.3.2; the Kernel's `blob`)
//!
//! "No byte of a blob moves without a receipt at its source." The gates are
//! the Kernel's, answered by the store and read here unchanged:
//!
//! * **Before every offer or serve** the wire asks `may_offer_blob` (peer,
//!   digest, the link's shaping and the file's declared whole size, whether
//!   the bytes are held). `go` goes on to the store's `may_serve_blob`; a wait
//!   is a `Waiting` answer (the serve core then tells the asker to come back)
//!   and, for `own_receipt_pending`, the node signs its own `here` first; a
//!   refusal is a `No` by the Kernel's word, verbatim.
//! * **Before every pull and again when the bytes arrive** the wire asks
//!   `may_receive_blob`. A `Want` is sent only on `go`; a wait holds the want
//!   and asks again on the store's mark; a refusal ends the pull by name
//!   (`PullEnd::Refused(<the Kernel's word>)`) and nothing is held. The second
//!   ask is made before the bytes are handed to the store.
//! * **After the bytes verify** (the store's adopt answered `Admitted` or
//!   `AlreadyHeld`) the node's own `here` is drafted, signed with the node key
//!   and put. A private room's receipt is signed by the room key the node
//!   keeps, which edge does not hold: [`BlobEvent::ReceiptToSign`] goes to the
//!   host. When the bytes are cut (a held withdrawal) or evicted, `none` is
//!   drafted, signed and put the same way.
//! * **A file of at most 16 KiB has no blob.** Its plan answers
//!   `bytes_in_row` (the store's), the pull ends by that name and neither gate
//!   is asked; the host reads the bytes from the row. A file over 16 KiB never
//!   crosses a shaped link (`mesh_shape_file_too_large`), and no blob frame
//!   rides one at all (`mesh_blob_on_shaped_link`).
//! * A chunked file's manifest is asked for by its stream's address and is
//!   not gated at the receiver (its digest is not known before it is held);
//!   each chunk is gated like a single blob, by the store's chunk doors. Every
//!   blob kept, the manifest included, is receipted: the store reads a file's
//!   holders by the receipts for its manifest.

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
use crate::blob::wire::{encode_set, BlobFrame};
use crate::blob::{LinkFacts, RoomRef};
use crate::mesh::driver::Clock;
use crate::mesh::frame::Frame;
use crate::mesh::link::LinkHandle;
use crate::mesh::link::StreamOptions;
use crate::mesh::pace::{Class, Lane, PaceDone, PacerHandle, PieceGate, Queued};
use crate::mesh::streams::{SealedOut, StreamPort, GIVEN_UP_REPLACED};
use crate::mesh::wire::disclosure::{
    DiscPlane, Piece, Serve, MAX_FETCH_PEERS, TOKEN_FETCH_BAD, TOKEN_FETCH_MISSED,
    TOKEN_FETCH_NO_BULK_LINK, TOKEN_FETCH_REFUSED, TOKEN_FETCH_SENT, TOKEN_FETCH_SERVED,
    TOKEN_FETCH_SHED, TOKEN_FETCH_STORE_WAIT, TOKEN_FETCH_TIMEOUT, TOKEN_SET_KEPT,
    TOKEN_SET_REFUSED, TOKEN_SET_WAITS,
};
use crate::store_port::{
    AdoptItem, AdoptOutcome, BlobId, BlobLink, BlobPart, BlobVerdict, BlobWait, Holders, MayServe,
    OwnReceipt, PeerRef, PlanStep, PortError, Published, ReadAnswer, ReceiptState, ReceiveBegun,
    RefusalName, RowId, SetKept, StorePort, WaitKind, WriteOutcome, BLOB_WORD_BYTES_IN_ROW,
    MAX_HAS_BLOBS, MAY_SERVE_NOT_HELD,
};

/// The sink for a count: the runtime passes its recorder.
pub type CountFn = Arc<dyn Fn(&'static str) + Send + Sync>;

/// The name of the wait a store that cannot answer is read as.
pub const STORE_UNAVAILABLE: &str = "store_unavailable";
/// A frame shed because the inbox was full.
pub const IN_SHED: &str = "mesh_blob_in_shed";
/// A shed piece the side table had no room to note (its want then waits
/// for silence to ask the hole again).
pub const SHED_TABLE_FULL: &str = "mesh_blob_shed_table_full";
/// The most wants the shed side table notes between two turns of the task.
pub const MAX_SHED_NOTES: usize = 4_096;

/// The wants whose pieces the inbox shed since the task last looked, each
/// with whether a shed piece was its stream's last. Bounded.
type ShedNotes = Arc<std::sync::Mutex<HashMap<(PeerRef, u32), bool>>>;

/// The most wants whose open streams are noted. A stream past it is read as
/// any other; its want is only not kept from being asked again.
pub const MAX_STREAMS_NOTED: usize = 4_096;
/// Count: a piece stream opened with no room to note it.
pub const STREAMS_NOTED_FULL: &str = "mesh_blob_streams_noted_full";

/// The wants a holder has a piece stream open for to this node, each with
/// how many. Bounded.
type StreamsIn = Arc<std::sync::Mutex<HashMap<(PeerRef, u32), u32>>>;

/// A piece stream that is being read. While it lives, the puller does not
/// ask the stream's holder for its want again.
pub struct StreamOpen {
    table: StreamsIn,
    key: Option<(PeerRef, u32)>,
}

impl Drop for StreamOpen {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut g = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = g.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.remove(&key);
            }
        }
    }
}
/// A pull ended at a shaped-only node: the file is over its bound.
pub const FILE_TOO_LARGE: &str = "mesh_shape_file_too_large";
/// A frame dropped because its link carries no blob frames (shaped).
pub const ON_SHAPED_LINK: &str = "mesh_blob_on_shaped_link";
/// A frame dropped because its link is not attributed.
pub const UNATTRIBUTED: &str = "mesh_peer_unattributed_frame";
/// Count: a link that carried a peer's wants closed after a newer link to the
/// same peer took over (a fold): the wants in flight on it are released and
/// asked again on the live link, at once, not after the silence rule.
pub const REWANT_LINK_FOLDED: &str = "blob_pull_rewant_link_folded";
/// A frame for a link the wire was never told is up.
pub const LINK_UNKNOWN: &str = "blob_wire_link_unknown";
/// A control frame that could not be queued on its link.
pub const SEND_FAILED: &str = "blob_wire_send_failed";
/// A piece waited for a gate ticket.
pub const GATE_WAIT: &str = "blob_wire_gate_wait";
/// A stream was opened for a part's pieces.
pub const STREAM_OPENED: &str = "blob_wire_stream_opened";
/// A part's stream writer ended for want of pieces, its stream unfinished.
pub const STREAM_IDLE_END: &str = "blob_wire_stream_idle_end";
/// A part's stream writer had no room for a piece; the piece was dropped.
pub const STREAM_QUEUE_FULL: &str = "blob_wire_stream_queue_full";
/// A blob could not begin at the store: as many receivers are open as the
/// wire allows (`BlobWireConfig::receivers_max`). It is asked for again.
pub const RECEIVERS_FULL: &str = "blob_wire_receivers_full";
/// A receiver got no byte for `BlobWireConfig::receiver_idle_ms` and was
/// given up. Its blob is asked for again.
pub const RECEIVER_IDLE: &str = "blob_wire_receiver_idle";
/// A piece arrived on a stream.
pub const STREAM_PIECE_IN: &str = "blob_wire_stream_piece_in";
/// A piece was handed to the stream of its part.
pub const STREAM_PIECE_OUT: &str = "blob_wire_stream_piece_out";
/// A piece was sent as a frame: its link is shaped, or its peer has not
/// said it reads streams.
pub const PIECE_FRAMED: &str = "blob_wire_piece_framed";
/// A piece refused at the pacer's door.
pub const PACER_REFUSED: &str = "blob_wire_pacer_refused";
/// A store question read as a wait because the store was unavailable.
pub const STORE_WAIT: &str = "blob_wire_store_unavailable";
/// A pull event the host's channel had no room for.
pub const EVENT_LOST: &str = "blob_wire_event_lost";
/// A host command or link fact that needed a task to queue.
pub const INBOX_SPILL: &str = "blob_wire_inbox_spill";

/// A gate answered `go`.
pub const GATE_GO: &str = "mesh_blob_gate_go";
/// A gate answered a wait (never a refusal): the ask is made again.
pub const GATE_WAITED: &str = "mesh_blob_gate_wait";
/// A gate refused: the file's bytes ride in its row (`bytes_in_row`).
pub const REFUSED_BYTES_IN_ROW: &str = "mesh_blob_refused_bytes_in_row";
/// A gate refused: no file row names the digest (`no_file_row`).
pub const REFUSED_NO_FILE_ROW: &str = "mesh_blob_refused_no_file_row";
/// A gate refused: nothing asked for the blob (`unsolicited_blob`).
pub const REFUSED_UNSOLICITED: &str = "mesh_blob_refused_unsolicited_blob";
/// A gate refused: the bytes are not held here (`bytes_not_held`).
pub const REFUSED_BYTES_NOT_HELD: &str = "mesh_blob_refused_bytes_not_held";
/// A gate refused: the sender holds no receipt (`sender_no_receipt`).
pub const REFUSED_SENDER_NO_RECEIPT: &str = "mesh_blob_refused_sender_no_receipt";
/// A gate refused with a word of the Kernel's route or plane (a withdrawn or
/// lapsed row, an audience, a plane): the word rides the end, not the token.
pub const REFUSED_OTHER: &str = "mesh_blob_refused_other";
/// A file whose plan answered `bytes_in_row`: no blob, no gate asked.
pub const BYTES_IN_ROW: &str = "mesh_blob_bytes_in_row";
/// The node's own `here` was signed and put.
pub const RECEIPT_HERE_SIGNED: &str = "mesh_blob_receipt_here_signed";
/// The node's own `none` was signed and put.
pub const RECEIPT_NONE_SIGNED: &str = "mesh_blob_receipt_none_signed";
/// A private room's receipt was handed to the host to sign.
pub const RECEIPT_TO_HOST: &str = "mesh_blob_receipt_to_host";
/// A signed receipt the store would not keep.
pub const RECEIPT_NOT_KEPT: &str = "mesh_blob_receipt_not_kept";
/// A receipt the store could not draft or sign yet: asked again later.
pub const RECEIPT_WAITING: &str = "mesh_blob_receipt_waiting";
/// The manifest of a chunked file (with its head) was kept.
pub const CHUNK_MANIFEST_HELD: &str = "mesh_chunk_manifest_held";
/// A chunk of a chunked file was kept.
pub const CHUNK_HELD: &str = "mesh_chunk_held";
/// A chunk arrived before the manifest it is checked against: a wait.
pub const CHUNK_WAIT_MANIFEST: &str = "mesh_chunk_wait_manifest";
/// A chunk that is not the one the manifest names at its position: refused.
pub const CHUNK_REFUSED_NOT_THE_CHUNK: &str = "mesh_chunk_refused_not_the_chunk";
/// A chunk of a file a held withdrawal retracts: refused.
pub const CHUNK_REFUSED_WITHDRAWN: &str = "mesh_chunk_refused_withdrawn";
/// A blob of a file that is taken down at this node: not kept, and its pull
/// ends.
pub const TAKEN_DOWN: &str = "mesh_blob_taken_down";
/// A chunk (or manifest) of a chunked file passed the serve gate.
pub const CHUNK_SERVED: &str = "mesh_chunk_served";
/// The store's placement question said yes for a blob the Kernel's gate was
/// not asked about (its row had no plan to ask with): read as a wait.
pub const SERVE_UNGATED: &str = "mesh_blob_serve_ungated";
/// A sender's receipt is not held yet: the transfer is pending, no byte kept.
pub const RECEIPT_PENDING: &str = "mesh_blob_receipt_pending";
/// A pending transfer asked its gate again after the store's mark moved.
pub const RECEIPT_REASKED: &str = "mesh_blob_receipt_reasked";
/// A piece handed to the pacer was dropped unsent.
pub const PIECE_DROPPED: &str = "mesh_blob_piece_dropped";
/// A holder a transfer waited on had no receipt by its deadline: that holder
/// is retired for the row, and with no other left the transfer ended by name.
pub const RECEIPT_EXPIRED: &str = "mesh_blob_receipt_expired";
/// How long a transfer waits for the sender's receipt, in milliseconds.
pub const RECEIPT_PENDING_DEADLINE_MS: u64 = 120_000;
/// A host event the host's channel had no room for.
pub const BLOB_EVENT_LOST: &str = "blob_wire_blob_event_lost";
/// The most receipts this node remembers having signed `here` (to sign `none`
/// when the bytes are cut).
const RECEIPTED_MAX: usize = 4_096;
/// The most blobs one cut scan looks at.
const CUT_SCAN_MAX: usize = 64;
/// The least time between two cut scans, in milliseconds.
const CUT_SCAN_EVERY_MS: u64 = 250;
/// The least time before an own `here` is drafted again for one blob.
const RECEIPT_RETRY_MS: u64 = 2_000;
/// How long a gated want waits before the same holder is asked again, in
/// milliseconds (a wait is re-asked on the store's mark too).
const GATE_RETRY_MS: u32 = 1_000;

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
/// The store listed nobody as a holder of a file: nobody is asked, and the
/// pull waits for the store's list to change.
pub const HOLDERS_NONE: &str = "blob_wire_holders_none";
const UNAVAILABLE_ADOPT_RETRY_MS: u32 = 5_000;

/// The largest file the owed scan of a phone pulls on its own (no host
/// call): 16 MiB. A host pulls a larger file by name.
pub const PHONE_OWED_MAX: u64 = 16 * 1024 * 1024;
/// The least time between two owed scans, in milliseconds (a link-up scans
/// once at once).
pub const OWED_SCAN_EVERY_MS: u64 = 30_000;
/// How long after a file row is admitted its early owed scan runs: the rows
/// that come with it (its room's keys, the sender's receipt) are in by then.
const OWED_EARLY_MS: u64 = 1_500;
/// How many early scans one interval takes. One that finds nothing owed ends
/// them until the interval is up.
///
/// Two waits of up to [`OWED_SCAN_EVERY_MS`] are left on purpose, since each
/// scan has the store read through its file rows: a file that is not yet owed
/// at its early scan, and a file that comes once the interval's early scans
/// are used up. As Persist reads its own scan, one row can come after a file
/// row and make it owed: the key record that proves the voice of who posted
/// it. Both waits, and the [`OWED_EARLY_MS`] before every file, go when the
/// store can say which files a change has moved; until then they are a known
/// cost.
const OWED_EARLY_MAX: u8 = 3;
/// An owed scan ran before its interval was up, for a file row just admitted.
pub const OWED_SCAN_EARLY: &str = "blob_wire_owed_scan_early";
/// An owed scan was asked for while one ran or within the interval: it runs
/// once when the interval is up.
pub const OWED_SCAN_COALESCED: &str = "blob_wire_owed_scan_coalesced";
/// An owed scan ran.
pub const OWED_SCAN_RAN: &str = "blob_wire_owed_scan_ran";

/// The host held the owed pulls back ([`Blobs::hold_owed`]).
pub const OWED_HOLD_ON: &str = "blob_wire_owed_hold_on";
/// The host let the owed pulls go on.
pub const OWED_HOLD_OFF: &str = "blob_wire_owed_hold_off";
/// A running owed pull ended because the host holds them back.
pub const OWED_PULL_HELD: &str = "blob_wire_owed_pull_held";

/// Which owed files a node pulls on its own, by size. A host's own pull is
/// never bounded by this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OwedMax {
    /// By the node's device class (its shaping policy's class): a phone
    /// [`PHONE_OWED_MAX`], any other class (or none stated) no bound.
    #[default]
    ByClass,
    /// No bound.
    Any,
    /// At most this many bytes (the file row's size).
    Bytes(u64),
}

impl OwedMax {
    /// The bound in bytes for a node of `class` (`None`: no bound).
    #[must_use]
    pub fn resolve(self, class: Option<crate::mesh::shape::BudgetClass>) -> Option<u64> {
        use crate::mesh::shape::BudgetClass;
        match self {
            OwedMax::Any => None,
            OwedMax::Bytes(n) => Some(n),
            OwedMax::ByClass => match class {
                Some(BudgetClass::PhoneCellular | BudgetClass::PhoneWifi) => Some(PHONE_OWED_MAX),
                _ => None,
            },
        }
    }
}

/// The least time between two reads of the store for its changes, in
/// milliseconds. The store's mark moves on every admitted row; each read asks
/// again for every parked pull and every held want, so the changes inside the
/// gap are one read when it is up.
const STORE_CHANGE_GAP_MS: u64 = 500;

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
    /// The largest file the owed scan lists (`owed_blobs`' `max_size`). The
    /// runtime resolves [`OwedMax::ByClass`] from the node's device class.
    pub owed_max: OwedMax,
    /// The node's device class, as the runtime states it (`None`: none
    /// stated). Read only to resolve [`OwedMax::ByClass`].
    pub device_class: Option<crate::mesh::shape::BudgetClass>,
    /// The least time between two owed scans, in milliseconds. Store
    /// changes inside it are coalesced into one scan when it is up.
    pub owed_scan_every_ms: u64,
    /// The most blobs being written to the store at once, one receiver for
    /// each want that brought a byte. The store may hold each up to its
    /// declared length until it is finished.
    pub receivers_max: usize,
    /// How long a receiver may go without a byte before it is given up, in
    /// milliseconds: its blob is asked for again from its start.
    pub receiver_idle_ms: u64,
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
            owed_max: OwedMax::ByClass,
            device_class: None,
            owed_scan_every_ms: OWED_SCAN_EVERY_MS,
            // Every pull running, each with all its chunks in flight and a
            // second want out for each (the endgame, a quiet holder).
            receivers_max: 96,
            receiver_idle_ms: 60_000,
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
    /// The port that opens sealed streams on `link`, when a file's pieces
    /// may go as a stream there: the link is attributed, it is not shaped,
    /// and its peer has said it reads streams. An older node accepts every
    /// stream and reads none, without an error, so this is `None` for a
    /// peer that has not said so, and the pieces go as frames. The default:
    /// `None`.
    fn stream_port(&self, _link: LinkHandle) -> Option<StreamPort> {
        None
    }
}

/// The first bytes of the meta of a stream that carries pieces of one file
/// part: `CBST | 0x01 | tag u32 | offset u32 | total u32`, big-endian. The
/// stream's units are the part's bytes from `offset` on, in order.
pub const PIECE_STREAM_MAGIC: [u8; 5] = *b"CBST\x01";
/// The length of a piece stream's meta.
pub const PIECE_STREAM_META_LEN: usize = 17;
/// The rank of a file among what a node sends: last.
pub const PIECE_STREAM_RANK: u8 = 3;

/// The meta of a piece stream.
#[must_use]
pub fn piece_stream_meta(tag: u32, offset: u32, total: u32) -> [u8; PIECE_STREAM_META_LEN] {
    let mut m = [0u8; PIECE_STREAM_META_LEN];
    m[..5].copy_from_slice(&PIECE_STREAM_MAGIC);
    m[5..9].copy_from_slice(&tag.to_be_bytes());
    m[9..13].copy_from_slice(&offset.to_be_bytes());
    m[13..].copy_from_slice(&total.to_be_bytes());
    m
}

/// `(tag, offset, total)` of a piece stream's meta; `None` for any other
/// bytes, and for a part that is empty, over the largest a blob may be, or
/// that would start at or past its end.
#[must_use]
pub fn parse_piece_stream_meta(meta: &[u8]) -> Option<(u32, u32, u32)> {
    let m: &[u8; PIECE_STREAM_META_LEN] = meta.try_into().ok()?;
    if m[..5] != PIECE_STREAM_MAGIC {
        return None;
    }
    let word = |at: usize| u32::from_be_bytes([m[at], m[at + 1], m[at + 2], m[at + 3]]);
    let (tag, offset, total) = (word(5), word(9), word(13));
    let whole = u64::from(total) <= u64::from(crate::blob::wire::MAX_BLOB_LEN);
    (whole && offset < total).then_some((tag, offset, total))
}

/// One piece on its way to the stream of its part.
struct StreamPiece {
    ticket: u64,
    offset: u32,
    total: u32,
    bytes: Arc<[u8]>,
}

/// Pieces one part's stream writer holds at most. The serve core keeps fewer
/// than this in flight on a link.
const STREAM_PIECES_QUEUED: usize = 16;
/// A stream writer with no piece for this long gives its stream up: the
/// serve it was for ended without its last piece.
const STREAM_IDLE: Duration = Duration::from_secs(30);

/// Write the pieces of one part to `port` as they come: one stream for each
/// unbroken run of them. Each piece's ticket goes back when the piece is
/// written or lost, as a frame's does.
async fn serve_stream(
    port: StreamPort,
    tag: u32,
    mut pieces: mpsc::Receiver<StreamPiece>,
    done: mpsc::Sender<BlobIn>,
    count: CountFn,
) {
    // The stream that is open, and the offset its next unit has.
    let mut open: Option<(SealedOut, u32)> = None;
    loop {
        let piece = match tokio::time::timeout(STREAM_IDLE, pieces.recv()).await {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(_) => {
                count(STREAM_IDLE_END);
                break;
            }
        };
        let len = u32::try_from(piece.bytes.len()).unwrap_or(u32::MAX);
        let end = piece.offset.saturating_add(len);
        let last = end >= piece.total;
        if open.as_ref().is_some_and(|(_, next)| *next != piece.offset) {
            // The puller asked again from another place: a new stream.
            if let Some((out, _)) = open.take() {
                out.give_up(GIVEN_UP_REPLACED);
            }
        }
        if open.is_none() {
            let meta = piece_stream_meta(tag, piece.offset, piece.total);
            let options = StreamOptions {
                rank: PIECE_STREAM_RANK,
                ..StreamOptions::default()
            };
            match port.open(&meta, options).await {
                Ok(out) => {
                    count(STREAM_OPENED);
                    open = Some((out, piece.offset));
                }
                Err(e) => count(e.token()),
            }
        }
        if let Some((out, next)) = open.as_mut() {
            match out.write(&piece.bytes, last).await {
                Ok(()) => *next = end,
                Err(e) => {
                    // The stream is over. The puller asks again on silence.
                    count(e.token());
                    open = None;
                }
            }
        } else {
            count(PIECE_DROPPED);
        }
        if done
            .send(BlobIn::PieceSent {
                ticket: piece.ticket,
            })
            .await
            .is_err()
        {
            break;
        }
        if last {
            if let Some((out, _)) = open.take() {
                // Whether the far node has all of it is the carrier's word;
                // the puller's own check of the part decides.
                if let Err(e) = out.finish().await {
                    count(e.token());
                }
            }
        }
    }
    if let Some((out, _)) = open {
        out.give_up(GIVEN_UP_REPLACED);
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
    /// Plaintext bytes held (a sealed chunk counts the plaintext it holds).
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

/// What the host is told besides pulls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobEvent {
    /// The node's own receipt for `sha` of file row `row` is owed and the key
    /// that signs it is the room key of a private room, which the node keeps
    /// and edge does not hold. The host drafts and signs it (the store's
    /// producer, `ask::blobs::own_receipt`, with the room key) and offers the
    /// statement through [`Blobs::put_receipt`].
    ReceiptToSign {
        /// The file row.
        row: RowId,
        /// The digest of the blob's stored bytes, as the store's producer
        /// takes it. A chunked file's manifest is pulled by its stream's
        /// address; what is named here is its digest.
        sha: BlobId,
        /// `Here` once the bytes verified, `None` after a cut.
        state: ReceiptState,
    },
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
    /// The host holds owed pulls back ([`Self::hold_owed`]).
    owed_hold: Arc<watch::Sender<bool>>,
    events: Arc<std::sync::Mutex<Option<mpsc::Receiver<BlobEvent>>>>,
}

impl Blobs {
    /// Hold new pulls off (`true`) or let them start (`false`): the load
    /// ladder's lever. Pulls already running, and joins to them, go on.
    pub(crate) fn hold_pulls(&self, on: bool) {
        self.pulls_held
            .store(on, std::sync::atomic::Ordering::Release);
    }

    /// Hold back (`true`) or let go on (`false`) the pulls nobody asked for:
    /// the files the store lists as owed. For a host whose disk runs short
    /// (CIRISEdge#1154).
    ///
    /// While held, the owed list is not read and no owed pull starts. One that
    /// runs ends, counted [`OWED_PULL_HELD`]; the chunks it stored stay, and
    /// the next pull of the file goes on from them. A pull the host asked for,
    /// or joined, is not touched. Letting go reads the owed list once. A call
    /// that changes nothing does nothing. Not kept over a restart.
    ///
    /// It frees no space, and receipts for files already held are still signed.
    pub fn hold_owed(&self, on: bool) {
        self.owed_hold
            .send_if_modified(|held| std::mem::replace(held, on) != on);
    }

    /// Whether the host holds owed pulls back ([`Self::hold_owed`]).
    #[must_use]
    pub fn owed_held(&self) -> bool {
        *self.owed_hold.borrow()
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

    /// The host's events, taken once ([`BlobEvent`]). Bounded; a full channel
    /// drops the event and counts `blob_wire_blob_event_lost`.
    #[must_use]
    pub fn events(&self) -> Option<mpsc::Receiver<BlobEvent>> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Offer a receipt the host signed (a private room's, after
    /// [`BlobEvent::ReceiptToSign`]) to the store.
    ///
    /// # Errors
    /// The store's.
    pub async fn put_receipt(
        &self,
        statement: Arc<[u8]>,
    ) -> Result<crate::store_port::PutOutcome, PortError> {
        self.store.put(statement, None).await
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
    /// A piece that came on a stream. It holds one of the places the inbox
    /// has for such pieces until it is taken out.
    StreamPiece {
        link: LinkHandle,
        peer: PeerRef,
        frame: BlobFrame,
        room: tokio::sync::OwnedSemaphorePermit,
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
        part: Option<BlobPart>,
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
        /// The store listed them by the receipts it holds (else they are the
        /// linked peers the row's audience allows).
        receipted: bool,
    },
    Has {
        row: RowId,
        held: Vec<(BlobId, bool)>,
    },
    Adopted {
        batch: u32,
        outcomes: Vec<AdoptOutcome>,
        /// Single-blob files whose bytes the store kept: `here` is owed.
        kept: Vec<(RowId, BlobId)>,
    },
    /// The store's answer for a blob written to it as it arrived.
    Stored {
        recv: u32,
        outcome: AdoptOutcome,
        /// The blob, when the store kept it: `here` is owed.
        kept: Option<(RowId, BlobId)>,
    },
    /// The sender's gate waits on the node's own `here`: it is signed now, and
    /// the ask is answered as the wait it is.
    OwnReceiptWanted {
        ask: u32,
        row: RowId,
        id: BlobId,
        may: MayServe,
    },
    /// The receive gate's answer for a held-back want.
    ReceiveGate {
        to: PeerRef,
        row: RowId,
        frame: BlobFrame,
        answer: GateAnswer,
    },
    /// An own receipt was produced (or could not be yet).
    ReceiptDone {
        row: RowId,
        sha: BlobId,
        state: ReceiptState,
        made: Made,
    },
    /// Blobs whose bytes a cut scan found gone: `none` was signed for these.
    CutScanned {
        gone: Vec<(RowId, BlobId)>,
        /// A `none` was written to the store.
        wrote: bool,
    },
    Owed {
        rows: Vec<RowId>,
        /// Where the next scan starts (`None`: the list was read to its end).
        next: Option<RowId>,
    },
    PieceSent {
        ticket: u64,
    },
    PeerUnreachable {
        peer: PeerRef,
    },
    /// The host asks for `row`'s disclosure set from the peers an unshaped
    /// link reaches; the reply is how many peers were asked.
    DiscAsk {
        row: RowId,
        reply: oneshot::Sender<u32>,
    },
    /// The store answered a fetch this node serves: the encoded set, or none
    /// (`wait`: the store could not answer yet).
    DiscServed {
        link: LinkHandle,
        tag: u32,
        set: Option<Vec<u8>>,
        wait: bool,
    },
    /// The set for a fetch was sent whole (or the link closed on it).
    DiscSent {
        link: LinkHandle,
        tag: u32,
        whole: bool,
    },
    /// The store's answer to a set a peer handed over.
    DiscKept {
        peer: PeerRef,
        row: RowId,
        result: Result<SetKept, ()>,
    },
}

/// What the runtime calls. Every method is synchronous and never waits.
pub struct BlobWire {
    tx: mpsc::Sender<BlobIn>,
    count: CountFn,
    /// Pieces shed at the inbox, noted for the puller.
    shed: ShedNotes,
    /// The piece streams being read, noted for the puller.
    streams_in: StreamsIn,
    /// True while a change mark waits in the inbox.
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
    /// A file row was admitted since the last change mark was read.
    file_came: Arc<std::sync::atomic::AtomicBool>,
    /// The places of the inbox that pieces from streams may take: three
    /// quarters of it. A stream waits for one, so however many streams come
    /// at once, a quarter of the inbox stays for the frames that are shed
    /// when it is full (wants, misses, cancels).
    stream_room: Arc<tokio::sync::Semaphore>,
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
        // What the puller wants as frames must fit what this inbox can
        // queue: the window is three quarters of it (the rest is control
        // frames). Pieces from streams wait for one of as many places.
        let mut cfg = cfg;
        let for_pieces = (cfg.inbox.max(4) / 4) * 3;
        cfg.pull.pieces_in_flight = cfg.pull.pieces_in_flight.min(for_pieces);
        let stream_room = Arc::new(tokio::sync::Semaphore::new(for_pieces));
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let cancel_tx = cmd_tx.clone();
        let pulls_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (owed_hold_tx, owed_hold) = watch::channel(false);
        let (ev_tx, ev_rx) = mpsc::channel(64);
        let blobs = Blobs {
            store: Arc::clone(&store),
            cmd: cmd_tx,
            publish_defer: Duration::from_millis(cfg.publish_defer_ms),
            me: me.clone(),
            pulls_held: Arc::clone(&pulls_held),
            owed_hold: Arc::new(owed_hold_tx),
            events: Arc::new(std::sync::Mutex::new(Some(ev_rx))),
        };
        let task = BlobWireTask {
            me,
            shed: ShedNotes::default(),
            streams_in: StreamsIn::default(),
            mark_queued: Arc::default(),
            file_came: Arc::default(),
            early_at: None,
            early_since: 0,
            early_taken: 0,
            early_runs: false,
            quiet: crate::mesh::pressure::never_quiet(),
            pulls_held,
            owed_hold,
            owed_held: false,
            serve: ServeBook::new(cfg.serve),
            pull: PullBook::new(cfg.pull.clone(), cfg.seed),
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
            receivers: HashMap::new(),
            receiving: JoinSet::new(),
            receivers_max: cfg.receivers_max.max(1),
            receiver_idle: Duration::from_millis(cfg.receiver_idle_ms.max(1)),
            local: VecDeque::new(),
            links: HashMap::new(),
            link_of: HashMap::new(),
            carried: HashMap::new(),
            piece_tickets: HashMap::new(),
            waiting_pieces: VecDeque::new(),
            serve_streams: HashMap::new(),
            hosts: HashMap::new(),
            scanning: false,
            owed_max: cfg.owed_max.resolve(cfg.device_class),
            owed_every_ms: cfg.owed_scan_every_ms,
            owed_last_ms: None,
            changed_last_ms: None,
            changed_due_ms: None,
            tell_write_at: None,
            on_write: Arc::new(|| {}),
            owed_pending: false,
            owed_after: None,
            plans: HashMap::new(),
            gated: HashMap::new(),
            gating: HashMap::new(),
            stale: std::collections::HashSet::new(),
            receipts_inflight: std::collections::HashSet::new(),
            receipt_at: HashMap::new(),
            receipted: std::collections::BTreeMap::new(),
            last_cut_scan_ms: None,
            cutting: false,
            pending_since: HashMap::new(),
            events: ev_tx,
            disc: DiscPlane::new(),
            disc_out: HashMap::new(),
            disc_waiting: VecDeque::new(),
            disc_tickets: HashMap::new(),
        };
        let wire = Self {
            tx,
            count,
            shed: Arc::clone(&task.shed),
            streams_in: Arc::clone(&task.streams_in),
            mark_queued: Arc::clone(&task.mark_queued),
            file_came: Arc::clone(&task.file_came),
            stream_room,
        };
        (wire, blobs, task)
    }

    fn put(&self, input: BlobIn) {
        if let Err(e) = self.tx.try_send(input) {
            // A frame is shed; a link fact or a mark must not be lost, so it
            // waits for room in a short task.
            match e {
                mpsc::error::TrySendError::Full(i) | mpsc::error::TrySendError::Closed(i) => {
                    if let BlobIn::Frame { peer, frame, .. } = &i {
                        (self.count)(IN_SHED);
                        self.note_shed(peer, frame);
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

    /// Note a shed piece for the puller: its want, and whether it was the
    /// stream's last piece. Bounded; a note with no room is counted.
    fn note_shed(&self, peer: &PeerRef, frame: &BlobFrame) {
        let BlobFrame::Piece {
            tag,
            offset,
            total,
            bytes,
            ..
        } = frame
        else {
            return;
        };
        let end = u64::from(*offset) + bytes.len() as u64 >= u64::from(*total);
        let mut g = self
            .shed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (peer.clone(), *tag);
        if let Some(e) = g.get_mut(&key) {
            *e |= end;
        } else if g.len() < MAX_SHED_NOTES {
            g.insert(key, end);
        } else {
            (self.count)(SHED_TABLE_FULL);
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

    /// A piece stream from `peer` for its want `tag` is being read from now
    /// until the answer is dropped. The puller does not ask `peer` for that
    /// want again meanwhile: a repeat makes the holder start over behind the
    /// pieces already on their way.
    #[must_use]
    pub fn stream_open(&self, peer: &PeerRef, tag: u32) -> StreamOpen {
        let mut g = self
            .streams_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (peer.clone(), tag);
        let noted = if let Some(n) = g.get_mut(&key) {
            *n = n.saturating_add(1);
            true
        } else if g.len() < MAX_STREAMS_NOTED {
            g.insert(key.clone(), 1);
            true
        } else {
            (self.count)(STREAMS_NOTED_FULL);
            false
        };
        StreamOpen {
            table: Arc::clone(&self.streams_in),
            key: noted.then_some(key),
        }
    }

    /// A piece that arrived on a sealed stream of `link`, attributed to
    /// `peer`. It waits for room in the inbox: a slow store slows the stream,
    /// not the link, and nothing is shed. The puller is told that it came on
    /// a stream, and asks such a holder for more than one chunk at a time.
    /// `false`: the wire is gone.
    pub async fn on_stream_piece(
        &self,
        link: LinkHandle,
        peer: PeerRef,
        tag: u32,
        offset: u32,
        total: u32,
        bytes: Vec<u8>,
    ) -> bool {
        (self.count)(STREAM_PIECE_IN);
        let frame = BlobFrame::Piece {
            tag,
            offset,
            total,
            bytes: Arc::from(bytes),
        };
        let Ok(room) = Arc::clone(&self.stream_room).acquire_owned().await else {
            return false;
        };
        let piece = BlobIn::StreamPiece {
            link,
            peer,
            frame,
            room,
        };
        self.tx.send(piece).await.is_ok()
    }

    /// Ask for `row`'s disclosure set from up to three peers an UNSHAPED link
    /// reaches (never a shaped link). The answer is how many were asked; zero
    /// when no unshaped link is up (counted by name), when every such peer
    /// was refused this row before, or when the wire is gone.
    #[must_use]
    pub fn fetch_disclosures(&self, row: RowId) -> oneshot::Receiver<u32> {
        let (reply, rx) = oneshot::channel();
        self.put(BlobIn::DiscAsk { row, reply });
        rx
    }

    /// A link is attributed (or its facts changed): the books take them.
    pub fn link_up(&self, link: LinkHandle, peer: PeerRef, facts: LinkFacts) {
        self.put(BlobIn::LinkUp { link, peer, facts });
    }

    /// A link closed.
    pub fn link_down(&self, link: LinkHandle, peer: PeerRef) {
        self.put(BlobIn::LinkDown { link, peer });
    }

    /// Replication admitted a file row: what this node is owed is read soon,
    /// not at the end of the interval. Called before [`Self::store_changed`].
    pub fn file_row_came(&self) {
        self.file_came
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.store_changed();
    }

    /// The store's change mark moved. One mark waits in the inbox at a time:
    /// the store admits rows faster than this plane reads for them, and a row
    /// takes no place a frame could have.
    pub fn store_changed(&self) {
        if !self
            .mark_queued
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            self.put(BlobIn::StoreChanged);
        }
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

/// A set on its way out, a piece at a time.
struct DiscSend {
    bytes: Arc<[u8]>,
    total: u32,
    offset: usize,
    piece: usize,
}

/// The task that owns both books. See [`BlobWire::new`].
#[allow(clippy::struct_excessive_bools)] // independent facts, not one state
pub struct BlobWireTask {
    /// This node's own name: the one holder the store's list leaves out.
    me: PeerRef,
    /// Pieces the inbox shed, noted for the puller.
    shed: ShedNotes,
    /// The piece streams being read, noted for the puller.
    streams_in: StreamsIn,
    /// True while the node is suspended: no timer runs.
    quiet: watch::Receiver<bool>,
    /// The load ladder holds new pulls off.
    pulls_held: Arc<std::sync::atomic::AtomicBool>,
    /// The host's switch for owed pulls ([`Blobs::hold_owed`]).
    owed_hold: watch::Receiver<bool>,
    /// The switch as this task last applied it.
    owed_held: bool,
    /// A change mark waits in the inbox ([`BlobWire::store_changed`]).
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
    file_came: Arc<std::sync::atomic::AtomicBool>,
    /// When the early owed scan is due, if a file row asked for one.
    early_at: Option<u64>,
    /// When the interval the early scans are counted in began, and how many
    /// it took.
    early_since: u64,
    early_taken: u8,
    /// The scan that runs now is an early one.
    early_runs: bool,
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
    /// The blobs being written to the store, by the pull core's receiver:
    /// the queue of each one's task. Dropping a queue gives its blob up.
    receivers: HashMap<u32, mpsc::UnboundedSender<Received>>,
    /// Their tasks. They end with the wire, and each store receiver with its
    /// task.
    receiving: JoinSet<()>,
    receivers_max: usize,
    receiver_idle: Duration,
    local: VecDeque<BlobIn>,
    /// Links by handle, for inbound frames.
    links: HashMap<LinkHandle, (PeerRef, LinkRec)>,
    /// Links by peer, for outbound frames.
    link_of: HashMap<PeerRef, LinkRec>,
    /// Live links that carried a peer's wants before a newer link to the
    /// peer took over: when one closes, the wants sent on it are asked again.
    carried: HashMap<LinkHandle, PeerRef>,
    /// Gate ticket to the serve core's ticket.
    piece_tickets: HashMap<u64, u64>,
    /// Pieces waiting for a gate ticket.
    waiting_pieces: VecDeque<(LinkHandle, u64, BlobFrame)>,
    /// The stream writer of each part served to a peer that reads streams.
    serve_streams: HashMap<(LinkHandle, u32), mpsc::Sender<StreamPiece>>,
    hosts: HashMap<RowId, Host>,
    scanning: bool,
    /// The owed scan's bound and interval.
    owed_max: Option<u64>,
    owed_every_ms: u64,
    /// When the last owed scan started.
    owed_last_ms: Option<u64>,
    /// When the store's changes were last read, and when those since are due
    /// to be, if there are any (`STORE_CHANGE_GAP_MS`).
    changed_last_ms: Option<u64>,
    changed_due_ms: Option<u64>,
    /// When the node is told of the receipts this plane wrote, if it wrote any.
    tell_write_at: Option<u64>,
    /// Tells the node that its store holds a new row.
    on_write: Arc<dyn Fn() + Send + Sync>,
    /// A scan was asked for while one ran or within the interval.
    owed_pending: bool,
    /// Where the next owed scan starts.
    owed_after: Option<RowId>,
    /// The single-blob plans of the pulls running: the digest the gates are
    /// asked about and the file's declared whole size.
    plans: HashMap<RowId, PlanMemo>,
    /// Wants held back by a receive gate that waits, by holder and row.
    gated: HashMap<(PeerRef, RowId), BlobFrame>,
    /// Receive-gate asks in flight, by holder and row.
    gating: HashMap<(PeerRef, RowId), Asking>,
    /// Asks that were out when the store's mark moved: the answer that comes
    /// back was computed before the change, so a wait or a pending refusal in
    /// it is asked again at once rather than parked for a mark already spent.
    stale: std::collections::HashSet<(PeerRef, RowId)>,
    /// Receipts being produced, by blob and state.
    receipts_inflight: std::collections::HashSet<(BlobId, bool)>,
    /// When a `here` was last drafted for a blob.
    receipt_at: HashMap<BlobId, u64>,
    /// Blobs this node signed `here` for, with their file rows.
    receipted: std::collections::BTreeMap<BlobId, RowId>,
    last_cut_scan_ms: Option<u64>,
    cutting: bool,
    events: mpsc::Sender<BlobEvent>,
    /// The disclosure-set fetches (CC 2.6.1.10).
    disc: DiscPlane,
    /// Sets being sent, piece by piece, each piece through the pacer on a
    /// gate ticket as a blob piece is.
    disc_out: HashMap<(LinkHandle, u32), DiscSend>,
    /// Fetches waiting for a gate ticket.
    disc_waiting: VecDeque<(LinkHandle, u32)>,
    /// The gate ticket of each disclosure piece in flight.
    disc_tickets: HashMap<u64, (LinkHandle, u32)>,
    /// When each holder of a row was first found to lack a receipt, since the
    /// row's pull last kept a blob.
    pending_since: HashMap<(PeerRef, RowId), u64>,
}

#[derive(Clone, Copy)]
struct PlanMemo {
    chunks: u32,
    /// The file row's size (its stored bytes): what the gates and the shaped
    /// tier's bound read.
    stored_len: u64,
}

/// A receive-gate ask in flight.
struct Asking {
    /// The wants it is about.
    tags: Vec<u32>,
    /// Wants that arrived since.
    next: Option<BlobFrame>,
}

/// The receive gate's answer for the blobs of one `Want`, each for itself: a
/// holder's receipt for a file's manifest says nothing of its chunks. A blob
/// in neither set waits on something else.
#[derive(Default)]
struct GateAnswer {
    /// The gate's word for a blob that may never move: the pull ends.
    refused: Option<RefusalName>,
    /// These may be asked of the holder.
    go: std::collections::BTreeSet<BlobId>,
    /// The holder's receipt for these is not held, or not proven.
    no_receipt: std::collections::BTreeSet<BlobId>,
    /// The gate's word for the first of `no_receipt`.
    word: String,
    /// The store could not answer for one: a wait, never a refusal.
    unanswered: bool,
}

enum Job {
    Ask {
        ask: u32,
        peer: PeerRef,
        row: RowId,
        id: BlobId,
        shaped: bool,
    },
    GateReceive {
        to: PeerRef,
        row: RowId,
        ids: Vec<BlobId>,
        whole: u64,
        shaped: bool,
        frame: BlobFrame,
    },
    Receipt {
        row: RowId,
        id: BlobId,
        state: ReceiptState,
    },
    CutScan {
        items: Vec<(RowId, BlobId)>,
    },
    Read {
        read: u32,
        id: BlobId,
        from: u32,
        len: u32,
    },
    Plan(RowId),
    Chunks {
        row: RowId,
        from_seq: u32,
        limit: u32,
    },
    Holders {
        row: RowId,
        /// The attributed linked peers, the candidates when the store cannot
        /// list the holders.
        linked: Vec<PeerRef>,
        /// This node's own name.
        me: PeerRef,
    },
    Has {
        row: RowId,
        ids: Vec<BlobId>,
    },
    Adopt {
        batch: u32,
        row: RowId,
        items: Vec<AdoptItem>,
        /// The gate, when the file is one blob: its digest, whole size and
        /// whether each item's sender link is shaped.
        gate: Option<AdoptGate>,
    },
    Owed {
        after: Option<RowId>,
        max_size: Option<u64>,
    },
    DiscServe {
        link: LinkHandle,
        tag: u32,
        peer: PeerRef,
        row: RowId,
    },
    DiscPut {
        peer: PeerRef,
        row: RowId,
        set: Vec<Vec<u8>>,
    },
}

struct AdoptGate {
    /// The file is several chunks (a manifest was kept first).
    chunked: bool,
    whole: u64,
    shaped: Vec<bool>,
}

/// What the receive gate is asked for a blob written to the store as it
/// arrives.
struct ReceiveGate {
    /// The file is several chunks (a manifest was kept first).
    chunked: bool,
    link: BlobLink,
}

/// A blob arriving from one sender.
struct Arriving {
    row: RowId,
    id: BlobId,
    total: u32,
    from: PeerRef,
    /// `None`: the row's plan is not known here, and no gate is asked.
    gate: Option<ReceiveGate>,
}

/// What the wire hands a receiver's task.
enum Received {
    /// The next bytes, in order.
    Bytes(Arc<[u8]>),
    /// Every byte was handed on.
    All,
}

/// What the receive gate says to keeping `blob`'s bytes; `None`: go.
async fn receive_gate(
    store: &dyn StorePort,
    count: &CountFn,
    blob: &Arriving,
) -> Option<AdoptOutcome> {
    let g = blob.gate.as_ref()?;
    match ask_gate(count, || {
        store.may_receive_blob(&blob.from, &blob.row, &blob.id, &g.link)
    })
    .await
    {
        Ok(v) => match counted(v, count) {
            BlobVerdict::Go => None,
            BlobVerdict::Wait(_) => Some(AdoptOutcome::Defer {
                retry_after_ms: GATE_RETRY_MS,
            }),
            BlobVerdict::Refuse(name) => Some(AdoptOutcome::Refused {
                retryable: receipt_pending(&name.0),
                name,
            }),
        },
        Err(()) => Some(AdoptOutcome::Defer {
            retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
        }),
    }
}

/// Write one arriving blob to the store: the store's begin, each run of
/// bytes as it comes, and at the end the receive gate and the store's finish.
/// The gate is asked once here, when every byte is in: it was asked before
/// the want went out, and each ask is a reading of the store. The answer is
/// the store's, or the gate's where it does not pass; `None` when the wire
/// gave the blob up (its queue closed). Nothing is held here but the bytes
/// not yet written.
async fn receive_blob(
    store: &dyn StorePort,
    count: &CountFn,
    blob: &Arriving,
    mut pieces: mpsc::UnboundedReceiver<Received>,
    idle: Duration,
) -> Option<AdoptOutcome> {
    let later = AdoptOutcome::Defer {
        retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
    };
    let chunked = blob.gate.as_ref().map(|g| g.chunked);
    // Counted as the file's blob or a chunk of it. A manifest never comes
    // this way, so with no plan known nothing is counted.
    let said = |o: AdoptOutcome| {
        if chunked.is_some() {
            chunk_token(&o, chunked, count);
        }
        Some(o)
    };
    let begun = store
        .receive_begin(&blob.row, &blob.id, blob.total, &blob.from)
        .await;
    let mut receiving = match begun {
        Ok(ReceiveBegun::Open(r)) => r,
        Ok(ReceiveBegun::Decided(o)) => return said(o),
        Err(_) => {
            count(STORE_WAIT);
            return Some(later);
        }
    };
    loop {
        let next = match tokio::time::timeout(idle, pieces.recv()).await {
            Ok(Some(n)) => n,
            Ok(None) => {
                store.receive_abort(receiving).await;
                return None;
            }
            Err(_) => {
                count(RECEIVER_IDLE);
                store.receive_abort(receiving).await;
                return Some(later);
            }
        };
        match next {
            Received::Bytes(bytes) => match store.receive_write(&mut receiving, &bytes).await {
                Ok(true) => {}
                Ok(false) => {
                    // More than the blob's stated length: not its bytes.
                    store.receive_abort(receiving).await;
                    return said(AdoptOutcome::Mismatch);
                }
                Err(_) => {
                    count(STORE_WAIT);
                    store.receive_abort(receiving).await;
                    return Some(later);
                }
            },
            Received::All => {
                // Asked now that the bytes are here: what the gate does not
                // pass is not kept.
                if let Some(no) = receive_gate(store, count, blob).await {
                    store.receive_abort(receiving).await;
                    return Some(no);
                }
                if let Ok(o) = store.receive_finish(receiving).await {
                    return said(o);
                }
                count(STORE_WAIT);
                return Some(later);
            }
        }
    }
}

fn wait_unavailable() -> WaitKind {
    WaitKind::Other(Arc::from(STORE_UNAVAILABLE))
}

/// One line for a pull that gets nothing: counts and states, no peer.
fn log_stuck(s: &crate::blob::pull::PullStuck) {
    tracing::info!(
        why = crate::blob::pull::PULL_STUCK,
        row = %hex::encode(&s.row.0[..4]),
        quiet_ms = s.quiet_ms,
        fetching_list = s.fetching_list,
        store_asks = s.store_asks,
        stored = s.stored,
        unstored = s.unstored,
        asked = s.asked,
        held = s.held,
        unasked = s.unasked,
        holders = s.holders,
        linked = s.linked,
        receipted = s.receipted,
        retired = s.retired,
        usable = s.usable,
        "blob pull: nothing has come for a while"
    );
}

fn is_wait(e: &PortError) -> bool {
    matches!(e, PortError::Unavailable(_) | PortError::Corrupt(_))
}

impl BlobWireTask {
    /// Park the task's timer while `quiet` is true (the node is suspended).
    pub fn set_quiet(&mut self, quiet: watch::Receiver<bool>) {
        self.quiet = quiet;
    }

    /// `f` is called after this plane wrote rows of its own, at most once per
    /// `STORE_CHANGE_GAP_MS`: the node tells its other planes.
    pub fn set_on_write(&mut self, f: Arc<dyn Fn() + Send + Sync>) {
        self.on_write = f;
    }

    /// Run until shutdown. When it returns, no job of this wire is left: a
    /// job asks the store, and one that outlived the wire would still ask it
    /// after the node was told to stop.
    pub async fn run(mut self) {
        self.run_until_stopped().await;
        self.jobs.shutdown().await;
        // A receiver holds a file open in the store: it ends here too.
        self.receiving.shutdown().await;
    }

    async fn run_until_stopped(&mut self) {
        let mut owed_hold = self.owed_hold.clone();
        let mut owed_hold_live = true;
        let held = *owed_hold.borrow_and_update();
        self.owed_hold_set(held);
        // The first scan: rows the store says are owed.
        self.start_owed_scan(true);
        let mut watch_quiet = self.quiet.clone();
        let mut quiet_live = true;
        loop {
            let receipt_due = self
                .pending_since
                .iter()
                // With no want held for it, a holder has no deadline to meet.
                .filter(|(k, _)| self.gated.contains_key(*k))
                .map(|(_, t)| t.saturating_add(RECEIPT_PENDING_DEADLINE_MS))
                .min();
            let due = [
                self.pull.poll_timeout(),
                self.disc.next_deadline(),
                receipt_due,
                self.owed_due(),
                self.changed_due_ms,
                self.tell_write_at,
            ]
            .into_iter()
            .flatten()
            .min();
            let sleep = due.map_or(Duration::from_hours(1), |at| {
                Duration::from_millis(at.saturating_sub(self.clock.now_ms()))
            });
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
                r = owed_hold.changed(), if owed_hold_live => {
                    owed_hold_live = r.is_ok();
                    let on = *owed_hold.borrow_and_update();
                    self.owed_hold_set(on);
                }
                r = watch_quiet.changed(), if quiet_live => {
                    if r.is_err() {
                        quiet_live = false;
                    } else if !*watch_quiet.borrow_and_update() {
                        self.resumed();
                    }
                }
                () = crate::mesh::pressure::sleep_unless_quiet(sleep, &self.quiet) => {
                    // The timer and the wake are both ready on a resume (the
                    // deadline ran out while asleep), and `select!` takes
                    // either first. The wake is taken here if it has not been
                    // yet, so no deadline is read before its clock restarts.
                    if quiet_live && self.take_wake(&mut watch_quiet) {
                        continue;
                    }
                    // What has already arrived is applied before any clock
                    // is read: a piece waiting in the inbox is an answer, so
                    // its want is not silent (CIRISEdge#1125).
                    self.drain_inbox();
                    // A want held at the receive gate is not silence.
                    for ((peer, row), tags) in self.wants_not_sent() {
                        let o = self.pull_in(PullIn::Touch {
                            peer,
                            row,
                            tags: &tags,
                        });
                        self.run_pull(o);
                    }
                    // Nor is a want whose holder's stream is open here asked
                    // again at that holder.
                    let open = self.streams_open();
                    let o = self.pull_in(PullIn::InStream { open: &open });
                    self.run_pull(o);
                    let outs = self.pull_in(PullIn::Tick);
                    self.run_pull(outs);
                    for _ in self.disc.expire(self.clock.now_ms()) {
                        self.count(TOKEN_FETCH_TIMEOUT);
                    }
                    self.expire_pending();
                    self.reask_gated();
                    self.store_work_due();
                }
            }
            // The same for an answer that arrived with the wake: the clocks
            // restart before any handler reads a pending deadline.
            if quiet_live {
                self.take_wake(&mut watch_quiet);
            }
            while let Some(i) = self.local.pop_front() {
                self.handle(i);
            }
            // A shed note asks for its want's hole from the bytes held, so
            // every frame that arrived before the shed is applied first.
            self.drain_inbox();
            self.take_shed();
            self.pump_jobs();
        }
    }

    /// Apply every input already in the inbox (at most its capacity, so a
    /// flood cannot hold the task here), and what each one queues locally.
    ///
    /// CIRISEdge#1125: the pull's holes and silences were read from the book
    /// while up to an inbox of received pieces still waited behind the one
    /// input the turn took. A starved receiver whose stream's last piece was
    /// shed asked for its hole from bytes it already had queued, so the
    /// re-sent stream came in behind a full inbox and was shed again, round
    /// after round; and the silence tick read a want as quiet whose pieces
    /// were waiting to be read, which restarts the holder's serve.
    fn drain_inbox(&mut self) {
        for _ in 0..self.rx.max_capacity() {
            let Ok(i) = self.rx.try_recv() else {
                break;
            };
            self.local.push_back(i);
            while let Some(j) = self.local.pop_front() {
                self.handle(j);
            }
        }
    }

    fn count(&self, t: &'static str) {
        (self.count)(t);
    }

    /// The wants a holder has a piece stream open for to this node now.
    fn streams_open(&self) -> Vec<(PeerRef, u32)> {
        let g = self
            .streams_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.keys().cloned().collect()
    }

    /// Hand the pieces the inbox shed to the puller: a want whose shed piece
    /// was its stream's last asks for its hole now, not at silence.
    fn take_shed(&mut self) {
        let notes: Vec<((PeerRef, u32), bool)> = {
            let mut g = self
                .shed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.drain().collect()
        };
        for ((from, tag), reached_end) in notes {
            let p = self.pull_in(PullIn::Shed {
                from,
                tag,
                reached_end,
            });
            self.run_pull(p);
        }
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

    #[allow(clippy::too_many_lines)] // one match over the inputs
    fn handle(&mut self, input: BlobIn) {
        match input {
            BlobIn::Frame { link, peer, frame } => self.frame(link, &peer, frame, false),
            BlobIn::StreamPiece {
                link,
                peer,
                frame,
                room,
            } => {
                // Its place is free once it is out of the inbox.
                drop(room);
                self.frame(link, &peer, frame, true);
            }
            BlobIn::LinkUp { link, peer, facts } => {
                let rec = LinkRec {
                    link,
                    shaped: facts.shaped,
                    facts,
                };
                let new_peer = !self.link_of.contains_key(&peer);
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
                    if let Some(old) = self.link_of.insert(peer.clone(), rec) {
                        // The old link may still carry wants of this peer
                        // until it closes (a fold closes one of the two).
                        if old.link != link && self.links.contains_key(&old.link) {
                            self.carried.insert(old.link, peer.clone());
                        }
                    }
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
                // A peer that just linked may hold what this node is owed:
                // one scan at once, outside the interval.
                if new_peer {
                    self.start_owed_scan(true);
                }
            }
            BlobIn::LinkDown { link, peer } => self.link_down(link, peer),
            BlobIn::StoreChanged => {
                // Cleared before the read: a change after this is a new mark.
                self.mark_queued
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                if self
                    .file_came
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    self.ask_early_scan();
                }
                self.store_moved();
            }
            BlobIn::ServeAnswer { ask, may } => {
                let s = self.serve_in(ServeIn::Answer { ask, may });
                self.run_serve(s);
            }
            BlobIn::ServeRead { read, part } => {
                let s = self.serve_in(ServeIn::Read { read, part });
                self.run_serve(s);
            }
            BlobIn::Plan { row, step } => {
                if let PlanStep::Ready(head) = &step {
                    self.plans.insert(
                        row,
                        PlanMemo {
                            chunks: head.chunks,
                            stored_len: head.stored_len,
                        },
                    );
                }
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
            BlobIn::Holders {
                row,
                answer,
                receipted,
            } => {
                let listed = match &answer {
                    Holders::Peers(l) if receipted => l.clone(),
                    _ => Vec::new(),
                };
                let p = self.pull_in(PullIn::Holders { row, answer });
                self.run_pull(p);
                if !listed.is_empty() {
                    let p = self.pull_in(PullIn::Receipted {
                        row,
                        peers: &listed,
                    });
                    self.run_pull(p);
                }
            }
            BlobIn::Has { row, held } => {
                let p = self.pull_in(PullIn::Has { row, held });
                self.run_pull(p);
            }
            BlobIn::Adopted {
                batch,
                outcomes,
                kept,
            } => {
                // A word the receive gate refused with ends the pull by name.
                let p = self.pull_in(PullIn::Adopted { batch, outcomes });
                self.run_pull(p);
                // The bytes verified and are kept: the node holds a copy, so
                // it signs its own `here`.
                for (row, sha) in kept {
                    // The pull moves: a holder it waits on has time again.
                    self.pending_since.retain(|(_, r), _| *r != row);
                    self.want_receipt(row, sha, ReceiptState::Here);
                }
            }
            BlobIn::Stored {
                recv,
                outcome,
                kept,
            } => {
                self.receivers.remove(&recv);
                while self.receiving.try_join_next().is_some() {}
                let p = self.pull_in(PullIn::Stored { recv, outcome });
                self.run_pull(p);
                // The store checked the bytes and keeps them: the node holds
                // a copy, so it signs its own `here`.
                if let Some((row, sha)) = kept {
                    self.pending_since.retain(|(_, r), _| *r != row);
                    self.want_receipt(row, sha, ReceiptState::Here);
                }
            }
            BlobIn::OwnReceiptWanted { ask, row, id, may } => {
                self.want_receipt(row, id, ReceiptState::Here);
                let s = self.serve_in(ServeIn::Answer { ask, may });
                self.run_serve(s);
            }
            BlobIn::ReceiveGate {
                to,
                row,
                frame,
                answer,
            } => self.receive_gate_answer(&to, row, &frame, answer),
            BlobIn::ReceiptDone {
                row,
                sha,
                state,
                made,
            } => self.receipt_done(row, sha, state, made),
            BlobIn::CutScanned { gone, wrote } => {
                self.cutting = false;
                if wrote {
                    self.note_write();
                }
                for (_, sha) in gone {
                    self.receipted.remove(&sha);
                }
            }
            BlobIn::PieceSent { ticket } => self.sent_to_serve(ticket),
            BlobIn::DiscAsk { row, reply } => {
                let n = self.disc_ask(row);
                let _ = reply.send(n);
            }
            BlobIn::DiscServed {
                link,
                tag,
                set,
                wait,
            } => self.disc_served(link, tag, set, wait),
            BlobIn::DiscSent { link, tag, whole } => {
                self.disc.serve_done(link, tag);
                if whole {
                    self.count(TOKEN_FETCH_SERVED);
                }
            }
            BlobIn::DiscKept { peer, row, result } => match result {
                Ok(SetKept::Kept { .. }) => self.count(TOKEN_SET_KEPT),
                // Not yet: this node cannot tell the sender's place in the
                // row's audience, or has not read the row. The store keeps
                // the set until it can.
                Ok(SetKept::NotInAudience | SetKept::NoRow) => self.count(TOKEN_SET_WAITS),
                Ok(_) => {
                    // Never retried from this presenter for this row.
                    self.count(TOKEN_SET_REFUSED);
                    self.disc.note_refused(&peer, &row);
                }
                Err(()) => self.count(TOKEN_FETCH_STORE_WAIT),
            },
            BlobIn::PeerUnreachable { peer } => {
                let p = self.pull_in(PullIn::Link { peer, up: None });
                self.run_pull(p);
            }
            BlobIn::Owed { rows, next } => {
                self.scanning = false;
                if std::mem::take(&mut self.early_runs) && rows.is_empty() {
                    self.early_taken = OWED_EARLY_MAX;
                }
                if self.owed_held {
                    // Held since the scan began: the rows are still owed, and
                    // the scan after the release reads them again.
                    return;
                }
                self.owed_after = next;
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
        // The writers of this link's streams end with their queues.
        self.serve_streams.retain(|(l, _), _| *l != link);
        for _ in self.disc.link_down(link) {
            self.count(TOKEN_FETCH_TIMEOUT);
        }
        // A link a newer one took over closed (the loser of a fold): the
        // holder dropped what it served on it, so the wants sent on it are
        // released and asked again on the live link now.
        if let Some(p) = self.carried.remove(&link) {
            if let Some(rec) = self.link_of.get(&p).copied().filter(|r| r.link != link) {
                self.count(REWANT_LINK_FOLDED);
                let out = self.pull_in(PullIn::Link {
                    peer: p.clone(),
                    up: None,
                });
                self.run_pull(out);
                let out = self.pull_in(PullIn::Link {
                    peer: p,
                    up: Some(rec.facts),
                });
                self.run_pull(out);
            }
        }
        let s = self.serve_in(ServeIn::Link { link, up: None });
        self.run_serve(s);
        self.waiting_pieces.retain(|(l, _, _)| *l != link);
        self.disc_waiting.retain(|(l, _)| *l != link);
        self.disc_out.retain(|(l, _), _| *l != link);
        self.disc_tickets.retain(|_, (l, _)| *l != link);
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

    /// `stream`: it came on a stream of the link, not as a frame of its own.
    fn frame(&mut self, link: LinkHandle, peer: &PeerRef, frame: BlobFrame, stream: bool) {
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
                    stream,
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
            BlobFrame::DiscFetch { tag, row_id } => match self.disc.on_fetch(link, tag) {
                Serve::Ask => self.job(Job::DiscServe {
                    link,
                    tag,
                    peer: peer.clone(),
                    row: RowId(row_id.0),
                }),
                Serve::Shed => {
                    self.count(TOKEN_FETCH_SHED);
                    self.send_link(link, BlobFrame::DiscMiss { tag });
                }
            },
            BlobFrame::DiscPiece {
                tag,
                offset,
                total,
                bytes,
            } => match self
                .disc
                .on_piece(self.clock.now_ms(), link, tag, offset, total, &bytes)
            {
                Piece::More | Piece::Unknown => {}
                Piece::Done { peer, row, set } => self.job(Job::DiscPut { peer, row, set }),
                Piece::Bad { peer, row } => {
                    self.count(TOKEN_FETCH_BAD);
                    self.disc.note_refused(&peer, &row);
                }
            },
            BlobFrame::DiscMiss { tag } => {
                if self.disc.on_miss(link, tag).is_some() {
                    self.count(TOKEN_FETCH_MISSED);
                }
            }
        }
    }

    /// The host asked for `row`'s set: send a fetch on each of up to
    /// [`MAX_FETCH_PEERS`] unshaped links to distinct peers.
    fn disc_ask(&mut self, row: RowId) -> u32 {
        let mut cands: Vec<(u8, LinkHandle, PeerRef, usize)> = self
            .links
            .iter()
            .filter(|(_, (_, rec))| !rec.shaped)
            .map(|(l, (p, rec))| (rec.facts.path_rank, *l, p.clone(), rec.facts.piece_max))
            .collect();
        if cands.is_empty() {
            self.count(TOKEN_FETCH_NO_BULK_LINK);
            return 0;
        }
        cands.sort_by_key(|(rank, l, _, _)| (*rank, l.0));
        let mut asked: Vec<PeerRef> = Vec::new();
        for (_, link, peer, _) in cands {
            if asked.len() >= MAX_FETCH_PEERS {
                break;
            }
            if asked.contains(&peer)
                || self.disc.was_refused(&peer, &row)
                || self.disc.is_pending(&peer, &row)
            {
                continue;
            }
            let Some(tag) = self.disc.begin(self.clock.now_ms(), link, &peer, row) else {
                continue;
            };
            self.count(TOKEN_FETCH_SENT);
            self.send_link(
                link,
                BlobFrame::DiscFetch {
                    tag,
                    row_id: crate::mesh::frame::RowId(row.0),
                },
            );
            asked.push(peer);
        }
        u32::try_from(asked.len()).unwrap_or(u32::MAX)
    }

    /// The store answered a fetch served here.
    fn disc_served(&mut self, link: LinkHandle, tag: u32, set: Option<Vec<u8>>, wait: bool) {
        let (Some(bytes), true, Some(piece_max)) = (
            set,
            self.hub.out(link).is_some(),
            self.links.get(&link).map(|(_, r)| r.facts.piece_max),
        ) else {
            // One answer for every case, a store that could not say yet
            // included: the asker retries within its bound.
            self.count(if wait {
                TOKEN_FETCH_STORE_WAIT
            } else {
                TOKEN_FETCH_REFUSED
            });
            self.disc.serve_done(link, tag);
            self.send_link(link, BlobFrame::DiscMiss { tag });
            return;
        };
        let piece = piece_max.clamp(1, crate::blob::wire::MAX_PIECE_LEN);
        let Ok(total) = u32::try_from(bytes.len()) else {
            self.disc.serve_done(link, tag);
            self.send_link(link, BlobFrame::DiscMiss { tag });
            return;
        };
        self.disc_out.insert(
            (link, tag),
            DiscSend {
                bytes: Arc::from(bytes),
                total,
                offset: 0,
                piece,
            },
        );
        self.disc_pump(link, tag);
    }

    /// Offer the next piece of a set to the pacer on a gate ticket, or wait
    /// for one. One piece is out at a time per fetch.
    fn disc_pump(&mut self, link: LinkHandle, tag: u32) {
        let Some(send) = self.disc_out.get(&(link, tag)) else {
            return;
        };
        let end = (send.offset + send.piece).min(send.bytes.len());
        let Some(chunk) = send.bytes.get(send.offset..end) else {
            self.disc_finish(link, tag, false);
            return;
        };
        let frame = Frame::Blob(BlobFrame::DiscPiece {
            tag,
            offset: u32::try_from(send.offset).unwrap_or(u32::MAX),
            total: send.total,
            bytes: Arc::from(chunk),
        });
        let Some(gate_ticket) = self.gate.try_acquire(link) else {
            self.count(GATE_WAIT);
            if !self.disc_waiting.contains(&(link, tag)) {
                self.disc_waiting.push_back((link, tag));
            }
            return;
        };
        let Ok(encoded) = frame.encode() else {
            self.gate.release(gate_ticket);
            self.disc_finish(link, tag, false);
            return;
        };
        let unit = Queued::new(Class::Blob, link, Arc::from(encoded), Lane::Channel, None)
            .with_ticket(gate_ticket);
        self.disc_tickets.insert(gate_ticket, (link, tag));
        if self.pacer.offer(unit).is_err() {
            self.disc_tickets.remove(&gate_ticket);
            self.count(PACER_REFUSED);
            self.disc_finish(link, tag, false);
        }
    }

    fn disc_finish(&mut self, link: LinkHandle, tag: u32, whole: bool) {
        self.disc_out.remove(&(link, tag));
        self.local.push_back(BlobIn::DiscSent { link, tag, whole });
    }

    /// A disclosure piece left the pacer (or was dropped).
    fn disc_piece_done(&mut self, link: LinkHandle, tag: u32, sent: bool) {
        if !sent {
            self.disc_finish(link, tag, false);
            return;
        }
        let Some(out) = self.disc_out.get_mut(&(link, tag)) else {
            return;
        };
        out.offset = (out.offset + out.piece).min(out.bytes.len());
        if out.offset >= out.bytes.len() {
            self.disc_finish(link, tag, true);
        } else {
            self.disc_pump(link, tag);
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
            Cmd::Cancel { row } => self.cancel_pull(row),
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

    /// Scan the store's owed list: at most once per interval, a store
    /// change inside it coalesced into one scan when it is up; `now` (the
    /// first scan, a link-up) runs at once unless one is running. Each scan
    /// reads from where the last stopped.
    fn start_owed_scan(&mut self, now: bool) {
        if self.owed_held {
            return;
        }
        let at = self.clock.now_ms();
        let early = self
            .owed_last_ms
            .is_some_and(|last| at.saturating_sub(last) < self.owed_every_ms);
        if self.scanning || (early && !now) {
            if !self.owed_pending {
                self.count(OWED_SCAN_COALESCED);
            }
            self.owed_pending = true;
            return;
        }
        self.scanning = true;
        self.owed_pending = false;
        self.owed_last_ms = Some(at);
        self.early_runs = self.early_due();
        if self.early_runs {
            self.early_at = None;
            self.count(OWED_SCAN_EARLY);
        }
        self.count(OWED_SCAN_RAN);
        self.job(Job::Owed {
            after: self.owed_after,
            max_size: self.owed_max,
        });
    }

    /// The host holds the owed pulls back, or lets them go on
    /// ([`Blobs::hold_owed`]).
    fn owed_hold_set(&mut self, on: bool) {
        if on == self.owed_held {
            return;
        }
        self.owed_held = on;
        self.count(if on { OWED_HOLD_ON } else { OWED_HOLD_OFF });
        if !on {
            self.start_owed_scan(true);
            return;
        }
        self.owed_pending = false;
        self.early_at = None;
        // The scan after the release reads the list from its start: the pulls
        // ended here are behind where the last scan stopped.
        self.owed_after = None;
        let rows = self.pull.owed();
        tracing::info!(
            why = OWED_PULL_HELD,
            pulls = rows.len(),
            "blob pull: the host holds the pulls it did not ask for"
        );
        for row in rows {
            self.count(OWED_PULL_HELD);
            self.cancel_pull(row);
        }
    }

    /// The store's mark moved: the parked pulls, the held wants, the owed list
    /// and the cut files are read again, at once or when the gap is up.
    fn store_moved(&mut self) {
        let now = self.clock.now_ms();
        self.changed_due_ms = self
            .changed_last_ms
            .map(|last| last.saturating_add(STORE_CHANGE_GAP_MS))
            .filter(|due| *due > now);
        if self.changed_due_ms.is_some() {
            return;
        }
        self.changed_last_ms = Some(now);
        let p = self.pull_in(PullIn::StoreChanged);
        self.run_pull(p);
        self.start_owed_scan(false);
        self.reask_gated();
        self.start_cut_scan();
    }

    /// Whether the early scan's time is up.
    fn early_due(&self) -> bool {
        self.early_at.is_some_and(|at| at <= self.clock.now_ms())
    }

    /// A file row came: one early scan, unless this interval had its share.
    /// None while the host holds owed pulls back: the release scans at once.
    fn ask_early_scan(&mut self) {
        if self.owed_held {
            return;
        }
        let now = self.clock.now_ms();
        if now.saturating_sub(self.early_since) >= self.owed_every_ms {
            self.early_since = now;
            self.early_taken = 0;
        }
        if self.early_at.is_none() && self.early_taken < OWED_EARLY_MAX {
            self.early_taken += 1;
            self.early_at = Some(now.saturating_add(OWED_EARLY_MS));
        }
    }

    /// The plane wrote a row of its own: the node is told when the gap is up,
    /// once for every row written until then.
    fn note_write(&mut self) {
        if self.tell_write_at.is_none() {
            self.tell_write_at = Some(self.clock.now_ms().saturating_add(STORE_CHANGE_GAP_MS));
        }
    }

    /// The work on the store whose time is up.
    fn store_work_due(&mut self) {
        if self
            .tell_write_at
            .is_some_and(|at| at <= self.clock.now_ms())
        {
            self.tell_write_at = None;
            (self.on_write)();
        }
        if self
            .changed_due_ms
            .is_some_and(|at| at <= self.clock.now_ms())
        {
            self.store_moved();
        }
        if self.owed_due().is_some_and(|at| at <= self.clock.now_ms()) {
            let early = self.early_due();
            self.start_owed_scan(early);
        }
    }

    /// When the next owed scan is due, if one is: a coalesced one at the end
    /// of the interval, or the early one a file row asked for.
    fn owed_due(&self) -> Option<u64> {
        if self.scanning {
            return None;
        }
        let regular = self.owed_pending.then(|| {
            self.owed_last_ms
                .map_or(0, |l| l.saturating_add(self.owed_every_ms))
        });
        regular.into_iter().chain(self.early_at).min()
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
        let host = self.events.clone();
        self.jobs.spawn(async move {
            let out = run_job(store, j, &count, &host).await;
            let _ = tx.send(out).await;
        });
    }

    // ---- executing the books' outputs

    fn run_serve(&mut self, outs: Vec<ServeOut>) {
        for o in outs {
            match o {
                ServeOut::AskMayServe { ask, peer, row, id } => {
                    let shaped = self.link_of.get(&peer).is_some_and(|r| r.shaped);
                    self.job(Job::Ask {
                        ask,
                        peer,
                        row: RowId(row.0),
                        id,
                        shaped,
                    });
                }
                ServeOut::Read {
                    read,
                    id,
                    from,
                    len,
                } => self.job(Job::Read {
                    read,
                    id,
                    from,
                    len,
                }),
                ServeOut::Offer {
                    link,
                    ticket,
                    frame,
                } => self.offer(link, ticket, frame),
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

    /// A piece for a peer that reads streams goes on the stream of its part,
    /// off the Channel and past the pacer: the link layer orders streams by
    /// rank. Every other piece goes as a frame.
    fn offer(&mut self, link: LinkHandle, ticket: u64, frame: BlobFrame) {
        let BlobFrame::Piece {
            tag,
            offset,
            total,
            bytes,
        } = &frame
        else {
            return self.offer_piece(link, ticket, frame);
        };
        let Some(port) = self.hub.stream_port(link) else {
            return self.offer_piece(link, ticket, frame);
        };
        let key = (link, *tag);
        let last = u64::from(*offset) + bytes.len() as u64 >= u64::from(*total);
        let mut piece = StreamPiece {
            ticket,
            offset: *offset,
            total: *total,
            bytes: Arc::clone(bytes),
        };
        if let Some(tx) = self.serve_streams.get(&key) {
            match tx.try_send(piece) {
                Ok(()) => {
                    self.count(STREAM_PIECE_OUT);
                    if last {
                        self.serve_streams.remove(&key);
                    }
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Its order would be lost on another stream: dropped, and
                    // the puller asks again.
                    self.count(STREAM_QUEUE_FULL);
                    self.local.push_back(BlobIn::PieceSent { ticket });
                    return;
                }
                // The writer ended (no piece for a while): a new one.
                Err(mpsc::error::TrySendError::Closed(p)) => piece = p,
            }
        }
        if self.serve_streams.len() >= 64 {
            self.serve_streams.retain(|_, tx| !tx.is_closed());
        }
        let (tx, rx) = mpsc::channel(STREAM_PIECES_QUEUED);
        // The queue is new and holds one.
        let _ = tx.try_send(piece);
        self.count(STREAM_PIECE_OUT);
        if !last {
            self.serve_streams.insert(key, tx);
        }
        tokio::spawn(serve_stream(
            port,
            *tag,
            rx,
            self.tx.clone(),
            Arc::clone(&self.count),
        ));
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
        } else {
            self.count(PIECE_FRAMED);
        }
    }

    fn sent_to_serve(&mut self, ticket: u64) {
        let s = self.serve_in(ServeIn::Sent { ticket });
        self.run_serve(s);
    }

    fn piece_done(&mut self, d: PaceDone) {
        if matches!(d, PaceDone::Dropped { .. }) {
            // A piece the pacer did not send (its link closed, or it went
            // stale): counted by name; the puller asks again on silence.
            self.count(PIECE_DROPPED);
        }
        let (PaceDone::Sent { ticket } | PaceDone::Dropped { ticket, .. }) = d;
        let sent = matches!(d, PaceDone::Sent { .. });
        if let Some((link, tag)) = self.disc_tickets.remove(&ticket) {
            self.disc_piece_done(link, tag, sent);
        }
        if let Some(serve_ticket) = self.piece_tickets.remove(&ticket) {
            self.sent_to_serve(serve_ticket);
        }
        // A freed gate ticket may let a waiting piece go.
        let waiting: Vec<_> = self.waiting_pieces.drain(..).collect();
        for (link, t, frame) in waiting {
            self.offer_piece(link, t, frame);
        }
        let disc: Vec<_> = self.disc_waiting.drain(..).collect();
        for (link, tag) in disc {
            self.disc_pump(link, tag);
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
                    let me = self.me.clone();
                    self.job(Job::Holders { row, linked, me });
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
                    self.send_pull_frame(&to, rec, frame);
                }
                PullOut::Adopt { batch, row, items } => {
                    let gate = self.plans.get(&row).map(|m| AdoptGate {
                        chunked: m.chunks > 1,
                        whole: m.stored_len,
                        shaped: items
                            .iter()
                            .map(|i| self.link_of.get(&i.from).is_some_and(|r| r.shaped))
                            .collect(),
                    });
                    self.job(Job::Adopt {
                        batch,
                        row,
                        items,
                        gate,
                    });
                }
                PullOut::Begin {
                    recv,
                    row,
                    id,
                    total,
                    from,
                } => self.begin_receive(recv, row, id, total, from),
                PullOut::Store { recv, bytes } => {
                    if let Some(q) = self.receivers.get(&recv) {
                        let _ = q.send(Received::Bytes(bytes));
                    }
                }
                PullOut::Finish { recv } => {
                    if let Some(q) = self.receivers.get(&recv) {
                        let _ = q.send(Received::All);
                    }
                }
                PullOut::Abort { recv } => {
                    // Its task sees the queue close and gives the blob up.
                    self.receivers.remove(&recv);
                }
                PullOut::Event { row, ev } => self.host_event(row, &ev),
                PullOut::Busy(_) | PullOut::WakeAt(_) => {}
                PullOut::Count(t) => self.count(t),
                PullOut::Stuck(s) => log_stuck(&s),
            }
        }
    }

    /// Start the task that writes one arriving blob to the store. The pull
    /// core hands on at most the blob's stated length, so the task's queue
    /// holds at most one blob.
    fn begin_receive(&mut self, recv: u32, row: RowId, id: BlobId, total: u32, from: PeerRef) {
        while self.receiving.try_join_next().is_some() {}
        if self.receivers.len() >= self.receivers_max {
            self.count(RECEIVERS_FULL);
            self.local.push_back(BlobIn::Stored {
                recv,
                outcome: AdoptOutcome::Defer {
                    retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
                },
                kept: None,
            });
            return;
        }
        let gate = self.plans.get(&row).map(|m| ReceiveGate {
            chunked: m.chunks > 1,
            link: BlobLink {
                shaped: self.link_of.get(&from).is_some_and(|r| r.shaped),
                whole_size: m.stored_len,
            },
        });
        let (q, pieces) = mpsc::unbounded_channel();
        self.receivers.insert(recv, q);
        let store = Arc::clone(&self.store);
        let tx = self.tx.clone();
        let count = Arc::clone(&self.count);
        let idle = self.receiver_idle;
        self.receiving.spawn(async move {
            let blob = Arriving {
                row,
                id,
                total,
                from,
                gate,
            };
            let Some(outcome) = receive_blob(&*store, &count, &blob, pieces, idle).await else {
                return;
            };
            let kept = matches!(outcome, AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld)
                .then_some((row, id));
            let _ = tx
                .send(BlobIn::Stored {
                    recv,
                    outcome,
                    kept,
                })
                .await;
        });
    }

    /// End the pull of `row` by name: the file is over the shaped tier's bound.
    fn end_file_too_large(&mut self, row: RowId) {
        (self.count)(FILE_TOO_LARGE);
        self.end_pull_by_name(row, crate::mesh::shape::book::TOKEN_FILE_TOO_LARGE);
    }

    /// End the pull of `row` with `name` and cancel it.
    fn end_pull_by_name(&mut self, row: RowId, name: &str) {
        if let Some(h) = self.hosts.get(&row) {
            let _ = h.end.send(Some(PullEnd::Refused(RefusalName::new(name))));
            let _ = self.cancel_tx.try_send(Cmd::Cancel { row });
        }
    }

    /// End `row`'s pull and free what it holds here and in the book.
    fn cancel_pull(&mut self, row: RowId) {
        self.forget_pull(row);
        let outs = self.pull_in(PullIn::Cancel { row });
        self.run_pull(outs);
        if let Some(h) = self.hosts.remove(&row) {
            // An end already named (a file over a shaped-only node's bound) is
            // kept: a cancel does not rename it.
            if h.end.borrow().is_none() {
                let _ = h.end.send(Some(PullEnd::Cancelled));
            }
        }
    }

    /// What a pull that ended leaves behind here.
    fn forget_pull(&mut self, row: RowId) {
        self.stale.retain(|(_, r)| *r != row);
        self.plans.remove(&row);
        self.gated.retain(|(_, r), _| *r != row);
        self.gating.retain(|(_, r), _| *r != row);
        self.pending_since.retain(|(_, r), _| *r != row);
    }

    /// Send a pull's frame to its holder: a `Want` for a single-blob file goes
    /// only after the receive gate says `go` (CC: asked before the pull).
    fn send_pull_frame(&mut self, to: &PeerRef, rec: LinkRec, frame: BlobFrame) {
        let BlobFrame::Want { row_id, .. } = &frame else {
            self.send_link(rec.link, frame);
            return;
        };
        let row = RowId(row_id.0);
        let Some(m) = self.plans.get(&row).copied() else {
            // No plan yet: this is the manifest's want. Its digest is not
            // known before it is held, so there is nothing to gate it by.
            self.send_link(rec.link, frame);
            return;
        };
        let key = (to.clone(), row);
        if let Some(a) = self.gating.get_mut(&key) {
            // An ask is in flight: what it is not about is asked next.
            a.next = merge_wants(a.next.take(), Some(frame));
            return;
        }
        self.ask_receive_gate(key, m.stored_len, rec.shaped, frame);
    }

    /// Ask the receive gate about every blob `frame` wants.
    fn ask_receive_gate(
        &mut self,
        key: (PeerRef, RowId),
        whole: u64,
        shaped: bool,
        frame: BlobFrame,
    ) {
        let (to, row) = key.clone();
        self.gating.insert(
            key,
            Asking {
                tags: want_tags(&frame),
                next: None,
            },
        );
        self.job(Job::GateReceive {
            to,
            row,
            ids: want_ids(&frame),
            whole,
            shaped,
            frame,
        });
    }

    /// The receive gate answered for the wants of `frame`. Only a blob it said
    /// `go` for is asked of the holder; the others stay here.
    fn receive_gate_answer(
        &mut self,
        to: &PeerRef,
        row: RowId,
        frame: &BlobFrame,
        answer: GateAnswer,
    ) {
        let key = (to.clone(), row);
        let next = self.gating.remove(&key).and_then(|a| a.next);
        let stale = self.stale.remove(&key);
        if !self.plans.contains_key(&row) {
            // The pull ended while the ask was out.
            return;
        }
        if let Some(name) = answer.refused {
            self.count(refused_token(&name));
            self.end_pull_by_name(row, &name.0);
            // A pull no host holds (owed bytes) ends here too.
            let _ = self.cancel_tx.try_send(Cmd::Cancel { row });
            return;
        }
        // Only what the pull still wants of this holder: the rest moved to
        // another, or is held by now. A want that arrived since is answered
        // here too when it is for a blob this ask was about.
        let asked = want_ids(frame).into_iter().collect();
        let (known, later) = split_wants(next, &asked);
        let wants = merge_wants(self.live_wants(to, frame), known);
        let (go, rest) = split_wants(wants, &answer.go);
        let (no_receipt, held) = split_wants(rest, &answer.no_receipt);
        if let Some(f) = held {
            self.count(if answer.unanswered {
                STORE_WAIT
            } else {
                GATE_WAITED
            });
            self.hold_want(key, f);
        }
        if let Some(f) = go {
            self.count(GATE_GO);
            self.pending_since.remove(&(to.clone(), row));
            self.send_want(to, row, f);
        }
        if let Some(f) = no_receipt {
            self.receipt_waits(to, row, f, &answer.word);
        }
        if let (Some(f), Some(rec)) = (
            later.and_then(|f| self.live_wants(to, &f)),
            self.link_of.get(to).copied(),
        ) {
            self.send_pull_frame(to, rec, f);
        }
        // The mark moved while this ask was out; if the answer parked a want,
        // the mark that would wake it is already spent.
        if stale {
            self.reask_gated();
        }
    }

    /// The wants held back here or being asked about, by holder and row: the
    /// holder was not sent them.
    fn wants_not_sent(&self) -> HashMap<(PeerRef, RowId), Vec<u32>> {
        let mut all: HashMap<(PeerRef, RowId), Vec<u32>> = HashMap::new();
        for (k, f) in &self.gated {
            all.entry(k.clone()).or_default().extend(want_tags(f));
        }
        for (k, a) in &self.gating {
            let tags = all.entry(k.clone()).or_default();
            tags.extend(&a.tags);
            if let Some(f) = &a.next {
                tags.extend(want_tags(f));
            }
        }
        all
    }

    /// The wants of `frame` the pull still has out to `to`; `None`: none.
    fn live_wants(&self, to: &PeerRef, frame: &BlobFrame) -> Option<BlobFrame> {
        let BlobFrame::Want { row_id, wants } = frame else {
            return None;
        };
        let row = RowId(row_id.0);
        let wants: Vec<_> = wants
            .iter()
            .filter(|w| self.pull.want_live(to, w.tag, &row, &w.blob_id))
            .copied()
            .collect();
        (!wants.is_empty()).then_some(BlobFrame::Want {
            row_id: *row_id,
            wants,
        })
    }

    /// Keep `frame` with what is already held back for `key`.
    fn hold_want(&mut self, key: (PeerRef, RowId), frame: BlobFrame) {
        let old = self
            .gated
            .remove(&key)
            .and_then(|f| self.live_wants(&key.0, &f));
        if let Some(f) = merge_wants(old, Some(frame)) {
            self.gated.insert(key, f);
        }
    }

    /// A want the receive gate passed goes to its holder.
    fn send_want(&mut self, to: &PeerRef, row: RowId, frame: BlobFrame) {
        match self.link_of.get(to).copied() {
            Some(rec) if !rec.shaped => {
                let o = self.pull_in(PullIn::GateOpen {
                    peer: to.clone(),
                    row,
                    tags: &want_tags(&frame),
                });
                self.run_pull(o);
                self.send_link(rec.link, frame);
            }
            Some(_) => self.count(ON_SHAPED_LINK),
            None => {
                self.count(SEND_FAILED);
                self.local
                    .push_back(BlobIn::PeerUnreachable { peer: to.clone() });
            }
        }
    }

    /// The gate holds these wants back for the holder's receipts: no byte was
    /// asked for. The pull is told, and takes back what another holder can be
    /// asked for (CIRISEdge#1153); what stays is asked about again when the
    /// store's mark moves. Past the deadline the holder is retired for the row.
    fn receipt_waits(&mut self, to: &PeerRef, row: RowId, frame: BlobFrame, word: &str) {
        let key = (to.clone(), row);
        if !self.pending_since.contains_key(&key) {
            tracing::info!(
                peer = %to.0, row = %hex::encode(row.0), why = %word,
                "blob pull: a holder is waited on for its receipt"
            );
        }
        if !self.receipt_still_pending(to, row) {
            self.receipt_late(to, row, word);
            return;
        }
        self.count(RECEIPT_PENDING);
        let tags = want_tags(&frame);
        self.hold_want(key.clone(), frame);
        let o = self.pull_in(PullIn::Held {
            peer: to.clone(),
            row,
            tags: &tags,
        });
        self.run_pull(o);
        if let Some(f) = self.gated.remove(&key) {
            if let Some(f) = self.live_wants(to, &f) {
                self.gated.insert(key, f);
            }
        }
    }

    /// No receipt of `to` came for `row` by the deadline. The holder is
    /// retired for the row while another is left; with none, the pull ends by
    /// the gate's word.
    fn receipt_late(&mut self, to: &PeerRef, row: RowId, word: &str) {
        let key = (to.clone(), row);
        self.pending_since.remove(&key);
        self.gated.remove(&key);
        self.count(RECEIPT_EXPIRED);
        let others = self.pull.other_holder_left(&row, to);
        tracing::info!(
            peer = %to.0, row = %hex::encode(row.0), why = %word, others,
            "blob pull: no receipt of this holder came by the deadline"
        );
        if others {
            let o = self.pull_in(PullIn::ReceiptLate {
                peer: to.clone(),
                row,
            });
            self.run_pull(o);
            return;
        }
        if self.hosts.contains_key(&row) {
            self.end_pull_by_name(row, word);
        } else {
            // A pull no host holds (owed bytes) ends too and frees what it
            // held; the next owed scan starts it again.
            self.cancel_pull(row);
        }
    }

    /// Whether a pending transfer from `to` for `row` is still inside its
    /// deadline. The first pending answer starts it, and a blob the pull keeps
    /// starts it again; a want that moved to another holder and came back does
    /// not.
    fn receipt_still_pending(&mut self, to: &PeerRef, row: RowId) -> bool {
        let now = self.clock.now_ms();
        let since = *self.pending_since.entry((to.clone(), row)).or_insert(now);
        now.saturating_sub(since) < RECEIPT_PENDING_DEADLINE_MS
    }

    /// Take a change of the quiet watch the run loop has not seen yet. `true`
    /// when there was one: on a wake the pending clocks have restarted
    /// ([`Self::resumed`]), and on a suspend nothing is due, so the caller's
    /// timer pass is skipped either way and the loop computes its sleep again.
    fn take_wake(&mut self, watch_quiet: &mut watch::Receiver<bool>) -> bool {
        if !watch_quiet.has_changed().unwrap_or(false) {
            return false;
        }
        if !*watch_quiet.borrow_and_update() {
            self.resumed();
        }
        true
    }

    /// The node woke from suspension: time asleep does not count against a
    /// pending receipt. Every pending clock restarts, and the gates are asked
    /// again first; a transfer expires only if it is still pending after a
    /// full deadline of awake time.
    fn resumed(&mut self) {
        let now = self.clock.now_ms();
        for t in self.pending_since.values_mut() {
            *t = now;
        }
        self.reask_gated();
    }

    /// The deadline of every pending transfer that has run out: its holder is
    /// retired for the row ([`Self::receipt_late`]). Armed by the run loop's
    /// timer, so a quiet node whose receipt never arrives still ends. A holder
    /// no want is held for any more is not waited on.
    fn expire_pending(&mut self) {
        let now = self.clock.now_ms();
        let mut late: Vec<(PeerRef, RowId)> = self
            .pending_since
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) >= RECEIPT_PENDING_DEADLINE_MS)
            .map(|(k, _)| k.clone())
            .collect();
        late.sort();
        for (to, row) in late {
            let key = (to.clone(), row);
            let held = self.gated.remove(&key);
            let Some(f) = held.and_then(|f| self.live_wants(&to, &f)) else {
                continue;
            };
            self.gated.insert(key, f);
            self.receipt_late(&to, row, crate::store_port::BLOB_WORD_SENDER_NO_RECEIPT);
        }
    }

    /// The store's mark moved: every held-back want is asked about again.
    fn reask_gated(&mut self) {
        // An ask still out cannot be asked again; it is marked, and its
        // answer is treated as stale.
        self.stale.extend(self.gating.keys().cloned());
        let keys: Vec<(PeerRef, RowId)> = self
            .gated
            .keys()
            .filter(|k| !self.gating.contains_key(*k))
            .take(MAX_CANDIDATES)
            .cloned()
            .collect();
        for key in keys {
            let Some(frame) = self
                .gated
                .remove(&key)
                .and_then(|f| self.live_wants(&key.0, &f))
            else {
                continue;
            };
            if self.pending_since.contains_key(&key) {
                self.count(RECEIPT_REASKED);
            }
            let (Some(m), Some(rec)) = (
                self.plans.get(&key.1).copied(),
                self.link_of.get(&key.0).copied(),
            ) else {
                continue;
            };
            self.ask_receive_gate(key, m.stored_len, rec.shaped, frame);
        }
    }

    /// The node's own receipt for `sha` of `row` is owed.
    fn want_receipt(&mut self, row: RowId, sha: BlobId, state: ReceiptState) {
        let here = state == ReceiptState::Here;
        if self.receipts_inflight.contains(&(sha, here)) {
            return;
        }
        let now = self.clock.now_ms();
        if here {
            if self
                .receipt_at
                .get(&sha)
                .is_some_and(|at| now.saturating_sub(*at) < RECEIPT_RETRY_MS)
            {
                return;
            }
            self.receipt_at.insert(sha, now);
        }
        self.receipts_inflight.insert((sha, here));
        self.job(Job::Receipt {
            row,
            id: sha,
            state,
        });
    }

    fn receipt_done(&mut self, row: RowId, sha: BlobId, state: ReceiptState, made: Made) {
        let here = state == ReceiptState::Here;
        self.receipts_inflight.remove(&(sha, here));
        match made {
            Made::NotYet => return,
            Made::Wrote => self.note_write(),
            Made::Elsewhere => {}
        }
        if here {
            if self.receipted.len() >= RECEIPTED_MAX {
                // The oldest forgotten: its `none` would not be signed on a cut.
                if let Some(first) = self.receipted.keys().next().copied() {
                    self.receipted.remove(&first);
                }
            }
            self.receipted.insert(sha, row);
            // The node's own `here` is held now: waits on it are asked again.
            self.local.push_back(BlobIn::StoreChanged);
        } else {
            self.receipted.remove(&sha);
        }
    }

    /// Look for blobs this node signed `here` for whose bytes are cut or gone,
    /// and sign `none` for them.
    fn start_cut_scan(&mut self) {
        if self.cutting || self.receipted.is_empty() {
            return;
        }
        let now = self.clock.now_ms();
        if self
            .last_cut_scan_ms
            .is_some_and(|at| now.saturating_sub(at) < CUT_SCAN_EVERY_MS)
        {
            return;
        }
        self.last_cut_scan_ms = Some(now);
        self.cutting = true;
        let items: Vec<(RowId, BlobId)> = self
            .receipted
            .iter()
            .take(CUT_SCAN_MAX)
            .map(|(s, r)| (*r, *s))
            .collect();
        self.job(Job::CutScan { items });
    }

    /// Whether the pull of `row` is for a file over the shaped tier's bound
    /// (its size is known); if so it is ended by name.
    fn end_if_file_too_large(&mut self, row: RowId) -> bool {
        // The file row's size when the plan is known, else the plaintext
        // length the host was told (never larger than it).
        let size = self.plans.get(&row).map(|m| m.stored_len);
        let big = self.hosts.get(&row).is_some_and(|h| {
            crate::store_port::plane::bytes_refused_on_shaped(
                size.unwrap_or_else(|| h.progress.borrow().plain_len),
            )
        });
        if big {
            self.end_file_too_large(row);
        }
        big
    }

    fn host_event(&mut self, row: RowId, ev: &PullEvent) {
        if matches!(ev, PullEvent::Complete { .. } | PullEvent::Ended(_)) {
            self.forget_pull(row);
        }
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
                let size = self.plans.get(&row).map_or(*plain_len, |m| m.stored_len);
                too_large = self.hub.shaped_file_max().is_some_and(|m| size > m);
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
            self.forget_pull(row);
        }
        if too_large {
            self.end_file_too_large(row);
        }
    }
}

/// Whether a gate's refusal word means "the sender's receipt is not held yet":
/// the transfer is pending, its bytes are never kept, and the gate is asked
/// again. The ONE place to switch: at the roll the Kernel refuses with
/// `sender_no_receipt`; after it, a sender in the audience gets the wait
/// `sender_receipt_pending`.
#[must_use]
pub fn receipt_pending(word: &str) -> bool {
    matches!(word, "sender_no_receipt" | "sender_receipt_pending")
}

/// The tags of a `Want`, in order.
fn want_tags(frame: &BlobFrame) -> Vec<u32> {
    match frame {
        BlobFrame::Want { wants, .. } => wants.iter().map(|w| w.tag).collect(),
        _ => Vec::new(),
    }
}

/// Two `Want`s to one holder for one row as one: a tag in both is as `newer`
/// has it. No more than the live wants of one link fit, and a frame holds as
/// many.
fn merge_wants(older: Option<BlobFrame>, newer: Option<BlobFrame>) -> Option<BlobFrame> {
    match (older, newer) {
        (Some(BlobFrame::Want { row_id, wants }), Some(BlobFrame::Want { wants: newer, .. })) => {
            let mut wants: Vec<_> = wants
                .into_iter()
                .filter(|w| newer.iter().all(|n| n.tag != w.tag))
                .collect();
            wants.extend(newer);
            Some(BlobFrame::Want { row_id, wants })
        }
        (older, newer) => newer.or(older),
    }
}

/// A `Want` as the wants for blobs in `ids` and the others.
fn split_wants(
    frame: Option<BlobFrame>,
    ids: &std::collections::BTreeSet<BlobId>,
) -> (Option<BlobFrame>, Option<BlobFrame>) {
    let Some(BlobFrame::Want { row_id, wants }) = frame else {
        return (None, None);
    };
    let (a, b): (Vec<_>, Vec<_>) = wants.into_iter().partition(|w| ids.contains(&w.blob_id));
    let part = |wants: Vec<_>| (!wants.is_empty()).then_some(BlobFrame::Want { row_id, wants });
    (part(a), part(b))
}

/// The blobs a `Want` asks for, in order.
fn want_ids(frame: &BlobFrame) -> Vec<BlobId> {
    match frame {
        BlobFrame::Want { wants, .. } => wants.iter().map(|w| w.blob_id).collect(),
        _ => Vec::new(),
    }
}

/// Count what became of a blob of a chunked file. `chunked` is `None` before
/// the file's plan is known (a manifest), `Some(true)` for a chunk of a file
/// of several chunks.
fn chunk_token(o: &AdoptOutcome, chunked: Option<bool>, count: &CountFn) {
    // A takedown is counted for a file of any kind.
    if matches!(o, AdoptOutcome::Refused { name, .. } if &*name.0 == crate::store_port::BLOB_TAKEN_DOWN)
    {
        count(TAKEN_DOWN);
        return;
    }
    match (chunked, o) {
        (None, AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld) => count(CHUNK_MANIFEST_HELD),
        (Some(true), AdoptOutcome::Admitted) => count(CHUNK_HELD),
        (Some(true), AdoptOutcome::Defer { .. }) => count(CHUNK_WAIT_MANIFEST),
        (Some(true) | None, AdoptOutcome::Refused { name, .. }) => match &*name.0 {
            crate::store_port::BLOB_CHUNK_NOT_THE_CHUNK => count(CHUNK_REFUSED_NOT_THE_CHUNK),
            crate::store_port::BLOB_CHUNK_WITHDRAWN => count(CHUNK_REFUSED_WITHDRAWN),
            _ => {}
        },
        _ => {}
    }
}

/// The counter for a gate's refusal word.
fn refused_token(word: &RefusalName) -> &'static str {
    match &*word.0 {
        "bytes_in_row" => REFUSED_BYTES_IN_ROW,
        "no_file_row" => REFUSED_NO_FILE_ROW,
        "unsolicited_blob" => REFUSED_UNSOLICITED,
        "bytes_not_held" => REFUSED_BYTES_NOT_HELD,
        "sender_no_receipt" => REFUSED_SENDER_NO_RECEIPT,
        _ => REFUSED_OTHER,
    }
}

/// Count a gate's answer; the verdict is passed on unchanged.
fn counted(v: BlobVerdict, count: &CountFn) -> BlobVerdict {
    match &v {
        BlobVerdict::Go => count(GATE_GO),
        BlobVerdict::Wait(_) => count(GATE_WAITED),
        BlobVerdict::Refuse(w) => count(refused_token(w)),
    }
    v
}

/// Ask the store a gate question, a few times when it cannot answer; `Err` is
/// a wait the caller keeps (never a refusal).
async fn ask_gate<F, Fut>(count: &CountFn, mut ask: F) -> Result<BlobVerdict, ()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<BlobVerdict, PortError>>,
{
    for n in 0..ASK_TRIES {
        match ask().await {
            Ok(v) => return Ok(v),
            Err(e) if is_wait(&e) => {
                count(STORE_WAIT);
                tokio::time::sleep(Duration::from_millis(100 * u64::from(n + 1))).await;
            }
            Err(_) => break,
        }
    }
    Err(())
}

/// What the sender's gate came to.
enum Gated {
    /// The gate said go: the store's placement question is next.
    Go,
    /// The answer that ends the ask.
    Ends(MayServe),
    /// The row has no plan to ask the gate with. The store's placement
    /// question is still asked, for the reason it names; a yes from it is
    /// not taken ([`after_gate`]).
    NotAsked,
}

/// The sender's gate for serving blob `id` of `row` to `peer`. The file's
/// whole size comes from its plan: a plan that answers `bytes_in_row` is a
/// file with no blob, refused without either gate; a plan the store could
/// not read is a wait. A chunked file whose manifest is not held has no
/// plan: a chunk of it is asked about with the size its row declares
/// ([`StorePort::declared_size`]). Any other row with no plan (not a file,
/// not held, the manifest itself) has nothing to ask the gate with.
async fn offer_gate(
    store: &Arc<dyn StorePort>,
    peer: &PeerRef,
    row: &RowId,
    id: &BlobId,
    shaped: bool,
    count: &CountFn,
) -> Gated {
    let (whole, chunked) = match store.blob_plan(row).await {
        Ok(PlanStep::Ready(h)) => (h.stored_len, h.chunks > 1),
        Ok(PlanStep::No(n)) if &*n.0 == BLOB_WORD_BYTES_IN_ROW => {
            count(BYTES_IN_ROW);
            return Gated::Ends(MayServe::No(n));
        }
        // A chunked file whose manifest is not held has no plan, and its
        // row still declares its size. A chunk of it is asked about, for
        // the row the peer named: a takedown that destroyed the file took
        // its plan, its audience still says yes, and a chunk that another
        // file names too is still held. The gate's own word ends that ask
        // where the placement answer alone left it waiting. The manifest
        // itself (what the step says to fetch first) is not asked about:
        // the gate takes its digest, which only the plan tells.
        Ok(PlanStep::Fetch(first)) if !first.contains(id) => match store.declared_size(row).await {
            Ok(Some(size)) => (size, true),
            Ok(None) => return Gated::NotAsked,
            Err(_) => {
                count(STORE_WAIT);
                return Gated::Ends(MayServe::Waiting(wait_unavailable()));
            }
        },
        Ok(_) => return Gated::NotAsked,
        Err(_) => {
            count(STORE_WAIT);
            return Gated::Ends(MayServe::Waiting(wait_unavailable()));
        }
    };
    let Ok(held) = store.has_blobs(row, std::slice::from_ref(id)).await else {
        count(STORE_WAIT);
        return Gated::Ends(MayServe::Waiting(wait_unavailable()));
    };
    let held = held.first().copied().unwrap_or(false);
    let link = BlobLink {
        shaped,
        whole_size: whole,
    };
    let v = ask_gate(count, || store.may_offer_blob(peer, row, id, &link, held)).await;
    Gated::Ends(match v {
        Ok(v) => match counted(v, count) {
            BlobVerdict::Go => {
                if chunked {
                    count(CHUNK_SERVED);
                }
                return Gated::Go;
            }
            BlobVerdict::Wait(w) => MayServe::Waiting(WaitKind::Other(Arc::from(w.word()))),
            BlobVerdict::Refuse(n) => MayServe::No(n),
        },
        Err(()) => MayServe::Waiting(wait_unavailable()),
    })
}

/// The store's placement answer after the gate. No byte moves that the
/// Kernel's gate did not let go: where the gate was not asked, the placement
/// answer names why the blob is not served and a yes from it is a wait. The
/// asker comes back, and by then the row has a plan or it has none.
fn after_gate(may: MayServe, gated: bool, count: &CountFn) -> MayServe {
    match may {
        MayServe::Yes { .. } if !gated => {
            count(SERVE_UNGATED);
            MayServe::Waiting(wait_unavailable())
        }
        may => may,
    }
}

/// What became of an own receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    /// The store holds a row it did not hold before.
    Wrote,
    /// The store held it already, or the host signs it.
    Elsewhere,
    /// The store could not yet, or did not keep it.
    NotYet,
}

/// Draft the node's own receipt, sign it and put it.
async fn produce_receipt(
    store: &Arc<dyn StorePort>,
    row: &RowId,
    id: &BlobId,
    state: ReceiptState,
    count: &CountFn,
    host: &mpsc::Sender<BlobEvent>,
) -> Made {
    let signed = if state == ReceiptState::Here {
        RECEIPT_HERE_SIGNED
    } else {
        RECEIPT_NONE_SIGNED
    };
    let draft = match store.own_blob_receipt(row, id, state).await {
        Ok(OwnReceipt::Draft(d)) => d,
        Ok(OwnReceipt::ToHost(sha)) => {
            count(RECEIPT_TO_HOST);
            if host
                .try_send(BlobEvent::ReceiptToSign {
                    row: *row,
                    sha,
                    state,
                })
                .is_err()
            {
                count(BLOB_EVENT_LOST);
            }
            return Made::Elsewhere;
        }
        Err(_) => {
            count(RECEIPT_WAITING);
            return Made::NotYet;
        }
    };
    let Ok(statement) = store.sign_blob_receipt(&draft).await else {
        count(RECEIPT_WAITING);
        return Made::NotYet;
    };
    match store.put(statement, None).await {
        Ok(
            crate::store_port::PutOutcome::Admitted | crate::store_port::PutOutcome::Held { .. },
        ) => {
            count(signed);
            Made::Wrote
        }
        Ok(crate::store_port::PutOutcome::AlreadyHeld) => {
            count(signed);
            Made::Elsewhere
        }
        Ok(crate::store_port::PutOutcome::Waiting { .. }) | Err(_) => {
            count(RECEIPT_WAITING);
            Made::NotYet
        }
        Ok(crate::store_port::PutOutcome::Refused { .. }) => {
            count(RECEIPT_NOT_KEPT);
            Made::NotYet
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
        // A chunked file's manifest is the first blob its row cites a puller.
        Ok(PlanStep::Fetch(ids)) if !ids.is_empty() => ids[0],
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
async fn run_job(
    store: Arc<dyn StorePort>,
    job: Job,
    count: &CountFn,
    host: &mpsc::Sender<BlobEvent>,
) -> BlobIn {
    match job {
        Job::Ask {
            ask,
            peer,
            row,
            id,
            shaped,
        } => {
            // The Kernel's gate first (no byte moves without a receipt at its
            // source); the store's placement ask after a `go`.
            let gated = match offer_gate(&store, &peer, &row, &id, shaped, count).await {
                Gated::Ends(may) => {
                    if let MayServe::Waiting(WaitKind::Other(w)) = &may {
                        if &**w == BlobWait::OwnReceiptPending.word() {
                            return BlobIn::OwnReceiptWanted { ask, row, id, may };
                        }
                    }
                    return BlobIn::ServeAnswer { ask, may };
                }
                Gated::Go => true,
                Gated::NotAsked => false,
            };
            for n in 0..ASK_TRIES {
                match store.may_serve_blob(&peer, &row, &id).await {
                    Ok(may) => {
                        return BlobIn::ServeAnswer {
                            ask,
                            may: after_gate(may, gated, count),
                        }
                    }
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
        Job::DiscServe {
            link,
            tag,
            peer,
            row,
        } => match store.fetch_disclosures(&peer, &row).await {
            Ok(Some(set)) => BlobIn::DiscServed {
                link,
                tag,
                set: encode_set(&set),
                wait: false,
            },
            Ok(None) => BlobIn::DiscServed {
                link,
                tag,
                set: None,
                wait: false,
            },
            Err(_) => BlobIn::DiscServed {
                link,
                tag,
                set: None,
                wait: true,
            },
        },
        Job::DiscPut { peer, row, set } => BlobIn::DiscKept {
            result: store
                .put_disclosures(&peer, &row, &set)
                .await
                .map_err(|_| ()),
            peer,
            row,
        },
        Job::Read {
            read,
            id,
            from,
            len,
        } => {
            for n in 0..ASK_TRIES {
                match store.blob_part(&id, u64::from(from), len).await {
                    Ok(part) => return BlobIn::ServeRead { read, part },
                    Err(e) if is_wait(&e) => {
                        count(STORE_WAIT);
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(n + 1))).await;
                    }
                    Err(_) => break,
                }
            }
            BlobIn::ServeRead { read, part: None }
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
            if matches!(&step, PlanStep::No(n) if &*n.0 == BLOB_WORD_BYTES_IN_ROW) {
                // A file of at most 16 KiB has no blob: the pull ends by that
                // name and neither gate is asked.
                count(BYTES_IN_ROW);
            }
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
        Job::Holders { row, linked, me } => {
            // The store's list rules when it gives one, and a list of nobody
            // is one: a peer with no receipt held here is refused at the
            // receive gate, and once its receipt is held the store lists it.
            // The one holder a list leaves out is this node's own key, so a
            // peer linked under that key (the same key on a second device)
            // is still a candidate. When the store cannot list (a wait: a
            // chunked file whose manifest is not held; or it is unavailable),
            // the candidates are the linked peers the row's own audience
            // allows.
            let (answer, receipted) = match store.holders_of(&row).await {
                Ok(Holders::Peers(list)) if !list.is_empty() => (Holders::Peers(list), true),
                Ok(Holders::Peers(_)) => {
                    let own: Vec<PeerRef> = linked.into_iter().filter(|p| *p == me).collect();
                    if own.is_empty() {
                        count(HOLDERS_NONE);
                        (Holders::Peers(Vec::new()), true)
                    } else {
                        count(CANDIDATE_SCAN);
                        (candidates(&store, &row, own, count).await, false)
                    }
                }
                other => {
                    if other.is_err() {
                        count(STORE_WAIT);
                    }
                    count(CANDIDATE_SCAN);
                    (candidates(&store, &row, linked, count).await, false)
                }
            };
            BlobIn::Holders {
                row,
                answer,
                receipted,
            }
        }
        Job::Has { row, ids } => {
            let mut held = Vec::with_capacity(ids.len());
            for part in ids.chunks(MAX_HAS_BLOBS) {
                if let Ok(v) = store.has_blobs(&row, part).await {
                    held.extend(part.iter().copied().zip(v));
                } else {
                    // Unknown is "not held": adopt answers AlreadyHeld.
                    count(STORE_WAIT);
                    held.extend(part.iter().map(|i| (*i, false)));
                }
            }
            BlobIn::Has { row, held }
        }
        Job::Adopt {
            batch,
            row,
            items,
            gate,
        } => {
            // Asked again when the bytes arrive: an item the receive gate does
            // not pass is not handed to the store (nothing is held).
            let mut decided: Vec<Option<AdoptOutcome>> = vec![None; items.len()];
            if let Some(g) = &gate {
                for (i, it) in items.iter().enumerate() {
                    let link = BlobLink {
                        shaped: g.shaped.get(i).copied().unwrap_or(false),
                        whole_size: g.whole,
                    };
                    let v = ask_gate(count, || {
                        store.may_receive_blob(&it.from, &row, &it.id, &link)
                    })
                    .await;
                    decided[i] = match v {
                        Ok(v) => match counted(v, count) {
                            BlobVerdict::Go => None,
                            BlobVerdict::Wait(_) => Some(AdoptOutcome::Defer {
                                retry_after_ms: GATE_RETRY_MS,
                            }),
                            BlobVerdict::Refuse(name) => Some(AdoptOutcome::Refused {
                                retryable: receipt_pending(&name.0),
                                name,
                            }),
                        },
                        Err(()) => Some(AdoptOutcome::Defer {
                            retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
                        }),
                    };
                }
            }
            let pass: Vec<AdoptItem> = items
                .iter()
                .zip(&decided)
                .filter(|(_, d)| d.is_none())
                .map(|(it, _)| it.clone())
                .collect();
            let mut adopted = if pass.is_empty() {
                Vec::new().into_iter()
            } else if let Ok(o) = store.adopt_blobs(&row, &pass).await {
                o.into_iter()
            } else {
                count(STORE_WAIT);
                pass.iter()
                    .map(|_| AdoptOutcome::Defer {
                        retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
            };
            let mut outcomes = Vec::with_capacity(items.len());
            let mut kept = Vec::new();
            for (it, d) in items.iter().zip(decided) {
                let from_gate = d.is_some();
                let o = d.or_else(|| adopted.next()).unwrap_or(AdoptOutcome::Defer {
                    retry_after_ms: UNAVAILABLE_ADOPT_RETRY_MS,
                });
                let kept_it = matches!(o, AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld);
                // Every blob kept is receipted, a chunked file's manifest
                // too: the store reads a file's holders by the receipts for
                // its manifest, and "received by" by a receipt for every one
                // of its stored objects (persist 62.2.0).
                if kept_it {
                    kept.push((row, it.id));
                }
                if !from_gate {
                    chunk_token(&o, gate.as_ref().map(|g| g.chunked), count);
                }
                outcomes.push(o);
            }
            BlobIn::Adopted {
                batch,
                outcomes,
                kept,
            }
        }
        Job::GateReceive {
            to,
            row,
            ids,
            whole,
            shaped,
            frame,
        } => {
            let link = BlobLink {
                shaped,
                whole_size: whole,
            };
            // Every blob the want names is asked about, and answered for
            // itself; a refusal for any ends the pull.
            let mut answer = GateAnswer::default();
            for id in &ids {
                let word = match ask_gate(count, || store.may_receive_blob(&to, &row, id, &link))
                    .await
                {
                    Ok(BlobVerdict::Go) => {
                        answer.go.insert(*id);
                        continue;
                    }
                    Ok(BlobVerdict::Wait(w)) => w.word().to_owned(),
                    Ok(BlobVerdict::Refuse(name)) if receipt_pending(&name.0) => name.0.to_string(),
                    Ok(BlobVerdict::Refuse(name)) => {
                        answer.refused = Some(name);
                        break;
                    }
                    Err(()) => {
                        answer.unanswered = true;
                        continue;
                    }
                };
                if receipt_pending(&word) {
                    if answer.no_receipt.is_empty() {
                        answer.word = word;
                    }
                    answer.no_receipt.insert(*id);
                }
            }
            BlobIn::ReceiveGate {
                to,
                row,
                frame,
                answer,
            }
        }
        Job::Receipt { row, id, state } => {
            let made = produce_receipt(&store, &row, &id, state, count, host).await;
            BlobIn::ReceiptDone {
                row,
                sha: id,
                state,
                made,
            }
        }
        Job::CutScan { items } => {
            let mut gone = Vec::new();
            let mut wrote = false;
            for (row, id) in items {
                // A held withdrawal cuts the bytes; an eviction already has.
                let _ = store.cut_blob_if_withdrawn(&row).await;
                let held = if let Ok(v) = store.has_blobs(&row, std::slice::from_ref(&id)).await {
                    v.first().copied().unwrap_or(true)
                } else {
                    count(STORE_WAIT);
                    true
                };
                if held {
                    continue;
                }
                let none = ReceiptState::None;
                match produce_receipt(&store, &row, &id, none, count, host).await {
                    Made::NotYet => continue,
                    Made::Wrote => wrote = true,
                    Made::Elsewhere => {}
                }
                gone.push((row, id));
            }
            BlobIn::CutScanned { gone, wrote }
        }
        Job::Owed { after, max_size } => {
            // At most OWED_PAGES pages from `after`; the next scan goes on
            // from the last row read, or from the start when the list ended.
            let mut rows = Vec::new();
            let mut cursor = after;
            let mut next = None;
            for _ in 0..OWED_PAGES {
                let Ok(page) = store.owed_blobs(cursor, OWED_PAGE, max_size).await else {
                    count(STORE_WAIT);
                    // Asked again from where this scan stopped.
                    next = cursor;
                    break;
                };
                let full = page.len() == OWED_PAGE;
                cursor = page.last().copied().or(cursor);
                rows.extend(page);
                if !full {
                    next = None;
                    break;
                }
                next = cursor;
            }
            BlobIn::Owed { rows, next }
        }
    }
}

#[cfg(test)]
#[path = "blob/tests.rs"]
pub(crate) mod tests;
