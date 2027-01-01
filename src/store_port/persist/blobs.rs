//! The blob verbs of the real adapter: INLINE files (a file row that
//! carries a `digest`; the bytes are one blob, at most the store's inline
//! cap) here, CHUNKED files (a `stream_id`: a manifest and its chunks) in
//! [`chunks`].
//!
//! Edge never reads a row. Every placement, address, holder and withdrawal
//! answer is the store's (`ask::blobs`, `ask::chunks`); this module only maps
//! the answers onto the port's types and holds the one thing the store has no
//! door for: the parts of a blob being written, until they are whole.
//!
//! Writing is one-shot at this pin (`Engine::put_file_bytes` keeps bytes for
//! a HELD file row, hashed by the store). The parts are assembled in memory
//! under the store's inline cap, and the whole is parked by its digest until
//! the file row that names it is held; the first verb that carries that row
//! (`blob_plan`, `may_serve_blob`, `read_plain`) hands the bytes to the store
//! and drops the parked copy. Every table here is bounded.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ciris_persist::ask::blobs::{
    self as eb, BlobPlaneError, FileAddress, FileRow, MayServe as EngineMayServe, ParkRefusal,
    PutOutcome as EnginePut,
};
use ciris_persist::ask::chunks::{ChunkError, Holders as EngineHolders};
use ciris_persist::ask::produce::{Pen, RoomVoice};
use ciris_persist::engine::piece_doors::{Begun, BlobReceiver, NotKept, Received, Wrote};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_pen;
use ciris_persist::federation::BlobError;
use ciris_persist::present::k5::{blob as kblob, copy as kcopy, planes as kplanes};

use super::{
    audience_error, port_error, AdoptItem, AdoptOutcome, Arc, EngineRowId, PeerRef, PersistStore,
    PortError, ReadAnswer, RefusalName, RowId, WaitKind, AUDIENCE_WAITING,
};
use crate::store_port::{
    BlobId, BlobLink, BlobPart, BlobReceiving, BlobVerdict, BlobWait, BlobWriter, ChunkEntry,
    Holders, MayServe, OwnReceipt, PlanHead, PlanStep, Published, ReceiptDraft, ReceiptState,
    ReceiveBegun, WriteOutcome, BLOB_WORD_BYTES_IN_ROW,
};

/// The most blobs being written at once. A begin over it is refused.
pub const MAX_OPEN_ASSEMBLIES: usize = 16;
/// The most parts one blob may be written in.
pub const MAX_ASSEMBLY_PARTS: usize = 1024;
/// When to offer bytes again for a row that is not held yet, in milliseconds.
pub const ROW_WAIT_RETRY_MS: u32 = 1_000;

/// A blob declared over the store's inline cap. Refused before anything is
/// buffered.
pub const BLOB_OVER_CAP: &str = "blob_over_inline_cap";
/// More blobs are being written than the adapter holds.
pub const BLOB_ASSEMBLIES_FULL: &str = "blob_assemblies_full";
/// A part or finish for a writer that is not open.
pub const BLOB_NO_SUCH_WRITER: &str = "blob_no_such_writer";
/// A part that would take the blob past its declared length.
pub const BLOB_PART_OVER_DECLARED: &str = "blob_part_over_declared";
/// A blob written in more parts than the adapter takes.
pub const BLOB_TOO_MANY_PARTS: &str = "blob_too_many_parts";
/// A finish whose bytes are not the declared count.
pub const BLOB_DECLARED_MISMATCH: &str = "blob_declared_length_mismatch";
/// The store's park for finished blobs is full: a wait, offer again later.
pub const BLOB_PARK_FULL: &str = "blob_park_full";
/// The store would not keep bytes that do not hash to the row's address.
pub const BLOB_NOT_THE_ADDRESS: &str = "blob_not_the_address";
/// The store's own refusal: bytes over its inline cap.
pub const BLOB_INLINE_EXCEEDED: &str = "blob_inline_size_exceeded";
/// The file names this blob with another length than the one that came, or
/// the blob is held here with another length: refused, nothing kept.
pub const BLOB_OTHER_LENGTH: &str = "blob_other_length";
/// The store served no: the row does not cite the blob, the row is
/// withdrawn or recanted, or the peer is outside its audience.
pub const BLOB_NOT_SERVED: &str = "blob_not_served";
/// The store did not decide (a placement it does not answer).
pub const BLOB_UNDECIDED: &str = "blob_undecided";
/// The placement says yes and the bytes are not held here.
pub const BLOB_NOT_HELD: &str = crate::store_port::MAY_SERVE_NOT_HELD;
/// A private room's file: the store never opens the sealed bytes, so no
/// later ask answers differently. Final.
pub const BLOB_SEALED: &str = "blob_sealed_not_plain";
/// A chunked file asked of a verb that answers inline files only.
pub const BLOB_CHUNKED: &str = "blob_chunked_not_served";
/// A row held here that is not a file row: a pull of it ends by this name
/// (CIRISEdge#1068).
pub const BLOB_ROW_NOT_A_FILE: &str = "blob_row_not_a_file";
/// The holders of a chunked file cannot be read before its manifest is held
/// (a receipt names a digest, not the file row): a wait.
pub const HOLDERS_NO_MANIFEST: &str = "blob_holders_no_manifest";
/// Who has received a file cannot be read before its manifest is held: a
/// wait.
pub const RECEIVED_NO_MANIFEST: &str = "blob_received_no_manifest";
/// A blob call over a bound the port states.
pub const BLOB_OVER_PORT_BOUND: &str = "blob_over_port_bound";
/// The node has no signer that can sign a receipt: a wait, never a refusal.
pub const BLOB_NO_SIGNER: &str = "blob_receipt_no_signer";
/// A receipt asked for a blob that is not the file row's digest.
pub const BLOB_RECEIPT_NOT_THE_DIGEST: &str = "blob_receipt_not_the_digest";

mod chunks;

struct Assembly {
    declared: u64,
    total: u64,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Default)]
struct Inner {
    next: u64,
    open: BTreeMap<u64, Assembly>,
}

/// The blobs being written (assembled in memory under the store's cap).
#[derive(Default)]
pub struct BlobState {
    inner: Mutex<Inner>,
}

impl BlobState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Open an assembly of `declared` bytes under `cap`. Nothing is
    /// allocated for the bytes.
    pub fn begin(&self, declared: u64, cap: usize) -> Result<BlobWriter, &'static str> {
        if declared > cap as u64 {
            return Err(BLOB_OVER_CAP);
        }
        let mut g = self.lock();
        if g.open.len() >= MAX_OPEN_ASSEMBLIES {
            return Err(BLOB_ASSEMBLIES_FULL);
        }
        let id = g.next;
        g.next += 1;
        g.open.insert(
            id,
            Assembly {
                declared,
                total: 0,
                parts: BTreeMap::new(),
            },
        );
        Ok(BlobWriter(id))
    }

    /// Add one part. The bound is checked before the part is copied; a part
    /// at a seq already written replaces it.
    pub fn write(&self, w: BlobWriter, seq: u32, part: &[u8]) -> Result<(), &'static str> {
        let mut g = self.lock();
        let a = g.open.get_mut(&w.0).ok_or(BLOB_NO_SUCH_WRITER)?;
        let old = a.parts.get(&seq).map_or(0, Vec::len) as u64;
        if !a.parts.contains_key(&seq) && a.parts.len() >= MAX_ASSEMBLY_PARTS {
            return Err(BLOB_TOO_MANY_PARTS);
        }
        let total = a.total - old + part.len() as u64;
        if total > a.declared {
            return Err(BLOB_PART_OVER_DECLARED);
        }
        a.parts.insert(seq, part.to_vec());
        a.total = total;
        Ok(())
    }

    /// Close the assembly and return the whole, parts in seq order. A count
    /// other than the declared one is refused (the assembly is dropped).
    pub fn finish(&self, w: BlobWriter) -> Result<Vec<u8>, &'static str> {
        let mut g = self.lock();
        let a = g.open.remove(&w.0).ok_or(BLOB_NO_SUCH_WRITER)?;
        if a.total != a.declared {
            return Err(BLOB_DECLARED_MISMATCH);
        }
        let mut out = Vec::with_capacity(usize::try_from(a.total).unwrap_or(0));
        for p in a.parts.values() {
            out.extend_from_slice(p);
        }
        Ok(out)
    }

    /// Drop an assembly and what it held.
    pub fn abort(&self, w: BlobWriter) {
        self.lock().open.remove(&w.0);
    }

    /// Open assemblies (a test read).
    #[cfg(test)]
    pub fn open_len(&self) -> usize {
        self.lock().open.len()
    }
}

// ---- pure mappings ---------------------------------------------------------

/// The store's blob-plane faults, as the port's. Fixed tokens, never the
/// store's text.
pub fn plane_error(e: &BlobPlaneError) -> PortError {
    match e {
        BlobPlaneError::Audience(a) => audience_error(a),
        BlobPlaneError::Directory(d) => port_error(d),
        BlobPlaneError::Rows(_) => PortError::Unavailable("blob_plane_rows".to_owned()),
        BlobPlaneError::Store(_) => PortError::Unavailable("blob_plane_store".to_owned()),
        // Rows the gates read are not all held yet, or a room does not resolve
        // yet: a wait, never a refusal.
        BlobPlaneError::Waiting { .. } => PortError::Unavailable("blob_plane_waiting".to_owned()),
        BlobPlaneError::RoomUnresolved(_) => {
            PortError::Unavailable("blob_plane_room_unresolved".to_owned())
        }
    }
}

/// The plan of a held file row. An inline file is one chunk, its digest.
///
/// **A file of at most 16 KiB has no blob** (CC 5.3, the Kernel's
/// `bytes_in_row`): its bytes ride in its row, so the plan answers `No`
/// (the only answer that ends a pull) and neither gate is asked. The host
/// reads the bytes from the row.
///
/// Whether the row carries its bytes is the store's own answer
/// (`FileRow::bytes`), never re-derived from the size: the door holds a
/// `file:v1` row's bytes exactly when it is at most 16 KiB, and a file-tree
/// manifest row (persist 63 presents it as a file row at its manifest digest)
/// carries none at any size; its manifest is a blob (CIRISEdge#1128).
pub fn plan_of(f: &FileRow) -> Result<PlanStep, PortError> {
    match &f.address {
        FileAddress::Digest(_) if f.bytes.is_some() => {
            Ok(PlanStep::No(RefusalName::new(BLOB_WORD_BYTES_IN_ROW)))
        }
        FileAddress::Digest(d) => Ok(PlanStep::Ready(PlanHead {
            root: BlobId(*d),
            chunks: 1,
            plain_len: f.size,
            stored_len: f.size,
        })),
        FileAddress::Stream(_) => Err(PortError::Unavailable(BLOB_CHUNKED.to_owned())),
    }
}

/// The chunk list of a held file row from `from_seq`, at most `limit`.
pub fn chunks_of(f: &FileRow, from_seq: u32, limit: u32) -> Result<Vec<ChunkEntry>, PortError> {
    match &f.address {
        FileAddress::Digest(d) => {
            if from_seq > 0 || limit == 0 {
                return Ok(Vec::new());
            }
            let len = u32::try_from(f.size).unwrap_or(u32::MAX);
            Ok(vec![ChunkEntry {
                seq: 0,
                id: BlobId(*d),
                stored_len: len,
                plain_len: len,
            }])
        }
        FileAddress::Stream(_) => Err(PortError::Unavailable(BLOB_CHUNKED.to_owned())),
    }
}

/// What the store's placement answer comes to before the bytes are looked
/// for: serve (the bytes are checked next) or an answer of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placed {
    /// The store says yes; the bytes must be held.
    Serve,
    /// Final for this ask, or a wait.
    Answer(MayServe),
}

/// Map the store's `may_serve`. `Undecided` is a wait by a fixed token,
/// never a `No` and never a `Yes`.
pub fn placed(a: &EngineMayServe) -> Placed {
    match a {
        EngineMayServe::Yes => Placed::Serve,
        EngineMayServe::No => Placed::Answer(MayServe::No(RefusalName::new(BLOB_NOT_SERVED))),
        EngineMayServe::Waiting(lacks) => Placed::Answer(MayServe::Waiting(match lacks.first() {
            Some(r) => WaitKind::MissingRow(RowId(r.0)),
            None => WaitKind::Other(Arc::from(AUDIENCE_WAITING)),
        })),
        EngineMayServe::Undecided(_) => Placed::Answer(MayServe::Waiting(WaitKind::Other(
            Arc::from(BLOB_UNDECIDED),
        ))),
    }
}

/// The answer once the store said yes: `Yes` with the stored length when the
/// bytes are held, else a wait.
pub fn served(held_len: Option<usize>) -> MayServe {
    match held_len {
        Some(n) => MayServe::Yes {
            stored_len: u32::try_from(n).unwrap_or(u32::MAX),
        },
        None => MayServe::Waiting(WaitKind::Other(Arc::from(BLOB_NOT_HELD))),
    }
}

/// Map what `put_file_bytes` did with one blob. A row not held yet is a
/// wait (offer again), a chunked file is `Unavailable`; the named mismatch
/// is the only refusal.
pub fn adopt_outcome(o: &EnginePut) -> Result<AdoptOutcome, PortError> {
    Ok(match o {
        EnginePut::Stored(_) => AdoptOutcome::Admitted,
        EnginePut::AlreadyHeld(_) => AdoptOutcome::AlreadyHeld,
        EnginePut::NotTheAddress => AdoptOutcome::Refused {
            name: RefusalName::new(BLOB_NOT_THE_ADDRESS),
            retryable: false,
        },
        EnginePut::NoFileRow => AdoptOutcome::Defer {
            retry_after_ms: ROW_WAIT_RETRY_MS,
        },
        EnginePut::ChunkedNotServed => {
            return Err(PortError::Unavailable(BLOB_CHUNKED.to_owned()));
        }
    })
}

/// A blob being received: the store's receiver and the row it is for.
struct Receiving {
    row: RowId,
    inner: BlobReceiver,
}

/// The answer to a receiver that is not this adapter's.
fn not_this_stores() -> PortError {
    PortError::Corrupt("a blob receiver of another store".to_owned())
}

/// The next bytes of a blob being received. `false`: more than declared.
pub(super) async fn receive_write(
    receiving: &mut BlobReceiving,
    bytes: &[u8],
) -> Result<bool, PortError> {
    let r = receiving
        .0
        .downcast_mut::<Receiving>()
        .ok_or_else(not_this_stores)?;
    match r.inner.write(bytes).await {
        Ok(Wrote::Taken { .. }) => Ok(true),
        Ok(Wrote::TooMany) => Ok(false),
        Err(ChunkError::Plane(p)) => Err(plane_error(&p)),
        Err(other) => Err(chunks::chunk_error(&other)),
    }
}

/// Give a blob being received up.
pub(super) async fn receive_abort(receiving: BlobReceiving) {
    if let Ok(r) = receiving.0.downcast::<Receiving>() {
        let _ = r.inner.abort().await;
    }
}

/// Map a fault of the receive door: the store's own size refusal is named
/// (at `begin_blob` before a byte, or from `put_file_bytes` after them), any
/// other fault is `Unavailable`.
pub fn receive_fault(e: &ChunkError) -> Result<AdoptOutcome, PortError> {
    match e {
        ChunkError::Store(BlobError::InlineSizeExceeded { .. }) => Ok(AdoptOutcome::Refused {
            name: RefusalName::new(BLOB_INLINE_EXCEEDED),
            retryable: false,
        }),
        ChunkError::Plane(p) => adopt_fault(p),
        other => Err(chunks::chunk_error(other)),
    }
}

/// Map a fault of `put_file_bytes`: the store's own size refusal is named,
/// any other fault is `Unavailable`.
pub fn adopt_fault(e: &BlobPlaneError) -> Result<AdoptOutcome, PortError> {
    match e {
        BlobPlaneError::Store(BlobError::InlineSizeExceeded { .. }) => Ok(AdoptOutcome::Refused {
            name: RefusalName::new(BLOB_INLINE_EXCEEDED),
            retryable: false,
        }),
        other => Err(plane_error(other)),
    }
}

/// The store's holders of a file as the port's. `NoManifest` and a row not
/// held are waits; `BytesInRow` is a wait too, by the store's word: the
/// plan ends that pull (`bytes_in_row`), and a holder list never does.
pub fn holders_answer(row: &RowId, h: &EngineHolders) -> Holders {
    match h {
        EngineHolders::Nodes(keys) => {
            Holders::Peers(keys.iter().map(|k| PeerRef::new(k)).collect())
        }
        EngineHolders::NoManifest => {
            Holders::Waiting(WaitKind::Other(Arc::from(HOLDERS_NO_MANIFEST)))
        }
        EngineHolders::BytesInRow => {
            Holders::Waiting(WaitKind::Other(Arc::from(BLOB_WORD_BYTES_IN_ROW)))
        }
        EngineHolders::NotHeld => Holders::Waiting(WaitKind::MissingRow(*row)),
        // Final at the plan (`blob_row_not_a_file`); a holder list never ends
        // a pull, so here it is a wait by that name.
        EngineHolders::NotAFile => {
            Holders::Waiting(WaitKind::Other(Arc::from(BLOB_ROW_NOT_A_FILE)))
        }
    }
}

/// The store's "received by" of a file as the port's: the node keys with a
/// `here` in force for every stored object of it. A file whose bytes ride in
/// its row has no receipts, nor has a row that is not a file (empty); a
/// manifest or a row not held yet is a wait.
pub fn received_answer(h: &EngineHolders) -> Result<Vec<PeerRef>, PortError> {
    match h {
        EngineHolders::Nodes(keys) => Ok(keys.iter().map(|k| PeerRef::new(k)).collect()),
        EngineHolders::BytesInRow | EngineHolders::NotAFile => Ok(Vec::new()),
        EngineHolders::NoManifest => Err(PortError::Unavailable(RECEIVED_NO_MANIFEST.to_owned())),
        EngineHolders::NotHeld => Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned())),
    }
}

/// The plan of a row the store holds no file row for, by the store's own
/// answer: held and not a file is the final `blob_row_not_a_file`
/// (CIRISEdge#1068); not held yet (or anything else, a row that became a
/// file between two reads) is a wait on the row.
pub fn plan_without_file(row: &RowId, h: &EngineHolders) -> PlanStep {
    match h {
        EngineHolders::NotAFile => PlanStep::No(RefusalName::new(BLOB_ROW_NOT_A_FILE)),
        _ => PlanStep::Waiting(WaitKind::MissingRow(*row)),
    }
}

/// What `read_plain` answers for a sealed (private) file: a final refusal.
/// The store never opens a private file, so a caller must not poll.
pub fn sealed_answer() -> ReadAnswer {
    ReadAnswer::No(RefusalName::new(BLOB_SEALED))
}

/// The plaintext bytes of `bytes` from `offset`, at most `len`.
pub fn slice_plain(bytes: &[u8], offset: u64, len: u32) -> Vec<u8> {
    let Ok(start) = usize::try_from(offset) else {
        return Vec::new();
    };
    if start >= bytes.len() {
        return Vec::new();
    }
    let end = start.saturating_add(len as usize).min(bytes.len());
    bytes[start..end].to_vec()
}

/// What a finished blob hands the file-row producer: its digest and length.
pub fn descriptor_of(digest: &[u8; 32], plain_len: u64) -> Arc<[u8]> {
    let mut d = Vec::with_capacity(40);
    d.extend_from_slice(digest);
    d.extend_from_slice(&plain_len.to_be_bytes());
    Arc::from(d)
}

/// The Kernel's link facts for a peer the node has proven on a link. A shaped
/// link is shaped-only (it carries rows only); an unshaped one is one link.
/// `whole_size` is the file's declared whole size.
pub fn kernel_link(attributed: &str, link: &BlobLink) -> kcopy::LinkFacts<String> {
    kcopy::LinkFacts {
        attributed: Some(attributed.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: if link.shaped {
            kplanes::LinkShaping::ShapedOnly {
                frame_limit: crate::store_port::plane::SHAPED_FRAME_LIMIT,
            }
        } else {
            kplanes::LinkShaping::None
        },
        wants: kcopy::Want::Bytes,
        whole_size: link.whole_size,
    }
}

/// The Kernel's gate answer as the port's, its word verbatim.
pub fn verdict_of<I>(v: &kblob::Verdict<I>) -> BlobVerdict {
    match v {
        kblob::Verdict::Go => BlobVerdict::Go,
        kblob::Verdict::Wait(kblob::Pending::OwnReceipt) => {
            BlobVerdict::Wait(BlobWait::OwnReceiptPending)
        }
        kblob::Verdict::Wait(kblob::Pending::CustodyNotForAudience) => {
            BlobVerdict::Wait(BlobWait::CustodyNotForAudience)
        }
        // A wait the Kernel adds later is still a wait: asked again on the
        // store's mark, never read as a refusal.
        kblob::Verdict::Wait(_) => BlobVerdict::Wait(BlobWait::Row),
        kblob::Verdict::Refuse(r) => BlobVerdict::Refuse(RefusalName::new(r.as_str())),
    }
}

/// A gate that could not read the rows it needs is a wait on a row, never a
/// refusal; any other fault is the store's.
pub fn gate_answer<I>(
    r: Result<kblob::Verdict<I>, BlobPlaneError>,
) -> Result<BlobVerdict, PortError> {
    match r {
        Ok(v) => Ok(verdict_of(&v)),
        Err(BlobPlaneError::Waiting { .. } | BlobPlaneError::RoomUnresolved(_)) => {
            Ok(BlobVerdict::Wait(BlobWait::Row))
        }
        Err(e) => Err(plane_error(&e)),
    }
}

/// The port's receipt state as the store's.
pub fn custody_state(s: ReceiptState) -> CustodyState {
    match s {
        ReceiptState::Here => CustodyState::Here,
        ReceiptState::None => CustodyState::None,
    }
}

/// The port's draft as the store's.
pub fn engine_draft(d: &ReceiptDraft) -> Draft {
    Draft {
        protected: d.protected.clone(),
        payload: d.payload.clone(),
        sig_structure: d.sig_structure.clone(),
    }
}

/// The store's draft as the port's.
pub fn port_draft(d: &Draft) -> ReceiptDraft {
    ReceiptDraft {
        protected: d.protected.clone(),
        payload: d.payload.clone(),
        sig_structure: d.sig_structure.clone(),
    }
}

// ---- the verbs -------------------------------------------------------------

impl PersistStore {
    /// The store's inline cap, as its backend states it.
    pub(super) fn inline_cap(&self) -> usize {
        self.engine.inline_bytes_cap()
    }

    async fn file_row(&self, row: &RowId) -> Result<Option<FileRow>, PortError> {
        let dir = self.dir();
        eb::file_row_of(dir.as_ref(), &EngineRowId(row.0))
            .await
            .map_err(|e| plane_error(&e))
    }

    /// The length of a stored object without its body (persist 62.2.0,
    /// CIRISEdge#1069): what a serve sends and the digest hashes.
    async fn held_len(&self, sha: &[u8; 32]) -> Result<Option<usize>, PortError> {
        Ok(self
            .engine
            .blob_len(sha)
            .await
            .map_err(|e| plane_error(&e))?
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX)))
    }

    async fn blob_bytes(&self, sha: &[u8; 32]) -> Result<Option<Vec<u8>>, PortError> {
        self.engine.blob(sha).await.map_err(|e| plane_error(&e))
    }

    /// Which of `shas` the store holds bytes for, in order.
    async fn stored_has(&self, shas: &[[u8; 32]]) -> Result<Vec<bool>, PortError> {
        self.engine
            .has_blobs(shas)
            .await
            .map_err(|e| plane_error(&e))
    }

    pub(super) async fn blob_plan_impl(&self, row: &RowId) -> Result<PlanStep, PortError> {
        let Some(f) = self.file_row(row).await? else {
            // Not held, or held and not a file: the store tells them apart.
            let h = self
                .engine
                .file_received_by(&EngineRowId(row.0))
                .await
                .map_err(|e| chunks::chunk_error(&e))?;
            return Ok(plan_without_file(row, &h));
        };
        if let FileAddress::Stream(sid) = &f.address {
            return self.chunk_plan(row, sid).await;
        }
        plan_of(&f)
    }

    /// The file row's own `size`, with or without a plan.
    pub(super) async fn declared_size_impl(&self, row: &RowId) -> Result<Option<u64>, PortError> {
        Ok(self.file_row(row).await?.map(|f| f.size))
    }

    pub(super) async fn plan_chunks_impl(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        match self.file_row(row).await? {
            Some(FileRow {
                address: FileAddress::Stream(_),
                ..
            }) => self.chunk_list(row, from_seq, limit).await,
            Some(f) => chunks_of(&f, from_seq, limit),
            None => Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned())),
        }
    }

    pub(super) async fn has_blobs_impl(
        &self,
        row: &RowId,
        ids: &[BlobId],
    ) -> Result<Vec<bool>, PortError> {
        if ids.len() > crate::store_port::MAX_HAS_BLOBS {
            return Err(PortError::Unavailable(BLOB_OVER_PORT_BOUND.to_owned()));
        }
        self.blobs_held(row, ids).await
    }

    /// Who holds `row`'s bytes, by the receipts in force this node holds,
    /// this node left out (persist `Engine::file_holders`).
    pub(super) async fn holders_of_impl(&self, row: &RowId) -> Result<Holders, PortError> {
        let me = self.own_key().await?;
        let h = self
            .engine
            .file_holders(&me, &EngineRowId(row.0))
            .await
            .map_err(|e| chunks::chunk_error(&e))?;
        Ok(holders_answer(row, &h))
    }

    /// The nodes that have received the whole of `row`, this node included
    /// (persist `Engine::file_received_by`).
    pub(super) async fn received_by_impl(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let h = self
            .engine
            .file_received_by(&EngineRowId(row.0))
            .await
            .map_err(|e| chunks::chunk_error(&e))?;
        received_answer(&h)
    }

    /// The files this node holds the row of and not the whole bytes, after
    /// `after`, at most `limit`, none over `max_size`, none this node dropped
    /// on purpose (its own `none` in force, so an evicted file is not pulled
    /// again) (persist `Engine::owed_files`). A work list: each pull is still
    /// gated.
    pub(super) async fn owed_blobs_impl(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        let me = self.own_key().await?;
        Ok(self
            .engine
            .owed_files(&me, after.map(|r| EngineRowId(r.0)), limit, max_size)
            .await
            .map_err(|e| chunks::chunk_error(&e))?
            .into_iter()
            .map(|o| RowId(o.row.0))
            .collect())
    }

    /// The store's placement answer for `peer`, the bytes checked after a yes.
    async fn serve_answer(
        &self,
        peer: &PeerRef,
        row: &RowId,
        sha: &[u8; 32],
    ) -> Result<MayServe, PortError> {
        let dir = self.dir();
        let ans = eb::may_serve(dir.as_ref(), &peer.0.to_string(), &EngineRowId(row.0), sha)
            .await
            .map_err(|e| plane_error(&e))?;
        Ok(match placed(&ans) {
            Placed::Serve => served(self.held_len(sha).await?),
            Placed::Answer(a) => a,
        })
    }

    pub(super) async fn may_serve_blob_impl(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        if self.chunked_row(row).await?.is_some() {
            return self.chunk_serve(peer, row, id).await;
        }
        self.serve_answer(peer, row, &id.0).await
    }

    /// A stored blob by its digest (an inline file's, or a chunk), else a
    /// chunked file's manifest with its head (asked by its stream's address
    /// or its digest).
    pub(super) async fn get_blob_impl(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        if let Some(b) = self.blob_bytes(&id.0).await? {
            return Ok(Some(Arc::from(b)));
        }
        Ok(self.manifest_bytes(id).await?.map(Arc::from))
    }

    /// A part of a stored blob by its digest (persist `Engine::blob_range`,
    /// CIRISPersist#1389: an inline file's blob, or a chunk), else that part
    /// of a chunked file's manifest with its head, which this adapter makes
    /// from two reads and is small.
    pub(super) async fn blob_part_impl(
        &self,
        id: &BlobId,
        from: u64,
        len: u32,
    ) -> Result<Option<BlobPart>, PortError> {
        let part = self
            .engine
            .blob_range(&id.0, from, u64::from(len))
            .await
            .map_err(|e| plane_error(&e))?;
        if let Some(p) = part {
            return Ok(Some(BlobPart {
                bytes: Arc::from(p.bytes),
                blob_len: p.blob_len,
            }));
        }
        Ok(self
            .manifest_bytes(id)
            .await?
            .map(|bundle| crate::store_port::part_of(&bundle, from, len)))
    }

    pub(super) async fn adopt_blobs_impl(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        if items.len() > crate::store_port::MAX_ADOPT_ITEMS {
            return Err(PortError::Unavailable(BLOB_OVER_PORT_BOUND.to_owned()));
        }
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            out.push(self.receive_whole(row, it).await?);
        }
        Ok(out)
    }

    /// Begin to receive one blob for `row` (persist `Engine::begin_blob`,
    /// CIRISPersist#1389): what the store will not keep it says here, before
    /// a byte. A chunked file's manifest is not received this way: it comes
    /// whole with its head, through `adopt_blobs`.
    pub(super) async fn receive_begin_impl(
        &self,
        row: &RowId,
        id: &BlobId,
        declared: u32,
    ) -> Result<ReceiveBegun, PortError> {
        let er = EngineRowId(row.0);
        let begun = match self
            .engine
            .begin_blob(&er, &id.0, u64::from(declared))
            .await
        {
            Ok(b) => b,
            Err(e) => return receive_fault(&e).map(ReceiveBegun::Decided),
        };
        Ok(match begun {
            Begun::Receiver(inner) => {
                ReceiveBegun::Open(BlobReceiving(Box::new(Receiving { row: *row, inner })))
            }
            Begun::Here(v) => ReceiveBegun::Decided(self.received_outcome(row, &v).await?),
            Begun::Refused(no) => ReceiveBegun::Decided(self.not_kept_outcome(row, no).await?),
        })
    }

    /// Every byte is written: the store checks and keeps, or says why not.
    pub(super) async fn receive_finish_impl(
        &self,
        receiving: BlobReceiving,
    ) -> Result<AdoptOutcome, PortError> {
        let r = receiving
            .0
            .downcast::<Receiving>()
            .map_err(|_| not_this_stores())?;
        match r.inner.finish().await {
            Ok(v) => self.received_outcome(&r.row, &v).await,
            Err(e) => receive_fault(&e),
        }
    }

    /// Keep one blob received for `row`, through the store's receive door
    /// (persist `Engine::begin_blob`, CIRISPersist#1389). The store finds the
    /// blob's place itself (the row's one blob, or a chunk at every position
    /// the held manifest names its digest at) and hashes the bytes as they
    /// pass, so nothing is read here to find a chunk's position. A manifest
    /// does not go through that door: its id is its stream's address, and it
    /// goes with its head to `put_file_manifest`.
    async fn receive_whole(&self, row: &RowId, it: &AdoptItem) -> Result<AdoptOutcome, PortError> {
        let er = EngineRowId(row.0);
        let declared = it.bytes.len() as u64;
        let begun = match self.engine.begin_blob(&er, &it.id.0, declared).await {
            Ok(b) => b,
            Err(e) => return receive_fault(&e),
        };
        let mut receiver = match begun {
            Begun::Receiver(r) => r,
            Begun::Here(v) => return self.received_outcome(row, &v).await,
            Begun::Refused(NotKept::StreamAddress) => return self.manifest_adopt(row, it).await,
            Begun::Refused(no) => return self.not_kept_outcome(row, no).await,
        };
        match receiver.write(&it.bytes).await {
            Ok(Wrote::Taken { .. }) => {}
            // The declared length is the bytes' own, so more cannot come.
            Ok(Wrote::TooMany) => return Ok(AdoptOutcome::Mismatch),
            Err(e) => {
                // Nothing of the bytes is left; the fault is the store's.
                let _ = receiver.abort().await;
                return receive_fault(&e);
            }
        }
        match receiver.finish().await {
            Ok(v) => self.received_outcome(row, &v).await,
            Err(e) => receive_fault(&e),
        }
    }

    /// The receive door's verdict as the port's adopt outcome.
    async fn received_outcome(&self, row: &RowId, v: &Received) -> Result<AdoptOutcome, PortError> {
        match v {
            Received::File(o) => adopt_outcome(o),
            Received::Chunk(at) => Ok(chunks::chunks_outcome(at)),
            Received::NotKept(no) => self.not_kept_outcome(row, *no).await,
        }
    }

    /// Why the receive door keeps nothing, as the port's adopt outcome. A row
    /// or a manifest not held yet is a wait, by this adapter's own time (the
    /// door names none).
    async fn not_kept_outcome(&self, row: &RowId, no: NotKept) -> Result<AdoptOutcome, PortError> {
        let refused = |name: &str| AdoptOutcome::Refused {
            name: RefusalName::new(name),
            retryable: false,
        };
        Ok(match no {
            NotKept::NoFileRow | NotKept::NoManifest => AdoptOutcome::Defer {
                retry_after_ms: ROW_WAIT_RETRY_MS,
            },
            NotKept::Withdrawn => refused(crate::store_port::BLOB_CHUNK_WITHDRAWN),
            // Taken down here: no error, so that the pull ends. The store
            // leaves the row out of what is owed while the takedown stands.
            NotKept::TakenDown => refused(crate::store_port::BLOB_TAKEN_DOWN),
            // The file does not name the id: by the name each kind of file
            // had for it before (read only here, on a refusal).
            NotKept::NotNamed => {
                if self.chunked_row(row).await?.is_some() {
                    refused(crate::store_port::BLOB_CHUNK_NOT_THE_CHUNK)
                } else {
                    refused(BLOB_NOT_THE_ADDRESS)
                }
            }
            NotKept::OtherLength => refused(BLOB_OTHER_LENGTH),
            // The bytes are not the blob: the sender is struck.
            NotKept::NotTheBlob => AdoptOutcome::Mismatch,
            // A manifest is taken before the door is written to.
            NotKept::StreamAddress => refused(crate::store_port::BLOB_MANIFEST_REFUSED),
        })
    }

    pub(super) async fn read_plain_impl(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        let Some(f) = self.file_row(row).await? else {
            return Ok(ReadAnswer::Waiting(WaitKind::MissingRow(*row)));
        };
        let sha = match &f.address {
            FileAddress::Digest(d) => *d,
            FileAddress::Stream(_) => {
                return self.chunk_read(row, &f, viewer, offset, len).await;
            }
        };
        if f.sealed {
            return Ok(sealed_answer());
        }
        match self.serve_answer(viewer, row, &sha).await? {
            MayServe::Yes { .. } => match self.blob_bytes(&sha).await? {
                Some(b) => Ok(ReadAnswer::Bytes(slice_plain(&b, offset, len))),
                None => Ok(ReadAnswer::Absent { seqs: 0..1 }),
            },
            MayServe::No(n) => Ok(ReadAnswer::No(n)),
            MayServe::Waiting(w) => match &w {
                WaitKind::Other(t) if &**t == BLOB_NOT_HELD => {
                    Ok(ReadAnswer::Absent { seqs: 0..1 })
                }
                _ => Ok(ReadAnswer::Waiting(w)),
            },
            MayServe::Defer { .. } => Ok(ReadAnswer::Waiting(WaitKind::Other(Arc::from(
                BLOB_UNDECIDED,
            )))),
        }
    }

    pub(super) fn begin_blob_impl(&self, declared_len: u64) -> Result<BlobWriter, RefusalName> {
        self.blobs
            .begin(declared_len, self.inline_cap())
            .map_err(RefusalName::new)
    }

    pub(super) fn write_part_impl(&self, w: BlobWriter, seq: u32, part: &[u8]) -> WriteOutcome {
        match self.blobs.write(w, seq, part) {
            Ok(()) => WriteOutcome::Ok,
            Err(t) => WriteOutcome::Refused(RefusalName::new(t)),
        }
    }

    pub(super) fn finish_blob_impl(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        let bytes = match self.blobs.finish(w) {
            Ok(b) => b,
            Err(t) => return Ok(Err(RefusalName::new(t))),
        };
        let plain_len = bytes.len() as u64;
        // The store keeps the unreferenced bytes itself until the file row
        // naming their digest is admitted (through either put).
        match self.engine.park_file_bytes(&bytes) {
            Ok(digest) => Ok(Ok(Published {
                descriptor: descriptor_of(&digest, plain_len),
                root: BlobId(digest),
                plain_len,
            })),
            // Full is a wait, offer again; too large is the fixed refusal.
            Err(ParkRefusal::Full) => Err(PortError::Unavailable(BLOB_PARK_FULL.to_owned())),
            Err(ParkRefusal::TooLarge) => Ok(Err(RefusalName::new(BLOB_OVER_CAP))),
        }
    }

    pub(super) fn abort_blob_impl(&self, w: BlobWriter) {
        self.blobs.abort(w);
    }

    /// This node's own key, as the store names it (the identity-ref its
    /// statements carry as `iss`).
    pub(super) async fn own_key(&self) -> Result<String, PortError> {
        self.engine
            .local_derived_key_id()
            .await
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))
    }

    pub(super) async fn may_offer_blob_impl(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        // A chunked file is judged by its own stream, the one `row` names.
        // Which other files name the same chunk is not asked: the first of
        // them was judged here before, in place of the row asked for.
        if let Some((_, sid)) = self.chunked_row(row).await? {
            return self
                .chunk_gate(peer, (row, &sid), id, link, Some(bytes_held))
                .await;
        }
        let me = self.own_key().await?;
        let peer_key = peer.0.to_string();
        let dir = self.dir();
        gate_answer(
            eb::may_offer_blob(
                dir.as_ref(),
                &me,
                &peer_key,
                &id.0,
                &kernel_link(&peer_key, link),
                bytes_held,
            )
            .await,
        )
    }

    pub(super) async fn may_receive_blob_impl(
        &self,
        from: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
    ) -> Result<BlobVerdict, PortError> {
        if let Some((_, sid)) = self.chunked_row(row).await? {
            return self.chunk_gate(from, (row, &sid), id, link, None).await;
        }
        let me = self.own_key().await?;
        let from_key = from.0.to_string();
        let dir = self.dir();
        gate_answer(
            eb::may_receive_blob(
                dir.as_ref(),
                &me,
                &from_key,
                &id.0,
                &kernel_link(&from_key, link),
            )
            .await,
        )
    }

    pub(super) async fn own_blob_receipt_impl(
        &self,
        row: &RowId,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        let Some(f) = self.file_row(row).await? else {
            return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned()));
        };
        if let FileAddress::Stream(sid) = &f.address {
            return self.chunk_receipt(row, &f, sid, id, state).await;
        }
        match &f.address {
            FileAddress::Digest(d) if d == &id.0 => {}
            _ => {
                return Err(PortError::Unavailable(
                    BLOB_RECEIPT_NOT_THE_DIGEST.to_owned(),
                ))
            }
        }
        // A private room's receipt is signed by the room key, which the node
        // keeps and edge does not hold: the host signs.
        if f.sealed {
            return Ok(OwnReceipt::ToHost(*id));
        }
        let signer = self
            .engine
            .composite_signer("custody_ack")
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))?;
        // A key bound under an identity signs as that identity (CC 2.6.1.7).
        let (kid, iss) = signer_pen(self.dir().as_ref(), signer, false)
            .await
            .map_err(|e| port_error(&e))?;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let dir = self.dir();
        let draft = eb::own_receipt(
            dir.as_ref(),
            &Pen { kid, iss },
            &EngineRowId(row.0),
            custody_state(state),
            RoomVoice::Public,
            at,
        )
        .await
        .map_err(|e| plane_error(&e))?;
        Ok(OwnReceipt::Draft(port_draft(&draft)))
    }

    pub(super) async fn sign_blob_receipt_impl(
        &self,
        draft: &ReceiptDraft,
    ) -> Result<Arc<[u8]>, PortError> {
        self.engine
            .sign_draft(&engine_draft(draft))
            .await
            .map(Arc::from)
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))
    }

    pub(super) async fn cut_blob_if_withdrawn_impl(&self, row: &RowId) -> Result<bool, PortError> {
        if self.chunked_row(row).await?.is_some() {
            return self.chunk_cut(row).await;
        }
        // This node's own key: the signer of a file keeps their own bytes.
        let me = self.own_key().await?;
        // The own-copy reading takes the device keys the host reported; outside
        // their scope it waits, and nothing is ever cut (persist 63.1).
        let keys = self.reported_keys();
        // Boxed: the store's cut is a large future since persist 63.9.
        ciris_persist::ask::own_copy::with_device_keys(
            keys,
            Box::pin(async {
                self.engine
                    .cut_withdrawn_file_blob(&EngineRowId(row.0), &me)
                    .await
                    .map_err(|e| plane_error(&e))
            }),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_persist::federation::edition2::names::RowId as ERow;

    /// A file row as the store presents it: a `file:v1` row addressed by
    /// digest carries its bytes exactly when it is at most 16 KiB (the door's
    /// rule).
    fn file(address: FileAddress, size: u64) -> FileRow {
        let in_row = matches!(address, FileAddress::Digest(_))
            && size <= crate::store_port::plane::SHAPED_FILE_MAX;
        FileRow {
            address,
            size,
            scope: "community".into(),
            sealed: false,
            bytes: in_row.then(|| vec![0; usize::try_from(size).unwrap()]),
        }
    }

    #[test]
    fn blobs_plan_of_an_inline_file_is_one_chunk_at_its_digest() {
        let f = file(FileAddress::Digest([7; 32]), 16_385);
        assert_eq!(
            plan_of(&f).unwrap(),
            PlanStep::Ready(PlanHead {
                root: BlobId([7; 32]),
                chunks: 1,
                plain_len: 16_385,
                stored_len: 16_385
            })
        );
        let c = chunks_of(&f, 0, 8).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].id, BlobId([7; 32]));
        assert!(chunks_of(&f, 1, 8).unwrap().is_empty());
        assert!(chunks_of(&f, 0, 0).unwrap().is_empty());
    }

    #[test]
    fn blobs_a_file_of_16384_bytes_has_no_blob_its_plan_answers_bytes_in_row() {
        for size in [0, 90, 16_384] {
            let f = file(FileAddress::Digest([7; 32]), size);
            assert_eq!(
                plan_of(&f).unwrap(),
                PlanStep::No(RefusalName::new("bytes_in_row")),
                "size {size}"
            );
        }
        let big = file(FileAddress::Digest([7; 32]), 16_385);
        assert!(matches!(plan_of(&big).unwrap(), PlanStep::Ready(_)));
    }

    /// A file-tree manifest row is presented as a file row at its manifest
    /// digest with no bytes in it (persist 63): its plan is the blob at any
    /// size, a small manifest too (CIRISEdge#1128). Before: the plan re-read
    /// the size and answered `bytes_in_row` for every manifest of at most
    /// 16 KiB, so the pull ended there and nothing was fetched.
    #[test]
    fn blobs_a_small_tree_manifest_row_is_planned_as_its_blob() {
        for size in [1, 316, 16_384, 16_385] {
            let tree = FileRow {
                address: FileAddress::Digest([7; 32]),
                size,
                scope: "federation".into(),
                sealed: false,
                bytes: None,
            };
            assert_eq!(
                plan_of(&tree).unwrap(),
                PlanStep::Ready(PlanHead {
                    root: BlobId([7; 32]),
                    chunks: 1,
                    plain_len: size,
                    stored_len: size
                }),
                "size {size}"
            );
        }
    }

    #[test]
    fn blobs_the_kernels_words_map_verbatim_and_a_wait_is_never_a_refusal() {
        use ciris_persist::present::k5::blob::{Pending, Refusal, Verdict};
        let v = |x: Verdict<u8>| verdict_of(&x);
        assert_eq!(v(Verdict::Go), BlobVerdict::Go);
        assert_eq!(
            v(Verdict::Wait(Pending::OwnReceipt)),
            BlobVerdict::Wait(BlobWait::OwnReceiptPending)
        );
        assert_eq!(
            v(Verdict::Wait(Pending::Row(1))),
            BlobVerdict::Wait(BlobWait::Row)
        );
        for (r, w) in [
            (Refusal::BytesInRow, "bytes_in_row"),
            (Refusal::NoFileRow, "no_file_row"),
            (Refusal::UnsolicitedBlob, "unsolicited_blob"),
            (Refusal::BytesNotHeld, "bytes_not_held"),
            (Refusal::SenderNoReceipt, "sender_no_receipt"),
        ] {
            assert_eq!(
                v(Verdict::Refuse(r)),
                BlobVerdict::Refuse(RefusalName::new(w))
            );
        }
        // Rows the gate reads not held yet: a wait on a row.
        let lacks = BlobPlaneError::Waiting { lacks: Vec::new() };
        assert_eq!(
            gate_answer::<u8>(Err(lacks)).unwrap(),
            BlobVerdict::Wait(BlobWait::Row)
        );
    }

    #[test]
    fn blobs_a_shaped_link_is_shaped_only_and_the_size_is_the_files() {
        let l = kernel_link(
            "peer",
            &BlobLink {
                shaped: true,
                whole_size: 20_000,
            },
        );
        assert!(matches!(l.shaping, kplanes::LinkShaping::ShapedOnly { .. }));
        assert_eq!(l.whole_size, 20_000);
        assert_eq!(l.attributed.as_deref(), Some("peer"));
        let u = kernel_link(
            "peer",
            &BlobLink {
                shaped: false,
                whole_size: 1,
            },
        );
        assert!(matches!(u.shaping, kplanes::LinkShaping::None));
    }

    #[test]
    fn blobs_a_chunked_file_is_unavailable_never_a_refusal() {
        let f = file(FileAddress::Stream("file-x".into()), 9);
        assert!(matches!(plan_of(&f), Err(PortError::Unavailable(_))));
        assert!(matches!(
            chunks_of(&f, 0, 1),
            Err(PortError::Unavailable(_))
        ));
        assert!(matches!(
            adopt_outcome(&EnginePut::ChunkedNotServed),
            Err(PortError::Unavailable(_))
        ));
    }

    #[test]
    fn blobs_every_placement_answer_maps_without_inventing_a_yes() {
        assert_eq!(placed(&EngineMayServe::Yes), Placed::Serve);
        assert_eq!(
            placed(&EngineMayServe::No),
            Placed::Answer(MayServe::No(RefusalName::new(BLOB_NOT_SERVED)))
        );
        assert_eq!(
            placed(&EngineMayServe::Waiting(vec![ERow([3; 32])])),
            Placed::Answer(MayServe::Waiting(WaitKind::MissingRow(RowId([3; 32]))))
        );
        assert_eq!(
            placed(&EngineMayServe::Waiting(Vec::new())),
            Placed::Answer(MayServe::Waiting(WaitKind::Other(Arc::from(
                AUDIENCE_WAITING
            ))))
        );
        // Undecided is a wait by the fixed token, whatever its reason says.
        for why in ["a", "something else entirely"] {
            let Placed::Answer(MayServe::Waiting(WaitKind::Other(t))) =
                placed(&EngineMayServe::Undecided(why))
            else {
                panic!("undecided must be a wait");
            };
            assert_eq!(&*t, BLOB_UNDECIDED);
        }
    }

    #[test]
    fn blobs_a_yes_needs_the_bytes_held() {
        assert_eq!(served(Some(12)), MayServe::Yes { stored_len: 12 });
        assert_eq!(
            served(None),
            MayServe::Waiting(WaitKind::Other(Arc::from(BLOB_NOT_HELD)))
        );
    }

    #[test]
    fn blobs_adopt_outcomes_map_one_to_one() {
        assert_eq!(
            adopt_outcome(&EnginePut::Stored([1; 32])).unwrap(),
            AdoptOutcome::Admitted
        );
        assert_eq!(
            adopt_outcome(&EnginePut::AlreadyHeld([1; 32])).unwrap(),
            AdoptOutcome::AlreadyHeld
        );
        assert_eq!(
            adopt_outcome(&EnginePut::NotTheAddress).unwrap(),
            AdoptOutcome::Refused {
                name: RefusalName::new(BLOB_NOT_THE_ADDRESS),
                retryable: false
            }
        );
        // A row not held yet is a wait, not a refusal.
        assert!(matches!(
            adopt_outcome(&EnginePut::NoFileRow).unwrap(),
            AdoptOutcome::Defer { .. }
        ));
    }

    #[test]
    fn blobs_the_stores_size_refusal_is_named_other_faults_wait() {
        let over = BlobPlaneError::Store(BlobError::InlineSizeExceeded { size: 9, cap: 1 });
        assert_eq!(
            adopt_fault(&over).unwrap(),
            AdoptOutcome::Refused {
                name: RefusalName::new(BLOB_INLINE_EXCEEDED),
                retryable: false
            }
        );
        let down = BlobPlaneError::Store(BlobError::Backend("x".into()));
        assert!(matches!(adopt_fault(&down), Err(PortError::Unavailable(_))));
    }

    #[test]
    fn blobs_a_sealed_file_read_is_a_final_refusal_by_its_token() {
        assert_eq!(
            sealed_answer(),
            ReadAnswer::No(RefusalName::new("blob_sealed_not_plain"))
        );
    }

    #[test]
    fn a_statement_held_on_a_key_names_which_key_wait() {
        use super::super::{held_wait, KEY_WAIT_COVERING_RECORD, KEY_WAIT_PROOF};
        let w = |t: &str| WaitKind::Other(Arc::from(t));
        assert_eq!(
            held_wait("waits_on_key", "[CoveringRecord { kid: [1], at: 5 }]"),
            w(KEY_WAIT_COVERING_RECORD)
        );
        assert_eq!(
            held_wait("waits_on_key", "[Proof { kid: [1] }]"),
            w(KEY_WAIT_PROOF)
        );
        // A key wait the store words otherwise, and any other reason, keep
        // the store's own token.
        assert_eq!(held_wait("waits_on_key", "[Kid([1])]"), w("waits_on_key"));
        assert_eq!(held_wait("count_short", "x"), w("count_short"));
    }

    #[test]
    fn blobs_slice_plain_clamps_to_the_file() {
        let b = [1u8, 2, 3, 4, 5];
        assert_eq!(slice_plain(&b, 0, 99), b.to_vec());
        assert_eq!(slice_plain(&b, 2, 2), vec![3, 4]);
        assert!(slice_plain(&b, 5, 1).is_empty());
        assert!(slice_plain(&b, u64::MAX, 1).is_empty());
    }

    #[test]
    fn blobs_a_begin_over_the_cap_is_refused_before_anything_is_held() {
        let s = BlobState::default();
        assert_eq!(s.begin(101, 100), Err(BLOB_OVER_CAP));
        assert_eq!(s.open_len(), 0);
        assert!(s.begin(100, 100).is_ok());
    }

    #[test]
    fn blobs_open_assemblies_are_bounded_and_abort_frees_a_slot() {
        let s = BlobState::default();
        let ws: Vec<_> = (0..MAX_OPEN_ASSEMBLIES)
            .map(|_| s.begin(1, 10).unwrap())
            .collect();
        assert_eq!(s.begin(1, 10), Err(BLOB_ASSEMBLIES_FULL));
        s.abort(ws[0]);
        assert_eq!(s.open_len(), MAX_OPEN_ASSEMBLIES - 1);
        assert!(s.begin(1, 10).is_ok());
        assert_eq!(s.write(ws[0], 0, b"x"), Err(BLOB_NO_SUCH_WRITER));
    }

    #[test]
    fn blobs_parts_past_the_declared_length_are_refused_unheld() {
        let s = BlobState::default();
        let w = s.begin(5, 100).unwrap();
        assert!(s.write(w, 0, b"abc").is_ok());
        assert_eq!(s.write(w, 1, b"defg"), Err(BLOB_PART_OVER_DECLARED));
        // A part at a seq written replaces it and the count follows.
        assert!(s.write(w, 0, b"abcde").is_ok());
        assert_eq!(s.finish(w).unwrap(), b"abcde".to_vec());
        assert_eq!(s.open_len(), 0);
    }

    #[test]
    fn blobs_parts_assemble_in_seq_order_and_a_short_blob_is_refused() {
        let s = BlobState::default();
        let w = s.begin(6, 100).unwrap();
        s.write(w, 2, b"ef").unwrap();
        s.write(w, 0, b"ab").unwrap();
        s.write(w, 1, b"cd").unwrap();
        assert_eq!(s.finish(w).unwrap(), b"abcdef".to_vec());
        let w = s.begin(6, 100).unwrap();
        s.write(w, 0, b"ab").unwrap();
        assert_eq!(s.finish(w), Err(BLOB_DECLARED_MISMATCH));
        assert_eq!(s.open_len(), 0, "a refused finish drops the assembly");
    }

    #[test]
    fn blobs_the_part_count_is_bounded() {
        let s = BlobState::default();
        let w = s
            .begin(u64::try_from(MAX_ASSEMBLY_PARTS + 8).unwrap(), 1 << 20)
            .unwrap();
        for i in 0..MAX_ASSEMBLY_PARTS {
            s.write(w, u32::try_from(i).unwrap(), b"").unwrap();
        }
        assert_eq!(
            s.write(w, u32::try_from(MAX_ASSEMBLY_PARTS).unwrap(), b""),
            Err(BLOB_TOO_MANY_PARTS)
        );
    }

    #[test]
    fn blobs_the_descriptor_carries_the_digest_and_the_length() {
        let d = descriptor_of(&[9; 32], 258);
        assert_eq!(&d[..32], &[9; 32]);
        assert_eq!(&d[32..], &258u64.to_be_bytes());
    }
}
