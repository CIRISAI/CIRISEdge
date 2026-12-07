//! The chunked half of the real adapter's blob verbs: a `file:v1` row that
//! names a `stream_id` (a file over 16 KiB that does not fit one blob).
//!
//! Edge never reads a row. Every answer is the store's chunk doors
//! (`Engine::{put_file_manifest, put_file_chunk, file_manifest, file_head,
//! file_plan, file_chunks, file_blobs_of, file_holdings, read_file,
//! may_offer_file_blob, may_receive_file_blob, own_file_blob_receipt,
//! cut_withdrawn_file_chunks}`); this module only maps them onto the port's
//! types. `has_blobs`, `get_blob` and the two gates are asked by blob id
//! alone: the store's `file_blobs_of` names the file rows a digest belongs
//! to, read from the store on every call, so a restarted holder answers as
//! it did before (persist 62.2.0).
//!
//! # What a manifest is on the wire
//!
//! A puller does not know a chunked file's manifest digest (the row names a
//! stream, not a digest), and the store keeps a manifest only with the head
//! that seals its stream. So the manifest is asked for by the STREAM's own
//! address (the 32 bytes of the `file-{64 hex}` id) and served as one blob,
//! the manifest and its head together ([`bundle`]). The store verifies both
//! (canonical, bound to the head, the head signed by the file row's signer)
//! before it keeps either; nothing the bundle says is believed here.
//!
//! A stream's address is not a stored digest, so no store read maps it to a
//! row. The adapter keeps a bounded memo of the stream addresses it has seen
//! with their rows ([`StreamMemo`]), learned from a verb that carries the row
//! (`blob_plan`, `plan_chunks`, `may_serve_blob`, `adopt_blobs`). The wire
//! asks one of those before it asks a verb by id alone, so a restarted node
//! learns it again on the first ask. Every other answer is the store's.
//!
//! The receive gate is not asked for the manifest: its digest is not known
//! before it is held, and the Kernel names only what a held manifest names.
//! Every chunk is gated.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use ciris_persist::ask::audience::{self, MayReceive};
use ciris_persist::ask::blobs::{FileAddress, FileRow};
use ciris_persist::ask::chunks::{
    ChunkError, ChunkOutcome, FileBlobKind, Holdings, ManifestOutcome, PlannedFile, StreamKey,
    DEFAULT_CHUNK_BYTES,
};
use ciris_persist::ask::produce::{Pen, RoomVoice};
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_verify_core::transparency::SignedTreeHead;

use super::super::{
    audience_answer, AdoptItem, AdoptOutcome, Arc, EngineRowId, PeerRef, PersistStore, PortError,
    ReadAnswer, RefusalName, RowId, WaitKind, AUDIENCE_WAITING,
};
use super::{
    kernel_link, plane_error, slice_plain, verdict_of, BLOB_NOT_HELD, BLOB_NOT_SERVED,
    BLOB_NO_SIGNER, BLOB_UNDECIDED,
};
use crate::store_port::{
    BlobId, BlobLink, BlobVerdict, BlobWait, ChunkEntry, MayServe, OwnReceipt, PlanHead, PlanStep,
    ReceiptState, BLOB_CHUNK_NOT_THE_CHUNK, BLOB_CHUNK_WITHDRAWN, BLOB_MANIFEST_REFUSED,
};

/// The most stream addresses the memo remembers. The oldest is dropped
/// first; a dropped one is learned again from the next verb that carries
/// its row.
pub const MAX_STREAM_MEMO: usize = 4_096;
/// Four bytes that open a manifest bundle.
const BUNDLE_MAGIC: [u8; 4] = *b"CMH1";
/// A manifest bundle that is not one: refused by name, nothing kept.
pub const BLOB_BUNDLE_MALFORMED: &str = "blob_manifest_bundle_malformed";
/// A chunk position the held manifest does not name.
pub const BLOB_NOT_IN_MANIFEST: &str = "chunk_not_in_manifest";
/// The most chunks one manifest read lists (a chunk list is read whole to
/// find a digest's positions).
const CHUNKS_READ_MAX: usize = 1 << 20;

/// What a blob id is, of a chunked file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// The manifest and its head (asked by the stream's address, or by the
    /// manifest's own digest).
    Manifest,
    /// A chunk, at this position.
    Chunk(u64),
}

impl From<FileBlobKind> for Kind {
    fn from(k: FileBlobKind) -> Self {
        match k {
            FileBlobKind::Manifest => Kind::Manifest,
            FileBlobKind::Chunk(seq) => Kind::Chunk(seq),
        }
    }
}

#[derive(Default)]
struct MemoInner {
    map: BTreeMap<[u8; 32], RowId>,
    order: VecDeque<[u8; 32]>,
}

/// Stream addresses this adapter has seen, each with its file row. Bounded
/// by [`MAX_STREAM_MEMO`]. It holds no digest: a digest's rows are the
/// store's answer (`file_blobs_of`).
#[derive(Default)]
pub struct StreamMemo {
    inner: Mutex<MemoInner>,
}

impl StreamMemo {
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note(&self, addr: [u8; 32], row: RowId) {
        let mut g = self.lock();
        if g.map.insert(addr, row).is_none() {
            g.order.push_back(addr);
            while g.order.len() > MAX_STREAM_MEMO {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
        }
    }

    fn get(&self, addr: &[u8; 32]) -> Option<RowId> {
        self.lock().map.get(addr).copied()
    }
}

/// The 32 bytes a stream id (`file-{64 lowercase hex}`) spells.
#[must_use]
pub fn stream_address(stream_id: &str) -> Option<[u8; 32]> {
    let hex = stream_id.strip_prefix("file-")?;
    let b = hex::decode(hex).ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

/// A manifest and the head that seals its stream, as one blob.
#[must_use]
pub fn bundle(manifest: &[u8], head: &SignedTreeHead) -> Option<Vec<u8>> {
    let head = serde_json::to_vec(head).ok()?;
    let n = u32::try_from(manifest.len()).ok()?;
    let mut out = Vec::with_capacity(8 + manifest.len() + head.len());
    out.extend_from_slice(&BUNDLE_MAGIC);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(manifest);
    out.extend_from_slice(&head);
    Some(out)
}

/// A bundle taken apart. `None` for anything that is not one.
#[must_use]
pub fn unbundle(bytes: &[u8]) -> Option<(&[u8], SignedTreeHead)> {
    let rest = bytes.strip_prefix(&BUNDLE_MAGIC)?;
    let (len, rest) = rest.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() <= n {
        return None;
    }
    let (manifest, head) = rest.split_at(n);
    Some((manifest, serde_json::from_slice(head).ok()?))
}

pub(super) fn chunk_error(e: &ChunkError) -> PortError {
    match e {
        ChunkError::Plane(p) => plane_error(p),
        ChunkError::Store(_) => PortError::Unavailable("blob_plane_store".to_owned()),
        ChunkError::Invalid(_) | ChunkError::DidNotOpen { .. } => {
            PortError::Unavailable("blob_chunk_invalid".to_owned())
        }
    }
}

/// The store's gate answer as the port's: rows not yet held are a wait on a
/// row, never a refusal.
fn chunk_gate_answer<I>(
    r: Result<ciris_persist::present::k5::blob::Verdict<I>, ChunkError>,
) -> Result<BlobVerdict, PortError> {
    match r {
        Ok(v) => Ok(verdict_of(&v)),
        Err(ChunkError::Plane(p)) => super::gate_answer::<I>(Err(*p)),
        Err(e) => Err(chunk_error(&e)),
    }
}

/// What a manifest put did, as the port's adopt outcome.
fn manifest_outcome(o: &ManifestOutcome) -> AdoptOutcome {
    let refused = |name: &str| AdoptOutcome::Refused {
        name: RefusalName::new(name),
        retryable: false,
    };
    match o {
        ManifestOutcome::Stored(_) => AdoptOutcome::Admitted,
        ManifestOutcome::AlreadyHeld(_) => AdoptOutcome::AlreadyHeld,
        ManifestOutcome::NoFileRow | ManifestOutcome::HeadSignerWaiting(_) => AdoptOutcome::Defer {
            retry_after_ms: super::ROW_WAIT_RETRY_MS,
        },
        ManifestOutcome::Withdrawn => refused(BLOB_CHUNK_WITHDRAWN),
        ManifestOutcome::NotChunked
        | ManifestOutcome::Conflict(_)
        | ManifestOutcome::NotTheManifest(_)
        | ManifestOutcome::NotTheHead(_) => refused(BLOB_MANIFEST_REFUSED),
    }
}

/// What a chunk put did, as the port's adopt outcome. A chunk before its
/// manifest is a wait, never a refusal.
fn chunk_outcome(o: &ChunkOutcome) -> AdoptOutcome {
    let refused = |name: &str| AdoptOutcome::Refused {
        name: RefusalName::new(name),
        retryable: false,
    };
    match o {
        ChunkOutcome::Stored(_) => AdoptOutcome::Admitted,
        ChunkOutcome::AlreadyHeld(_) => AdoptOutcome::AlreadyHeld,
        ChunkOutcome::NoFileRow | ChunkOutcome::NoManifest => AdoptOutcome::Defer {
            retry_after_ms: super::ROW_WAIT_RETRY_MS,
        },
        ChunkOutcome::Withdrawn => refused(BLOB_CHUNK_WITHDRAWN),
        ChunkOutcome::NotInManifest => refused(BLOB_NOT_IN_MANIFEST),
        ChunkOutcome::NotTheChunk => refused(BLOB_CHUNK_NOT_THE_CHUNK),
        ChunkOutcome::NotChunked => refused(BLOB_MANIFEST_REFUSED),
    }
}

/// Whether `holdings` hold the blob at `kind`: the manifest, or the chunk at
/// its position with the digest `sha`.
fn held_at(holdings: Option<&Holdings>, kind: Kind, sha: &[u8; 32]) -> bool {
    match (kind, holdings) {
        (Kind::Manifest, Some(h)) => h.manifest.is_some(),
        (Kind::Chunk(seq), Some(h)) => h
            .chunks
            .iter()
            .any(|(s, c, held)| *s == seq && c == sha && *held),
        (_, None) => false,
    }
}

/// The plan of a chunked file whose manifest is held: the plaintext and the
/// stored size are the store's (they differ for a private room's file).
#[must_use]
pub fn plan_head(p: &ciris_persist::ask::chunks::FilePlan) -> PlanHead {
    PlanHead {
        root: BlobId(p.manifest),
        chunks: u32::try_from(p.chunks).unwrap_or(u32::MAX),
        plain_len: p.plain_size,
        stored_len: p.stored_size,
    }
}

/// One chunk of the store's list, as the port's.
#[must_use]
pub fn chunk_entry(c: &ciris_persist::ask::chunks::ChunkAt) -> ChunkEntry {
    ChunkEntry {
        seq: u32::try_from(c.seq).unwrap_or(u32::MAX),
        id: BlobId(c.sha256),
        stored_len: c.stored_len,
        plain_len: c.plain_len,
    }
}

impl PersistStore {
    /// The stream id of a held chunked file row, with its row.
    pub(super) async fn chunked_row(
        &self,
        row: &RowId,
    ) -> Result<Option<(FileRow, String)>, PortError> {
        Ok(self.file_row(row).await?.and_then(|f| match &f.address {
            FileAddress::Stream(s) => {
                let s = s.clone();
                Some((f, s))
            }
            FileAddress::Digest(_) => None,
        }))
    }

    /// The places blob `id` has in held chunked files: a stream address this
    /// adapter has seen (the manifest), else the store's `file_blobs_of`.
    /// Empty for a blob no chunked file names (an inline file's).
    pub(super) async fn blob_places(&self, id: &BlobId) -> Result<Vec<(RowId, Kind)>, PortError> {
        if let Some(row) = self.blobs.streams.get(&id.0) {
            return Ok(vec![(row, Kind::Manifest)]);
        }
        Ok(self
            .engine
            .file_blobs_of(&id.0)
            .await
            .map_err(|e| chunk_error(&e))?
            .into_iter()
            .map(|p| (RowId(p.row.0), Kind::from(p.at)))
            .collect())
    }

    /// The first place of blob `id` in a held chunked file, if any.
    pub(super) async fn chunk_place(
        &self,
        id: &BlobId,
    ) -> Result<Option<(RowId, Kind)>, PortError> {
        Ok(self.blob_places(id).await?.into_iter().next())
    }

    /// Note the stream address of `row`'s file.
    fn learn(&self, row: &RowId, sid: &str) -> Option<[u8; 32]> {
        let addr = stream_address(sid)?;
        self.blobs.streams.note(addr, *row);
        Some(addr)
    }

    /// The plan of a chunked file: fetch the manifest first, then the chunks.
    pub(super) async fn chunk_plan(&self, row: &RowId, sid: &str) -> Result<PlanStep, PortError> {
        let Some(addr) = self.learn(row, sid) else {
            return Ok(PlanStep::No(RefusalName::new(BLOB_MANIFEST_REFUSED)));
        };
        let plan = self
            .engine
            .file_plan(&EngineRowId(row.0))
            .await
            .map_err(|e| chunk_error(&e))?;
        Ok(match plan {
            Some(p) => PlanStep::Ready(plan_head(&p)),
            None => PlanStep::Fetch(vec![BlobId(addr)]),
        })
    }

    /// The chunk list of a chunked file from `from_seq`, at most `limit`.
    pub(super) async fn chunk_list(
        &self,
        row: &RowId,
        sid: &str,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        self.learn(row, sid);
        let list = self
            .engine
            .file_chunks(&EngineRowId(row.0), u64::from(from_seq), limit as usize)
            .await
            .map_err(|e| chunk_error(&e))?
            .ok_or_else(|| PortError::Unavailable(BLOB_NOT_HELD.to_owned()))?;
        Ok(list.iter().map(chunk_entry).collect())
    }

    /// Whether each blob of a chunked file named in `places` is held at its
    /// place. `holdings` caches the store's holdings per row for one call.
    async fn held_in_every_place(
        &self,
        id: &BlobId,
        places: &[(RowId, Kind)],
        holdings: &mut BTreeMap<RowId, Option<Holdings>>,
    ) -> Result<bool, PortError> {
        for (row, kind) in places {
            if let std::collections::btree_map::Entry::Vacant(v) = holdings.entry(*row) {
                let h = self
                    .engine
                    .file_holdings(&EngineRowId(row.0))
                    .await
                    .map_err(|e| chunk_error(&e))?;
                v.insert(h);
            }
            let h = holdings.get(row).and_then(Option::as_ref);
            if !held_at(h, *kind, &id.0) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Which of `ids` are held. A stream address is held when its file's
    /// manifest is. A stored digest whose bytes are not held is not; one
    /// whose bytes are held is held when every chunked file that names it
    /// holds it at its place (a chunk is kept per position, so bytes held
    /// for one file are not yet another file's), or when no chunked file
    /// names it (an inline file's blob).
    pub(super) async fn blobs_held(&self, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        let mut out = vec![false; ids.len()];
        let mut holdings: BTreeMap<RowId, Option<Holdings>> = BTreeMap::new();
        let mut stored: Vec<(usize, [u8; 32])> = Vec::with_capacity(ids.len());
        for (i, id) in ids.iter().enumerate() {
            if let Some(row) = self.blobs.streams.get(&id.0) {
                out[i] = self
                    .held_in_every_place(id, &[(row, Kind::Manifest)], &mut holdings)
                    .await?;
            } else {
                stored.push((i, id.0));
            }
        }
        if stored.is_empty() {
            return Ok(out);
        }
        let shas: Vec<[u8; 32]> = stored.iter().map(|(_, s)| *s).collect();
        let has = self.stored_has(&shas).await?;
        for ((i, sha), bytes_held) in stored.into_iter().zip(has) {
            if !bytes_held {
                continue;
            }
            let id = BlobId(sha);
            let places = self.blob_places(&id).await?;
            out[i] = self
                .held_in_every_place(&id, &places, &mut holdings)
                .await?;
        }
        Ok(out)
    }

    /// May `peer` have blob `id` of the chunked file `row`: the audience the
    /// store places the row at, then whether the bytes are held (their length
    /// read without the body, persist 62.2.0).
    pub(super) async fn chunk_serve(
        &self,
        peer: &PeerRef,
        row: &RowId,
        sid: &str,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        let addr = self.learn(row, sid);
        let kind = if addr == Some(id.0) {
            Some(Kind::Manifest)
        } else {
            self.blob_places(id)
                .await?
                .into_iter()
                .find(|(r, _)| r == row)
                .map(|(_, k)| k)
        };
        let Some(kind) = kind else {
            return Ok(MayServe::No(RefusalName::new(BLOB_NOT_SERVED)));
        };
        let dir = self.dir();
        let may = audience_answer(
            audience::may_receive(dir.as_ref(), &EngineRowId(row.0), &peer.0.to_string()).await,
        )
        .map_err(|e| super::audience_error(&e))?;
        match may {
            MayReceive::Yes => {}
            MayReceive::No => return Ok(MayServe::No(RefusalName::new(BLOB_NOT_SERVED))),
            MayReceive::Waiting { lacks } => {
                return Ok(MayServe::Waiting(match lacks.first() {
                    Some(r) => WaitKind::MissingRow(RowId(r.0)),
                    None => WaitKind::Other(Arc::from(AUDIENCE_WAITING)),
                }))
            }
            MayReceive::Undecided { .. } => {
                return Ok(MayServe::Waiting(WaitKind::Other(Arc::from(
                    BLOB_UNDECIDED,
                ))))
            }
        }
        Ok(match kind {
            // The manifest is served with its head: the bundle's length.
            Kind::Manifest => super::served(self.bundle_of(row).await?.map(|b| b.len())),
            Kind::Chunk(_) => super::served(self.held_len(&id.0).await?),
        })
    }

    /// The manifest of `row` with its head, as one blob.
    async fn bundle_of(&self, row: &RowId) -> Result<Option<Vec<u8>>, PortError> {
        let er = EngineRowId(row.0);
        let m = self
            .engine
            .file_manifest(&er)
            .await
            .map_err(|e| chunk_error(&e))?;
        let head = self
            .engine
            .file_head(&er)
            .await
            .map_err(|e| chunk_error(&e))?;
        Ok(match (m, head) {
            (Some(m), Some(h)) => bundle(&m.bytes, &h),
            _ => None,
        })
    }

    /// The bytes of a blob of a chunked file as stored, when `id` is a
    /// manifest (by its stream's address or its own digest): the manifest
    /// with its head. `None` for any other id (a chunk is read as a stored
    /// blob by its digest).
    pub(super) async fn manifest_bytes(&self, id: &BlobId) -> Result<Option<Vec<u8>>, PortError> {
        for (row, kind) in self.blob_places(id).await? {
            if kind == Kind::Manifest {
                return self.bundle_of(&row).await;
            }
        }
        Ok(None)
    }

    /// Keep blobs received for the chunked file `row`: the manifest with its
    /// head first, then each chunk at every position the held manifest
    /// names its digest at.
    pub(super) async fn chunk_adopt(
        &self,
        row: &RowId,
        sid: &str,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        let er = EngineRowId(row.0);
        let addr = self.learn(row, sid);
        // The held manifest's positions by digest, read once per call.
        let mut positions: Option<Option<BTreeMap<[u8; 32], Vec<u64>>>> = None;
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            if Some(it.id.0) == addr {
                out.push(match unbundle(&it.bytes) {
                    None => AdoptOutcome::Refused {
                        name: RefusalName::new(BLOB_BUNDLE_MALFORMED),
                        retryable: false,
                    },
                    Some((manifest, head)) => {
                        let o = self
                            .engine
                            .put_file_manifest(&er, manifest, &head)
                            .await
                            .map_err(|e| chunk_error(&e))?;
                        // A manifest kept now names chunks: read them again.
                        positions = None;
                        manifest_outcome(&o)
                    }
                });
                continue;
            }
            if positions.is_none() {
                positions = Some(
                    self.engine
                        .file_chunks(&er, 0, CHUNKS_READ_MAX)
                        .await
                        .map_err(|e| chunk_error(&e))?
                        .map(|list| {
                            let mut m: BTreeMap<[u8; 32], Vec<u64>> = BTreeMap::new();
                            for c in list {
                                m.entry(c.sha256).or_default().push(c.seq);
                            }
                            m
                        }),
                );
            }
            let seqs = match positions.as_ref().and_then(Option::as_ref) {
                // No manifest held yet: a wait.
                None => {
                    out.push(AdoptOutcome::Defer {
                        retry_after_ms: super::ROW_WAIT_RETRY_MS,
                    });
                    continue;
                }
                Some(m) => m.get(&it.id.0).cloned().unwrap_or_default(),
            };
            if seqs.is_empty() {
                // The held manifest does not name it: not this file's chunk.
                out.push(AdoptOutcome::Refused {
                    name: RefusalName::new(BLOB_CHUNK_NOT_THE_CHUNK),
                    retryable: false,
                });
                continue;
            }
            // A digest the manifest names at several positions (a repeated
            // chunk) is kept at each; the first answer stands for the item.
            let mut first = None;
            for seq in seqs {
                let o = self
                    .engine
                    .put_file_chunk(&er, seq, &it.bytes)
                    .await
                    .map_err(|e| chunk_error(&e))?;
                first.get_or_insert(chunk_outcome(&o));
            }
            out.push(first.unwrap_or(AdoptOutcome::Defer {
                retry_after_ms: super::ROW_WAIT_RETRY_MS,
            }));
        }
        Ok(out)
    }

    /// The Kernel's gate over a blob of a chunked file at its place
    /// (`row`, `kind`). `offer_held` is `Some(held)` for a serve to `peer`
    /// (`held` its bytes), else the receive gate's sender is `peer`.
    pub(super) async fn chunk_gate(
        &self,
        peer: &PeerRef,
        (row, kind): (RowId, Kind),
        id: &BlobId,
        link: &BlobLink,
        offer_held: Option<bool>,
    ) -> Result<BlobVerdict, PortError> {
        let Some((_, sid)) = self.chunked_row(&row).await? else {
            return Ok(BlobVerdict::Wait(BlobWait::Row));
        };
        let sha = match kind {
            Kind::Chunk(_) => id.0,
            Kind::Manifest => {
                match self
                    .engine
                    .file_plan(&EngineRowId(row.0))
                    .await
                    .map_err(|e| chunk_error(&e))?
                {
                    Some(p) => p.manifest,
                    None => return Ok(BlobVerdict::Wait(BlobWait::Row)),
                }
            }
        };
        let me = self.own_key().await?;
        let peer_key = peer.0.to_string();
        let facts = kernel_link(&peer_key, link);
        match offer_held {
            Some(held) => chunk_gate_answer(
                self.engine
                    .may_offer_file_blob(&me, &peer_key, &sid, &sha, &facts, held)
                    .await,
            ),
            None => chunk_gate_answer(
                self.engine
                    .may_receive_file_blob(&me, &peer_key, &sid, &sha, &facts)
                    .await,
            ),
        }
    }

    /// The node's own receipt for a blob of a chunked file: the manifest
    /// (asked by its stream's address or its digest) or a chunk the held
    /// manifest names.
    pub(super) async fn chunk_receipt(
        &self,
        row: &RowId,
        f: &FileRow,
        sid: &str,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        let er = EngineRowId(row.0);
        let addr = self.learn(row, sid);
        let Some(plan) = self
            .engine
            .file_plan(&er)
            .await
            .map_err(|e| chunk_error(&e))?
        else {
            return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned()));
        };
        let sha = if Some(id.0) == addr || id.0 == plan.manifest {
            plan.manifest
        } else {
            let named = self
                .engine
                .file_chunks(&er, 0, CHUNKS_READ_MAX)
                .await
                .map_err(|e| chunk_error(&e))?
                .is_some_and(|l| l.iter().any(|c| c.sha256 == id.0));
            if !named {
                return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned()));
            }
            id.0
        };
        if f.sealed {
            return Ok(OwnReceipt::ToHost);
        }
        let signer = self
            .engine
            .composite_signer("custody_ack")
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))?;
        let (kid, iss) = signer_identity(signer)
            .await
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))?;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let draft = self
            .engine
            .own_file_blob_receipt(
                &Pen { kid, iss },
                &er,
                &sha,
                super::custody_state(state),
                RoomVoice::Public,
                at,
            )
            .await
            .map_err(|e| chunk_error(&e))?;
        Ok(OwnReceipt::Draft(super::port_draft(&draft)))
    }

    /// Cut a withdrawn chunked file's manifest and chunks.
    pub(super) async fn chunk_cut(&self, row: &RowId) -> Result<bool, PortError> {
        self.engine
            .cut_withdrawn_file_chunks(&EngineRowId(row.0))
            .await
            .map_err(|e| chunk_error(&e))
    }

    /// A range of a chunked file's plaintext, for `viewer`.
    pub(super) async fn chunk_read(
        &self,
        row: &RowId,
        f: &FileRow,
        sid: &str,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        if f.sealed {
            return Ok(super::sealed_answer());
        }
        self.learn(row, sid);
        let dir = self.dir();
        let may = audience_answer(
            audience::may_receive(dir.as_ref(), &EngineRowId(row.0), &viewer.0.to_string()).await,
        )
        .map_err(|e| super::audience_error(&e))?;
        match may {
            MayReceive::Yes => {}
            MayReceive::No => return Ok(ReadAnswer::No(RefusalName::new(BLOB_NOT_SERVED))),
            MayReceive::Waiting { lacks } => {
                return Ok(ReadAnswer::Waiting(match lacks.first() {
                    Some(r) => WaitKind::MissingRow(RowId(r.0)),
                    None => WaitKind::Other(Arc::from(AUDIENCE_WAITING)),
                }))
            }
            MayReceive::Undecided { .. } => {
                return Ok(ReadAnswer::Waiting(WaitKind::Other(Arc::from(
                    BLOB_UNDECIDED,
                ))))
            }
        }
        let er = EngineRowId(row.0);
        if let Some(b) = self
            .engine
            .read_file(&er, &[])
            .await
            .map_err(|e| chunk_error(&e))?
        {
            return Ok(ReadAnswer::Bytes(slice_plain(&b, offset, len)));
        }
        let n = self
            .engine
            .file_holdings(&er)
            .await
            .map_err(|e| chunk_error(&e))?
            .map_or(1, |h| u32::try_from(h.chunks.len()).unwrap_or(u32::MAX));
        Ok(ReadAnswer::Absent { seqs: 0..n.max(1) })
    }

    /// Keep the manifest, its head and every chunk of a file this node
    /// produced, for the file row `row` (already held). The head is this
    /// node's, signed over the chunk digests. Returns the manifest's digest.
    ///
    /// `key` is the stream-epoch DEK of a private room's file; `None` at a
    /// clear scope. The row's `size` must be the plan's stored size
    /// ([`PlannedFile::size`]).
    ///
    /// # Errors
    /// [`PortError::Unavailable`] when the plan, the head or a door cannot
    /// answer; a refusal of the store is also `Unavailable` (nothing is kept
    /// that it did not accept).
    pub async fn publish_chunked_file(
        &self,
        row: &RowId,
        stream_id: &str,
        bytes: &[u8],
        key: Option<&StreamKey>,
    ) -> Result<[u8; 32], PortError> {
        let plan =
            ciris_persist::ask::chunks::plan_file(stream_id, bytes, DEFAULT_CHUNK_BYTES, key)
                .map_err(|e| chunk_error(&e))?;
        self.keep_planned(row, stream_id, &plan).await
    }

    /// As [`Self::publish_chunked_file`], for a plan already made.
    ///
    /// # Errors
    /// As [`Self::publish_chunked_file`].
    pub async fn keep_planned(
        &self,
        row: &RowId,
        stream_id: &str,
        plan: &PlannedFile,
    ) -> Result<[u8; 32], PortError> {
        let leaves = plan.leaves();
        let head = self
            .engine
            .sign_stream_sth(stream_id, &leaves, leaves.len() as u64)
            .await
            .map_err(|_| PortError::Unavailable(BLOB_NO_SIGNER.to_owned()))?;
        let er = EngineRowId(row.0);
        let o = self
            .engine
            .put_file_manifest(&er, &plan.manifest, &head)
            .await
            .map_err(|e| chunk_error(&e))?;
        if !matches!(
            o,
            ManifestOutcome::Stored(_) | ManifestOutcome::AlreadyHeld(_)
        ) {
            return Err(PortError::Unavailable(BLOB_MANIFEST_REFUSED.to_owned()));
        }
        for (seq, c) in plan.chunks.iter().enumerate() {
            let o = self
                .engine
                .put_file_chunk(&er, seq as u64, c)
                .await
                .map_err(|e| chunk_error(&e))?;
            if !matches!(o, ChunkOutcome::Stored(_) | ChunkOutcome::AlreadyHeld(_)) {
                return Err(PortError::Unavailable(BLOB_CHUNK_NOT_THE_CHUNK.to_owned()));
            }
        }
        self.learn(row, stream_id);
        Ok(plan.manifest_sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_address_is_the_bytes_its_id_spells() {
        let id = format!("file-{}", "ab".repeat(32));
        assert_eq!(stream_address(&id), Some([0xab; 32]));
        assert_eq!(stream_address("file-zz"), None);
        assert_eq!(stream_address(&"ab".repeat(32)), None);
    }

    #[test]
    fn a_bundle_that_is_not_one_is_not_taken_apart() {
        assert!(unbundle(b"").is_none());
        assert!(unbundle(b"CMH1\0\0\0\x09abc").is_none());
        assert!(unbundle(b"XXXX\0\0\0\0{}").is_none());
    }

    #[test]
    fn the_stream_memo_forgets_the_oldest_first() {
        let m = StreamMemo::default();
        let row = RowId([1; 32]);
        for i in 0..=MAX_STREAM_MEMO {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            m.note(id, row);
        }
        assert!(m.get(&[0u8; 32]).is_none());
        let mut last = [0u8; 32];
        last[..8].copy_from_slice(&(MAX_STREAM_MEMO as u64).to_be_bytes());
        assert_eq!(m.get(&last), Some(row));
    }

    #[test]
    fn a_blob_is_held_only_at_its_own_place() {
        let h = Holdings {
            stream_id: "file-x".into(),
            manifest: Some([9; 32]),
            chunks: vec![(0, [1; 32], true), (1, [1; 32], false), (2, [2; 32], true)],
        };
        assert!(held_at(Some(&h), Kind::Manifest, &[9; 32]));
        assert!(held_at(Some(&h), Kind::Chunk(0), &[1; 32]));
        // The same digest at another position is not held there yet.
        assert!(!held_at(Some(&h), Kind::Chunk(1), &[1; 32]));
        // A digest the position does not name is not held at it.
        assert!(!held_at(Some(&h), Kind::Chunk(2), &[1; 32]));
        assert!(!held_at(None, Kind::Manifest, &[9; 32]));
    }

    #[test]
    fn the_plan_carries_the_stores_two_sizes() {
        let p = ciris_persist::ask::chunks::FilePlan {
            manifest: [4; 32],
            manifest_len: 300,
            chunks: 3,
            stored_size: 3 * 1_000 + 3 * 40,
            plain_size: 3_000,
        };
        assert_eq!(
            plan_head(&p),
            PlanHead {
                root: BlobId([4; 32]),
                chunks: 3,
                plain_len: 3_000,
                stored_len: 3_120,
            }
        );
        let c = ciris_persist::ask::chunks::ChunkAt {
            seq: 2,
            sha256: [5; 32],
            stored_len: 1_040,
            plain_len: 1_000,
        };
        assert_eq!(
            chunk_entry(&c),
            ChunkEntry {
                seq: 2,
                id: BlobId([5; 32]),
                stored_len: 1_040,
                plain_len: 1_000,
            }
        );
    }
}
