//! The chunked half of the real adapter's blob verbs: a `file:v1` row that
//! names a `stream_id` (a file over 16 KiB that does not fit one blob).
//!
//! Edge never reads a row. Every answer is the store's chunk doors
//! (`Engine::{put_file_manifest, put_file_chunk, file_manifest, file_head,
//! file_chunk, file_holdings, read_file, may_offer_file_blob,
//! may_receive_file_blob, own_file_blob_receipt, cut_withdrawn_file_chunks}`);
//! this module only maps them onto the port's types and holds the one thing
//! the port's blob verbs lack: a row. `has_blobs`, `get_blob` and the two
//! gates are asked by blob id alone, so the adapter keeps a bounded index of
//! the blob ids it has planned, each with the row (and position) it belongs
//! to.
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
//! The receive gate is not asked for the manifest: its digest is not known
//! before it is held, and the Kernel names only what a held manifest names.
//! Every chunk is gated.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use ciris_persist::ask::audience::{self, MayReceive};
use ciris_persist::ask::blobs::{FileAddress, FileRow};
use ciris_persist::ask::chunks::{
    ChunkError, ChunkOutcome, ManifestOutcome, PlannedFile, StreamKey, DEFAULT_CHUNK_BYTES,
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

/// The most blob ids the index remembers. The oldest is dropped first; a
/// dropped id is learned again from the next plan.
pub const MAX_INDEXED_BLOBS: usize = 65_536;
/// Four bytes that open a manifest bundle.
const BUNDLE_MAGIC: [u8; 4] = *b"CMH1";
/// A manifest bundle that is not one: refused by name, nothing kept.
pub const BLOB_BUNDLE_MALFORMED: &str = "blob_manifest_bundle_malformed";
/// A chunk position the held manifest does not name.
pub const BLOB_NOT_IN_MANIFEST: &str = "chunk_not_in_manifest";

/// What a blob id is, of a chunked file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The manifest and its head (asked by the stream's address).
    Manifest,
    /// A chunk, at this position.
    Chunk(u64),
}

#[derive(Default)]
struct IndexInner {
    map: BTreeMap<[u8; 32], (RowId, Kind)>,
    order: VecDeque<[u8; 32]>,
}

/// The blob ids of chunked files this adapter has planned, with the row each
/// belongs to. Bounded by [`MAX_INDEXED_BLOBS`].
#[derive(Default)]
pub struct ChunkIndex {
    inner: Mutex<IndexInner>,
}

impl ChunkIndex {
    fn lock(&self) -> std::sync::MutexGuard<'_, IndexInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note(&self, id: [u8; 32], row: RowId, kind: Kind) {
        let mut g = self.lock();
        if g.map.insert(id, (row, kind)).is_none() {
            g.order.push_back(id);
            while g.order.len() > MAX_INDEXED_BLOBS {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
        }
    }

    fn get(&self, id: &[u8; 32]) -> Option<(RowId, Kind)> {
        self.lock().map.get(id).copied()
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

fn chunk_error(e: &ChunkError) -> PortError {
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

    /// The row a blob id of a chunked file belongs to, when this adapter has
    /// planned it.
    pub(super) fn chunk_member(&self, id: &BlobId) -> Option<RowId> {
        self.blobs.chunks.get(&id.0).map(|(r, _)| r)
    }

    /// Learn the blob ids of `row`'s file as far as it is known here.
    async fn learn(&self, row: &RowId, sid: &str) -> Result<Option<[u8; 32]>, PortError> {
        let Some(addr) = stream_address(sid) else {
            return Ok(None);
        };
        self.blobs.chunks.note(addr, *row, Kind::Manifest);
        let m = self
            .engine
            .file_manifest(&EngineRowId(row.0))
            .await
            .map_err(|e| chunk_error(&e))?;
        if let Some(m) = &m {
            self.blobs.chunks.note(m.sha256, *row, Kind::Manifest);
            for (seq, c) in m.positions() {
                self.blobs.chunks.note(c.sha, *row, Kind::Chunk(seq));
            }
        }
        Ok(m.map(|m| m.sha256))
    }

    /// The plan of a chunked file: fetch the manifest first, then the chunks.
    pub(super) async fn chunk_plan(
        &self,
        row: &RowId,
        f: &FileRow,
        sid: &str,
    ) -> Result<PlanStep, PortError> {
        let Some(addr) = stream_address(sid) else {
            return Ok(PlanStep::No(RefusalName::new(BLOB_MANIFEST_REFUSED)));
        };
        if self.learn(row, sid).await?.is_none() {
            return Ok(PlanStep::Fetch(vec![BlobId(addr)]));
        }
        let m = self
            .engine
            .file_manifest(&EngineRowId(row.0))
            .await
            .map_err(|e| chunk_error(&e))?;
        let Some(m) = m else {
            return Ok(PlanStep::Fetch(vec![BlobId(addr)]));
        };
        Ok(PlanStep::Ready(PlanHead {
            root: BlobId(m.sha256),
            chunks: u32::try_from(m.manifest.chunks.len()).unwrap_or(u32::MAX),
            plain_len: f.size,
            stored_len: f.size,
        }))
    }

    /// The chunk list of a chunked file from `from_seq`, at most `limit`.
    pub(super) async fn chunk_list(
        &self,
        row: &RowId,
        sid: &str,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        self.learn(row, sid).await?;
        let m = self
            .engine
            .file_manifest(&EngineRowId(row.0))
            .await
            .map_err(|e| chunk_error(&e))?
            .ok_or_else(|| PortError::Unavailable(BLOB_NOT_HELD.to_owned()))?;
        Ok(m.positions()
            .into_iter()
            .filter(|(s, _)| *s >= u64::from(from_seq))
            .take(limit as usize)
            .map(|(s, c)| ChunkEntry {
                seq: u32::try_from(s).unwrap_or(u32::MAX),
                id: BlobId(c.sha),
                stored_len: c.size,
                plain_len: c.size,
            })
            .collect())
    }

    /// Which of the indexed ids are held; `None` for an id this adapter has
    /// not planned (the caller asks the inline store).
    pub(super) async fn chunk_has(&self, ids: &[BlobId]) -> Result<Vec<Option<bool>>, PortError> {
        let mut held_of: BTreeMap<RowId, Option<ciris_persist::ask::chunks::Holdings>> =
            BTreeMap::new();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let Some((row, kind)) = self.blobs.chunks.get(&id.0) else {
                out.push(None);
                continue;
            };
            if let std::collections::btree_map::Entry::Vacant(v) = held_of.entry(row) {
                let h = self
                    .engine
                    .file_holdings(&EngineRowId(row.0))
                    .await
                    .map_err(|e| chunk_error(&e))?;
                v.insert(h);
            }
            let h = held_of.get(&row).and_then(Option::as_ref);
            out.push(Some(match (kind, h) {
                (Kind::Manifest, Some(h)) => h.manifest.is_some(),
                (Kind::Chunk(seq), Some(h)) => h
                    .chunks
                    .iter()
                    .any(|(s, c, held)| *s == seq && *c == id.0 && *held),
                (_, None) => false,
            }));
        }
        Ok(out)
    }

    /// May `peer` have blob `id` of the chunked file `row`: the audience the
    /// store places the row at, then whether the bytes are held.
    pub(super) async fn chunk_serve(
        &self,
        peer: &PeerRef,
        row: &RowId,
        sid: &str,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.learn(row, sid).await?;
        if self.blobs.chunks.get(&id.0).map(|(r, _)| r) != Some(*row) {
            return Ok(MayServe::No(RefusalName::new(BLOB_NOT_SERVED)));
        }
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
        let held = self.chunk_has(std::slice::from_ref(id)).await?;
        Ok(if held.first().copied().flatten() == Some(true) {
            let bytes = self.chunk_bytes(id).await?;
            super::served(bytes.map(|b| b.len()))
        } else {
            super::served(None)
        })
    }

    /// The bytes of an indexed blob as stored: a chunk, or a manifest with
    /// its head.
    pub(super) async fn chunk_bytes(&self, id: &BlobId) -> Result<Option<Vec<u8>>, PortError> {
        let Some((row, kind)) = self.blobs.chunks.get(&id.0) else {
            return Ok(None);
        };
        let er = EngineRowId(row.0);
        match kind {
            Kind::Chunk(seq) => self
                .engine
                .file_chunk(&er, seq)
                .await
                .map_err(|e| chunk_error(&e)),
            Kind::Manifest => {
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
        }
    }

    /// Keep blobs received for the chunked file `row`: the manifest with its
    /// head first, then each chunk at its position.
    pub(super) async fn chunk_adopt(
        &self,
        row: &RowId,
        sid: &str,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        let er = EngineRowId(row.0);
        let addr = stream_address(sid);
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
                        let a = manifest_outcome(&o);
                        if matches!(a, AdoptOutcome::Admitted | AdoptOutcome::AlreadyHeld) {
                            self.learn(row, sid).await?;
                        }
                        a
                    }
                });
                continue;
            }
            self.learn(row, sid).await?;
            let seq = match self.blobs.chunks.get(&it.id.0) {
                Some((r, Kind::Chunk(seq))) if r == *row => Some(seq),
                _ => None,
            };
            let Some(seq) = seq else {
                // Not named by a manifest held here: with none held it is a
                // wait; with one, it is not this file's chunk.
                let held = self
                    .engine
                    .file_manifest(&er)
                    .await
                    .map_err(|e| chunk_error(&e))?;
                out.push(if held.is_some() {
                    AdoptOutcome::Refused {
                        name: RefusalName::new(BLOB_CHUNK_NOT_THE_CHUNK),
                        retryable: false,
                    }
                } else {
                    AdoptOutcome::Defer {
                        retry_after_ms: super::ROW_WAIT_RETRY_MS,
                    }
                });
                continue;
            };
            let o = self
                .engine
                .put_file_chunk(&er, seq, &it.bytes)
                .await
                .map_err(|e| chunk_error(&e))?;
            out.push(chunk_outcome(&o));
        }
        Ok(out)
    }

    /// The Kernel's gate over a blob of a chunked file, for an indexed id.
    /// `offered_to` is the peer a serve is for (`held` its bytes), else the
    /// receive gate's sender is `peer`.
    pub(super) async fn chunk_gate(
        &self,
        peer: &PeerRef,
        id: &BlobId,
        link: &BlobLink,
        offer_held: Option<bool>,
    ) -> Result<BlobVerdict, PortError> {
        let Some((row, kind)) = self.blobs.chunks.get(&id.0) else {
            return Ok(BlobVerdict::Wait(BlobWait::Row));
        };
        let Some((_, sid)) = self.chunked_row(&row).await? else {
            return Ok(BlobVerdict::Wait(BlobWait::Row));
        };
        let sha = match kind {
            Kind::Chunk(_) => id.0,
            Kind::Manifest => {
                match self
                    .engine
                    .file_manifest(&EngineRowId(row.0))
                    .await
                    .map_err(|e| chunk_error(&e))?
                {
                    Some(m) => m.sha256,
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

    /// The node's own receipt for a blob of a chunked file.
    pub(super) async fn chunk_receipt(
        &self,
        row: &RowId,
        f: &FileRow,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        let Some((owner, how)) = self.blobs.chunks.get(&id.0) else {
            return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned()));
        };
        if owner != *row {
            return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned()));
        }
        let er = EngineRowId(row.0);
        let sha = match how {
            Kind::Chunk(_) => id.0,
            Kind::Manifest => match self
                .engine
                .file_manifest(&er)
                .await
                .map_err(|e| chunk_error(&e))?
            {
                Some(m) => m.sha256,
                None => return Err(PortError::Unavailable(BLOB_NOT_HELD.to_owned())),
            },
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
        self.learn(row, sid).await?;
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
        self.learn(row, stream_id).await?;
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
    fn the_index_forgets_the_oldest_first() {
        let ix = ChunkIndex::default();
        let row = RowId([1; 32]);
        for i in 0..=MAX_INDEXED_BLOBS {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            ix.note(id, row, Kind::Chunk(i as u64));
        }
        assert!(ix.get(&[0u8; 32]).is_none());
        let mut last = [0u8; 32];
        last[..8].copy_from_slice(&(MAX_INDEXED_BLOBS as u64).to_be_bytes());
        assert!(ix.get(&last).is_some());
    }
}
