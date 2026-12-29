//! The blob half of the in-memory store: bytes by address, a row's plan and
//! citations, who may have what, and hooks that answer `Waiting`, `Defer` and
//! `No` on demand.
//!
//! Plaintext is stored as given (a clear tier): the "stored" and the "plain"
//! lengths of a chunk are equal. A test switch makes every blob verb answer
//! [`PortError::Unavailable`], and nothing here has a default `Yes`.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::{Audience, MemStore};
use crate::store_port::{
    AdoptItem, AdoptOutcome, BlobId, BlobLink, BlobVerdict, BlobWait, BlobWriter, ChunkEntry,
    Holders, MayServe, OwnReceipt, PeerRef, PlanHead, PlanStep, PortError, Published, ReadAnswer,
    ReceiptDraft, ReceiptState, RefusalName, RowId, WaitKind, WriteOutcome, BLOB_WORD_BYTES_IN_ROW,
    BLOB_WORD_BYTES_NOT_HELD, BLOB_WORD_NO_FILE_ROW, BLOB_WORD_SENDER_NO_RECEIPT,
    BLOB_WORD_UNSOLICITED, MAX_ADOPT_ITEMS, MAX_HAS_BLOBS, MAY_SERVE_NOT_HELD,
};

/// The statement a signed receipt is, in this store: the marker, the state
/// byte, the blob. The store reads it back when it is offered (put: the node's
/// own receipt; apply: a peer's).
const RECEIPT_MARK: &[u8] = b"MEM-RECEIPT:";

/// The retry hint the mem store gives under pressure.
pub const MEM_PRESSURE_RETRY_MS: u32 = 1_000;

/// The wait `holders_of` answers for a held row no holder list was set for.
pub const HOLDERS_NOT_LISTED: &str = "blob_holders_not_listed";

struct BlobRow {
    chunks: Vec<ChunkEntry>,
    audience: Audience,
    /// A chunked file's manifest: asked for first, kept before any chunk.
    manifest: Option<Manifest>,
}

/// The manifest of a chunked file in this store: its address (the digest of
/// its bytes) and whether it is held.
struct Manifest {
    id: BlobId,
}

impl BlobRow {
    /// Whether the row names `id`: a chunk, or its manifest.
    fn cites(&self, id: &BlobId) -> bool {
        self.chunks.iter().any(|c| c.id == *id)
            || self.manifest.as_ref().is_some_and(|m| m.id == *id)
    }
}

struct Writer {
    declared: u64,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // independent test switches
pub(super) struct BlobState {
    unavailable: bool,
    holders_unavailable: bool,
    pressure: bool,
    blobs: HashMap<BlobId, Arc<[u8]>>,
    rows: HashMap<RowId, BlobRow>,
    withdrawn: BTreeSet<RowId>,
    holders: HashMap<RowId, Holders>,
    owed: BTreeSet<RowId>,
    /// Each `owed_blobs` ask: its `after` and its `max_size`.
    owed_asks: Vec<(Option<RowId>, Option<u64>)>,
    received: HashMap<RowId, Vec<PeerRef>>,
    plan_hooks: HashMap<RowId, PlanStep>,
    serve_hooks: HashMap<RowId, MayServe>,
    adopt_queue: HashMap<RowId, VecDeque<AdoptOutcome>>,
    writers: HashMap<u64, Writer>,
    next_writer: u64,
    /// The gates answer as the Kernel's do (otherwise: `Go`).
    gates: bool,
    /// `blob_plan` answers `No(bytes_in_row)` for a file of at most 16 KiB,
    /// as the real adapter does.
    in_row_plans: bool,
    private_rows: BTreeSet<RowId>,
    offer_hooks: HashMap<BlobId, VecDeque<BlobVerdict>>,
    receive_hooks: HashMap<BlobId, VecDeque<BlobVerdict>>,
    offer_asks: u64,
    receive_asks: u64,
    own_receipts: BTreeSet<BlobId>,
    sender_receipts: BTreeSet<(PeerRef, BlobId)>,
    signed: Vec<(BlobId, ReceiptState)>,
}

fn sha(bytes: &[u8]) -> BlobId {
    BlobId(Sha256::digest(bytes).into())
}

fn name(s: &str) -> RefusalName {
    RefusalName::new(s)
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn down() -> PortError {
    PortError::Unavailable("blob store switched off by the test".into())
}

impl MemStore {
    /// Make every blob verb answer [`PortError::Unavailable`] (or answer again).
    pub fn set_blob_unavailable(&self, on: bool) {
        self.lock().blob.unavailable = on;
    }

    /// Make only `holders_of` answer [`PortError::Unavailable`] (as the real
    /// store does at this pin), or answer again.
    pub fn set_holders_unavailable(&self, on: bool) {
        self.lock().blob.holders_unavailable = on;
    }

    /// Storage pressure: serve, accept and write answer `Defer`, never `No`.
    pub fn set_blob_pressure(&self, on: bool) {
        self.lock().blob.pressure = on;
    }

    /// Declare `row` a file of these chunks, cited by `row`, receivable by
    /// `audience`. When `held` the bytes are stored too. Returns the chunk ids.
    pub fn set_blob_row(
        &self,
        row: RowId,
        chunks: &[Arc<[u8]>],
        audience: Audience,
        held: bool,
    ) -> Vec<BlobId> {
        let mut g = self.lock();
        let mut entries = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            let id = sha(c);
            entries.push(ChunkEntry {
                seq: len32(i),
                id,
                stored_len: len32(c.len()),
                plain_len: len32(c.len()),
            });
            if held {
                g.blob.blobs.insert(id, Arc::clone(c));
            }
        }
        let ids = entries.iter().map(|e| e.id).collect();
        g.blob.rows.insert(
            row,
            BlobRow {
                chunks: entries,
                audience,
                manifest: None,
            },
        );
        ids
    }

    /// As [`Self::set_blob_row`], for a chunked file: the row has a manifest
    /// that is asked for first (the plan is `Fetch` until it is held) and
    /// kept before any chunk (a chunk before it is a wait). When `held` the
    /// manifest is held too. Returns the manifest's id and the chunk ids.
    pub fn set_chunked_row(
        &self,
        row: RowId,
        chunks: &[Arc<[u8]>],
        audience: Audience,
        held: bool,
    ) -> (BlobId, Vec<BlobId>) {
        let ids = self.set_blob_row(row, chunks, audience, held);
        let mut body = b"MEM-MANIFEST:".to_vec();
        body.extend_from_slice(&row.0);
        for id in &ids {
            body.extend_from_slice(&id.0);
        }
        let mid = sha(&body);
        let mut g = self.lock();
        if held {
            g.blob.blobs.insert(mid, Arc::from(body));
        }
        if let Some(r) = g.blob.rows.get_mut(&row) {
            r.manifest = Some(Manifest { id: mid });
        }
        (mid, ids)
    }

    /// The digest a receipt for the manifest at `address` names. The real
    /// store asks for a manifest by its stream's address, which is not the
    /// digest of its bytes: the two differ here too.
    pub fn manifest_digest(address: &BlobId) -> BlobId {
        let mut body = b"MEM-MANIFEST-DIGEST:".to_vec();
        body.extend_from_slice(&address.0);
        sha(&body)
    }

    /// Forget the bytes of blob `id` (as after an eviction), keeping the plan.
    pub fn drop_blob(&self, id: &BlobId) {
        self.lock().blob.blobs.remove(id);
    }

    /// Withdraw `row`: it is served and planned `No("withdrawn")` from now on.
    pub fn withdraw_blob_row(&self, row: RowId) {
        self.lock().blob.withdrawn.insert(row);
    }

    /// What `holders_of(row)` answers. With none set, a held row's answer is
    /// the wait `blob_holders_not_listed`; an empty list set here says that
    /// nobody holds the file.
    pub fn set_holders(&self, row: RowId, holders: Holders) {
        self.lock().blob.holders.insert(row, holders);
    }

    /// Mark `row` as owed bytes this node does not hold.
    pub fn set_owed(&self, row: RowId, owed: bool) {
        let mut g = self.lock();
        if owed {
            g.blob.owed.insert(row);
        } else {
            g.blob.owed.remove(&row);
        }
    }

    /// Each `owed_blobs` ask made so far, in order: its `after` and its
    /// `max_size`.
    pub fn owed_asks(&self) -> Vec<(Option<RowId>, Option<u64>)> {
        self.lock().blob.owed_asks.clone()
    }

    /// What `received_by(row)` answers.
    pub fn set_received_by(&self, row: RowId, nodes: Vec<PeerRef>) {
        self.lock().blob.received.insert(row, nodes);
    }

    /// Force `blob_plan(row)` to answer this, whatever the row holds.
    pub fn set_plan_hook(&self, row: RowId, step: Option<PlanStep>) {
        let mut g = self.lock();
        match step {
            Some(s) => g.blob.plan_hooks.insert(row, s),
            None => g.blob.plan_hooks.remove(&row),
        };
    }

    /// Force `may_serve_blob(_, row, _)` to answer this.
    pub fn set_serve_hook(&self, row: RowId, answer: Option<MayServe>) {
        let mut g = self.lock();
        match answer {
            Some(a) => g.blob.serve_hooks.insert(row, a),
            None => g.blob.serve_hooks.remove(&row),
        };
    }

    /// Queue what the next adopt of an item for `row` answers (before the
    /// store's own checks): `Held`, `Defer`, `Refused`.
    pub fn queue_adopt_outcome(&self, row: RowId, outcome: AdoptOutcome) {
        self.lock()
            .blob
            .adopt_queue
            .entry(row)
            .or_default()
            .push_back(outcome);
    }

    /// The ids of the blobs held, sorted.
    pub fn held_blobs(&self) -> Vec<BlobId> {
        let mut v: Vec<BlobId> = self.lock().blob.blobs.keys().copied().collect();
        v.sort();
        v
    }

    /// Writers begun and not finished or aborted.
    pub fn open_writers(&self) -> usize {
        self.lock().blob.writers.len()
    }

    /// Make the gates answer as the Kernel's do: a file of at most 16 KiB is
    /// `bytes_in_row`; no row citing the blob is `no_file_row` (offer) or
    /// `unsolicited_blob` (receive); bytes not held `bytes_not_held`; no own
    /// `here` waits `own_receipt_pending`; a sender with no `here`
    /// `sender_no_receipt`. Off (the default): both gates answer `Go`.
    pub fn set_blob_gates(&self, on: bool) {
        self.lock().blob.gates = on;
    }

    /// `blob_plan` answers `No(bytes_in_row)` for a file of at most 16 KiB,
    /// as the real adapter does. Off by default.
    pub fn set_in_row_plans(&self, on: bool) {
        self.lock().blob.in_row_plans = on;
    }

    /// `row` is a private room's file: its receipt is the host's to sign.
    pub fn set_private_file(&self, row: RowId) {
        self.lock().blob.private_rows.insert(row);
    }

    /// Script the offer gate's answers for blob `id`: each ask takes the next
    /// answer, the last one repeating. `None` removes the script.
    pub fn set_offer_script(&self, id: BlobId, v: Option<Vec<BlobVerdict>>) {
        let mut g = self.lock();
        match v {
            Some(v) => g.blob.offer_hooks.insert(id, v.into()),
            None => g.blob.offer_hooks.remove(&id),
        };
    }

    /// Script the receive gate's answers for blob `id` (as the offer gate's).
    pub fn set_receive_script(&self, id: BlobId, v: Option<Vec<BlobVerdict>>) {
        let mut g = self.lock();
        match v {
            Some(v) => g.blob.receive_hooks.insert(id, v.into()),
            None => g.blob.receive_hooks.remove(&id),
        };
    }

    /// Calls to `may_offer_blob`.
    pub fn offer_asks(&self) -> u64 {
        self.lock().blob.offer_asks
    }

    /// Calls to `may_receive_blob`.
    pub fn receive_asks(&self) -> u64 {
        self.lock().blob.receive_asks
    }

    /// Whether this node holds its own `here` for blob `id`.
    pub fn own_receipt_held(&self, id: &BlobId) -> bool {
        self.lock().blob.own_receipts.contains(id)
    }

    /// Whether a `here` by `peer` for blob `id` is held.
    pub fn sender_receipt_held(&self, peer: &PeerRef, id: &BlobId) -> bool {
        self.lock()
            .blob
            .sender_receipts
            .contains(&(peer.clone(), *id))
    }

    /// Every receipt this node signed, in order.
    pub fn receipts_signed(&self) -> Vec<(BlobId, ReceiptState)> {
        self.lock().blob.signed.clone()
    }

    /// The statement bytes of a receipt for blob `id` (what a peer's store is
    /// offered through `apply` to hold that peer's receipt).
    pub fn receipt_statement(id: &BlobId, state: ReceiptState) -> Arc<[u8]> {
        let mut v = RECEIPT_MARK.to_vec();
        v.push(u8::from(state == ReceiptState::Here));
        v.extend_from_slice(&id.0);
        Arc::from(v)
    }

    /// A statement offered to the store: a receipt it carries takes effect
    /// (`from`: the peer that sent it, `None` for the node's own).
    pub(super) fn b_note_statement(&self, from: Option<&PeerRef>, statement: &[u8]) {
        let Some(rest) = statement.strip_prefix(RECEIPT_MARK) else {
            return;
        };
        let (Some(state), Some(id)) = (rest.first(), rest.get(1..33)) else {
            return;
        };
        let Ok(id) = <[u8; 32]>::try_from(id) else {
            return;
        };
        let id = BlobId(id);
        let mut g = self.lock();
        match (from, *state == 1) {
            (None, true) => {
                g.blob.own_receipts.insert(id);
            }
            (None, false) => {
                g.blob.own_receipts.remove(&id);
            }
            (Some(p), true) => {
                g.blob.sender_receipts.insert((p.clone(), id));
            }
            (Some(p), false) => {
                g.blob.sender_receipts.remove(&(p.clone(), id));
            }
        }
    }

    pub(super) fn b_may_offer(
        &self,
        _peer: &PeerRef,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        let mut g = self.lock();
        g.blob.offer_asks += 1;
        if g.blob.unavailable {
            return Err(down());
        }
        if let Some(q) = g.blob.offer_hooks.get_mut(id) {
            let v = if q.len() > 1 {
                q.pop_front()
            } else {
                q.front().cloned()
            };
            if let Some(v) = v {
                return Ok(v);
            }
        }
        if !g.blob.gates {
            return Ok(BlobVerdict::Go);
        }
        if link.whole_size <= crate::store_port::plane::SHAPED_FILE_MAX {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_BYTES_IN_ROW)));
        }
        if !g.blob.rows.values().any(|r| r.cites(id)) {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_NO_FILE_ROW)));
        }
        if !bytes_held {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_BYTES_NOT_HELD)));
        }
        if !g.blob.own_receipts.contains(id) {
            return Ok(BlobVerdict::Wait(BlobWait::OwnReceiptPending));
        }
        Ok(BlobVerdict::Go)
    }

    pub(super) fn b_may_receive(
        &self,
        from: &PeerRef,
        id: &BlobId,
        link: &BlobLink,
    ) -> Result<BlobVerdict, PortError> {
        let mut g = self.lock();
        g.blob.receive_asks += 1;
        if g.blob.unavailable {
            return Err(down());
        }
        if let Some(q) = g.blob.receive_hooks.get_mut(id) {
            let v = if q.len() > 1 {
                q.pop_front()
            } else {
                q.front().cloned()
            };
            if let Some(v) = v {
                return Ok(v);
            }
        }
        if !g.blob.gates {
            return Ok(BlobVerdict::Go);
        }
        if link.whole_size <= crate::store_port::plane::SHAPED_FILE_MAX {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_BYTES_IN_ROW)));
        }
        if !g.blob.rows.values().any(|r| r.cites(id)) {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_UNSOLICITED)));
        }
        if !g.blob.sender_receipts.contains(&(from.clone(), *id)) {
            return Ok(BlobVerdict::Refuse(name(BLOB_WORD_SENDER_NO_RECEIPT)));
        }
        Ok(BlobVerdict::Go)
    }

    pub(super) fn b_own_receipt(
        &self,
        row: &RowId,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        let Some(r) = g.blob.rows.get(row) else {
            return Err(PortError::Unavailable(MAY_SERVE_NOT_HELD.to_owned()));
        };
        if !r.cites(id) {
            return Err(PortError::Unavailable(
                "blob_receipt_not_the_digest".to_owned(),
            ));
        }
        if g.blob.private_rows.contains(row) {
            let manifest = r.manifest.as_ref().is_some_and(|m| m.id == *id);
            return Ok(OwnReceipt::ToHost(if manifest {
                Self::manifest_digest(id)
            } else {
                *id
            }));
        }
        let body = Self::receipt_statement(id, state).to_vec();
        Ok(OwnReceipt::Draft(ReceiptDraft {
            protected: b"mem".to_vec(),
            payload: body.clone(),
            sig_structure: body,
        }))
    }

    pub(super) fn b_sign_receipt(&self, draft: &ReceiptDraft) -> Result<Arc<[u8]>, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if let Some(rest) = draft.payload.strip_prefix(RECEIPT_MARK) {
            if let (Some(state), Some(id)) = (rest.first(), rest.get(1..33)) {
                if let Ok(id) = <[u8; 32]>::try_from(id) {
                    g.blob.signed.push((
                        BlobId(id),
                        if *state == 1 {
                            ReceiptState::Here
                        } else {
                            ReceiptState::None
                        },
                    ));
                }
            }
        }
        Ok(Arc::from(draft.payload.as_slice()))
    }

    pub(super) fn b_cut(&self, row: &RowId) -> Result<bool, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if !g.blob.withdrawn.contains(row) {
            return Ok(false);
        }
        let ids: Vec<BlobId> = g
            .blob
            .rows
            .get(row)
            .map(|r| r.chunks.iter().map(|c| c.id).collect())
            .unwrap_or_default();
        let mut cut = false;
        for id in ids {
            cut |= g.blob.blobs.remove(&id).is_some();
        }
        Ok(cut)
    }

    // ---- the verbs, called by the trait impl

    pub(super) fn b_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if let Some(h) = g.blob.plan_hooks.get(row) {
            return Ok(h.clone());
        }
        if g.blob.withdrawn.contains(row) {
            return Ok(PlanStep::No(name("withdrawn")));
        }
        if g.blob.pressure {
            return Ok(PlanStep::Defer {
                retry_after_ms: MEM_PRESSURE_RETRY_MS,
            });
        }
        let Some(r) = g.blob.rows.get(row) else {
            return Ok(PlanStep::Waiting(WaitKind::MissingRow(*row)));
        };
        if let Some(m) = &r.manifest {
            if !g.blob.blobs.contains_key(&m.id) {
                return Ok(PlanStep::Fetch(vec![m.id]));
            }
        }
        let stored: u64 = r.chunks.iter().map(|c| u64::from(c.stored_len)).sum();
        let plain: u64 = r.chunks.iter().map(|c| u64::from(c.plain_len)).sum();
        if g.blob.in_row_plans && plain <= crate::store_port::plane::SHAPED_FILE_MAX {
            return Ok(PlanStep::No(name(BLOB_WORD_BYTES_IN_ROW)));
        }
        let root = match r.chunks.as_slice() {
            [one] => one.id,
            many => {
                let mut h = Sha256::new();
                for c in many {
                    h.update(c.id.0);
                }
                BlobId(h.finalize().into())
            }
        };
        Ok(PlanStep::Ready(PlanHead {
            root,
            chunks: len32(r.chunks.len()),
            plain_len: plain,
            stored_len: stored,
        }))
    }

    pub(super) fn b_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        Ok(g.blob.rows.get(row).map_or_else(Vec::new, |r| {
            r.chunks
                .iter()
                .filter(|c| c.seq >= from_seq)
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .copied()
                .collect()
        }))
    }

    pub(super) fn b_holders(&self, row: &RowId) -> Result<Holders, PortError> {
        let g = self.lock();
        if g.blob.unavailable || g.blob.holders_unavailable {
            return Err(down());
        }
        Ok(g.blob.holders.get(row).cloned().unwrap_or_else(|| {
            if g.blob.rows.contains_key(row) {
                // No list was set and this store keeps no receipts to read
                // one from: it cannot say, which is not "nobody holds it".
                Holders::Waiting(WaitKind::Other(Arc::from(HOLDERS_NOT_LISTED)))
            } else {
                Holders::Waiting(WaitKind::MissingRow(*row))
            }
        }))
    }

    pub(super) fn b_has(&self, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if ids.len() > MAX_HAS_BLOBS {
            return Err(PortError::Unavailable(
                "has_blobs: more ids than the port takes in one ask".into(),
            ));
        }
        Ok(ids.iter().map(|i| g.blob.blobs.contains_key(i)).collect())
    }

    pub(super) fn b_may_serve(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        let mut g = self.lock();
        g.counters.may_serve_asks += 1;
        if g.blob.unavailable {
            return Err(down());
        }
        if let Some(h) = g.blob.serve_hooks.get(row) {
            return Ok(h.clone());
        }
        if g.blob.pressure {
            return Ok(MayServe::Defer {
                retry_after_ms: MEM_PRESSURE_RETRY_MS,
            });
        }
        if g.blob.withdrawn.contains(row) {
            return Ok(MayServe::No(name("withdrawn")));
        }
        let Some(r) = g.blob.rows.get(row) else {
            return Ok(MayServe::Waiting(WaitKind::MissingRow(*row)));
        };
        // The row must cite the blob: a row about other content cannot lend
        // these bytes, even to a peer that may have that row.
        let stored_len = if let Some(c) = r.chunks.iter().find(|c| c.id == *id) {
            c.stored_len
        } else if r.manifest.as_ref().is_some_and(|m| m.id == *id) {
            g.blob.blobs.get(id).map_or(0, |b| len32(b.len()))
        } else {
            return Ok(MayServe::No(name("not-cited")));
        };
        let may = match &r.audience {
            Audience::Everyone => true,
            Audience::Keys(k) => k.contains(peer),
        };
        if !may {
            return Ok(MayServe::No(name("not-in-audience")));
        }
        if !g.blob.blobs.contains_key(id) {
            // The audience allows the peer; this node does not hold the bytes.
            return Ok(MayServe::Waiting(WaitKind::Other(Arc::from(
                MAY_SERVE_NOT_HELD,
            ))));
        }
        Ok(MayServe::Yes { stored_len })
    }

    pub(super) fn b_get(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        Ok(g.blob.blobs.get(id).cloned())
    }

    pub(super) fn b_adopt(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if items.len() > MAX_ADOPT_ITEMS {
            return Err(PortError::Unavailable(
                "adopt_blobs: more items than the port takes in one call".into(),
            ));
        }
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            if let Some(q) = g
                .blob
                .adopt_queue
                .get_mut(row)
                .and_then(VecDeque::pop_front)
            {
                out.push(q);
                continue;
            }
            if g.blob.pressure {
                out.push(AdoptOutcome::Defer {
                    retry_after_ms: MEM_PRESSURE_RETRY_MS,
                });
                continue;
            }
            if sha(&it.bytes) != it.id {
                out.push(AdoptOutcome::Mismatch);
                continue;
            }
            let Some(r) = g.blob.rows.get(row) else {
                out.push(AdoptOutcome::Refused {
                    name: name("row_not_held"),
                    retryable: true,
                });
                continue;
            };
            if !r.cites(&it.id) {
                out.push(AdoptOutcome::Refused {
                    name: name(if r.manifest.is_some() {
                        crate::store_port::BLOB_CHUNK_NOT_THE_CHUNK
                    } else {
                        "not_cited"
                    }),
                    retryable: false,
                });
                continue;
            }
            // A chunk before the manifest it is checked against is a wait.
            if let Some(m) = &r.manifest {
                if m.id != it.id && !g.blob.blobs.contains_key(&m.id) {
                    out.push(AdoptOutcome::Defer {
                        retry_after_ms: MEM_PRESSURE_RETRY_MS,
                    });
                    continue;
                }
            }
            match g.blob.blobs.entry(it.id) {
                Entry::Occupied(_) => out.push(AdoptOutcome::AlreadyHeld),
                Entry::Vacant(v) => {
                    v.insert(Arc::clone(&it.bytes));
                    out.push(AdoptOutcome::Admitted);
                }
            }
        }
        Ok(out)
    }

    pub(super) fn b_owed(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut g = self.lock();
        g.blob.owed_asks.push((after, max_size));
        if g.blob.unavailable {
            return Err(down());
        }
        let lower = after.map_or(Unbounded, Excluded);
        // A file larger than `max_size` (its stored bytes) is left out.
        let size = |r: &RowId| {
            g.blob.rows.get(r).map_or(0, |b| {
                b.chunks
                    .iter()
                    .map(|c| u64::from(c.stored_len))
                    .sum::<u64>()
            })
        };
        Ok(g.blob
            .owed
            .range((lower, Unbounded))
            .filter(|r| max_size.is_none_or(|m| size(r) <= m))
            .take(limit)
            .copied()
            .collect())
    }

    pub(super) fn b_read(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if g.blob.withdrawn.contains(row) {
            return Ok(ReadAnswer::No(name("withdrawn")));
        }
        let Some(r) = g.blob.rows.get(row) else {
            return Ok(ReadAnswer::Waiting(WaitKind::MissingRow(*row)));
        };
        let may = match &r.audience {
            Audience::Everyone => true,
            Audience::Keys(k) => k.contains(viewer),
        };
        if !may {
            return Ok(ReadAnswer::No(name("not-in-audience")));
        }
        let total: u64 = r.chunks.iter().map(|c| u64::from(c.plain_len)).sum();
        let end = offset.saturating_add(u64::from(len)).min(total);
        if offset >= end {
            return Ok(ReadAnswer::Bytes(Vec::new()));
        }
        let mut out = Vec::new();
        let mut start = 0u64;
        let mut missing: Option<(u32, u32)> = None;
        for c in &r.chunks {
            let c_end = start + u64::from(c.plain_len);
            if c_end > offset && start < end {
                if let Some(b) = g.blob.blobs.get(&c.id) {
                    let from = usize::try_from(offset.saturating_sub(start)).unwrap_or(0);
                    let to = usize::try_from(end.min(c_end) - start).unwrap_or(0);
                    if let Some(s) = b.get(from..to) {
                        out.extend_from_slice(s);
                    }
                } else {
                    missing = Some(missing.map_or((c.seq, c.seq + 1), |(a, _)| (a, c.seq + 1)));
                }
            }
            start = c_end;
        }
        Ok(match missing {
            Some((a, b)) => ReadAnswer::Absent { seqs: a..b },
            None => ReadAnswer::Bytes(out),
        })
    }

    pub(super) fn b_begin(
        &self,
        _ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        let id = g.blob.next_writer;
        g.blob.next_writer += 1;
        g.blob.writers.insert(
            id,
            Writer {
                declared: declared_len,
                parts: BTreeMap::new(),
            },
        );
        Ok(Ok(BlobWriter(id)))
    }

    pub(super) fn b_write(
        &self,
        w: BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        if g.blob.pressure {
            return Ok(WriteOutcome::Defer {
                retry_after_ms: MEM_PRESSURE_RETRY_MS,
            });
        }
        let Some(wr) = g.blob.writers.get_mut(&w.0) else {
            return Ok(WriteOutcome::Refused(name("no_such_writer")));
        };
        wr.parts.insert(seq, plaintext.to_vec());
        Ok(WriteOutcome::Ok)
    }

    pub(super) fn b_finish(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        let Some(wr) = g.blob.writers.remove(&w.0) else {
            return Ok(Err(name("no_such_writer")));
        };
        let read: u64 = wr.parts.values().map(|p| p.len() as u64).sum();
        if read != wr.declared {
            return Ok(Err(name("declared_length_mismatch")));
        }
        let mut root = Sha256::new();
        for p in wr.parts.values() {
            let id = sha(p);
            root.update(id.0);
            g.blob.blobs.insert(id, Arc::from(p.as_slice()));
        }
        let root = BlobId(root.finalize().into());
        let mut d = Vec::new();
        d.extend_from_slice(&root.0);
        d.extend_from_slice(&read.to_be_bytes());
        d.extend_from_slice(&len32(wr.parts.len()).to_be_bytes());
        Ok(Ok(Published {
            descriptor: Arc::from(d),
            root,
            plain_len: read,
        }))
    }

    pub(super) fn b_abort(&self, w: BlobWriter) -> Result<(), PortError> {
        let mut g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        g.blob.writers.remove(&w.0);
        Ok(())
    }

    pub(super) fn b_received(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let g = self.lock();
        if g.blob.unavailable {
            return Err(down());
        }
        Ok(g.blob.received.get(row).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
#[path = "blob/tests.rs"]
mod tests;
