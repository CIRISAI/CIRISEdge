//! The keeper of this node's own kept streams: it takes what the call hands
//! it ([`Kept`]) and puts it in the store, behind the call and never in its
//! way.
//!
//! # The call never waits
//!
//! The call's driver offers each item without waiting ([`Keep::offer`]). The
//! keeper's queue is bounded. An item that finds it full is not kept, and the
//! keeping of that stream is over: the driver tells the call core, which
//! hands over nothing more of it and tells the host. The keeper stores what it
//! was handed before that item and signs a head over it, so what the store
//! holds of the stream ends at a head.
//!
//! # What the store holds is what was sent
//!
//! A unit is stored as it went out, bit for bit, under the key it was sealed
//! with. The keeper keeps a log of its own over the units it stored
//! ([`super::kept::Log`]) and signs a head only where that log has the size
//! and the root the call computed as it sealed. So a head in the store was
//! checked against the stored units before it was signed.
//!
//! # Heads are signed off the runtime's worker threads
//!
//! The member's key may sit behind a device that waits for its user. The
//! signer runs on the blocking pool.
//!
//! # The store
//!
//! [`KeptStore`] is what the keeper needs of a store. It names no backend.
//! Persist has no doors for a kept stream yet, so a node has no keeper until
//! it does, and a host that asks to keep is refused by name
//! ([`super::kept::KEEPING_NO_STORE`]). The store wraps each epoch's key to
//! the publisher alone and makes the head's row; the keeper signs it.
//!
//! A kept stream is read back in [`super::replay`], through [`KeptRead`].
//!
//! Not here yet: closing after a crash the streams whose last units no head
//! covers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use super::inner::StreamDek;
use super::kept::{leaf, Kept, Log, KEEPING_NO_KEY};
use super::replay::{KeptEpoch, KeptSpan};
use super::types::StreamId;

/// How many items wait for the keeper at most: about five megabytes of units.
pub const QUEUE_ITEMS: usize = 4096;
/// How many units go to the store in one call at most.
pub const BATCH_UNITS: usize = 256;

/// The store did not take what the keeper gave it.
pub const KEEPING_STORE_FAILED: &str = "call_keeping_store_failed";
/// The member's key did not sign a head.
pub const KEEPING_SIGN_FAILED: &str = "call_keeping_sign_failed";
/// What the keeper was handed does not fit what it holds: a unit out of its
/// place, or a head over other units than the stored ones.
pub const KEEPING_OUT_OF_STEP: &str = "call_keeping_out_of_step";

/// Where the call's driver hands over what is kept.
pub trait Keep: Send + Sync + 'static {
    /// Hand over the next item, with the epoch's key for a
    /// [`Kept::Epoch`]. Never waits. `false`: not taken, and the keeping of
    /// that stream is over.
    fn offer(&self, item: Kept, key: Option<StreamDek>) -> bool;

    /// The streams whose keeping the keeper ended on its own since the last
    /// call, each with the reason.
    fn ended(&self) -> Vec<(StreamId, &'static str)>;
}

/// The store did not do it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeptError {
    /// The store failed or cannot answer.
    #[error("kept store: {0}")]
    Store(String),
    /// The store refuses, by this token.
    #[error("{0}")]
    Refused(&'static str),
}

/// One unit for the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptUnit {
    /// The epoch it is sealed at.
    pub epoch: u64,
    /// Its number in the epoch.
    pub seq: u64,
    /// Its position in the stream's log.
    pub at: u64,
    /// The unit as sent.
    pub bytes: Arc<[u8]>,
}

/// What a head states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptHead {
    /// The epoch of the last unit it covers.
    pub epoch: u64,
    /// How many leaves it covers.
    pub tree_size: u64,
    /// The root over them.
    pub root: [u8; 32],
    /// The stream ended here.
    pub sealed: bool,
}

/// What the keeper needs of a store.
#[async_trait]
pub trait KeptStore: Send + Sync + 'static {
    /// Keeping of `stream` begins at position `from`; `peaks` are the subtree
    /// roots of the log before it.
    async fn span(&self, stream: StreamId, from: u64, peaks: &[[u8; 32]]) -> Result<(), KeptError>;

    /// An epoch of `stream`, before its first kept unit: the position of its
    /// unit 0, the stream's signed binding in it, and its key, which the
    /// store wraps to the publisher alone.
    async fn epoch(
        &self,
        stream: StreamId,
        epoch: u64,
        first: u64,
        binding: &[u8],
        key: &StreamDek,
    ) -> Result<(), KeptError>;

    /// Units of `stream`, in order, durable when this returns.
    async fn append(&self, stream: StreamId, units: &[KeptUnit]) -> Result<(), KeptError>;

    /// The bytes the publisher signs for `head`.
    async fn head_draft(&self, stream: StreamId, head: &KeptHead) -> Result<Vec<u8>, KeptError>;

    /// The signed head.
    async fn head_put(
        &self,
        stream: StreamId,
        head: &KeptHead,
        signature: &[u8],
    ) -> Result<(), KeptError>;
}

/// What a reader of a kept stream needs of a store ([`super::replay`]). The
/// store gives a stream's keys only to whom they are wrapped to.
#[async_trait]
pub trait KeptRead: Send + Sync + 'static {
    /// Each keeping of `stream`, in the order of where it begins.
    async fn spans(&self, stream: StreamId) -> Result<Vec<KeptSpan>, KeptError>;

    /// The epochs of `stream` the store holds a key of, in order.
    async fn epochs(&self, stream: StreamId) -> Result<Vec<KeptEpoch>, KeptError>;

    /// Up to `max` units of `stream` at position `from` or after it, in the
    /// order of their positions.
    async fn units(
        &self,
        stream: StreamId,
        from: u64,
        max: usize,
    ) -> Result<Vec<KeptUnit>, KeptError>;

    /// The heads of `stream`, in the order they were put.
    async fn heads(&self, stream: StreamId) -> Result<Vec<KeptHead>, KeptError>;
}

/// The publisher's member key, for heads.
#[async_trait]
pub trait HeadSigner: Send + Sync + 'static {
    /// The signature over `draft`.
    async fn sign(&self, draft: &[u8]) -> Result<Vec<u8>, String>;
}

struct Item {
    serial: u64,
    kept: Kept,
    key: Option<StreamDek>,
}

/// The keeper of one call's own streams. Dropping it ends the keeper once it
/// has stored what it was handed: a stream still open then gets the head that
/// seals it.
pub struct Keeper {
    tx: mpsc::Sender<Item>,
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    serial: AtomicU64,
    /// The serial of the first item of a stream that was not taken.
    lost: Mutex<HashMap<StreamId, u64>>,
    ended: Mutex<Vec<(StreamId, &'static str)>>,
    wake: Notify,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Keeper {
    /// Start a keeper over `store` that signs heads with `signer` and lets at
    /// most `queue` items wait. The task ends when the keeper is dropped and
    /// everything handed over is stored.
    #[must_use]
    pub fn start(
        store: Arc<dyn KeptStore>,
        signer: Arc<dyn HeadSigner>,
        queue: usize,
    ) -> (Self, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(queue.max(1));
        let shared = Arc::new(Shared::default());
        let work = Work {
            store,
            signer,
            shared: Arc::clone(&shared),
            open: HashMap::new(),
            done: 0,
        };
        let task = tokio::spawn(work.run(rx));
        (Self { tx, shared }, task)
    }
}

impl Keep for Keeper {
    fn offer(&self, kept: Kept, key: Option<StreamDek>) -> bool {
        let stream = kept.stream();
        let serial = self.shared.serial.fetch_add(1, Ordering::Relaxed) + 1;
        if self.tx.try_send(Item { serial, kept, key }).is_ok() {
            return true;
        }
        lock(&self.shared.lost).entry(stream).or_insert(serial);
        self.shared.wake.notify_one();
        false
    }

    fn ended(&self) -> Vec<(StreamId, &'static str)> {
        std::mem::take(&mut *lock(&self.shared.ended))
    }
}

/// One stream the keeper holds open.
struct Open {
    /// The log over what the store holds of it.
    log: Log,
    /// The size the last stored head covers.
    head_at: u64,
    /// The epoch whose units are handed over now.
    epoch: u64,
    /// The epoch of the last unit of this keeping that the store holds: the
    /// one a head names. `None`: the store holds no unit of it yet.
    stored_epoch: Option<u64>,
    /// Units not yet in the store.
    pending: Vec<KeptUnit>,
}

struct Work {
    store: Arc<dyn KeptStore>,
    signer: Arc<dyn HeadSigner>,
    shared: Arc<Shared>,
    open: HashMap<StreamId, Open>,
    /// The serial of the last item taken from the queue.
    done: u64,
}

impl Work {
    async fn run(mut self, mut rx: mpsc::Receiver<Item>) {
        loop {
            let first = tokio::select! {
                item = rx.recv() => match item {
                    Some(item) => item,
                    None => break,
                },
                () = self.shared.wake.notified() => {
                    // An item was not taken while the queue was full. What was
                    // queued before it is taken up first.
                    match rx.try_recv() {
                        Ok(item) => item,
                        Err(mpsc::error::TryRecvError::Empty) => {
                            self.close_lost(true).await;
                            continue;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => break,
                    }
                }
            };
            let mut drained = false;
            let mut next = Some(first);
            let mut taken = 0;
            while let Some(item) = next.take() {
                self.take(item).await;
                taken += 1;
                if taken >= BATCH_UNITS {
                    break;
                }
                match rx.try_recv() {
                    Ok(item) => next = Some(item),
                    Err(_) => drained = true,
                }
            }
            self.flush_all().await;
            self.close_lost(drained).await;
        }
        // The call is over. A stream still open ends here: the head that
        // seals it covers what the store holds.
        self.flush_all().await;
        self.close_lost(true).await;
        for stream in self.open.keys().copied().collect::<Vec<_>>() {
            self.close(stream, true).await;
        }
    }

    async fn take(&mut self, item: Item) {
        self.done = item.serial;
        let stream = item.kept.stream();
        match item.kept {
            Kept::Span { from, peaks, .. } => {
                self.span(stream, item.serial, from, peaks).await;
            }
            Kept::Epoch {
                epoch,
                first,
                binding,
                ..
            } => {
                if !self.flush(stream).await {
                    return;
                }
                let Some(open) = self.open.get_mut(&stream) else {
                    return;
                };
                let Some(key) = item.key else {
                    self.drop_stream(stream, KEEPING_NO_KEY).await;
                    return;
                };
                open.epoch = epoch;
                if self
                    .store
                    .epoch(stream, epoch, first, &binding, &key)
                    .await
                    .is_err()
                {
                    self.drop_stream(stream, KEEPING_STORE_FAILED).await;
                }
            }
            Kept::Unit {
                epoch,
                seq,
                at,
                bytes,
                ..
            } => {
                let Some(open) = self.open.get_mut(&stream) else {
                    return;
                };
                let expected = open.log.size() + open.pending.len() as u64;
                if at != expected || epoch != open.epoch {
                    self.drop_stream(stream, KEEPING_OUT_OF_STEP).await;
                    return;
                }
                open.pending.push(KeptUnit {
                    epoch,
                    seq,
                    at,
                    bytes,
                });
                if open.pending.len() >= BATCH_UNITS {
                    self.flush(stream).await;
                }
            }
            Kept::Head {
                epoch,
                tree_size,
                root,
                sealed,
                ..
            } => {
                let head = KeptHead {
                    epoch,
                    tree_size,
                    root,
                    sealed,
                };
                self.head(stream, head).await;
            }
            Kept::Off { .. } => {
                // A head came before it where a unit was kept since the last.
                if self.flush(stream).await {
                    self.close(stream, false).await;
                }
            }
        }
    }

    /// A keeping of `stream` begins at `from`.
    async fn span(&mut self, stream: StreamId, serial: u64, from: u64, peaks: Vec<[u8; 32]>) {
        if self.open.contains_key(&stream) {
            // An earlier keeping of the stream that was never closed: it
            // ended where an item of it was not taken.
            self.close(stream, false).await;
        }
        lock(&self.shared.lost).retain(|s, at| *s != stream || *at > serial);
        let Some(log) = Log::resume(from, peaks) else {
            self.fail(stream, KEEPING_OUT_OF_STEP);
            return;
        };
        if self.store.span(stream, from, log.peaks()).await.is_err() {
            self.fail(stream, KEEPING_STORE_FAILED);
            return;
        }
        self.open.insert(
            stream,
            Open {
                log,
                head_at: from,
                epoch: 0,
                stored_epoch: None,
                pending: Vec::new(),
            },
        );
    }

    /// The head the call computed as it sealed: signed and stored only where
    /// it is the head of what the store holds.
    async fn head(&mut self, stream: StreamId, head: KeptHead) {
        if !self.flush(stream).await {
            return;
        }
        let Some(open) = self.open.get_mut(&stream) else {
            return;
        };
        if open.log.size() != head.tree_size || open.log.root() != Some(head.root) {
            self.drop_stream(stream, KEEPING_OUT_OF_STEP).await;
            return;
        }
        match self.sign_and_put(stream, &head).await {
            Ok(()) if head.sealed => {
                self.open.remove(&stream);
            }
            Ok(()) => {}
            Err(reason) => self.fail(stream, reason),
        }
    }

    /// Put `stream`'s waiting units in the store. `false`: the store did not
    /// take them, and the stream is no longer kept.
    async fn flush(&mut self, stream: StreamId) -> bool {
        let Some(open) = self.open.get_mut(&stream) else {
            return true;
        };
        if open.pending.is_empty() {
            return true;
        }
        let units = std::mem::take(&mut open.pending);
        if self.store.append(stream, &units).await.is_err() {
            self.drop_stream(stream, KEEPING_STORE_FAILED).await;
            return false;
        }
        if let Some(open) = self.open.get_mut(&stream) {
            for u in &units {
                open.log.push(&leaf(&u.bytes));
                open.stored_epoch = Some(u.epoch);
            }
        }
        true
    }

    async fn flush_all(&mut self) {
        for stream in self.open.keys().copied().collect::<Vec<_>>() {
            self.flush(stream).await;
        }
    }

    /// Close each stream an item of which was not taken, once everything
    /// handed over before that item is in the store: a later item was taken
    /// from the queue, or the queue is empty.
    async fn close_lost(&mut self, drained: bool) {
        let due: Vec<StreamId> = lock(&self.shared.lost)
            .iter()
            .filter(|(_, at)| drained || self.done > **at)
            .map(|(s, _)| *s)
            .collect();
        for stream in due {
            lock(&self.shared.lost).remove(&stream);
            if self.flush(stream).await {
                self.close(stream, false).await;
            }
        }
    }

    /// End the keeping of `stream` with a head over what the store holds,
    /// where units came since the last head (always where it seals and the
    /// store holds a unit of this keeping: the head names that unit's epoch).
    async fn close(&mut self, stream: StreamId, sealed: bool) {
        let Some(open) = self.open.remove(&stream) else {
            return;
        };
        let (tree_size, Some(root), Some(epoch)) =
            (open.log.size(), open.log.root(), open.stored_epoch)
        else {
            return;
        };
        if !sealed && tree_size <= open.head_at {
            return;
        }
        let head = KeptHead {
            epoch,
            tree_size,
            root,
            sealed,
        };
        if let Err(reason) = self.sign_and_put(stream, &head).await {
            lock(&self.shared.ended).push((stream, reason));
        }
    }

    /// The store or the signer failed for `stream`: a last head over what the
    /// store holds, where it can still be had, and the call is told.
    async fn drop_stream(&mut self, stream: StreamId, reason: &'static str) {
        if let Some(open) = self.open.get_mut(&stream) {
            open.pending.clear();
        }
        self.close(stream, false).await;
        lock(&self.shared.ended).push((stream, reason));
    }

    fn fail(&mut self, stream: StreamId, reason: &'static str) {
        self.open.remove(&stream);
        lock(&self.shared.ended).push((stream, reason));
    }

    async fn sign_and_put(
        &mut self,
        stream: StreamId,
        head: &KeptHead,
    ) -> Result<(), &'static str> {
        let draft = self
            .store
            .head_draft(stream, head)
            .await
            .map_err(|_| KEEPING_STORE_FAILED)?;
        let signer = Arc::clone(&self.signer);
        let runtime = tokio::runtime::Handle::current();
        // The member's key may wait for its user: not on a worker thread.
        let signature = tokio::task::spawn_blocking(move || runtime.block_on(signer.sign(&draft)))
            .await
            .map_err(|_| KEEPING_SIGN_FAILED)?
            .map_err(|_| KEEPING_SIGN_FAILED)?;
        self.store
            .head_put(stream, head, &signature)
            .await
            .map_err(|_| KEEPING_STORE_FAILED)?;
        if let Some(open) = self.open.get_mut(&stream) {
            open.head_at = head.tree_size;
        }
        Ok(())
    }
}

/// A kept-stream store in memory, for witnesses: it holds what it is given
/// and can be made slow or made to fail.
#[cfg(any(test, feature = "mesh-harness"))]
pub mod mem {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::{
        async_trait, lock, Arc, HeadSigner, KeptEpoch, KeptError, KeptHead, KeptRead, KeptSpan,
        KeptStore, KeptUnit, Mutex, Ordering, StreamDek, StreamId,
    };

    /// What the store holds of one stream.
    #[derive(Default, Clone)]
    pub struct MemStream {
        /// Each keeping of it: where it begins and the log before it.
        pub spans: Vec<(u64, Vec<[u8; 32]>)>,
        /// Each epoch: the position of its unit 0, the binding, the key.
        pub epochs: BTreeMap<u64, (u64, Vec<u8>, StreamDek)>,
        /// Each unit by its position: epoch, number, bytes.
        pub units: BTreeMap<u64, (u64, u64, Vec<u8>)>,
        /// Each head, the bytes that were signed and the signature.
        pub heads: Vec<(KeptHead, Vec<u8>, Vec<u8>)>,
    }

    /// The store.
    #[derive(Default)]
    pub struct MemKept {
        streams: Mutex<BTreeMap<StreamId, MemStream>>,
        /// Each `append` takes this long.
        pub slow: Mutex<Duration>,
        /// Every call fails.
        pub failing: AtomicBool,
    }

    impl MemKept {
        /// What it holds of `stream`.
        #[must_use]
        pub fn stream(&self, stream: &StreamId) -> Option<MemStream> {
            lock(&self.streams).get(stream).cloned()
        }

        /// Change what it holds of `stream`, as a store gone wrong would.
        pub fn alter(&self, stream: &StreamId, change: impl FnOnce(&mut MemStream)) {
            if let Some(s) = lock(&self.streams).get_mut(stream) {
                change(s);
            }
        }

        /// The streams it holds anything of.
        #[must_use]
        pub fn streams(&self) -> Vec<StreamId> {
            lock(&self.streams).keys().copied().collect()
        }

        /// The bytes signed for `head` of `stream`.
        #[must_use]
        pub fn draft(stream: &StreamId, head: &KeptHead) -> Vec<u8> {
            let mut d = b"mem-kept-head/1".to_vec();
            d.extend_from_slice(&stream.0);
            d.extend_from_slice(&head.epoch.to_be_bytes());
            d.extend_from_slice(&head.tree_size.to_be_bytes());
            d.extend_from_slice(&head.root);
            d.push(u8::from(head.sealed));
            d
        }

        fn up(&self) -> Result<(), KeptError> {
            if self.failing.load(Ordering::Relaxed) {
                Err(KeptError::Store("down".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl KeptStore for MemKept {
        async fn span(
            &self,
            stream: StreamId,
            from: u64,
            peaks: &[[u8; 32]],
        ) -> Result<(), KeptError> {
            self.up()?;
            lock(&self.streams)
                .entry(stream)
                .or_default()
                .spans
                .push((from, peaks.to_vec()));
            Ok(())
        }

        async fn epoch(
            &self,
            stream: StreamId,
            epoch: u64,
            first: u64,
            binding: &[u8],
            key: &StreamDek,
        ) -> Result<(), KeptError> {
            self.up()?;
            lock(&self.streams)
                .entry(stream)
                .or_default()
                .epochs
                .insert(epoch, (first, binding.to_vec(), key.clone()));
            Ok(())
        }

        async fn append(&self, stream: StreamId, units: &[KeptUnit]) -> Result<(), KeptError> {
            let slow = *lock(&self.slow);
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
            self.up()?;
            let mut g = lock(&self.streams);
            let s = g.entry(stream).or_default();
            for u in units {
                s.units.insert(u.at, (u.epoch, u.seq, u.bytes.to_vec()));
            }
            Ok(())
        }

        async fn head_draft(
            &self,
            stream: StreamId,
            head: &KeptHead,
        ) -> Result<Vec<u8>, KeptError> {
            self.up()?;
            Ok(Self::draft(&stream, head))
        }

        async fn head_put(
            &self,
            stream: StreamId,
            head: &KeptHead,
            signature: &[u8],
        ) -> Result<(), KeptError> {
            self.up()?;
            lock(&self.streams).entry(stream).or_default().heads.push((
                *head,
                Self::draft(&stream, head),
                signature.to_vec(),
            ));
            Ok(())
        }
    }

    #[async_trait]
    impl KeptRead for MemKept {
        async fn spans(&self, stream: StreamId) -> Result<Vec<KeptSpan>, KeptError> {
            self.up()?;
            Ok(self
                .stream(&stream)
                .unwrap_or_default()
                .spans
                .into_iter()
                .map(|(from, peaks)| KeptSpan { from, peaks })
                .collect())
        }

        async fn epochs(&self, stream: StreamId) -> Result<Vec<KeptEpoch>, KeptError> {
            self.up()?;
            Ok(self
                .stream(&stream)
                .unwrap_or_default()
                .epochs
                .into_iter()
                .map(|(epoch, (first, binding, key))| KeptEpoch {
                    epoch,
                    first,
                    binding,
                    key,
                })
                .collect())
        }

        async fn units(
            &self,
            stream: StreamId,
            from: u64,
            max: usize,
        ) -> Result<Vec<KeptUnit>, KeptError> {
            self.up()?;
            let g = lock(&self.streams);
            let Some(s) = g.get(&stream) else {
                return Ok(Vec::new());
            };
            Ok(s.units
                .range(from..)
                .take(max)
                .map(|(at, (epoch, seq, bytes))| KeptUnit {
                    epoch: *epoch,
                    seq: *seq,
                    at: *at,
                    bytes: Arc::from(bytes.as_slice()),
                })
                .collect())
        }

        async fn heads(&self, stream: StreamId) -> Result<Vec<KeptHead>, KeptError> {
            self.up()?;
            Ok(self
                .stream(&stream)
                .unwrap_or_default()
                .heads
                .into_iter()
                .map(|(head, _, _)| head)
                .collect())
        }
    }

    /// A signer for witnesses: the signature is the draft behind a mark, and
    /// it records the thread it ran on.
    #[derive(Default)]
    pub struct MarkSigner {
        /// The threads it signed on.
        pub threads: Mutex<Vec<std::thread::ThreadId>>,
        /// It refuses to sign.
        pub refusing: AtomicBool,
    }

    impl MarkSigner {
        /// The signature this signer gives over `draft`.
        #[must_use]
        pub fn signature(draft: &[u8]) -> Vec<u8> {
            [b"signed:".as_slice(), draft].concat()
        }
    }

    #[async_trait]
    impl HeadSigner for MarkSigner {
        async fn sign(&self, draft: &[u8]) -> Result<Vec<u8>, String> {
            lock(&self.threads).push(std::thread::current().id());
            if self.refusing.load(Ordering::Relaxed) {
                return Err("refused".to_owned());
            }
            Ok(Self::signature(draft))
        }
    }

    /// For a caller that wants an `Arc` of each.
    #[must_use]
    pub fn pair() -> (Arc<MemKept>, Arc<MarkSigner>) {
        (Arc::default(), Arc::default())
    }
}

#[cfg(test)]
#[path = "keeper_tests.rs"]
mod tests;
