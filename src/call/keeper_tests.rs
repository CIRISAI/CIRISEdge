//! Witnesses for the keeper, over a store in memory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::mem::{pair, MarkSigner, MemKept};
use super::{
    Keep, Keeper, KeptHead, KEEPING_OUT_OF_STEP, KEEPING_SIGN_FAILED, KEEPING_STORE_FAILED,
};
use crate::call::inner::StreamDek;
use crate::call::kept::{leaf, Kept, Log, KEEPING_NO_KEY};
use crate::call::types::StreamId;

const S: StreamId = StreamId([5; 32]);

fn unit_bytes(at: u64) -> Arc<[u8]> {
    Arc::from(format!("sealed unit {at:06}").into_bytes())
}

/// What a call core would hand over for a stream kept from its start: the
/// items, and the log over the units among them.
struct Source {
    log: Log,
    epoch: u64,
    seq: u64,
}

impl Source {
    fn open(keeper: &Keeper, epoch: u64) -> Self {
        assert!(keeper.offer(
            Kept::Span {
                stream: S,
                from: 0,
                peaks: Vec::new()
            },
            None
        ));
        let mut s = Self {
            log: Log::new(),
            epoch: 0,
            seq: 0,
        };
        assert!(s.epoch(keeper, epoch));
        s
    }

    fn epoch(&mut self, keeper: &Keeper, epoch: u64) -> bool {
        self.epoch = epoch;
        self.seq = 0;
        keeper.offer(
            Kept::Epoch {
                stream: S,
                epoch,
                first: self.log.size(),
                binding: format!("binding {epoch}").into_bytes(),
            },
            Some(StreamDek::new([u8::try_from(epoch).unwrap(); 32])),
        )
    }

    fn unit(&mut self, keeper: &Keeper) -> bool {
        let at = self.log.size();
        let bytes = unit_bytes(at);
        self.log.push(&leaf(&bytes));
        let seq = self.seq;
        self.seq += 1;
        keeper.offer(
            Kept::Unit {
                stream: S,
                epoch: self.epoch,
                seq,
                at,
                bytes,
            },
            None,
        )
    }

    fn head(&self, keeper: &Keeper, sealed: bool) -> bool {
        keeper.offer(
            Kept::Head {
                stream: S,
                epoch: self.epoch,
                tree_size: self.log.size(),
                root: self.log.root().unwrap(),
                sealed,
            },
            None,
        )
    }
}

/// Wait until `ok`, looking every few milliseconds, for ten seconds at most:
/// a slow machine takes longer, never another way.
async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..2_000 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("not within ten seconds: {what}");
}

/// Wait until the keeper says it ended the keeping of `S` for `reason`.
async fn until_ended(keeper: &Keeper, reason: &'static str) {
    let mut seen = Vec::new();
    until(reason, || {
        seen.extend(keeper.ended());
        seen.contains(&(S, reason))
    })
    .await;
}

/// How many heads the store holds of `S`.
fn heads_held(store: &MemKept) -> usize {
    store.stream(&S).map_or(0, |s| s.heads.len())
}

/// The root over the units the store holds of `S` up to `size`, from their
/// bytes alone.
fn stored_root(store: &MemKept, size: u64) -> [u8; 32] {
    let held = store.stream(&S).unwrap();
    let mut log = Log::new();
    for at in 0..size {
        log.push(&leaf(&held.units[&at].2));
    }
    log.root().unwrap()
}

#[tokio::test]
async fn the_store_holds_what_was_handed_over_and_each_head_is_over_the_stored_units() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer.clone(), 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..300 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    assert!(src.epoch(&keeper, 2));
    for _ in 0..40 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, true));
    drop(keeper);
    task.await.unwrap();

    let held = store.stream(&S).unwrap();
    assert_eq!(held.spans, vec![(0, Vec::new())]);
    assert_eq!(held.units.len(), 340);
    for (at, (epoch, seq, bytes)) in &held.units {
        let want = if *at < 300 { (1, *at) } else { (2, at - 300) };
        assert_eq!((*epoch, *seq), want);
        assert_eq!(bytes.as_slice(), &*unit_bytes(*at), "bit for bit");
    }
    // Each epoch: where its unit 0 stands, its binding, its key.
    assert_eq!(
        held.epochs
            .iter()
            .map(|(e, (first, binding, _))| (*e, *first, binding.clone()))
            .collect::<Vec<_>>(),
        vec![
            (1, 0, b"binding 1".to_vec()),
            (2, 300, b"binding 2".to_vec())
        ]
    );
    // Two heads, signed over the store's draft, each the root of the units
    // the store holds.
    assert_eq!(held.heads.len(), 2);
    for ((head, draft, signature), (size, sealed)) in
        held.heads.iter().zip([(300, false), (340, true)])
    {
        assert_eq!((head.tree_size, head.sealed), (size, sealed));
        assert_eq!(head.root, stored_root(&store, size));
        assert_eq!(draft, &MemKept::draft(&S, head));
        assert_eq!(signature, &MarkSigner::signature(draft));
    }
    // The member's key was not used on the runtime's worker thread, which in
    // this test is the test's own.
    let threads = signer.threads.lock().unwrap().clone();
    assert_eq!(threads.len(), 2);
    let worker = std::thread::current().id();
    assert!(threads.iter().all(|t| *t != worker), "signed on the worker");
}

#[tokio::test]
async fn a_keeper_that_falls_behind_ends_the_keeping_at_a_head_over_what_it_holds() {
    let (store, signer) = pair();
    *store.slow.lock().unwrap() = Duration::from_millis(30);
    // Room for eight items.
    let (keeper, task) = Keeper::start(store.clone(), signer, 8);
    let mut src = Source::open(&keeper, 1);
    let mut taken = 0u64;
    let mut refused_at = None;
    for i in 0..200u64 {
        if src.unit(&keeper) {
            taken += 1;
        } else {
            refused_at = Some(i);
            break;
        }
    }
    let refused_at = refused_at.expect("a queue of eight fills");
    assert_eq!(taken, refused_at);
    // The offer did not wait: the call would be told at once. What was taken
    // before it is stored, and a head covers exactly that.
    drop(keeper);
    task.await.unwrap();
    let held = store.stream(&S).unwrap();
    assert_eq!(held.units.len() as u64, taken);
    assert_eq!(
        held.units.keys().copied().collect::<Vec<_>>(),
        (0..taken).collect::<Vec<_>>()
    );
    assert_eq!(held.heads.len(), 1);
    let (last, _, _) = &held.heads[0];
    assert_eq!(last.tree_size, taken);
    assert_eq!(last.root, stored_root(&store, taken));
}

#[tokio::test]
async fn a_stream_closed_for_a_lost_item_can_be_kept_again() {
    let (store, signer) = pair();
    *store.slow.lock().unwrap() = Duration::from_millis(20);
    let (keeper, task) = Keeper::start(store.clone(), signer, 4);
    let mut src = Source::open(&keeper, 1);
    let mut taken = 0u64;
    while src.unit(&keeper) {
        taken += 1;
    }
    // The call goes on unkept for a while: two units the keeper never sees.
    let lost_and_unkept = 3u64;
    for _ in 0..2 {
        let at = src.log.size();
        src.log.push(&leaf(&unit_bytes(at)));
        src.seq += 1;
    }
    // The keeper catches up: it closes the stream at a head over what it
    // holds. Then the host asks again.
    until("the head over what was taken", || heads_held(&store) == 1).await;
    *store.slow.lock().unwrap() = Duration::ZERO;
    let from = src.log.size();
    assert_eq!(from, taken + lost_and_unkept);
    assert!(keeper.offer(
        Kept::Span {
            stream: S,
            from,
            peaks: src.log.peaks().to_vec()
        },
        None
    ));
    assert!(keeper.offer(
        Kept::Epoch {
            stream: S,
            epoch: 1,
            first: 0,
            binding: b"binding 1".to_vec()
        },
        Some(StreamDek::new([1; 32]))
    ));
    // One at a time, as a call sends: the queue has room for four.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(src.unit(&keeper));
    }
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(src.head(&keeper, true));
    drop(keeper);
    task.await.unwrap();

    let held = store.stream(&S).unwrap();
    assert_eq!(
        held.spans.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![0, from]
    );
    assert_eq!(
        held.heads
            .iter()
            .map(|(h, _, _)| (h.tree_size, h.sealed))
            .collect::<Vec<_>>(),
        vec![(taken, false), (from + 5, true)]
    );
    // The second head is over the whole stream: the stored peaks of the part
    // before the second span, and the units stored after it.
    let mut log = Log::resume(from, held.spans[1].1.clone()).unwrap();
    for at in from..from + 5 {
        log.push(&leaf(&held.units[&at].2));
    }
    assert_eq!(Some(held.heads[1].0.root), log.root());
    assert!(
        !held.units.contains_key(&taken),
        "the lost unit is not held"
    );
}

#[tokio::test]
async fn a_store_that_fails_ends_the_keeping_and_the_call_is_told() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer, 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..10 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    until("the first head", || heads_held(&store) == 1).await;
    assert!(keeper.ended().is_empty());
    store.failing.store(true, Ordering::Relaxed);
    for _ in 0..10 {
        assert!(src.unit(&keeper), "the offer itself does not fail");
    }
    until_ended(&keeper, KEEPING_STORE_FAILED).await;
    assert!(keeper.ended().is_empty(), "once");
    drop(keeper);
    task.await.unwrap();
    let held = store.stream(&S).unwrap();
    assert_eq!(held.units.len(), 10);
    assert_eq!(
        held.heads.len(),
        1,
        "what it held before stays under its head"
    );
}

#[tokio::test]
async fn a_head_over_other_units_than_the_stored_ones_is_never_signed() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer.clone(), 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..4 {
        assert!(src.unit(&keeper));
    }
    // A head the call would never compute: another root at this size.
    assert!(keeper.offer(
        Kept::Head {
            stream: S,
            epoch: 1,
            tree_size: 4,
            root: [9; 32],
            sealed: false
        },
        None
    ));
    until_ended(&keeper, KEEPING_OUT_OF_STEP).await;
    drop(keeper);
    task.await.unwrap();
    let held = store.stream(&S).unwrap();
    // The one head it signed is its own, over what the store holds.
    assert_eq!(held.heads.len(), 1);
    let own: KeptHead = held.heads[0].0;
    assert_eq!((own.tree_size, own.root), (4, stored_root(&store, 4)));
    assert_ne!(own.root, [9; 32]);
}

#[tokio::test]
async fn an_epoch_whose_key_is_not_held_ends_the_keeping_before_its_units() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer, 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..3 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    src.epoch = 2;
    src.seq = 0;
    assert!(keeper.offer(
        Kept::Epoch {
            stream: S,
            epoch: 2,
            first: 3,
            binding: b"binding 2".to_vec()
        },
        None
    ));
    for _ in 0..3 {
        assert!(src.unit(&keeper));
    }
    until_ended(&keeper, KEEPING_NO_KEY).await;
    drop(keeper);
    task.await.unwrap();
    let held = store.stream(&S).unwrap();
    assert_eq!(
        held.units.len(),
        3,
        "no unit of an epoch whose key is not kept"
    );
    assert_eq!(held.epochs.keys().copied().collect::<Vec<_>>(), vec![1]);
}

#[tokio::test]
async fn a_signer_that_refuses_leaves_no_head_and_the_call_is_told() {
    let (store, signer) = pair();
    signer.refusing.store(true, Ordering::Relaxed);
    let (keeper, task) = Keeper::start(store.clone(), signer, 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..3 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    until_ended(&keeper, KEEPING_SIGN_FAILED).await;
    drop(keeper);
    task.await.unwrap();
    assert!(store.stream(&S).unwrap().heads.is_empty());
}

#[tokio::test]
async fn a_call_that_ends_without_a_word_leaves_each_open_stream_under_a_sealing_head() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer, 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..7 {
        assert!(src.unit(&keeper));
    }
    // No head, no end: the driver is gone.
    drop(keeper);
    task.await.unwrap();
    let held = store.stream(&S).unwrap();
    assert_eq!(held.units.len(), 7);
    assert_eq!(
        held.heads
            .iter()
            .map(|(h, _, _)| (h.epoch, h.tree_size, h.sealed))
            .collect::<Vec<_>>(),
        vec![(1, 7, true)]
    );
    assert_eq!(held.heads[0].0.root, stored_root(&store, 7));
}
