//! Witnesses for the keeper, over a store in memory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::mem::{pair, MarkSigner, MemKept};
use super::{
    close_unheaded, Closing, HeadSigner, Keep, Keeper, KeptHead, KeptRead, KeptStore, KeptUnit,
    KEEPING_OUT_OF_STEP, KEEPING_SIGN_FAILED, KEEPING_STORE_FAILED,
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

// ------------------------------------------------------------ after a stop

/// A keeper that was handed `first` units, a head, and `more` units, and
/// whose node then stopped: the task is gone before the keeper could close
/// anything. What the store holds, and the signer.
async fn stopped(first: u64, more: u64) -> (Arc<MemKept>, Arc<MarkSigner>) {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer.clone(), 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..first {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    assert!(src.epoch(&keeper, 2));
    for _ in 0..more {
        assert!(src.unit(&keeper));
    }
    let all = usize::try_from(first + more).unwrap();
    until("the units are in the store", || {
        store.stream(&S).is_some_and(|s| s.units.len() == all)
    })
    .await;
    task.abort();
    let _ = task.await;
    drop(keeper);
    (store, signer)
}

async fn close(store: &Arc<MemKept>, signer: &Arc<MarkSigner>) -> Closing {
    let signer: Arc<dyn HeadSigner> = signer.clone();
    close_unheaded(&**store, &**store, &signer).await.unwrap()
}

fn left(reason: &'static str) -> Closing {
    Closing {
        streams: 1,
        closed: 0,
        left: [(reason, 1)].into(),
    }
}

/// Would catch a stream whose last units stay under no head for good after
/// its node stopped, and a head after a stop that claims the stream ended
/// where the store's units do.
#[tokio::test]
async fn a_stream_cut_off_by_a_stop_gets_a_head_over_what_the_store_holds() {
    let (store, signer) = stopped(300, 40).await;
    assert_eq!(heads_held(&store), 1, "the stop left the last 40 uncovered");
    assert_eq!(store.unheaded().await.unwrap(), vec![S]);

    let sum = close(&store, &signer).await;
    assert_eq!(
        sum,
        Closing {
            streams: 1,
            closed: 1,
            left: [].into()
        }
    );
    let stored = store.stream(&S).unwrap();
    assert_eq!(stored.heads.len(), 2);
    let (head, draft, signature) = &stored.heads[1];
    assert_eq!(
        *head,
        KeptHead {
            epoch: 2,
            tree_size: 340,
            root: stored_root(&store, 340),
            sealed: false,
        },
        "over what the store holds, in the last unit's epoch, and not sealing"
    );
    assert_eq!(draft, &MemKept::draft(&S, head));
    assert_eq!(signature, &MarkSigner::signature(draft));
    let worker = std::thread::current().id();
    let threads = signer.threads.lock().unwrap().clone();
    assert!(threads.iter().all(|t| *t != worker), "signed on the worker");

    // Nothing is left to close, and a second start signs nothing.
    assert!(store.unheaded().await.unwrap().is_empty());
    assert_eq!(close(&store, &signer).await, Closing::default());
    assert_eq!(heads_held(&store), 2);
}

/// Would catch a head after a stop that is built from position 0 where the
/// keeping began later: its root would be over other leaves than the log's.
#[tokio::test]
async fn a_stream_kept_from_a_later_position_is_closed_from_where_that_keeping_began() {
    let (store, signer) = pair();
    // The stream's log: 60 units. The first 10 were kept and end at a head;
    // keeping began again at 50, and the node stopped after 60.
    let mut log = Log::new();
    let unit = |at: u64| KeptUnit {
        epoch: 1,
        seq: at,
        at,
        bytes: unit_bytes(at),
    };
    let key = StreamDek::new([1; 32]);
    store.span(S, 0, &[]).await.unwrap();
    store.epoch(S, 1, 0, b"binding 1", &key).await.unwrap();
    let first: Vec<KeptUnit> = (0..10).map(unit).collect();
    store.append(S, &first).await.unwrap();
    for at in 0..50 {
        log.push(&leaf(&unit_bytes(at)));
        if at == 9 {
            let head = KeptHead {
                epoch: 1,
                tree_size: 10,
                root: log.root().unwrap(),
                sealed: false,
            };
            store.head_put(S, &head, b"signed").await.unwrap();
        }
    }
    store.span(S, 50, log.peaks()).await.unwrap();
    let later: Vec<KeptUnit> = (50..60).map(unit).collect();
    store.append(S, &later).await.unwrap();
    for at in 50..60 {
        log.push(&leaf(&unit_bytes(at)));
    }

    assert_eq!(store.unheaded().await.unwrap(), vec![S]);
    assert_eq!(close(&store, &signer).await.closed, 1);
    let held = store.stream(&S).unwrap();
    assert_eq!(
        held.heads[1].0,
        KeptHead {
            epoch: 1,
            tree_size: 60,
            root: log.root().unwrap(),
            sealed: false,
        },
        "the root of the whole log of 60, from the roots kept at 50"
    );
}

/// Would catch a head signed after a stop over a store that no longer holds
/// what its earlier heads were over, or over units behind a missing one.
#[tokio::test]
async fn a_stream_whose_heads_do_not_fit_its_units_gets_no_further_head() {
    // A unit under the earlier head changed.
    let (store, signer) = stopped(20, 5).await;
    store.alter(&S, |s| s.units.get_mut(&3).unwrap().2[0] ^= 1);
    assert_eq!(close(&store, &signer).await, left(KEEPING_OUT_OF_STEP));
    assert_eq!(heads_held(&store), 1);

    // A unit past the head is missing: those behind it are in no log.
    let (store, signer) = stopped(20, 5).await;
    store.alter(&S, |s| {
        s.units.remove(&20);
    });
    assert_eq!(store.unheaded().await.unwrap(), vec![S]);
    assert_eq!(close(&store, &signer).await, left(KEEPING_OUT_OF_STEP));
    assert_eq!(heads_held(&store), 1);

    // A missing unit further on: the head covers the units before it.
    let (store, signer) = stopped(20, 5).await;
    store.alter(&S, |s| {
        s.units.remove(&23);
    });
    assert_eq!(close(&store, &signer).await.closed, 1);
    let held = store.stream(&S).unwrap();
    assert_eq!(held.heads[1].0.tree_size, 23);
    assert_eq!(held.heads[1].0.root, stored_root(&store, 23));
}

/// Would catch a stream given up for good because its signer was away at one
/// start, and a store that is down taken for a store with nothing to close.
#[tokio::test]
async fn a_signer_that_is_away_leaves_the_stream_for_the_next_start() {
    let (store, signer) = stopped(20, 5).await;
    signer.refusing.store(true, Ordering::Relaxed);
    assert_eq!(close(&store, &signer).await, left(KEEPING_SIGN_FAILED));
    assert_eq!(heads_held(&store), 1);
    assert_eq!(store.unheaded().await.unwrap(), vec![S], "named again");

    store.failing.store(true, Ordering::Relaxed);
    let dynamic: Arc<dyn HeadSigner> = signer.clone();
    assert!(close_unheaded(&*store, &*store, &dynamic).await.is_err());
    store.failing.store(false, Ordering::Relaxed);

    signer.refusing.store(false, Ordering::Relaxed);
    assert_eq!(close(&store, &signer).await.closed, 1);
    assert_eq!(heads_held(&store), 2);
    assert!(store.unheaded().await.unwrap().is_empty());
}

/// Would catch a second head over a stream that ended in order: one that is
/// sealed, and one whose keeping stopped at a head.
#[tokio::test]
async fn a_stream_that_ended_at_a_head_is_not_named() {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer.clone(), 4096);
    let mut src = Source::open(&keeper, 1);
    for _ in 0..7 {
        assert!(src.unit(&keeper));
    }
    assert!(src.head(&keeper, false));
    drop(keeper);
    task.await.unwrap();
    assert!(store.unheaded().await.unwrap().is_empty());
    assert_eq!(close(&store, &signer).await, Closing::default());
    let sealed = heads_held(&store);

    // Units a store holds past a sealing head are not this function's to
    // cover: a sealed stream has no later head.
    let late = KeptUnit {
        epoch: 1,
        seq: 7,
        at: 7,
        bytes: unit_bytes(7),
    };
    store.append(S, &[late]).await.unwrap();
    assert_eq!(close(&store, &signer).await, left(KEEPING_OUT_OF_STEP));
    assert_eq!(heads_held(&store), sealed);
}
