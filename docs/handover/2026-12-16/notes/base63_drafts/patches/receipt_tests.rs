//! A pull whose holder's receipt is not held (CIRISEdge#1153): the wants move
//! to another holder, the holders are asked for again when a receipt comes,
//! and the deadline retires one holder, not the pull.
//!
//! The nodes are the field's: a sender that has a chunked file, and receivers
//! linked to it and to each other. The receivers start before the sender's
//! receipts reach them, so the store lists no holder and the linked peers in
//! the room are the candidates.

use super::*;

/// The sender, the puller and another member, by number.
const SENDER: u8 = 1;
const PULLER: u8 = 2;
const MEMBER: u8 = 3;

fn now_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap()
}

/// A node whose gates answer as the Kernel's and whose store lists no holder.
fn member(n: u8, cfg: BlobWireConfig) -> Node {
    let n = node(n, cfg);
    n.store.set_blob_gates(true);
    n.store.set_in_row_plans(true);
    n.store.set_holders_unavailable(true);
    n
}

/// Six chunks of 60,000 bytes: more than one is in flight at once.
fn file() -> Vec<Arc<[u8]>> {
    data(6, 60_000)
}

/// `n` knows the file row; with `held`, it has the bytes and its own receipts.
async fn knows(n: &Node, chunks: &[Arc<[u8]>], held: bool) -> Vec<BlobId> {
    let (mid, mut ids) = n
        .store
        .set_chunked_row(row(1), chunks, Audience::Everyone, held);
    ids.push(mid);
    if held {
        for id in &ids {
            let st = MemStore::receipt_statement(id, ReceiptState::Here);
            let _ = n.store.put(st, None).await;
            assert!(n.store.own_receipt_held(id));
        }
    }
    ids
}

/// `who`'s receipts for `ids` reach `n`, whose store now lists `who`.
async fn receipts_reach(n: &Node, who: &Node, ids: &[BlobId]) {
    for (i, id) in ids.iter().enumerate() {
        let st = MemStore::receipt_statement(id, ReceiptState::Here);
        let r = row(0x80 + u8::try_from(i).unwrap());
        let _ = n.store.apply(&who.peer, st, r).await;
        assert!(n.store.sender_receipt_held(&who.peer, id));
        n.wire.store_changed();
    }
    n.store
        .set_holders(row(1), Holders::Peers(vec![who.peer.clone()]));
    n.store.set_holders_unavailable(false);
    n.wire.store_changed();
}

/// Every event the pull has told so far.
fn told(events: &mut mpsc::Receiver<PullEvent>) -> Vec<PullEvent> {
    let mut v = Vec::new();
    while let Ok(e) = events.try_recv() {
        v.push(e);
    }
    v
}

fn waited_on(events: &[PullEvent], who: &Node) -> bool {
    events.iter().any(|e| {
        matches!(e, PullEvent::HolderWaiting { peer, reason }
            if *peer == who.peer && &**reason == "sender_no_receipt")
    })
}

/// The field's case: the puller has the manifest from the sender, so the other
/// member is the holder with no round trip yet and is asked for the chunks. It
/// has neither bytes nor receipts. The sender's receipts arrive 2 s later.
/// Catches a want that stays with the member until the 120 s deadline ends the
/// pull.
#[tokio::test(start_paused = true)]
async fn a_pull_that_asks_a_member_without_the_bytes_finishes_when_the_senders_receipts_come() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    let t0 = Instant::now();
    let mut pull = p.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    pass(2_000).await;
    let seen = told(&mut events);
    assert!(waited_on(&seen, &m), "the wait names the member: {seen:?}");
    receipts_reach(&p, &a, &ids).await;
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(
        matches!(end, PullEnd::Complete { .. }),
        "{end:?} at {took} ms"
    );
    assert!(took < 10_000, "no deadline was waited out: {took} ms");
    assert_eq!(p.count(RECEIPT_EXPIRED), 0);
    assert_eq!(p.store.held_blobs().len(), ids.len());
    stop.store(true, Ordering::Relaxed);
}

/// The receipts are held before the manifest, and no receipt can be read as
/// the file's until the manifest is held: the linked peers are the only
/// holders the store ever lists. The wants still move from the member to the
/// sender. Catches a move that needs the store's list.
#[tokio::test(start_paused = true)]
async fn a_held_want_moves_to_a_linked_peer_whose_receipt_is_already_held() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    receipts_reach(&p, &a, &ids).await;
    p.store.set_holders_unavailable(true);
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    let t0 = Instant::now();
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(
        matches!(end, PullEnd::Complete { .. }),
        "{end:?} at {took} ms"
    );
    assert!(took < 10_000, "{took} ms");
    assert!(
        p.count(crate::blob::pull::PULL_HELD_MOVED) >= 1,
        "the member was asked first"
    );
    assert_eq!(
        p.count(crate::blob::pull::PULL_SILENT_RETIRED),
        0,
        "and not taken for silent"
    );
    stop.store(true, Ordering::Relaxed);
}

/// Both receivers pull at once, each a candidate of the other, and the
/// sender's receipts reach both 2 s later.
#[tokio::test(start_paused = true)]
async fn two_receivers_that_pull_at_once_both_finish() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    connect(&m, &a, (31, 21), &stop);
    let t0 = Instant::now();
    let one = p.blobs.pull(row(1), None).await.expect("started");
    let two = m.blobs.pull(row(1), None).await.expect("started");
    pass(2_000).await;
    receipts_reach(&p, &a, &ids).await;
    receipts_reach(&m, &a, &ids).await;
    for (who, pull) in [("the puller", one), ("the member", two)] {
        let end = within(600, pull.done()).await.expect("ended");
        let took = now_ms(t0);
        assert!(
            matches!(end, PullEnd::Complete { .. }),
            "{who}: {end:?} at {took} ms"
        );
        assert!(took < 30_000, "{who}: {took} ms");
    }
    assert_eq!(p.count(RECEIPT_EXPIRED) + m.count(RECEIPT_EXPIRED), 0);
    stop.store(true, Ordering::Relaxed);
}

/// A file no linked peer has a receipt for ends by name at the deadline, once
/// every holder was waited on; the host is told of each. Catches a move that
/// passes the want round for ever, and one deadline per holder in a row.
#[tokio::test(start_paused = true)]
async fn a_file_nobody_holds_ends_by_name_after_every_holder_was_waited_on() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = data(1, BIG);
    for n in [&a, &p, &m] {
        n.store
            .set_blob_row(row(1), &chunks, Audience::Everyone, false);
    }
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    let t0 = Instant::now();
    let mut pull = p.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert_eq!(end, PullEnd::Refused(RefusalName::new("sender_no_receipt")));
    assert!(
        (RECEIPT_PENDING_DEADLINE_MS..RECEIPT_PENDING_DEADLINE_MS + 2_000).contains(&took),
        "{took} ms"
    );
    let seen = told(&mut events);
    assert!(waited_on(&seen, &a) && waited_on(&seen, &m), "{seen:?}");
    assert_eq!(p.count(RECEIPT_EXPIRED), 2, "one per holder");
    assert!(
        p.store.receive_asks() < 20,
        "the gate was not asked in a loop: {}",
        p.store.receive_asks()
    );
    stop.store(true, Ordering::Relaxed);
}

/// The sender never gives a receipt; the member gets the bytes and its
/// receipts after 30 s and is the holder the file comes from. Catches a pull
/// that asks who holds the file only when it starts.
#[tokio::test(start_paused = true)]
async fn a_member_that_gets_the_bytes_later_becomes_the_holder() {
    for first in [SENDER, MEMBER] {
        // Whichever of the two the wants are held at, the other can serve.
        let late = if first == SENDER { MEMBER } else { SENDER };
        let (x, p, y) = (
            member(first, BlobWireConfig::default()),
            member(PULLER, BlobWireConfig::default()),
            member(late, BlobWireConfig::default()),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let chunks = data(1, 60_000);
        for n in [&x, &p, &y] {
            n.store
                .set_blob_row(row(1), &chunks, Audience::Everyone, false);
        }
        connect(&p, &x, (10, 20), &stop);
        connect(&p, &y, (11, 30), &stop);
        let t0 = Instant::now();
        let pull = p.blobs.pull(row(1), None).await.expect("started");
        pass(30_000).await;
        let ids = y
            .store
            .set_blob_row(row(1), &chunks, Audience::Everyone, true);
        let st = MemStore::receipt_statement(&ids[0], ReceiptState::Here);
        let _ = y.store.put(st, None).await;
        receipts_reach(&p, &y, &ids).await;
        let end = within(600, pull.done()).await.expect("ended");
        let took = now_ms(t0);
        assert!(
            matches!(end, PullEnd::Complete { .. }),
            "holder {late}: {end:?} at {took} ms"
        );
        assert!(took < 40_000, "holder {late}: {took} ms");
        stop.store(true, Ordering::Relaxed);
    }
}

/// The sender is asked first and has not got the bytes yet; its miss leaves
/// the member, which has no receipt, as the only one to ask. Catches a miss
/// held against the one holder for as long as the other is waited on.
#[tokio::test(start_paused = true)]
async fn a_holder_that_missed_is_asked_again_while_the_other_is_waited_on() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = data(1, 60_000);
    let set = |n: &Node, held| {
        n.store
            .set_blob_row(row(1), &chunks, Audience::Everyone, held)
    };
    let ids = set(&p, false);
    set(&m, false);
    set(&a, false);
    receipts_reach(&p, &a, &ids).await;
    p.store
        .set_holders(row(1), Holders::Peers(vec![a.peer.clone(), m.peer.clone()]));
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    let t0 = Instant::now();
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    pass(5_000).await;
    set(&a, true);
    let st = MemStore::receipt_statement(&ids[0], ReceiptState::Here);
    let _ = a.store.put(st, None).await;
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(
        matches!(end, PullEnd::Complete { .. }),
        "{end:?} at {took} ms"
    );
    assert!(took < 30_000, "{took} ms");
    stop.store(true, Ordering::Relaxed);
}

/// The deadline retires the member with no receipt, not the pull: the sender
/// is known by its receipts and not linked yet, and the file comes when it is.
#[tokio::test(start_paused = true)]
async fn the_receipt_deadline_retires_one_holder_and_the_pull_goes_on() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = data(1, 60_000);
    a.store
        .set_blob_row(row(1), &chunks, Audience::Everyone, true);
    let ids = p
        .store
        .set_blob_row(row(1), &chunks, Audience::Everyone, false);
    let st = MemStore::receipt_statement(&ids[0], ReceiptState::Here);
    let _ = a.store.put(st, None).await;
    receipts_reach(&p, &a, &ids).await;
    // The manifest's receipt names both; the member lacks this blob's.
    p.store
        .set_holders(row(1), Holders::Peers(vec![a.peer.clone(), m.peer.clone()]));
    connect(&p, &m, (11, 30), &stop);
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    pass(RECEIPT_PENDING_DEADLINE_MS + 3_000).await;
    assert_eq!(*pull.end.borrow(), None, "the pull goes on");
    assert_eq!(p.count(RECEIPT_EXPIRED), 1, "the member was retired");
    connect(&p, &a, (10, 20), &stop);
    let end = within(60, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    stop.store(true, Ordering::Relaxed);
}

/// A want that was never sent takes no room in the window: another file comes
/// while the first one waits for a receipt.
#[tokio::test(start_paused = true)]
async fn a_held_want_does_not_hold_up_another_file() {
    let w = gated_world();
    // About 2,000 pieces each: either one alone fills the window.
    let big = data(2, 600_000);
    seed(&w, row(1), &big[..1]);
    let ids = seed(&w, row(2), &big[1..]);
    let st = MemStore::receipt_statement(&ids[0], ReceiptState::Here);
    let _ = w.a.store.put(st, None).await;
    b_holds_a_receipt(&w, &ids[0]).await;
    let first = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(100).await;
    assert_eq!(w.b.count(RECEIPT_PENDING), 1, "the first file waits");
    let t0 = Instant::now();
    let second = w.b.blobs.pull(row(2), None).await.expect("started");
    let end = within(600, second.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(took < 20_000, "{took} ms");
    assert_eq!(*first.end.borrow(), None, "the first still waits");
}

/// Wants that come while the gate is being asked about an earlier one are
/// kept with it, not in its place. Catches a want lost there, which only the
/// silence rule asks for again.
#[tokio::test(start_paused = true)]
async fn wants_made_while_the_gate_is_asked_are_all_sent() {
    let w = gated_world();
    // Eight chunks are in flight at once; each that lands wants one more.
    let chunks = data(40, 3_000);
    let (mid, mut ids) = seed_chunked(&w, row(1), &chunks);
    ids.push(mid);
    for id in &ids {
        let st = MemStore::receipt_statement(id, ReceiptState::Here);
        let _ = w.a.store.put(st, None).await;
        b_holds_a_receipt(&w, id).await;
    }
    let t0 = Instant::now();
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    while w.b.count(CHUNK_HELD) < 8 {
        pass(1).await;
        assert!(now_ms(t0) < 5_000, "the first chunks came");
    }
    w.b.store.hold_receive_answers();
    pass(200).await;
    w.b.store.release_receive_answers();
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(
        w.b.count(crate::blob::pull::PULL_REWANT_SILENCE),
        0,
        "no want was lost: {took} ms"
    );
}

/// The second receiver of the field's run. It is owed the file, so the pull
/// starts with no host; its store reads the sender's receipts as the other
/// device's too (one room voice, two devices), so the holder list names both
/// and the gate passes both, and the other device has the manifest and no
/// chunk.
#[tokio::test(start_paused = true)]
async fn a_listed_holder_without_the_chunks_is_passed_over_by_an_owed_pull() {
    let owing = BlobWireConfig {
        owed_scan_every_ms: 100,
        ..BlobWireConfig::default()
    };
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, owing),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    let mid = *ids.last().unwrap();
    let manifest = a.store.get_blob(&mid).await.unwrap().unwrap();
    let kept = [AdoptItem {
        id: mid,
        bytes: manifest,
        from: a.peer.clone(),
    }];
    m.store.adopt_blobs(&row(1), &kept).await.unwrap();
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    p.store.set_owed(row(1), true);
    let t0 = Instant::now();
    p.wire.store_changed();
    pass(2_000).await;
    receipts_reach(&p, &m, &ids).await;
    receipts_reach(&p, &a, &ids).await;
    p.store
        .set_holders(row(1), Holders::Peers(vec![a.peer.clone(), m.peer.clone()]));
    p.wire.store_changed();
    while p.store.held_blobs().len() < ids.len() {
        pass(100).await;
        assert!(
            now_ms(t0) < 60_000,
            "held {} of {}",
            p.store.held_blobs().len(),
            ids.len()
        );
    }
    stop.store(true, Ordering::Relaxed);
}

/// An owed pull (no host) held for a receipt: the sender's receipts come after
/// 2 s, and the file comes with no read asking for it.
#[tokio::test(start_paused = true)]
async fn an_owed_pull_held_for_a_receipt_finishes_when_the_senders_come() {
    let owing = BlobWireConfig {
        owed_scan_every_ms: 100,
        ..BlobWireConfig::default()
    };
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, owing),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    p.store.set_owed(row(1), true);
    let t0 = Instant::now();
    p.wire.store_changed();
    pass(2_000).await;
    receipts_reach(&p, &a, &ids).await;
    while p.store.held_blobs().len() < ids.len() {
        pass(100).await;
        assert!(
            now_ms(t0) < 600_000,
            "held {} of {}",
            p.store.held_blobs().len(),
            ids.len()
        );
    }
    let took = now_ms(t0);
    assert!(took < 10_000, "{took} ms");
    stop.store(true, Ordering::Relaxed);
}

/// An owed pull (no host) whose holders never give a receipt ends at the
/// deadline and frees its state: the receipts that come later find a fresh
/// pull, started by the owed scan. Catches a pull nobody can end, which holds
/// its wants and its place for good.
#[tokio::test(start_paused = true)]
async fn an_owed_pull_past_the_receipt_deadline_is_freed_and_starts_again() {
    let owing = BlobWireConfig {
        owed_scan_every_ms: 100,
        ..BlobWireConfig::default()
    };
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, owing),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &a, (10, 20), &stop);
    connect(&p, &m, (11, 30), &stop);
    p.store.set_owed(row(1), true);
    p.wire.store_changed();
    pass(RECEIPT_PENDING_DEADLINE_MS + 3_000).await;
    assert_eq!(p.count(RECEIPT_EXPIRED), 2, "one per holder");
    let asked = p.store.receive_asks();
    pass(60_000).await;
    assert_eq!(p.store.receive_asks(), asked, "the ended pull asks nothing");
    let t0 = Instant::now();
    receipts_reach(&p, &a, &ids).await;
    while p.store.held_blobs().len() < ids.len() {
        pass(100).await;
        assert!(
            now_ms(t0) < 10_000,
            "held {} of {}",
            p.store.held_blobs().len(),
            ids.len()
        );
    }
    stop.store(true, Ordering::Relaxed);
}

/// The store's mark moves on every admitted row. A waiting pull asks who holds
/// its file once per interval, however many rows come, and not at all once it
/// has a holder with a receipt. Catches one store question per row and pull.
#[tokio::test(start_paused = true)]
async fn a_busy_store_does_not_turn_every_row_into_a_holder_question() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let reasked = |n: &Node| n.count(crate::blob::pull::PULL_HOLDERS_REASKED);
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &m, (11, 30), &stop);
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    for _ in 0..500 {
        p.wire.store_changed();
        pass(20).await;
    }
    let n = reasked(&p);
    assert!((3..=6).contains(&n), "{n} questions in 10 s of 500 rows");
    // Now it has a linked holder with a receipt, and the gate is slow.
    p.store.hold_receive_answers();
    receipts_reach(&p, &a, &ids).await;
    connect(&p, &a, (10, 20), &stop);
    pass(5_000).await;
    let n = reasked(&p);
    for _ in 0..500 {
        p.wire.store_changed();
        pass(20).await;
    }
    assert_eq!(reasked(&p), n, "a pull with a holder does not ask");
    p.store.release_receive_answers();
    let end = within(60, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    stop.store(true, Ordering::Relaxed);
}

// ---- the same on real stores -----------------------------------------------

use crate::store_port::persist::live_two_devices::{Kept, TwoDevices, NAMES};
use crate::store_port::persist::PersistStore;

/// The field run on real stores: the sender's second device and another member
/// pull a private room's chunked file at once, linked to each other and to the
/// sender, and the sender's receipts (signed by its room key) reach them after
/// the manifest has. Each store's own answer to "who holds this file" is
/// printed at every step. Catches a store that does not list the sender once
/// its receipts are held, and a pull that waits a deadline out.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_rooms_file_reaches_the_senders_second_device_and_the_other_member() {
    let f = Box::pin(TwoDevices::new(0x40, 3_000_000, Kept::Chunks)).await;
    f.row_reaches(&f.second).await;
    f.row_reaches(&f.other).await;
    let [ka, kp, kb] = f.peers();
    let dummy = || Arc::new(MemStore::new(IdRule::Sha256));
    let on = |n: u8, s: &Arc<PersistStore>, k: &PeerRef| {
        let s: Arc<dyn StorePort> = s.clone();
        rename(node_over(n, BlobWireConfig::default(), s, dummy()), k)
    };
    let (a, p, b) = (
        on(1, &f.sender, &ka),
        on(2, &f.second, &kp),
        on(3, &f.other, &kb),
    );
    let stop = Arc::new(AtomicBool::new(false));
    connect(&p, &a, (10, 20), &stop);
    connect(&b, &a, (11, 21), &stop);
    connect(&p, &b, (12, 22), &stop);
    let both = [
        ("second device", &p, &f.second),
        ("other member", &b, &f.other),
    ];
    let t0 = Instant::now();
    let mut pulls = Vec::new();
    for (who, n, s) in both {
        println!("holders {who}: pull starts: {}", f.answer(s).await);
        pulls.push(n.blobs.pull(f.row, None).await.expect("started"));
    }
    for (who, _, s) in both {
        while !matches!(s.blob_plan(&f.row).await.unwrap(), PlanStep::Ready(_)) {
            pass(20).await;
            assert!(now_ms(t0) < 60_000, "{who}: the manifest came");
        }
        println!("holders {who}: manifest held: {}", f.answer(s).await);
    }
    pass(1_000).await;
    let mut listed = Vec::new();
    for (who, n, s) in both {
        for (i, st) in f.receipts.iter().enumerate() {
            f.receipt_reaches(s, st).await;
            n.wire.store_changed();
            println!(
                "holders {who}: {} receipts held: {}",
                i + 1,
                f.answer(s).await
            );
        }
        listed.push((who, f.answer(s).await));
    }
    let mut ends = Vec::new();
    for ((who, n, s), pull) in both.into_iter().zip(pulls) {
        let end = within(200, pull.done()).await;
        println!("pull {who}: {end:?} at {} ms", now_ms(t0));
        let first = matches!(end, Some(PullEnd::Complete { .. }));
        ends.push((who, first, now_ms(t0)));
        if !first {
            println!("holders {who}: second pull starts: {}", f.answer(s).await);
            let t1 = Instant::now();
            let again = n.blobs.pull(f.row, None).await.expect("started");
            let end = within(60, again.done()).await;
            println!("second pull {who}: {end:?} after {} ms", now_ms(t1));
        }
        println!("counts {who}: {:?}", tally(n));
    }
    stop.store(true, Ordering::Relaxed);
    for (who, answer) in listed {
        assert!(answer.contains("\"sender\""), "{who}: {answer}");
    }
    for (who, first, at) in ends {
        assert!(first, "{who}: the first pull finished");
        assert!(at < 60_000, "{who}: {at} ms");
    }
    for (_, _, s) in both {
        let held = s.has_blobs(&f.blobs[1..]).await.unwrap();
        assert!(held.iter().all(|h| *h), "every chunk is kept: {held:?}");
    }
}

/// How long a file nobody opens may take to reach every node.
const UNOPENED_MS: u64 = 45_000;

/// What is forced in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The file row, then the sender's receipts, as the field's stores show.
    RowFirst,
    /// The sender's receipts are held before the row.
    ReceiptsFirst,
    /// The second device has the file, and its receipts reach the other
    /// member before the sender's do.
    SecondDeviceFirst,
    /// The first answer each receiver is sent, whole, never arrives.
    FirstAnswerLost,
}

/// The frames of one run as lines: who asks whom for which part of the file,
/// and what comes back. Pieces are told once a stream, at its start.
fn frame_log(f: &Arc<TwoDevices>, run: String, t0: Instant, lose_first: bool) -> Told {
    let f = Arc::clone(f);
    // (asker, holder, tag) of each want seen, and the part it is for.
    let wants: Mutex<HashMap<(PeerRef, PeerRef, u32), String>> = Mutex::new(HashMap::new());
    // The want of each asker whose answer is lost.
    let lost: Mutex<HashMap<PeerRef, (PeerRef, u32)>> = Mutex::new(HashMap::new());
    Arc::new(move |from, to, frame| {
        let name = |p: &PeerRef| {
            let at = f.peers().iter().position(|q| q == p);
            at.map_or("unknown", |n| NAMES[n])
        };
        let mut wants = wants.lock().unwrap();
        let mut lost = lost.lock().unwrap();
        let mut arrives = true;
        if let (true, BlobFrame::Want { wants: w, .. }) = (lose_first, frame) {
            lost.entry(from.clone())
                .or_insert_with(|| (to.clone(), w[0].tag));
        }
        if let Some((holder, t)) = lost.get(to) {
            arrives = holder != from
                || match frame {
                    BlobFrame::Piece { tag, .. } => tag != t,
                    BlobFrame::Miss { tags, .. } => !tags.contains(t),
                    _ => true,
                };
        }
        let line = match frame {
            BlobFrame::Want { wants: w, .. } => {
                let mut parts = Vec::new();
                for e in w {
                    let part = format!("{} at {}", f.part(&e.blob_id), e.offset);
                    wants.insert((from.clone(), to.clone(), e.tag), f.part(&e.blob_id));
                    parts.push(part);
                }
                format!("asks for {parts:?}")
            }
            BlobFrame::Miss { tags, .. } => {
                let of = |t: &u32| wants.get(&(to.clone(), from.clone(), *t)).cloned();
                format!("has not {:?}", tags.iter().map(of).collect::<Vec<_>>())
            }
            BlobFrame::Cancel { tags } => {
                let of = |t: &u32| wants.get(&(from.clone(), to.clone(), *t)).cloned();
                format!("cancels {:?}", tags.iter().map(of).collect::<Vec<_>>())
            }
            BlobFrame::Piece { tag, offset: 0, .. } => {
                let of = wants.get(&(to.clone(), from.clone(), *tag));
                format!("sends {of:?}")
            }
            _ => return arrives,
        };
        println!(
            "{run}: {} ms: {} -> {}: {line}{}",
            now_ms(t0),
            name(from),
            name(to),
            if arrives { "" } else { " (lost)" }
        );
        arrives
    })
}

/// The host of device `at`: signs the receipts edge asks it for, as Server
/// does, and they cross to the two others.
fn host_signs(f: &Arc<TwoDevices>, nodes: &[Node; 3], at: usize, run: String, t0: Instant) {
    let mut events = nodes[at].blobs.events().expect("the host's events");
    let wires = [0, 1, 2].map(|n| nodes[n].wire.clone());
    let (f, blobs) = (Arc::clone(f), nodes[at].blobs.clone());
    tokio::spawn(async move {
        while let Some(BlobEvent::ReceiptToSign { sha, state, .. }) = events.recv().await {
            let what = format!("{} signs {state:?} for {}", NAMES[at], f.part(&sha));
            let st = match f.signs(at, &sha.0).await {
                Ok(st) if state == ReceiptState::Here => st,
                other => {
                    println!("{run}: {} ms: {what}: {:?}", now_ms(t0), other.err());
                    continue;
                }
            };
            let out = blobs.put_receipt(Arc::from(&st[..])).await;
            println!("{run}: {} ms: {what}: {out:?}", now_ms(t0));
            wires[at].store_changed();
            for n in (0..3).filter(|n| *n != at) {
                f.receipt_reaches(f.stores()[n], &st).await;
                wires[n].store_changed();
            }
        }
    });
}

/// One run of a file nobody opens, its ties drawn from `seed`: the three
/// nodes are linked to each other, the file row reaches the other two, the
/// sender's receipts follow it, and each receiver's host signs when edge asks
/// it to. No host asks for a file. Returns how long each of the two took to
/// hold the whole file (`None`: not by the limit), with its counts.
#[allow(clippy::too_many_lines)] // one run, read top to bottom
async fn unopened(
    len: usize,
    kept: Kept,
    order: Order,
    seed: u64,
) -> Vec<(&'static str, Option<u64>, String)> {
    let f = Arc::new(Box::pin(TwoDevices::new(0x70, len, kept)).await);
    let peers = f.peers();
    let run = format!("{kept:?} {order:?} seed {seed}");
    let nodes = [0u8, 1, 2].map(|n| {
        let at = usize::from(n);
        let s: Arc<dyn StorePort> = f.stores()[at].clone();
        let cfg = BlobWireConfig {
            owed_scan_every_ms: 2_000,
            seed: seed * 3 + u64::from(n),
            ..BlobWireConfig::default()
        };
        let dummy = Arc::new(MemStore::new(IdRule::Sha256));
        rename(node_over(n + 1, cfg, s, dummy), &peers[at])
    });
    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let told = frame_log(&f, run.clone(), t0, order == Order::FirstAnswerLost);
    for (x, y, handles) in [(1, 0, (10, 20)), (2, 0, (11, 21)), (1, 2, (12, 22))] {
        connect_told(&nodes[x], &nodes[y], handles, &stop, told.clone());
    }
    for at in [1, 2] {
        host_signs(&f, &nodes, at, run.clone(), t0);
    }
    // Past the scan the links started: the file row's own scan is at once.
    pass(2_500).await;
    let whole = |held: &[bool]| match kept {
        Kept::OneBlob => held.iter().all(|h| *h),
        // The manifest is held when the chunks' places are known.
        Kept::Chunks => held[1..].iter().all(|h| *h),
    };
    let mut t1 = now_ms(t0);
    let arrive = |what: &'static str, to: &'static [usize]| {
        let (f, nodes, run) = (&f, &nodes, &run);
        async move {
            for at in to {
                let store = f.stores()[*at];
                if what == "the file row" {
                    f.row_reaches(store).await;
                    nodes[*at].wire.store_changed();
                } else {
                    for st in &f.receipts {
                        f.receipt_reaches(store, st).await;
                        nodes[*at].wire.store_changed();
                    }
                }
                println!("{run}: {} ms: {what} at {}", now_ms(t0), NAMES[*at]);
            }
        }
    };
    let (row, receipts) = ("the file row", "the sender's receipts");
    match order {
        Order::RowFirst | Order::FirstAnswerLost => {
            arrive(row, &[1, 2]).await;
            pass(200).await;
            arrive(receipts, &[1, 2]).await;
        }
        Order::ReceiptsFirst => {
            arrive(receipts, &[1, 2]).await;
            pass(200).await;
            arrive(row, &[1, 2]).await;
        }
        Order::SecondDeviceFirst => {
            arrive(row, &[1]).await;
            arrive(receipts, &[1]).await;
            let have = || async { whole(&f.second.has_blobs(&f.blobs).await.unwrap()) };
            while !have().await {
                pass(200).await;
                assert!(now_ms(t0) < UNOPENED_MS, "{run}: the second device has it");
            }
            // Its receipts cross.
            pass(1_000).await;
            t1 = now_ms(t0);
            arrive(row, &[2]).await;
            pass(3_000).await;
            arrive(receipts, &[2]).await;
        }
    }
    let mut took: [Option<u64>; 3] = [Some(0), None, None];
    let mut said: [String; 3] = Default::default();
    let mut turn = 0;
    while took.contains(&None) && now_ms(t0) - t1 < UNOPENED_MS {
        pass(200).await;
        turn += 1;
        for at in [1, 2] {
            let store = f.stores()[at];
            let held = store.has_blobs(&f.blobs).await.unwrap();
            if whole(&held) && took[at].is_none() {
                took[at] = Some(now_ms(t0).saturating_sub(t1));
            }
            // Told when it changes, looked at once a second: what is held, who
            // is listed, whom the gate would let this node ask.
            if turn % 5 != 0 {
                continue;
            }
            let now = format!(
                "holds {held:?}; file_holders: {}; gate: {}",
                f.answer(store).await,
                f.gates(at).await
            );
            if said[at] != now {
                println!("{run}: {} ms: {} {now}", now_ms(t0), NAMES[at]);
                said[at] = now;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    [1, 2]
        .map(|at| (NAMES[at], took[at], format!("{:?}", tally(&nodes[at]))))
        .into()
}

/// Every run of a file nobody opens reaches both other nodes.
async fn unopened_reaches_both(len: usize, kept: Kept, order: Order) {
    let runs = (1..=4).map(|seed| tokio::spawn(Box::pin(unopened(len, kept, order, seed))));
    let runs = futures::future::join_all(runs).await;
    let mut missing = Vec::new();
    for (seed, run) in (1..).zip(runs) {
        for (who, took, counts) in run.expect("the run ended") {
            println!("{kept:?} {order:?} seed {seed}: {who}: {took:?} ms; {counts}");
            if took.is_none() {
                missing.push((seed, who));
            }
        }
    }
    assert!(missing.is_empty(), "never whole at: {missing:?}");
}

/// The field's order: 3 MB, a manifest and six chunks, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_chunked_file_reaches_every_node_in_the_fields_order() {
    unopened_reaches_both(3_000_000, Kept::Chunks, Order::RowFirst).await;
}

/// The field's order: 200 KB, one blob, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_one_blob_file_reaches_every_node_in_the_fields_order() {
    unopened_reaches_both(200_033, Kept::OneBlob, Order::RowFirst).await;
}

/// The receipts come before the row: 3 MB, a manifest and six chunks, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_chunked_file_reaches_every_node_after_its_receipts() {
    unopened_reaches_both(3_000_000, Kept::Chunks, Order::ReceiptsFirst).await;
}

/// The receipts come before the row: 200 KB, one blob, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_one_blob_file_reaches_every_node_after_its_receipts() {
    unopened_reaches_both(200_033, Kept::OneBlob, Order::ReceiptsFirst).await;
}

/// The second device's receipts come before the sender's: 3 MB, a manifest and six chunks, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_chunked_file_reaches_every_node_after_the_second_devices_receipts() {
    unopened_reaches_both(3_000_000, Kept::Chunks, Order::SecondDeviceFirst).await;
}

/// The second device's receipts come before the sender's: 200 KB, one blob, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_one_blob_file_reaches_every_node_after_the_second_devices_receipts() {
    unopened_reaches_both(200_033, Kept::OneBlob, Order::SecondDeviceFirst).await;
}

/// The first answer is lost: 3 MB, a manifest and six chunks, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_chunked_file_reaches_every_node_when_the_first_answer_is_lost() {
    unopened_reaches_both(3_000_000, Kept::Chunks, Order::FirstAnswerLost).await;
}

/// The first answer is lost: 200 KB, one blob, opened by nobody.
#[tokio::test(flavor = "multi_thread")]
async fn unopened_a_one_blob_file_reaches_every_node_when_the_first_answer_is_lost() {
    unopened_reaches_both(200_033, Kept::OneBlob, Order::FirstAnswerLost).await;
}

/// Would catch two kinds of holder answer counted as one: a run's counters
/// must say what the store answered.
#[test]
fn every_kind_of_holder_answer_has_its_own_token() {
    use crate::store_port::persist::{BLOB_ROW_NOT_A_FILE, HOLDERS_NO_MANIFEST};
    let other = |w: &str| Ok(Holders::Waiting(WaitKind::Other(Arc::from(w))));
    let answers = [
        (Ok(Holders::Peers(vec![peer(1)])), HOLDERS_LISTED),
        (Ok(Holders::Peers(Vec::new())), HOLDERS_NONE),
        (other(HOLDERS_NO_MANIFEST), HOLDERS_WAIT_MANIFEST),
        (
            Ok(Holders::Waiting(WaitKind::MissingRow(row(1)))),
            HOLDERS_WAIT_ROW,
        ),
        (other(BLOB_ROW_NOT_A_FILE), HOLDERS_NOT_A_FILE),
        (
            other(crate::store_port::BLOB_WORD_BYTES_IN_ROW),
            HOLDERS_IN_ROW,
        ),
        (other("something else"), HOLDERS_WAIT_OTHER),
        (
            Err(PortError::Unavailable("down".to_owned())),
            HOLDERS_UNAVAILABLE,
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (a, want) in answers {
        assert_eq!(holders_token(&a), want, "{a:?}");
        assert!(seen.insert(want), "{want} is one answer's");
    }
}
