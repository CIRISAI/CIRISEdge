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

/// What one node asked another for: the asker, the holder, the chunk.
type Asks = Arc<Mutex<Vec<(PeerRef, PeerRef, BlobId)>>>;

/// Notes each chunk a node asks a holder for while it holds no receipt of that
/// holder for it: none may ever be. The manifest `mid` is asked for before its
/// digest is known, so it is not gated.
fn without_receipt(nodes: &[&Node], mid: BlobId) -> (Told, Asks) {
    let stores: HashMap<PeerRef, Arc<MemStore>> = nodes
        .iter()
        .map(|n| (n.peer.clone(), n.store.clone()))
        .collect();
    let wrong: Asks = Arc::new(Mutex::new(Vec::new()));
    let noted = wrong.clone();
    let told: Told = Arc::new(move |from, to, frame| {
        if let BlobFrame::Want { wants, .. } = frame {
            for w in wants {
                if w.blob_id != mid && !stores[from].sender_receipt_held(to, &w.blob_id) {
                    noted
                        .lock()
                        .unwrap()
                        .push((from.clone(), to.clone(), w.blob_id));
                }
            }
        }
        true
    });
    (told, wrong)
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
    let (told, wrong) = without_receipt(&[&a, &p, &m], *ids.last().unwrap());
    connect_told(&p, &a, (10, 20), &stop, told.clone());
    connect_told(&p, &m, (11, 30), &stop, told);
    let t0 = Instant::now();
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    pass(2_000).await;
    assert!(p.count(RECEIPT_PENDING) >= 1, "it waits for a receipt");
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
    assert!(wrong.lock().unwrap().is_empty(), "{wrong:?}");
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
/// every holder was waited on. Catches a move that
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
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert_eq!(end, PullEnd::Refused(RefusalName::new("sender_no_receipt")));
    assert!(
        (RECEIPT_PENDING_DEADLINE_MS..RECEIPT_PENDING_DEADLINE_MS + 2_000).contains(&took),
        "{took} ms"
    );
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
/// its file once per half second at most, however many rows come, and not at
/// all once it has a holder with a receipt. Catches one store question per row
/// and pull. No holder can be asked here, so the pull is parked: its questions
/// are counted as the store's candidate scans.
#[tokio::test(start_paused = true)]
async fn a_busy_store_does_not_turn_every_row_into_a_holder_question() {
    let (a, p, m) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let reasked = |n: &Node| n.count(crate::blob::pull::PULL_HOLDERS_REASKED);
    let scans = |n: &Node| n.count(CANDIDATE_SCAN);
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&a, &chunks, true).await;
    knows(&p, &chunks, false).await;
    knows(&m, &chunks, false).await;
    connect(&p, &m, (11, 30), &stop);
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    let before = scans(&p);
    for _ in 0..500 {
        p.wire.store_changed();
        pass(20).await;
    }
    let n = scans(&p) - before;
    assert!((3..=21).contains(&n), "{n} questions in 10 s of 500 rows");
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

/// Two devices of one person and a third node that has the file. A store lists
/// a holder by its receipt for the manifest alone, so each device is listed
/// with no chunk. `both_pull`: the devices are the readers and pull at once;
/// else the second one is the writer's and only has the manifest.
/// `writer_listed`: the writer's receipt for the manifest came before those
/// for its chunks, so that the list does not change when they come.
async fn a_device_with_only_the_manifest_is_listed(both_pull: bool, writer_listed: bool) {
    let what = format!("both pull: {both_pull}, the writer is listed: {writer_listed}");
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
    let mid = *ids.last().unwrap();
    let (told, wrong) = without_receipt(&[&a, &p, &m], mid);
    for (x, y, handles) in [(&p, &a, (10, 20)), (&p, &m, (11, 30)), (&m, &a, (31, 21))] {
        connect_told(x, y, handles, &stop, told.clone());
    }
    let t0 = Instant::now();
    let mut pulls = vec![("the first device", &p, &m)];
    if both_pull {
        pulls.push(("the second device", &m, &p));
    } else {
        let manifest = a.store.get_blob(&mid).await.unwrap().unwrap();
        let kept = [AdoptItem {
            id: mid,
            bytes: manifest,
            from: a.peer.clone(),
        }];
        m.store.adopt_blobs(&row(1), &kept).await.unwrap();
    }
    let mut running = Vec::new();
    for (who, n, other) in pulls {
        let pull = n.blobs.pull(row(1), None).await.expect("started");
        running.push((who, n, other, pull));
    }
    for (who, n, other, _) in &running {
        while !n.store.held_blobs().contains(&mid) {
            pass(5).await;
            assert!(now_ms(t0) < 5_000, "{what}: {who} has the manifest");
        }
        let here = MemStore::receipt_statement(&mid, ReceiptState::Here);
        let _ = n.store.apply(&other.peer, here.clone(), row(0x70)).await;
        let mut listed = vec![other.peer.clone()];
        if writer_listed {
            let _ = n.store.apply(&a.peer, here, row(0x71)).await;
            listed.push(a.peer.clone());
        }
        n.store.set_holders(row(1), Holders::Peers(listed));
        n.store.set_holders_unavailable(false);
        n.wire.store_changed();
    }
    pass(5_000).await;
    for (who, n, other, _) in &running {
        assert_eq!(n.store.held_blobs(), vec![mid], "{what}: {who}");
        receipts_reach(n, &a, &ids).await;
        n.store.set_holders(
            row(1),
            Holders::Peers(vec![a.peer.clone(), other.peer.clone()]),
        );
    }
    let t1 = Instant::now();
    for (who, n, _, pull) in running {
        let end = within(600, pull.done()).await.expect("ended");
        let took = now_ms(t1);
        assert!(
            matches!(end, PullEnd::Complete { .. }),
            "{what}: {who}: {end:?} at {took} ms"
        );
        assert!(took < 10_000, "{what}: {who}: {took} ms");
        assert_eq!(n.count(RECEIPT_EXPIRED), 0, "{what}: {who}");
    }
    assert!(wrong.lock().unwrap().is_empty(), "{what}: {wrong:?}");
    stop.store(true, Ordering::Relaxed);
}

/// A writer with one device and a reader with two. Catches two devices of one
/// person that wait on each other until the deadline.
#[tokio::test(start_paused = true)]
async fn two_devices_of_the_reader_do_not_wait_on_each_other() {
    for writer_listed in [false, true] {
        a_device_with_only_the_manifest_is_listed(true, writer_listed).await;
    }
}

/// A writer with two devices, one of which has no chunk yet, and a reader with
/// one. Catches a reader that waits on the device without the bytes.
#[tokio::test(start_paused = true)]
async fn a_second_device_of_the_writer_without_the_chunks_holds_nobody_up() {
    for writer_listed in [false, true] {
        a_device_with_only_the_manifest_is_listed(false, writer_listed).await;
    }
}

/// Two holders with half of a file each, and receipts for that half. Catches a
/// gate answer taken for every chunk a want names: one chunk without a receipt
/// would hold back those with one, at both holders.
#[tokio::test(start_paused = true)]
async fn a_file_two_holders_have_in_halves_comes_from_both() {
    let (x, p, y) = (
        member(SENDER, BlobWireConfig::default()),
        member(PULLER, BlobWireConfig::default()),
        member(MEMBER, BlobWireConfig::default()),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let chunks = file();
    let ids = knows(&p, &chunks, false).await;
    let mid = *ids.last().unwrap();
    for (n, has, not) in [(&x, 0..3, 3..6), (&y, 3..6, 0..3)] {
        knows(n, &chunks, true).await;
        for id in &ids[not] {
            n.store.drop_blob(id);
        }
        let mut here = ids[has].to_vec();
        here.push(mid);
        receipts_reach(&p, n, &here).await;
    }
    p.store
        .set_holders(row(1), Holders::Peers(vec![x.peer.clone(), y.peer.clone()]));
    let (told, wrong) = without_receipt(&[&x, &p, &y], mid);
    connect_told(&p, &x, (10, 20), &stop, told.clone());
    connect_told(&p, &y, (11, 30), &stop, told);
    let t0 = Instant::now();
    let pull = p.blobs.pull(row(1), None).await.expect("started");
    let end = within(600, pull.done()).await.expect("ended");
    let took = now_ms(t0);
    assert!(
        matches!(end, PullEnd::Complete { .. }),
        "{end:?} at {took} ms"
    );
    assert!(took < 10_000, "{took} ms");
    assert_eq!(p.count(RECEIPT_EXPIRED), 0);
    assert!(wrong.lock().unwrap().is_empty(), "{wrong:?}");
    stop.store(true, Ordering::Relaxed);
}
