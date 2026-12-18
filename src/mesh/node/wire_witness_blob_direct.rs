//! Node-level witnesses for the blob plane and the direct-link wire, through
//! `Mesh::start` and `MeshHandle` on `MemNet` and `MemStore`.
//!
//! Unbuilt (the owner's rule): written by reading. They use the helpers of the
//! parent test module (`spec`, `config`, `learn`, `eventually`), so this file
//! is declared INSIDE `node/tests.rs`, the one line the integrator adds
//! there:
//!
//! ```ignore
//! #[path = "wire_witness_blob_direct.rs"]
//! mod wire_witness_blob_direct;
//! ```
//!
//! Test-only accessors used, all present on the integrated tree: `MemNet::
//! {set_relayed, script_direct, upgrade_guard, escalation}`, `MemLink::
//! {path_of, part_size}` (the `LinkLayer` methods), `MemStore::{set_may_show,
//! set_blob_row, set_holders, counters, held_blobs}`, `MeshHandle::{blobs,
//! peers, direct_links, metrics_totals, store_changed, knows_peer}`. None is
//! added here and neither `node.rs` nor `peer.rs` is touched.

use super::*;
use crate::blob::pull::{ParkCause, PullEvent};
use crate::mesh::driver::ManualClock;
use crate::mesh::link::mem::{DirectScript, MEM_PART_SIZE};
use crate::mesh::link::PathKind;
use crate::mesh::wire::blob::{BlobWireConfig, PullEnd};
use crate::mesh::wire::direct::DirectWireConfig;
use crate::store_port::{Holders, MayShow, WaitKind};

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// Two nodes that dial each other's route and are attributed, each with the
/// blob plane on.
async fn two_with_blobs(net: &MemNet) -> (Spec, Spec, MeshHandle, MeshHandle) {
    two_with_blobs_as(net, BlobWireConfig::default()).await
}

/// [`two_with_blobs`], both planes set up as `cfg`.
async fn two_with_blobs_as(
    net: &MemNet,
    cfg: BlobWireConfig,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let a = spec(net, "wb-a", 0xC1);
    let b = spec(net, "wb-b", 0xC2);
    learn(&a, &b);
    learn(&b, &a);
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.blob = Some(cfg.clone());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(cfg);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (a, b, ma, mb)
}

/// (1) Two nodes, one blob. A publishes through its handle; B pulls it
/// through its handle, over the real link, the real pacer and the real
/// replication-free blob frames. Would catch a plane that is not wired into
/// the runtime: no demux arm, no link facts, no pacer sink, a pull that never
/// finds its holder, or bytes that change on the way.
#[tokio::test]
async fn node_a_published_blob_is_pulled_by_the_other_node_through_the_handle_and_a_counts_the_serve(
) {
    let net = MemNet::new(31);
    let (a, b, ma, mb) = two_with_blobs(&net).await;
    let bytes: Vec<u8> = (0..600_000u32)
        .map(|i| u8::try_from((i * 7 + i / 251) % 251).unwrap())
        .collect();
    let published = ma
        .blobs()
        .expect("the blob plane is on")
        .publish(b"witness".to_vec(), bytes.len() as u64, &bytes[..])
        .await
        .expect("A publishes");
    assert_eq!(published.plain_len, 600_000);
    // The file row that cites the chunks: the store's job. A cites what it
    // published; B holds the plan and names A as the holder.
    let chunks: Vec<Arc<[u8]>> = bytes.chunks(256 * 1024).map(Arc::from).collect();
    let row = RowId([0x5A; 32]);
    let ids = a
        .store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    assert_eq!(ids.len(), 3);
    let mut held_a = a.store.held_blobs();
    held_a.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held_a, want, "A holds exactly what it published");
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    mb.store_changed();

    let pull = mb
        .blobs()
        .unwrap()
        .pull(row, None)
        .await
        .expect("B's pull starts");
    let end = tokio::time::timeout(Duration::from_secs(30), pull.done())
        .await
        .expect("the pull ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    for (id, c) in ids.iter().zip(&chunks) {
        let got = b.store.get_blob(id).await.unwrap().expect("B holds it");
        assert_eq!(&*got, &**c, "bytes equal");
    }
    // A served: it asked its store for every chunk it sent.
    assert!(
        a.store.counters().may_serve_asks >= 3,
        "A asked its store before each serve: {}",
        a.store.counters().may_serve_asks
    );
    for m in [&ma, &mb] {
        assert_eq!(refusals(m), 0, "{:?}", m.metrics_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A file nobody opens: its row comes to B by replication, B's host writes
/// nothing and calls nothing, and B fetches the bytes. Would catch a blob plane
/// that hears of the store's changes only from the host: it scans what it is
/// owed when a peer links and then never again (CIRISEdge#1153).
#[tokio::test]
async fn node_a_file_whose_row_comes_by_replication_is_fetched_without_a_host_call() {
    let net = MemNet::new(33);
    let cfg = BlobWireConfig {
        owed_scan_every_ms: 200,
        ..BlobWireConfig::default()
    };
    let (a, b, ma, mb) = two_with_blobs_as(&net, cfg).await;
    // The scans the start and the link asked for are over.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5C; 32]);
    let ids = a.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    b.store.set_owed(row, true);
    put(&a, &ma, b"the file's row").await;
    eventually("B holds the row", || async {
        holds(&b, b"the file's row").await
    })
    .await;
    let t0 = tokio::time::Instant::now();
    while b.store.held_blobs().len() < ids.len() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "B holds {} of {}: {:?}",
            b.store.held_blobs().len(),
            ids.len(),
            mb.metrics_totals()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The same with the interval a node runs with: a file that comes just after a
/// scan is fetched seconds later, not at the end of the interval.
#[tokio::test]
async fn node_a_file_that_comes_just_after_a_scan_does_not_wait_for_the_next() {
    let net = MemNet::new(34);
    let a = spec(&net, "we-a", 0xC3);
    let b = spec(&net, "we-b", 0xC4);
    learn(&a, &b);
    learn(&b, &a);
    // B reads the rule for what it takes in, as a node that is no seat does:
    // it decodes each row it wanted, and knows a file row by that.
    b.store.set_own_node(b.me.clone(), &[]);
    b.store
        .set_serve_seats(vec![PeerRef::new("urn:test:a-seat")]);
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.blob = Some(BlobWireConfig::default());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(BlobWireConfig::default());
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // The scans the start and the link asked for are over.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5D; 32]);
    let ids = a.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    b.store.set_owed(row, true);
    let facts = crate::store_port::RowFacts {
        everyone: false,
        revocation: false,
        signer: Arc::clone(&a.me.0),
        family: Arc::from("file:v1"),
        names: vec![],
    };
    let bytes = crate::store_port::mem::facts_bytes(&facts, b"the file's row");
    put(&a, &ma, &bytes).await;
    let t0 = tokio::time::Instant::now();
    while b.store.held_blobs().len() < ids.len() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "B holds {} of {}: {:?}",
            b.store.held_blobs().len(),
            ids.len(),
            mb.metrics_totals()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// [`two_with_blobs`] with the replication timers a node runs with: nothing is
/// offered again for 30 s unless a change is told of. B holds the bytes of a
/// three-chunk file; A is owed it and cannot name a holder yet.
async fn two_and_an_owed_file(
    net: &MemNet,
) -> (
    Spec,
    Spec,
    MeshHandle,
    MeshHandle,
    Vec<crate::store_port::BlobId>,
) {
    let a = spec(net, "wr-a", 0xC5);
    let b = spec(net, "wr-b", 0xC6);
    learn(&a, &b);
    learn(&b, &a);
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5E; 32]);
    // B has the row and no byte yet: nothing for A to fetch or to confirm.
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    let ids = a
        .store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    a.store.set_holders(row, Holders::Peers(vec![b.me.clone()]));
    a.store.set_owed(row, true);
    let slow = |s: &Spec, prefer| {
        let mut c = config(s, s.layer.clone(), prefer);
        c.wire.blob = Some(BlobWireConfig::default());
        c.driver.replicate.readvertise_ms = 30_000;
        c.driver.replicate.readvertise_max_ms = 600_000;
        c
    };
    let ma = Mesh::start(slow(&a, vec![b.dest])).await.unwrap();
    let mb = Mesh::start(slow(&b, vec![])).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (a, b, ma, mb, ids)
}

/// B has the bytes of [`two_and_an_owed_file`]'s file from now on.
fn b_has_the_bytes(b: &Spec) {
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    b.store
        .set_blob_row(RowId([0x5E; 32]), &chunks, Audience::Everyone, true);
}

/// A signs its own receipts; B is offered them within seconds, with no host
/// call and no other change. Catches a plane that tells nobody of the rows it
/// writes: they wait for the next change, or 30 s and more.
#[tokio::test]
async fn node_a_receipt_the_node_signs_itself_reaches_the_peer_in_seconds() {
    let net = MemNet::new(35);
    let (a, b, ma, mb, ids) = two_and_an_owed_file(&net).await;
    // The sessions have said all they hold: what follows is news.
    tokio::time::sleep(Duration::from_secs(2)).await;
    b_has_the_bytes(&b);
    eventually("A holds the bytes", || async {
        a.store.held_blobs().len() == ids.len()
    })
    .await;
    let t0 = tokio::time::Instant::now();
    for id in &ids {
        while !b.store.sender_receipt_held(&a.me, id) {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "B holds no receipt of A's for {id:?}: {:?}",
                ma.metrics_totals()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The receipts of one file wake the node a bounded number of times, and their
/// own wake leads to no other: the store is then left alone. Catches a plane
/// that writes because it was told of its own write.
#[tokio::test]
async fn node_a_files_own_receipts_wake_the_node_at_most_twice_and_then_never() {
    let net = MemNet::new(36);
    let (a, b, ma, mb, ids) = two_and_an_owed_file(&net).await;
    // Past anything the first contact itself still has to tell.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!ids.iter().any(|id| a.store.own_receipt_held(id)));
    let before = ma.change_count();
    b_has_the_bytes(&b);
    eventually("A holds its own receipts", || async {
        ids.iter().all(|id| a.store.own_receipt_held(id))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = ma.change_count();
    assert!(
        (1..=2).contains(&(after - before)),
        "{} wakes for {} receipts",
        after - before,
        ids.len()
    );
    let signed = a.store.receipts_signed().len();
    let asks = a.store.owed_asks().len();
    // Past the owed scan the wake asked for, and well past it.
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(ma.change_count(), after, "no wake of its own making");
    assert_eq!(a.store.receipts_signed().len(), signed, "no new receipt");
    assert!(
        a.store.owed_asks().len() <= asks + 1,
        "{} owed scans after {asks}",
        a.store.owed_asks().len()
    );
    drop(b);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node whose own store says No ends the pull; a peer's silence or a
/// holder's refusal does not. The node-level form of `OnlyOwnStoreEndsPull`:
/// A withdrew the row (it misses everything); B's pull stays alive, parked,
/// and is not ended.
#[tokio::test]
async fn node_a_holder_that_withdrew_the_row_does_not_end_the_other_nodes_pull() {
    let net = MemNet::new(32);
    let (a, b, ma, mb) = two_with_blobs(&net).await;
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5B; 32]);
    a.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    a.store.withdraw_blob_row(row);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    let mut pull = mb.blobs().unwrap().pull(row, None).await.unwrap();
    let mut events = pull.events().unwrap();
    let mut parked = false;
    for _ in 0..200 {
        if let Ok(Some(PullEvent::Parked(ParkCause::NoHolder))) =
            tokio::time::timeout(Duration::from_millis(100), events.recv()).await
        {
            parked = true;
            break;
        }
    }
    assert!(parked, "B's pull parks when its only holder will not serve");
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pull.done())
            .await
            .is_err(),
        "and it has not ended"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Two nodes joined over a RELAYED path (the scripted MemNet direct mode),
/// the direct-link wire on, and the standing the store gives each other.
async fn two_with_direct(
    net: &MemNet,
    core: crate::mesh::direct::DirectConfig,
    script: DirectScript,
    a_standing: MayShow,
    b_standing: MayShow,
    clock: Option<&Arc<ManualClock>>,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let a = spec(net, "wd-a", 0xD1);
    let b = spec(net, "wd-b", 0xD2);
    learn(&a, &b);
    learn(&b, &a);
    net.set_relayed(a.dest, b.dest, 2);
    net.script_direct(a.dest, b.dest, script, Some(2_000));
    let wire = |core: crate::mesh::direct::DirectConfig| DirectWireConfig {
        core,
        ..DirectWireConfig::default()
    };
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.direct = Some(wire(core.clone()));
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.direct = Some(wire(core));
    // What each store says about showing its node's address to the other,
    // set before either node starts.
    a.store.set_may_show(b.me.clone(), a_standing);
    b.store.set_may_show(a.me.clone(), b_standing);
    if let Some(c) = clock {
        ca.clock = c.clone();
        cb.clock = c.clone();
    }
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    match clock {
        Some(c) => {
            lockstep_until(c, "a and b attributed", || {
                ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
            })
            .await;
        }
        None => {
            eventually("a and b attributed", || async {
                ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
            })
            .await;
        }
    }
    (a, b, ma, mb)
}

/// Move the node's manual clock and tokio's paused clock together by `ms`,
/// then let every task run until it is idle again. Every timer of the node
/// (the direct wire's wake, the dialler, replication) sleeps for a duration it
/// read off the manual clock, so the two must move as one.
async fn lockstep(clock: &ManualClock, ms: u64) {
    clock.advance(ms);
    tokio::time::advance(Duration::from_millis(ms)).await;
    for _ in 0..60 {
        tokio::task::yield_now().await;
    }
}

/// [`lockstep`] in 5 ms steps until `f` holds, at most 20 s of node time.
async fn lockstep_until(clock: &ManualClock, what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..4_000 {
        if f() {
            return;
        }
        lockstep(clock, 5).await;
    }
    panic!("never true in 20 s of node time: {what}");
}

/// The node-clock instants at which `total(m, token)` first reached 1, 2, ..
/// `n`, found by stepping the clock one millisecond at a time.
async fn instants_of(clock: &ManualClock, m: &MeshHandle, token: &str, n: usize) -> Vec<u64> {
    let mut seen = total(m, token);
    let mut at = Vec::new();
    for _ in 0..20_000 {
        if at.len() == n {
            return at;
        }
        lockstep(clock, 1).await;
        let now = total(m, token);
        while seen < now {
            seen += 1;
            at.push(clock.now_ms());
        }
    }
    panic!("{n} x {token} did not come in 20 s of node time: {at:?}");
}

fn link_to(m: &MeshHandle, peer: &PeerRef) -> LinkHandle {
    m.peers()
        .into_iter()
        .find(|p| p.peer.as_ref() == Some(peer))
        .expect("a link to the peer")
        .link
}

/// (2a) A and B come up RELAYED; A proposes (it dialled, it is the link's
/// initiator, the path is forwarded, the store says Yes); B is asked and
/// accepts; both report a direct link, `path_of` reads Direct, and the link's
/// part size is read again at the layer's new value. Would catch a wire that
/// is not fed the direct events, an answer that never reaches the layer, an
/// escalation or guard left on, and a runtime that keeps the old part size.
#[tokio::test]
async fn node_a_relayed_link_is_proposed_accepted_and_reads_direct_with_the_new_part_size() {
    let net = MemNet::new(33);
    // A's store has not said yes yet: the link starts, and stays, relayed.
    let (a, b, ma, mb) = two_with_direct(
        &net,
        crate::mesh::direct::DirectConfig::default(),
        DirectScript::Ask,
        MayShow::No,
        MayShow::Yes,
        None,
    )
    .await;
    let (la, lb) = (link_to(&ma, &b.me), link_to(&mb, &a.me));
    assert_eq!(
        a.layer.path_of(la, b.dest),
        PathKind::Forwarded { hops: 2 },
        "relayed to begin with"
    );
    assert_eq!(a.layer.part_size(la), MEM_PART_SIZE);
    assert_eq!(ma.direct_links(), 0);
    // The standing arrives: A proposes, B accepts.
    a.store.set_may_show(b.me.clone(), MayShow::Yes);
    ma.store_changed();
    eventually("both ends report a direct link", || async {
        ma.direct_links() == 1 && mb.direct_links() == 1
    })
    .await;
    assert_eq!(a.layer.path_of(la, b.dest), PathKind::Direct);
    assert_eq!(b.layer.path_of(lb, a.dest), PathKind::Direct);
    assert_eq!(a.layer.part_size(la), 2_000, "the link's part size fell");
    assert_ne!(2_000, MEM_PART_SIZE);
    // The runtime read it again, and told the path's users.
    eventually("both ends re-profiled and moved the path", || async {
        total(&ma, "mesh_node_reprofile") >= 1
            && total(&mb, "mesh_node_reprofile") >= 1
            && total(&ma, "mesh_node_path_changed") >= 1
    })
    .await;
    // The gate was set before the proposal and is off once it ended.
    assert_eq!(net.escalation(a.dest, la), Some(true));
    assert!(
        !net.upgrade_guard(a.dest, la),
        "the guard is off after the move"
    );
    assert!(!net.upgrade_guard(b.dest, lb));
    // Nothing was booked as a refusal.
    for m in [&ma, &mb] {
        assert_eq!(refusals(m), 0, "{:?}", m.metrics_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The base delay (400 ms) and the hold (300 ms), as the two tests below set
/// them: no jitter, so every instant is exact.
fn timed_core() -> crate::mesh::direct::DirectConfig {
    crate::mesh::direct::DirectConfig {
        standing_wait_ms: 300,
        standing_poll_ms: 50,
        retry_base_ms: 400,
        retry_cap_ms: 60_000,
        jitter_pct: 0,
        ..crate::mesh::direct::DirectConfig::default()
    }
}

/// (2b) B's store has not said whether A may see B's address (`Waiting`). B
/// holds A's request 300 ms, then answers NOT YET. A reads that as a wait: its
/// retries come at the BASE delay each time (the node clock is stepped by
/// hand, so the instants are exact): every failure is 300 ms of hold plus 400
/// ms of base after the last. When the store says Yes the next proposal is
/// accepted and the link goes direct. Would catch a "not yet" sent as a plain
/// reject (see the next test for what that does), one never answered inside
/// the hold, and a wait booked as a refusal.
#[tokio::test(start_paused = true)]
async fn node_a_not_yet_answer_leaves_the_proposer_waiting_at_the_base_not_backed_off() {
    let net = MemNet::new(34);
    let clock = Arc::new(ManualClock::with_wall(0, 1_700_000_000_000));
    let (a, b, ma, mb) = two_with_direct(
        &net,
        timed_core(),
        DirectScript::Ask,
        MayShow::Yes,
        MayShow::Waiting(WaitKind::Other(Arc::from("room"))),
        Some(&clock),
    )
    .await;
    let at = instants_of(&clock, &ma, "direct_failed_rejected_not_yet", 4).await;
    let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![700, 700, 700], "base each time: {at:?}");
    assert!(total(&mb, "direct_request_not_yet") >= 4);
    assert_eq!(ma.direct_links(), 0);
    assert_eq!(mb.direct_links(), 0);
    assert_eq!(refusals(&ma), 0, "a wait is not a refusal");
    // The standing arrives: the next proposal is accepted.
    b.store.set_may_show(a.me.clone(), MayShow::Yes);
    mb.store_changed();
    lockstep_until(
        &clock,
        "the link goes direct once B's store says yes",
        || ma.direct_links() == 1 && mb.direct_links() == 1,
    )
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The contrast, same clock and same timers: when B's store says No (not
/// Waiting), the held request is refused with a plain reject, and A DOUBLES
/// its backoff: gaps of 300 + 400, 300 + 800, 300 + 1600. The difference
/// between this test and the one above is the whole of the not-yet rule.
#[tokio::test(start_paused = true)]
async fn node_a_plain_reject_makes_the_proposer_double_its_backoff() {
    let net = MemNet::new(37);
    let clock = Arc::new(ManualClock::with_wall(0, 1_700_000_000_000));
    let (_a, _b, ma, mb) = two_with_direct(
        &net,
        timed_core(),
        DirectScript::Ask,
        MayShow::Yes,
        MayShow::No,
        Some(&clock),
    )
    .await;
    let at = instants_of(&clock, &ma, "direct_failed_rejected_other", 4).await;
    let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![700, 1_100, 1_900], "doubling: {at:?}");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A store that says No: a proposal is never made, nothing is shown, the
/// skip is counted by name, and the link stays relayed. The address predicate
/// at the runtime.
#[tokio::test]
async fn node_no_standing_means_no_proposal_and_the_link_stays_relayed() {
    let net = MemNet::new(36);
    let (_a, _b, ma, mb) = two_with_direct(
        &net,
        crate::mesh::direct::DirectConfig::default(),
        DirectScript::Accept,
        MayShow::No,
        MayShow::No,
        None,
    )
    .await;
    eventually("A counted the skipped proposal", || async {
        total(&ma, "direct_skipped_no_standing") >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ma.direct_links(), 0);
    assert_eq!(mb.direct_links(), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Two offering nodes, both with the blob plane and bulk replication on:
/// A publishes a file, B holds the plan and names A as the holder.
async fn publish_to_pull(
    a: &Spec,
    b: &Spec,
    ma: &MeshHandle,
    mb: &MeshHandle,
    tag: u8,
) -> (RowId, Vec<Arc<[u8]>>, crate::mesh::wire::blob::Pull) {
    let bytes: Vec<u8> = (0..12_000u32)
        .map(|i| u8::try_from((i * 7 + u32::from(tag)) % 251).unwrap())
        .collect();
    ma.blobs()
        .expect("the blob plane is on")
        .publish(b"inline".to_vec(), bytes.len() as u64, &bytes[..])
        .await
        .expect("A publishes");
    let chunks: Vec<Arc<[u8]>> = bytes.chunks(256 * 1024).map(Arc::from).collect();
    let row = RowId([tag; 32]);
    a.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    mb.store_changed();
    let pull = mb
        .blobs()
        .unwrap()
        .pull(row, None)
        .await
        .expect("B's pull starts");
    (row, chunks, pull)
}

/// Would catch a file whose bytes have no path between two offering nodes: a
/// small file (row and bytes) is pulled end to end, its blob frames riding
/// the plane-1 link under the bulk agreement, none offered to the shaped link.
#[tokio::test]
async fn node_an_inline_file_moves_end_to_end_over_the_bulk_link() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, true).await;
    eventually("the bulk session runs at both ends", || async {
        total(&ma, "mesh_bulk_repl_started") >= 1 && total(&mb, "mesh_bulk_repl_started") >= 1
    })
    .await;
    let (_row, chunks, pull) = publish_to_pull(&a, &b, &ma, &mb, 0x6A).await;
    let end = tokio::time::timeout(Duration::from_secs(30), pull.done())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the pull did not end\n{:#?}\n{:#?}",
                ma.metrics_totals(),
                mb.metrics_totals()
            )
        });
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    assert_eq!(held.len(), chunks.len(), "B holds every chunk");
    for m in [&ma, &mb] {
        assert_eq!(total(m, "mesh_blob_on_shaped_link"), 0);
        assert_eq!(
            m.refusal_totals().get("mesh_wire_shape_never_shaped"),
            None,
            "no blob frame was offered to the shaped link"
        );
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a v1-only peer sent blob frames on plane 1: B speaks only v1,
/// so no plane-1 link opens and A's blob frames stay refused by name, as they
/// were; the pull does not complete, nothing reaches B on plane 1, and the
/// shaped link is unharmed.
#[tokio::test]
async fn node_a_v1_only_peer_gets_no_blob_frames_on_plane_one() {
    let (a, b, ma, mb) = bulk_pair(true, false, false, true, true).await;
    eventually("a read the decline", || async {
        total(&ma, "mesh_bulk_declined") >= 1
    })
    .await;
    // The new node (A) pulls from the v1-only peer (B), which holds the file.
    let (_row, _chunks, pull) = publish_to_pull(&b, &a, &mb, &ma, 0x6B).await;
    // The blob plane knows the link is shaped and refuses the blob frame by
    // name, before it reaches the shaper.
    eventually("the blob plane refuses the blob frame by name", || async {
        total(&ma, "mesh_blob_on_shaped_link") >= 1
    })
    .await;
    // The peer declined BULK for the link's life: no bulk link can come up, so
    // the pull ends by name instead of waiting.
    match tokio::time::timeout(Duration::from_secs(10), pull.done())
        .await
        .expect("the pull ends by name, not a silent wait")
    {
        PullEnd::Refused(name) => assert_eq!(&*name.0, "mesh_blob_on_shaped_link"),
        other => panic!("{other:?}"),
    }
    for m in [&ma, &mb] {
        assert_eq!(m.media_links(), 0);
        assert_eq!(m.refusal_totals().get("mesh_peer_media_plane_frame"), None);
        // The shaper's backstop never fired: nothing reached it.
        assert_eq!(m.refusal_totals().get("mesh_wire_shape_never_shaped"), None);
    }
    assert_eq!(ma.shaped_links(), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a shaped-only node's file pull ending in a silent wait: every
/// token a pull can end with at a shaped-only node, verbatim.
/// (a) the shaped-only node pulling a file over its 16 KiB bound ends
///     `mesh_shape_file_too_large` at once, where the size is first known;
///     one under it asks for bytes whose blob frames the shaper refuses
///     `mesh_blob_on_shaped_link` (the shaped tier carries rows only).
/// (b) an offering node pulling from a shaped-only holder gets the same
///     `mesh_blob_on_shaped_link` from its own blob plane, at any size.
/// In both the shaper's `mesh_wire_shape_never_shaped` backstop stays absent.
#[tokio::test]
async fn node_a_shaped_only_file_pull_ends_by_name_from_either_end() {
    // (a) A is shaped-only and pulls from B.
    let (a, b, ma, mb) = bulk_pair(true, true, true, true, true).await;
    let big: Vec<u8> = vec![7u8; 20_000];
    mb.blobs()
        .unwrap()
        .publish(b"big".to_vec(), big.len() as u64, &big[..])
        .await
        .unwrap();
    let chunks: Vec<Arc<[u8]>> = big.chunks(256 * 1024).map(Arc::from).collect();
    let row = RowId([0x71; 32]);
    for s in [&a, &b] {
        s.store
            .set_blob_row(row, &chunks, Audience::Everyone, false);
    }
    a.store.set_holders(row, Holders::Peers(vec![b.me.clone()]));
    ma.store_changed();
    let pull = ma.blobs().unwrap().pull(row, None).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), pull.done())
        .await
        .expect("the pull ends by name, not a silent wait");
    match end {
        PullEnd::Refused(name) => assert_eq!(&*name.0, "mesh_shape_file_too_large"),
        other => panic!("{other:?}"),
    }
    // A small file: the pull asks, and the shaper refuses the blob frame.
    let small: Vec<u8> = vec![9u8; 4_000];
    mb.blobs()
        .unwrap()
        .publish(b"small".to_vec(), small.len() as u64, &small[..])
        .await
        .unwrap();
    let sc: Vec<Arc<[u8]>> = vec![Arc::from(small.clone())];
    let row2 = RowId([0x72; 32]);
    for s in [&a, &b] {
        s.store.set_blob_row(row2, &sc, Audience::Everyone, false);
    }
    a.store
        .set_holders(row2, Holders::Peers(vec![b.me.clone()]));
    ma.store_changed();
    let pull2 = ma.blobs().unwrap().pull(row2, None).await.unwrap();
    // Toward a shaped-only end no bulk link can ever come up: the pull ends by
    // name, it does not park.
    match tokio::time::timeout(Duration::from_secs(10), pull2.done())
        .await
        .expect("the pull ends by name, not a silent wait")
    {
        PullEnd::Refused(name) => assert_eq!(&*name.0, "mesh_blob_on_shaped_link"),
        other => panic!("{other:?}"),
    }
    assert!(total(&ma, "mesh_blob_on_shaped_link") >= 1);
    // (b) B (offering) pulls from the shaped-only A: refused at B's shaper.
    let row3 = RowId([0x73; 32]);
    // Bytes B does not already hold (it published `small` above).
    let c3: Vec<Arc<[u8]>> = vec![Arc::from(vec![5u8; 3_000])];
    for s in [&a, &b] {
        s.store.set_blob_row(row3, &c3, Audience::Everyone, false);
    }
    b.store
        .set_holders(row3, Holders::Peers(vec![a.me.clone()]));
    mb.store_changed();
    let pull3 = mb.blobs().unwrap().pull(row3, None).await.unwrap();
    // The blob plane knows the link is shaped from its release and refuses the
    // frame by name; the shaper's backstop is never reached.
    match tokio::time::timeout(Duration::from_secs(10), pull3.done())
        .await
        .expect("the pull ends by name, not a silent wait")
    {
        PullEnd::Refused(name) => assert_eq!(&*name.0, "mesh_blob_on_shaped_link"),
        other => panic!("{other:?}"),
    }
    assert!(total(&mb, "mesh_blob_on_shaped_link") >= 1);
    for m in [&ma, &mb] {
        assert_eq!(m.refusal_totals().get("mesh_wire_shape_never_shaped"), None);
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a file over the shaped tier's 16 KiB bound pulled toward a peer
/// reached only by a shaped link (an offering peer with no BULK agreement):
/// the pull ends `mesh_shape_file_too_large` where the size is known, not a
/// silent wait; a file under the bound is left to the blob plane's own name.
#[tokio::test]
async fn node_a_file_over_16_kib_pulled_with_no_bulk_agreement_ends_by_name() {
    // B is a v1-only peer (no bulk statement handler): A's statement is declined.
    let (a, b, ma, mb) = bulk_pair(true, false, false, true, true).await;
    eventually("a read the decline", || async {
        total(&ma, "mesh_bulk_declined") >= 1
    })
    .await;
    let big: Vec<u8> = vec![3u8; 20_000];
    ma.blobs()
        .unwrap()
        .publish(b"big".to_vec(), big.len() as u64, &big[..])
        .await
        .unwrap();
    let chunks: Vec<Arc<[u8]>> = big.chunks(256 * 1024).map(Arc::from).collect();
    let row = RowId([0x74; 32]);
    for s in [&a, &b] {
        s.store
            .set_blob_row(row, &chunks, Audience::Everyone, false);
    }
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    mb.store_changed();
    let pull = mb.blobs().unwrap().pull(row, None).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), pull.done())
        .await
        .expect("the pull ends by name, not a silent wait");
    match end {
        PullEnd::Refused(name) => assert_eq!(&*name.0, "mesh_shape_file_too_large"),
        other => panic!("{other:?}"),
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a pull that ends while the bulk agreement is still pending: A's
/// bulk statement is never answered (its proof is refused), so it is retried
/// and neither agreed nor declined; a small file's pull toward B is counted
/// `mesh_blob_on_shaped_link` and WAITS (it is re-asked when a bulk link comes
/// up), it does not end.
#[tokio::test]
async fn node_a_small_file_pull_waits_while_the_bulk_agreement_is_pending() {
    let (a, b, ma, mb) = bulk_pair_full(true, true, false, true, true, false).await;
    eventually("a's statement failed and is retried", || async {
        total(&ma, "mesh_bulk_probe_failed") >= 1
    })
    .await;
    assert_eq!(total(&ma, "mesh_bulk_declined"), 0);
    let small: Vec<u8> = vec![8u8; 4_000];
    mb.blobs()
        .unwrap()
        .publish(b"pending".to_vec(), small.len() as u64, &small[..])
        .await
        .unwrap();
    let chunks: Vec<Arc<[u8]>> = vec![Arc::from(small.clone())];
    let row = RowId([0x75; 32]);
    a.store.set_blob_row(
        row,
        &[Arc::from(vec![6u8; 4_000])],
        Audience::Everyone,
        false,
    );
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    a.store.set_holders(row, Holders::Peers(vec![b.me.clone()]));
    ma.store_changed();
    let pull = ma.blobs().unwrap().pull(row, None).await.unwrap();
    eventually_dumping(
        "the blob plane counts the shaped link",
        &[&ma, &mb],
        &[&a, &b],
        || async { total(&ma, "mesh_blob_on_shaped_link") >= 1 },
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pull.done())
            .await
            .is_err(),
        "the pull waits: a bulk link may still come up"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}
