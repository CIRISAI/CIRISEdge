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

use std::time::Instant;

use super::*;
use crate::blob::pull::{ParkCause, PullEvent};
use crate::mesh::link::mem::{DirectScript, MEM_PART_SIZE};
use crate::mesh::link::PathKind;
use crate::mesh::wire::blob::{BlobWireConfig, PullEnd};
use crate::mesh::wire::direct::DirectWireConfig;
use crate::store_port::{Holders, MayShow, WaitKind};

/// The stock `spec` of `tests.rs` gives every node the same Reticulum keys,
/// so a dial to the wrong node could pass by accident. This is that `spec`
/// with keys of its own (`n` makes them), until the stock helper is fixed.
fn spec_keyed(net: &MemNet, name: &'static str, dest_byte: u8, n: u8) -> Spec {
    use crate::mesh::link::PeerKeys;
    let mut s = spec(net, name, dest_byte);
    let keys = PeerKeys {
        reticulum_x25519: [n; 32],
        reticulum_ed25519: [n ^ 0x80; 32],
    };
    s.route.reticulum_x25519_pubkey = keys.reticulum_x25519;
    s.route.reticulum_ed25519_pubkey = keys.reticulum_ed25519;
    s.layer = net.node_with_keys(s.dest, keys);
    s.store.set_node_route(s.me.clone(), s.route.clone());
    s
}

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// Two nodes that dial each other's route and are attributed, each with the
/// blob plane on.
async fn two_with_blobs(net: &MemNet) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let a = spec_keyed(net, "wb-a", 0xC1, 0x31);
    let b = spec_keyed(net, "wb-b", 0xC2, 0x32);
    learn(&a, &b);
    learn(&b, &a);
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
) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let a = spec_keyed(net, "wd-a", 0xD1, 0x41);
    let b = spec_keyed(net, "wd-b", 0xD2, 0x42);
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
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (a, b, ma, mb)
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

/// (2b) B's store has not said whether A may see B's address (`Waiting`). B
/// holds A's request, then answers NOT YET. A reads that as a wait: its
/// retries come at the BASE delay, not doubled as a refusal's would. When the
/// store says Yes the next proposal is accepted and the link goes direct.
/// Would catch a "not yet" sent as a plain reject (the proposer backs off by
/// 2^n), one that is never answered inside the hold, and a wait booked as a
/// refusal.
#[tokio::test]
async fn node_a_not_yet_answer_leaves_the_proposer_waiting_at_the_base_not_backed_off() {
    let net = MemNet::new(34);
    let core = crate::mesh::direct::DirectConfig {
        standing_wait_ms: 300,
        standing_poll_ms: 50,
        retry_base_ms: 400,
        retry_cap_ms: 60_000,
        jitter_pct: 0,
        ..crate::mesh::direct::DirectConfig::default()
    };
    let (a, b, ma, mb) = two_with_direct(
        &net,
        core,
        DirectScript::Ask,
        MayShow::Yes,
        MayShow::Waiting(WaitKind::Other(Arc::from("room"))),
    )
    .await;
    // Time the first four failures the proposer sees.
    let mut stamps: Vec<Instant> = Vec::new();
    let mut seen = 0u64;
    let started = Instant::now();
    while stamps.len() < 4 {
        assert!(
            started.elapsed() < Duration::from_secs(40),
            "four not-yet failures did not come: {:?}",
            ma.metrics_totals()
        );
        let n = total(&ma, "direct_failed_rejected");
        if n > seen {
            stamps.push(Instant::now());
            seen = n;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let gap = |i: usize| stamps[i + 1].duration_since(stamps[i]);
    let (first, last) = (gap(0), gap(2));
    assert!(
        last <= first.mul_f64(1.5) + Duration::from_millis(150),
        "retries stay at the base, not doubled: first gap {first:?}, third {last:?}"
    );
    assert!(total(&mb, "direct_request_not_yet") >= 4);
    assert_eq!(ma.direct_links(), 0);
    assert_eq!(mb.direct_links(), 0);
    assert_eq!(refusals(&ma), 0, "a wait is not a refusal");
    // The standing arrives: the next proposal is accepted.
    b.store.set_may_show(a.me.clone(), MayShow::Yes);
    mb.store_changed();
    eventually("the link goes direct once B's store says yes", || async {
        ma.direct_links() == 1 && mb.direct_links() == 1
    })
    .await;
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
