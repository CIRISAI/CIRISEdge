//! Node-level witnesses of the limit on strangers' rows (`mesh::strangers`),
//! through `Mesh::start` on `MemNet` and `MemStore`. The limit's own rules are
//! tested in `mesh/strangers/tests.rs`.
//!
//! A child of `node::tests`; uses its helpers.

use super::*;
use crate::mesh::strangers::{StrangerRowsConfig, TOKEN_FROM_MEMORY, TOKEN_FULL, TOKEN_NOT_ASKED};
use crate::store_port::mem::facts_bytes;
use crate::store_port::{RouteAnswer, RowFacts};

const DAY_MS: u128 = 86_400_000;
/// The limit of these tests, in bytes: far more than their rows take.
const SIZE: u64 = 320_000;
/// Its reserve.
const RESERVE: u64 = SIZE / 8;

/// `s`'s config with a limit that starts used as its count file says: the
/// bucket `over` bytes beyond its size, the reserve as given. The bucket
/// empties by `per_second` bytes.
fn full_from(
    s: &Spec,
    prefer: Vec<[u8; 16]>,
    dir: &std::path::Path,
    over: u64,
    per_second: u64,
    reserve_used: u64,
) -> MeshConfig {
    let mut c = config(s, s.layer.clone(), prefer);
    let file = dir.join("stranger_rows");
    let now = c.clock.wall_ms();
    let units = |b: u64| u128::from(b) * DAY_MS;
    std::fs::write(
        &file,
        format!("1 {} 0 {} {now}\n", units(SIZE + over), units(reserve_used)),
    )
    .unwrap();
    c.wire.stranger_rows = StrangerRowsConfig {
        size: Some(SIZE),
        refill_per_day: Some(per_second * 86_400),
        counter_file: Some(file),
    };
    c
}

fn count(m: &MeshHandle, t: &str) -> u64 {
    m.metrics_totals().get(t).copied().unwrap_or(0)
}

async fn route_held(at: &Spec, of: &Spec) -> bool {
    matches!(
        at.store.node_route(&of.me, 0).await,
        Ok(RouteAnswer::Usable { .. })
    )
}

/// Would catch a full node that turns newcomers away, or that stores their
/// rows all the same: A dials B, whose limit is reached. The link is keyed and
/// attributed at both ends from A's hello in memory; nothing of A is stored at
/// B, and A, who chose B, has B's rows.
#[tokio::test]
async fn node_a_newcomer_links_to_a_full_node_and_leaves_nothing_there() {
    let net = MemNet::new(1157);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 0, 0, RESERVE))
        .await
        .unwrap();
    put(&a, &ma, b"row:a1").await;
    put(&b, &mb, b"row:b1").await;
    eventually_dumping(
        "linked, and A's row put back",
        &[&ma, &mb],
        &[&a, &b],
        || async {
            ma.knows_peer(&b.me)
                && mb.knows_peer(&a.me)
                && holds(&a, b"row:b1").await
                && count(&mb, TOKEN_FULL) >= 2
        },
    )
    .await;
    assert!(count(&mb, TOKEN_FROM_MEMORY) >= 1);
    for row in [&b"key:a"[..], b"route:a", b"row:a1"] {
        assert!(!holds(&b, row).await, "{}", String::from_utf8_lossy(row));
    }
    assert!(!route_held(&b, &a).await);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a row lost because it came while the limit was reached: there is
/// room about two seconds later, and A's rows arrive on the same link with
/// nothing new done at A.
#[tokio::test]
async fn node_a_row_put_back_is_offered_again_and_kept_once_there_is_room() {
    let net = MemNet::new(1158);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    put_before(&a, b"row:a1").await;
    put_before(&a, b"row:a2").await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 600, 300, RESERVE))
        .await
        .unwrap();
    eventually_dumping("both rows kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, b"row:a1").await && holds(&b, b"row:a2").await
    })
    .await;
    assert!(count(&mb, TOKEN_FULL) >= 1, "it was put back first");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

async fn put_before(s: &Spec, bytes: &[u8]) {
    s.store.put(Arc::from(bytes), None).await.unwrap();
}

/// A row of `from` addressed to B's person.
fn request(from: &Spec) -> Vec<u8> {
    facts_bytes(
        &RowFacts {
            everyone: false,
            revocation: false,
            signer: Arc::clone(&from.me.0),
            family: Arc::from("self:delegates_to"),
            names: vec![Arc::clone(&from.me.0), Arc::from("person:b")],
        },
        b"contact",
    )
}

/// Would catch a full node that a new contact cannot reach, or one that keeps
/// the request with no way to answer it: A, unknown to B, reaches B's person.
/// The request is kept from the reserve, and A's key record and route with it.
#[tokio::test]
async fn node_a_contact_request_gets_through_a_full_node_with_the_route_to_answer_it() {
    let net = MemNet::new(1159);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    b.store.set_own_node(b.me.clone(), &["person:b"]);
    let ask = request(&a);
    put_before(&a, &ask).await;
    put_before(&a, b"row:a1").await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 0, 0, 0))
        .await
        .unwrap();
    eventually_dumping("the request is kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, &ask).await
    })
    .await;
    assert!(route_held(&b, &a).await, "B can answer later");
    assert!(!holds(&b, b"row:a1").await, "nothing else came with it");
    assert!(mb.stranger_rows().reserve_used > 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The known limit, and that it passes: strangers have used the reserve up as
/// well, so the request is put back (and counted, never refused). Once the
/// buckets have emptied a little the same request is kept.
#[tokio::test]
async fn node_a_used_up_reserve_delays_a_contact_request_and_does_not_lose_it() {
    let net = MemNet::new(1160);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    b.store.set_own_node(b.me.clone(), &["person:b"]);
    let ask = request(&a);
    put_before(&a, &ask).await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 600, 300, RESERVE))
        .await
        .unwrap();
    eventually("put back", || async { count(&mb, TOKEN_FULL) >= 1 }).await;
    assert!(!holds(&b, &ask).await);
    eventually_dumping("kept later", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, &ask).await
    })
    .await;
    assert!(route_held(&b, &a).await);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a limit that stops what this node chose: B, full, dials A
/// itself, and all of A's rows are kept.
#[tokio::test]
async fn node_a_full_node_keeps_the_rows_of_a_node_it_chose_to_dial() {
    let net = MemNet::new(1161);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    put_before(&a, b"row:a1").await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![]))
        .await
        .unwrap();
    let mb = Mesh::start(full_from(&b, vec![a.dest], dir.path(), 0, 0, RESERVE))
        .await
        .unwrap();
    eventually_dumping("kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, b"row:a1").await && route_held(&b, &a).await
    })
    .await;
    assert_eq!(count(&mb, TOKEN_FULL), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A clock the test can set forward.
#[derive(Debug)]
struct Shifted {
    base: crate::mesh::driver::SystemClock,
    by_ms: std::sync::atomic::AtomicU64,
}

impl Clock for Shifted {
    fn now_ms(&self) -> u64 {
        self.base.now_ms() + self.by_ms.load(Ordering::Relaxed)
    }
    fn wall_ms(&self) -> i64 {
        let by = self.by_ms.load(Ordering::Relaxed);
        self.base.wall_ms() + i64::try_from(by).unwrap()
    }
}

/// `s`'s layer anew, after its node stopped.
fn back_on(net: &MemNet, s: &mut Spec) {
    s.layer = net.node_with_keys(
        s.dest,
        PeerKeys {
            reticulum_x25519: s.route.reticulum_x25519_pubkey,
            reticulum_ed25519: s.route.reticulum_ed25519_pubkey,
        },
    );
}

/// Would catch a request that is kept and can never be answered: it came while
/// the limit was reached, its link closed, and B's person says yes an hour
/// later. B dials A by the route it kept, and A has the answer.
#[tokio::test]
async fn node_a_request_from_a_full_hour_is_answered_after_its_link_is_gone() {
    let net = MemNet::new(1162);
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    b.store.set_own_node(b.me.clone(), &["person:b"]);
    let ask = request(&a);
    put_before(&a, &ask).await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let clock = Arc::new(Shifted {
        base: crate::mesh::driver::SystemClock::with_wall_base(1_700_000_000_000),
        by_ms: std::sync::atomic::AtomicU64::new(0),
    });
    let mut cb = full_from(&b, vec![], dir.path(), 0, 0, 0);
    cb.clock = clock.clone();
    let mb = Mesh::start(cb).await.unwrap();
    eventually_dumping("the request is kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, &ask).await
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    eventually("the link is gone", || async { mb.peers().is_empty() }).await;
    clock.by_ms.store(3_600_000, Ordering::Relaxed);
    back_on(&net, &mut a);
    // A waits: it does not dial.
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![]))
        .await
        .unwrap();
    put(&b, &mb, b"row:answer").await;
    assert!(mb.want_peer(&a.me).await.unwrap(), "B has the way back");
    eventually_dumping("the answer is there", &[&ma, &mb], &[&a, &b], || async {
        holds(&a, b"row:answer").await
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a row lost with its link: it was put back, the link closed, and
/// once there is room the row is offered again on the next link and kept.
#[tokio::test]
async fn node_a_row_put_back_is_kept_after_a_reconnect() {
    let net = MemNet::new(1163);
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    put_before(&a, b"row:a1").await;
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    // Room again after about four seconds.
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 1_200, 300, RESERVE))
        .await
        .unwrap();
    eventually("put back", || async { count(&mb, TOKEN_FULL) >= 1 }).await;
    ma.shutdown(Duration::from_secs(2)).await;
    eventually("the link is gone", || async { mb.peers().is_empty() }).await;
    assert!(!holds(&b, b"row:a1").await);
    back_on(&net, &mut a);
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    eventually_dumping("kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, b"row:a1").await && route_held(&b, &a).await
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Strangers reach B without end, each a new key on a new link, and one
/// newcomer with a request. B cannot tell them apart by where they come from,
/// as behind one relay. B's limit is reached, and it takes three handshakes a
/// second, far fewer than come. Would catch a newcomer shut out for good: its
/// request gets through after retries. How many dials it took is printed; with
/// the dialler's own delays (from one second, doubling) that many take longer
/// than they do here.
#[tokio::test]
async fn node_a_newcomer_among_endless_strangers_gets_through_after_retries() {
    const NAMES: [&str; 8] = ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"];
    let net = MemNet::new(1164);
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    b.store.set_own_node(b.me.clone(), &["person:b"]);
    let ask = request(&a);
    put_before(&a, &ask).await;
    let mut cb = full_from(&b, vec![], dir.path(), 0, 0, 0);
    cb.admit = AdmitConfig {
        window_ms: 1_000,
        node_per_window: 3,
        ..AdmitConfig::default()
    };
    let mb = Mesh::start(cb).await.unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut flood = tokio::task::JoinSet::new();
    for (i, name) in NAMES.into_iter().enumerate() {
        let mut s = spec(&net, name, 0x10 + u8::try_from(i).unwrap());
        learn(&s, &b);
        put_before(&s, format!("row:{name}").as_bytes()).await;
        let (net, stop, to) = (net.clone(), Arc::clone(&stop), b.dest);
        flood.spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let m = Mesh::start(config(&s, s.layer.clone(), vec![to]))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                m.shutdown(Duration::from_secs(2)).await;
                back_on(&net, &mut s);
            }
        });
    }
    let refused = || {
        mb.refusal_totals()
            .get("mesh_admit_node_window")
            .copied()
            .unwrap_or(0)
    };
    eventually("handshakes are turned away", || async { refused() >= 5 }).await;
    let from = std::time::Instant::now();
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    eventually_dumping("the request is kept", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, &ask).await
    })
    .await;
    println!(
        "the newcomer's request was kept after {:?} and {} dials, {} handshakes turned away",
        from.elapsed(),
        count(&ma, "mesh_node_dial_started"),
        refused()
    );
    assert!(route_held(&b, &a).await);
    stop.store(true, Ordering::Relaxed);
    while let Some(r) = flood.join_next().await {
        r.unwrap();
    }
    for name in NAMES {
        assert!(!holds(&b, format!("row:{name}").as_bytes()).await);
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch what two serve seats did for hours (#1222): a node at its limit
/// asked two peers for the same rows on every pass, was sent them, and put
/// them back, three rows of four that crossed. Each row crosses once here, and
/// the passes go on without another.
#[tokio::test]
async fn node_a_full_node_is_sent_each_row_once_however_often_it_is_offered() {
    let net = MemNet::new(1222);
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c) = (
        spec(&net, "a", 0xa1),
        spec(&net, "b", 0xb2),
        spec(&net, "c", 0xc3),
    );
    for x in [&a, &c] {
        learn(x, &b);
        learn(&b, x);
        for i in 0..40 {
            put_before(x, format!("row:{i}").as_bytes()).await;
        }
    }
    let mb = Mesh::start(full_from(&b, vec![], dir.path(), 0, 0, RESERVE))
        .await
        .unwrap();
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    eventually("the first peer's rows were all put back", || async {
        count(&mb, TOKEN_FULL) >= 40
    })
    .await;
    let mc = Mesh::start(config(&c, c.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    // Passes run every 0.2 s and further apart from then on.
    eventually("both peers offered them again and again", || async {
        count(&mb, TOKEN_NOT_ASKED) >= 160
    })
    .await;
    let crossed = count(&mb, "mesh_row_received");
    assert!(
        (40..=60).contains(&crossed),
        "each row once, and what the two peers say of themselves: {crossed}"
    );
    assert!(!holds(&b, b"row:0").await);
    for m in [ma, mb, mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}
