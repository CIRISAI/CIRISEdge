//! Node-level witnesses of a peer that comes back from a power cut: its old
//! link was never closed on the wire, and the survivor must not keep that
//! dead link against the fresh dial that just proved the peer can answer.
//! Through `Mesh::start` on `MemNet` and `MemStore`.
//!
//! A dials B and both replicate on that link. B then loses power
//! ([`MemNet::vanish`]): nothing is closed, A is told nothing, and what A
//! sends there is lost. B starts again over the same identity and store and
//! dials A. A's destination hash is the lower, so rule 1 alone keeps A's dead
//! dial against every dial of B's.
//!
//! A child of `node::tests`; uses its helpers (`spec`, `config`, `learn`,
//! `eventually_dumping`, `put`, `holds`).

use super::*;
use crate::mesh::driver::ManualClock;

/// A's destination byte: the lower hash, so A's dial wins rule 1.
const A_LOW: u8 = 0x11;
/// B's destination byte.
const B_HIGH: u8 = 0xb2;

/// The identity links of `m` attributed to `dest`, in handle order.
fn links_to(m: &MeshHandle, dest: [u8; 16]) -> Vec<LinkHandle> {
    m.peers()
        .iter()
        .filter(|p| p.destination == Some(dest))
        .map(|p| p.link)
        .collect()
}

fn count(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// `s`'s config, on a frozen clock when `frozen`: no timer at either end
/// can move, so no redial or deadline can rescue a wrong decision.
fn cfg(s: &Spec, prefer: Vec<[u8; 16]>, frozen: bool) -> MeshConfig {
    let mut c = config(s, s.layer.clone(), prefer);
    if frozen {
        c.clock = Arc::new(ManualClock::with_wall(0, 1_700_000_000_000));
    }
    c
}

/// Rows written at either end reach the other.
async fn rows_cross(a: &Spec, ma: &MeshHandle, b: &Spec, mb: &MeshHandle, tag: &str) {
    let (ra, rb) = (format!("row-from-a-{tag}"), format!("row-from-b-{tag}"));
    put(a, ma, ra.as_bytes()).await;
    put(b, mb, rb.as_bytes()).await;
    eventually_dumping("rows cross both ways", &[ma, mb], &[a, b], || async {
        holds(b, ra.as_bytes()).await && holds(a, rb.as_bytes()).await
    })
    .await;
}

async fn power_cut_and_back(seed: u64, frozen: bool) {
    let net = MemNet::new(seed);
    let (a, mut b) = (spec(&net, "a", A_LOW), spec(&net, "b", B_HIGH));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(cfg(&a, vec![b.dest], frozen)).await.unwrap();
    // B prefers nobody: only A dials, so the link B loses is A's.
    let mb = Mesh::start(cfg(&b, vec![], frozen)).await.unwrap();
    eventually_dumping(
        "A's link is attributed at both ends",
        &[&ma, &mb],
        &[&a, &b],
        || async { ma.knows_peer(&b.me) && mb.knows_peer(&a.me) },
    )
    .await;
    rows_cross(&a, &ma, &b, &mb, "before").await;
    let dead = links_to(&ma, b.dest);
    assert_eq!(dead.len(), 1, "one link before the cut");

    // The power cut, then the old process's teardown, which reaches nothing.
    net.vanish(b.dest);
    mb.shutdown(Duration::from_secs(2)).await;
    b.layer = net.node_with_keys(
        b.dest,
        PeerKeys {
            reticulum_x25519: b.route.reticulum_x25519_pubkey,
            reticulum_ed25519: b.route.reticulum_ed25519_pubkey,
        },
    );
    let mb = Mesh::start(cfg(&b, vec![a.dest], frozen)).await.unwrap();
    eventually_dumping(
        "both ends hold one attributed link, the new one",
        &[&ma, &mb],
        &[&a, &b],
        || async {
            let la = links_to(&ma, b.dest);
            la.len() == 1
                && la != dead
                && links_to(&mb, a.dest).len() == 1
                && ma.knows_peer(&b.me)
                && mb.knows_peer(&a.me)
        },
    )
    .await;
    let (mark_a, mark_b) = (ma.attributed_links(&b.me), mb.attributed_links(&a.me));
    rows_cross(&a, &ma, &b, &mb, "after").await;
    // Each end attributed exactly one link, and rows arrived on it at both
    // ends after the mark: they crossed it both ways.
    let (now_a, now_b) = (ma.attributed_links(&b.me), mb.attributed_links(&a.me));
    assert_eq!((now_a.len(), now_b.len()), (1, 1), "{now_a:?} {now_b:?}");
    assert_eq!((now_a[0].0, now_b[0].0), (mark_a[0].0, mark_b[0].0));
    assert!(now_a[0].1 > mark_a[0].1 && now_b[0].1 > mark_b[0].1);
    if frozen {
        // No timer moved: the restarted node's one dial is the one kept.
        assert_eq!(count(&mb, "mesh_node_dial_started"), 1);
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a duplicate decision that keeps a link whose far end is gone
/// over a fresh dial from the same peer (rule 1 alone), with clocks moving:
/// B's redials are refused one after another.
#[tokio::test]
async fn node_a_peer_back_from_a_power_cut_dials_in_and_its_dead_link_does_not_keep_it_out() {
    power_cut_and_back(97, false).await;
}

/// The same with both clocks frozen: B runs exactly one dial, no timer can
/// rescue a wrong decision, and that one dial must be kept.
#[tokio::test]
async fn node_a_peer_back_from_a_power_cut_is_linked_on_its_one_dial_with_clocks_frozen() {
    power_cut_and_back(98, true).await;
}

/// The dialler witness's destination bytes: B has the lower hash, so if A
/// also dials at start (it hears B's announce), B's dial survives that
/// crossing and every link A holds to B is B's own dial.
const A_HIGH: u8 = 0xc3;
/// B's destination byte in the dialler witness.
const B_LOW: u8 = 0x07;

/// B dials A and both replicate on that link; then B loses power and comes
/// back, `rounds` times. Every link A holds to B is B's own dial, so rule 1
/// alone keeps the lower link id, which is the dead one about half the time.
/// No clock moves: each incarnation of B dials once, and that dial must be
/// kept.
async fn the_dialler_restarts(seed: u64, rounds: usize) {
    let net = MemNet::new(seed);
    let (a, mut b) = (spec(&net, "a", A_HIGH), spec(&net, "b", B_LOW));
    learn(&a, &b);
    learn(&b, &a);
    // A prefers nobody: only B dials, in every incarnation.
    let ma = Mesh::start(cfg(&a, vec![], true)).await.unwrap();
    let mut mb = Mesh::start(cfg(&b, vec![a.dest], true)).await.unwrap();
    eventually_dumping(
        "B's link is attributed at both ends",
        &[&ma, &mb],
        &[&a, &b],
        || async { ma.knows_peer(&b.me) && mb.knows_peer(&a.me) },
    )
    .await;
    rows_cross(&a, &ma, &b, &mb, "start").await;
    // The link A holds is B's dial: B dialled once, and any dial of A's lost
    // the crossing.
    assert_eq!(links_to(&ma, b.dest).len(), 1, "one link at the start");
    assert_eq!(count(&mb, "mesh_node_dial_started"), 1);
    for round in 0..rounds {
        let dead = links_to(&ma, b.dest);
        assert_eq!(dead.len(), 1, "round {round}: one link before the cut");
        net.vanish(b.dest);
        mb.shutdown(Duration::from_secs(2)).await;
        b.layer = net.node_with_keys(
            b.dest,
            PeerKeys {
                reticulum_x25519: b.route.reticulum_x25519_pubkey,
                reticulum_ed25519: b.route.reticulum_ed25519_pubkey,
            },
        );
        mb = Mesh::start(cfg(&b, vec![a.dest], true)).await.unwrap();
        eventually_dumping(
            "both ends hold one attributed link, B's new one",
            &[&ma, &mb],
            &[&a, &b],
            || async {
                let la = links_to(&ma, b.dest);
                la.len() == 1
                    && la != dead
                    && links_to(&mb, a.dest).len() == 1
                    && ma.knows_peer(&b.me)
                    && mb.knows_peer(&a.me)
            },
        )
        .await;
        rows_cross(&a, &ma, &b, &mb, &format!("round-{round}")).await;
        assert_eq!(
            (
                ma.attributed_links(&b.me).len(),
                mb.attributed_links(&a.me).len()
            ),
            (1, 1),
            "round {round}"
        );
        assert_eq!(
            count(&mb, "mesh_node_dial_started"),
            1,
            "round {round}: the restarted node's one dial is the one kept"
        );
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch the dialled end keeping a dead link over the restarted
/// dialler's new one when both are the dialler's own (rule 1's link-id
/// tie-break alone keeps the dead link about half the time): four restarts,
/// each linked on its one dial with clocks frozen.
#[tokio::test]
async fn node_a_dialler_back_from_a_power_cut_is_linked_on_its_one_dial_every_time() {
    the_dialler_restarts(99, 4).await;
}
