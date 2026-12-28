//! Node-level witnesses for the anonymous tier, through `Mesh::start` and
//! `MeshHandle`: a payload crosses three relay nodes over shaped links and
//! arrives; with two relays in a layer nothing is sent and the refusal carries
//! the counts. (A `CONP` frame on an unshaped link is witnessed in
//! `peer/tests.rs`: the session hands it to the onion wire, the link stays up.)
//!
//! Time is paused and virtual: the mixing delays, the 30 s relay-set read and
//! the shaping timers all advance the moment every task is idle.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{config_scaled, learn, spec, OneHop, Spec};
use crate::mesh::keys::StaticKeySource;
use crate::mesh::link::mem::MemNet;
use crate::mesh::link::LinkLayer;
use crate::mesh::node::{Mesh, MeshHandle};
use crate::mesh::shape::book::ShapingPolicy;
use crate::mesh::shape::BudgetClass;
use crate::mesh::wire::onion::OnionConfig;
use crate::onion::carriage::Carry;
use crate::onion::hop_key::OwnHopKey;
use crate::onion::layers::{deal_layers, RelayCandidate, DEFAULT_CAP_FACTOR};
use crate::onion::period_of_ms;
use crate::store_port::{OnionRelayFacts, PeerRef};

#[derive(Debug)]
struct PausedClock {
    start: Instant,
}

impl crate::mesh::driver::Clock for PausedClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> i64 {
        1_700_000_000_000_i64
            .saturating_add(i64::try_from(self.start.elapsed().as_millis()).unwrap_or(i64::MAX))
    }
}

/// The wall time every node starts at, for the deal.
const T0: u64 = 1_700_000_000_000;

fn hop_seed(i: usize) -> [u8; 32] {
    [u8::try_from(i + 1).unwrap(); 32]
}

fn hop_of(s: &Spec, i: usize) -> OwnHopKey {
    OwnHopKey::resolve(
        StaticKeySource::Seed(Zeroizing::new(hop_seed(i))),
        &s.route.transit_xwing_pubkey,
    )
    .unwrap()
}

/// The facts the store names for relay `i` (three seats, the rest not).
fn fact(s: &Spec, i: usize) -> OnionRelayFacts {
    OnionRelayFacts {
        node: s.me.clone(),
        destination_hash: s.dest,
        seat: i < 3,
        relay_standing: false,
        row_live: true,
        announced: true,
        owner_bound: true,
        owner: PeerRef::new(&format!("owner{i}")),
        owner_aged: true,
        opted_out: false,
        onion_hop_xwing_pubkey: Some(Box::new(hop_of(s, i).route_row_bytes())),
        transit_xwing_pubkey: Some(s.route.transit_xwing_pubkey.clone()),
    }
}

fn candidate(f: &OnionRelayFacts) -> RelayCandidate {
    RelayCandidate {
        key_id: f.node.clone(),
        is_seat: f.seat,
        relay_standing: false,
        row_live: true,
        announced: true,
        hop_key_valid: true,
        opted_out: false,
        owner_bound_under_bundle_root: true,
        owner_aged: true,
    }
}

async fn until<F, Fut>(what: &str, secs: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..secs * 20 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

fn policy() -> ShapingPolicy {
    ShapingPolicy {
        offers_by_default: true,
        max_links: 24,
        ..ShapingPolicy::for_node(BudgetClass::Home, true, false)
    }
}

/// Nine relays and a sender, shaped links from the sender to each relay and
/// from each relay to every relay of the next layer.
struct Mesh10 {
    specs: Vec<Spec>,
    meshes: Vec<MeshHandle>,
    layers: [Vec<usize>; 3],
    _net: MemNet,
}

async fn mesh10() -> Mesh10 {
    let net = MemNet::new(71);
    // Index 0 is the sender; 1..=9 are the relays.
    let specs: Vec<Spec> = (0..10)
        .map(|i| {
            spec(
                &net,
                Box::leak(format!("n{i}").into_boxed_str()),
                0xC0 + u8::try_from(i).unwrap(),
            )
        })
        .collect();
    for a in &specs {
        for b in &specs {
            if a.me != b.me {
                learn(a, b);
            }
        }
    }
    let facts: Vec<OnionRelayFacts> = (1..10).map(|i| fact(&specs[i], i - 1)).collect();
    let cands: Vec<RelayCandidate> = facts.iter().map(candidate).collect();
    let deal = deal_layers(&cands, period_of_ms(T0), DEFAULT_CAP_FACTOR);
    assert!(
        deal.available,
        "the nine-relay deal is up: {:?}",
        deal.sizes()
    );
    let layer_idx = |l: usize| -> Vec<usize> {
        deal.layers[l]
            .iter()
            .map(|k| specs.iter().position(|s| s.me == *k).unwrap())
            .collect()
    };
    let layers = [layer_idx(0), layer_idx(1), layer_idx(2)];
    let mut prefer: Vec<Vec<[u8; 16]>> = vec![Vec::new(); 10];
    for layer in &layers {
        for &r in layer {
            prefer[0].push(specs[r].dest);
        }
    }
    for l in 0..2 {
        for &a in &layers[l] {
            for &b in &layers[l + 1] {
                prefer[a].push(specs[b].dest);
            }
        }
    }
    let mut meshes = Vec::new();
    for (i, s) in specs.iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: s.layer.clone(),
        });
        let mut cfg = config_scaled(s, layer, prefer[i].clone(), 1);
        cfg.clock = Arc::new(PausedClock {
            start: Instant::now(),
        });
        cfg.shaping = Some(policy());
        cfg.onion = Some(OnionConfig {
            seat: i >= 1 && i - 1 < 3,
            mix_mean_delay_ms: 100,
            ..OnionConfig::default()
        });
        if i >= 1 {
            cfg.link_keys.onion_hop = Some(StaticKeySource::Seed(Zeroizing::new(hop_seed(i - 1))));
        }
        s.store.set_onion_relays(facts.clone());
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    Mesh10 {
        specs,
        meshes,
        layers,
        _net: net,
    }
}

/// Would catch a payload that does not cross the tier: a sender with a shaped
/// link to each relay and nine dealt relays enables anonymous mode, and one
/// payload arrives at the final hop's store after three relays.
#[tokio::test(start_paused = true)]
async fn node_a_payload_crosses_three_relays_over_shaped_links_and_arrives() {
    let m = mesh10().await;
    let sender = &m.meshes[0];
    until("the tier is up on the sender", 300, || async {
        sender
            .onion_tier()
            .is_some_and(|t| t.unavailable().is_none())
    })
    .await;
    assert_eq!(
        sender.onion_enable_anonymous().unwrap(),
        "onion_anonymous_enabled"
    );
    sender
        .onion_submit(b"anonymous publication".to_vec(), Carry::Row { len: 21 })
        .unwrap();
    let last: Vec<usize> = m.layers[2].clone();
    until("the final hop hands it to its store", 300, || async {
        last.iter()
            .any(|&i| !m.specs[i].store.onion_exits().is_empty())
    })
    .await;
    // Every layer forwarded: no unroutable hop and no refusal at any relay.
    for i in 1..10 {
        let t = m.meshes[i].metrics_totals();
        assert_eq!(t.get("onion_next_hop_unroutable"), None, "relay {i}: {t:?}");
    }
    for mesh in m.meshes {
        mesh.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a tier that runs thin: with eight relays one layer holds two,
/// anonymous mode is refused with the floor token and the per-layer counts,
/// and a send is refused and nothing is put on any link.
#[tokio::test(start_paused = true)]
async fn node_with_two_relays_in_a_layer_nothing_is_sent_and_the_refusal_carries_the_counts() {
    let net = MemNet::new(72);
    let specs: Vec<Spec> = (0..9)
        .map(|i| {
            spec(
                &net,
                Box::leak(format!("m{i}").into_boxed_str()),
                0xD0 + u8::try_from(i).unwrap(),
            )
        })
        .collect();
    let facts: Vec<OnionRelayFacts> = (1..9).map(|i| fact(&specs[i], i - 1)).collect();
    let s = &specs[0];
    s.store.set_onion_relays(facts);
    let mut cfg = config_scaled(s, s.layer.clone(), vec![], 1);
    cfg.clock = Arc::new(PausedClock {
        start: Instant::now(),
    });
    cfg.onion = Some(OnionConfig::default());
    let mesh = Mesh::start(cfg).await.unwrap();
    until("the relay set is read", 60, || async {
        mesh.onion_tier()
            .is_some_and(|t| t.relays_per_layer.iter().sum::<usize>() > 0)
    })
    .await;
    let tier = mesh.onion_tier().unwrap();
    let mut counts = tier.relays_per_layer;
    counts.sort_unstable();
    assert_eq!(counts, [2, 3, 3]);
    let refused = mesh.onion_enable_anonymous().unwrap_err();
    assert_eq!(refused.token, "onion_tier_unavailable_floor");
    assert_eq!(
        refused.served,
        "The mesh is not large enough for anonymous mode yet"
    );
    assert_eq!(refused.relays_per_layer, tier.relays_per_layer);
    // Nothing is sent below the floor.
    assert_eq!(
        mesh.onion_submit(b"x".to_vec(), Carry::Row { len: 21 })
            .unwrap_err(),
        "onion_tier_not_opted_in"
    );
    let t = mesh.metrics_totals();
    assert_eq!(t.get("onion_forwarded"), None);
    assert_eq!(t.get("onion_published"), None);
    mesh.shutdown(Duration::from_secs(2)).await;
}
