//! Tests of the mesh runtime, on `MemNet` and `MemStore`.
//!
//! Each test is named as a sentence and says in its doc line what it would
//! catch. Run them with `cargo test --lib -- mesh::node`.

#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::mesh::driver::ManualClock;
use crate::mesh::handshake::{SoftStatic, StaticDecap};
use crate::mesh::keys::StaticKeySource;
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::{LinkEvent, PeerKeys};
use crate::mesh::replicate::ReplicateConfig;
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{Audience, NodeRoute, Statement};

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A well-formed identity reference for a 32-byte thumbprint.
fn ckt_urn(thumbprint: &[u8; 32]) -> String {
    use base64::Engine as _;
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(thumbprint)
    )
}

/// The fake request proof: a hash of the key record and the preimage.
fn fake_proof(key: &[u8], pre: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"sig");
    h.update(key);
    h.update(pre);
    h.finalize().to_vec()
}

struct FakeSigner(Vec<u8>);

impl RequestSigner for FakeSigner {
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        Ok(fake_proof(&self.0, preimage))
    }
}

/// The test verifier, under the host contract: it returns Verify's identity
/// reference of the signing key. The key record `key-record:{name}` is the
/// key of the spec named `name` (its `me`, the key its handshake names);
/// any other record is returned as text, which names no key.
struct FakeVerifier;

impl ProofVerifier for FakeVerifier {
    fn verify(
        &self,
        key_record: &[u8],
        preimage: &[u8],
        proof: &[u8],
    ) -> Result<String, &'static str> {
        if proof != fake_proof(key_record, preimage) {
            return Err("bad");
        }
        let text = String::from_utf8_lossy(key_record);
        Ok(match text.strip_prefix("key-record:") {
            Some(name) => identity_ref_of(name),
            None => text.into_owned(),
        })
    }
}

/// Catches a pairing check that passes on anything but the same key under the
/// host contract: the verifier's identity reference and the handshake's claim
/// are compared as Verify's 32-byte thumbprints; another key, a string that is
/// not an identity reference, or a near miss of one is not the claimed key.
#[test]
fn the_pairing_signer_is_the_claimed_key_only_by_its_thumbprint() {
    let device = PeerRef::new(&ckt_urn(&sha(b"id:device")));
    assert!(signer_is_claimed(&identity_ref_of("device"), &device));
    assert!(!signer_is_claimed(&identity_ref_of("mallory"), &device));
    assert!(!signer_is_claimed("key-record:device", &device));
    let padded = format!("{}=", identity_ref_of("device"));
    assert!(
        !signer_is_claimed(&padded, &device),
        "not Verify's encoding"
    );
    assert!(!signer_is_claimed(
        &identity_ref_of("device"),
        &PeerRef::new("device")
    ));
}

/// Verify's identity reference of the key of the spec named `name`.
fn identity_ref_of(name: &str) -> String {
    ciris_verify_core::edition2::identity_ref(&sha(format!("id:{name}").as_bytes()))
}

/// One test node before it is started.
pub(super) struct Spec {
    pub(super) name: &'static str,
    pub(super) me: PeerRef,
    pub(super) kid: [u8; 32],
    pub(super) dest: [u8; 16],
    pub(super) seed: [u8; 32],
    pub(super) store: Arc<MemStore>,
    pub(super) layer: Arc<MemLink>,
    route: NodeRoute,
}

pub(super) fn spec(net: &MemNet, name: &'static str, dest_byte: u8) -> Spec {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    // A route row is never replicated (the ruled store answers a wait for
    // it): a node learns a route only by dialling, so the witnesses cannot
    // lean on a relay carrying a third node's route.
    store.audience_when(Arc::new(|b: &[u8]| {
        b.starts_with(b"route:")
            .then(|| Audience::Keys(BTreeSet::new()))
    }));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = [dest_byte; 16];
    // Each node's Reticulum keys come from its own seed, so a keyed dial that
    // reaches the wrong node is a refusal, not a pass.
    let rns_x = sha(&[seed.as_slice(), b"rns-x25519"].concat());
    let rns_e = sha(&[seed.as_slice(), b"rns-ed25519"].concat());
    let me = PeerRef::new(&ckt_urn(&sha(format!("id:{name}").as_bytes())));
    let statements = [format!("key:{name}"), format!("route:{name}")]
        .iter()
        .map(|s| {
            let (statement_id, row_id) = store.ids_for(s.as_bytes()).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(s.as_bytes()),
            }
        })
        .collect();
    let route = NodeRoute {
        reticulum_x25519_pubkey: rns_x,
        reticulum_ed25519_pubkey: rns_e,
        destination_hash: dest,
        app_name: "test".to_owned(),
        aspects: vec![],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements,
    };
    store.set_node_route(me.clone(), route.clone());
    Spec {
        name,
        me,
        // As in production: the key id is the thumbprint the identity
        // reference names. A node addresses what it asks by itself with it.
        kid: sha(format!("id:{name}").as_bytes()),
        dest,
        seed,
        store,
        layer: net.node_with_keys(
            dest,
            PeerKeys {
                reticulum_x25519: rns_x,
                reticulum_ed25519: rns_e,
            },
        ),
        route,
    }
}

/// `at` already holds the route of `of`.
pub(super) fn know(at: &Spec, of: &Spec) {
    at.store.set_node_route(of.me.clone(), of.route.clone());
}

/// `at` learns the route of `of` when it applies of's route row.
pub(super) fn learn(at: &Spec, of: &Spec) {
    at.store.route_on_apply(
        format!("route:{}", of.name).as_bytes(),
        of.me.clone(),
        of.route.clone(),
    );
}

pub(super) fn fast() -> ReplicateConfig {
    fast_scaled(1)
}

/// The fast timers times `k`: for a network whose round trip is longer than
/// the stock want timeout, the timers must scale with it.
fn fast_scaled(k: u64) -> ReplicateConfig {
    ReplicateConfig {
        readvertise_ms: 200 * k,
        want_timeout_ms: 300 * k,
        waiting_retry_ms: 20 * k,
        min_retry_ms: 10 * k,
        max_retry_ms: 50 * k,
        ..ReplicateConfig::default()
    }
}

pub(super) fn driver_cfg(tick_ms: u64, replicate: ReplicateConfig) -> DriverConfig {
    DriverConfig {
        link_rate: None,
        row_book: None,
        lane: None,
        lane_changed: None,
        offers: None,
        pulse: None,
        rewants: None,
        first: None,
        finals: None,
        strangers: None,
        replicate,
        tick_ms,
        store_retry_ms: 2,
        counters: Arc::new(Counters::default()),
    }
}

pub(super) fn config(s: &Spec, layer: Arc<dyn LinkLayer>, prefer: Vec<[u8; 16]>) -> MeshConfig {
    config_scaled(s, layer, prefer, 1)
}

fn config_scaled(
    s: &Spec,
    layer: Arc<dyn LinkLayer>,
    prefer: Vec<[u8; 16]>,
    scale: u64,
) -> MeshConfig {
    let key_record = format!("key-record:{}", s.name).into_bytes();
    MeshConfig {
        store: s.store.clone(),
        layer,
        me: s.me.clone(),
        own_kid: s.kid,
        link_keys: NodeLinkKeys {
            transit: StaticKeySource::Seed(Zeroizing::new(s.seed)),
            onion_hop: None,
            own_route: OwnRoute::Publish,
        },
        prefer,
        dialer: DialerConfig {
            redial_min_ms: 50,
            redial_max_ms: 200,
            announce_every_ms: 1 << 40,
            ..DialerConfig::default()
        },
        driver: driver_cfg(5, fast_scaled(scale)),
        session: SessionConfig {
            // Off by default: most witnesses want a session the moment a link
            // is attributed. The crossing witness turns it on.
            crossing_settle_ms: 0,
            ..SessionConfig::default()
        },
        request_door: RequestDoorConfig::default(),
        admit: AdmitConfig::default(),
        wire: WireConfig::default(),
        signer: Arc::new(FakeSigner(key_record.clone())),
        verifier: Arc::new(FakeVerifier),
        own_key_record: Arc::from(key_record),
        clock: Arc::new(crate::mesh::driver::SystemClock::with_wall_base(
            1_700_000_000_000,
        )),
        announced: true,
        owned: false,
        mail_opt_out: false,
        shaping: None,
        onion: None,
        layer_idle_timeout: None,
    }
}

async fn start(s: &Spec, prefer: Vec<[u8; 16]>) -> MeshHandle {
    Mesh::start(config(s, s.layer.clone(), prefer))
        .await
        .unwrap()
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

/// [`eventually`], and on failure both meshes' counters and what `held`
/// names in each store, so a red run says which step never happened. The
/// condition and the 600 x 50 ms wait are the same.
async fn eventually_dumping<F, Fut>(what: &str, meshes: &[&MeshHandle], held: &[&Spec], mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let totals: Vec<_> = meshes.iter().map(|m| m.metrics_totals()).collect();
    let peers: Vec<_> = meshes.iter().map(|m| m.peers().len()).collect();
    let mut stores = Vec::new();
    for s in held {
        let ids = s.store.since(None, 1000).await.unwrap();
        stores.push(
            ids.items
                .iter()
                .map(|i| format!("{:02x}{:02x}", i.statement_id.0[0], i.statement_id.0[1]))
                .collect::<Vec<_>>(),
        );
    }
    panic!(
        "never true: {what}\npeers: {peers:?}\nmetrics: {totals:#?}\nheld statements (first two bytes): {stores:?}"
    );
}

async fn holds(s: &Spec, bytes: &[u8]) -> bool {
    let (id, _) = s.store.ids_for(bytes).unwrap();
    s.store.has(&id).await.unwrap()
}

async fn put(s: &Spec, m: &MeshHandle, bytes: &[u8]) {
    s.store.put(Arc::from(bytes), None).await.unwrap();
    m.store_changed();
}

fn refusals(m: &MeshHandle) -> u64 {
    m.refusal_totals().values().sum()
}

struct ThreeNodes {
    net: MemNet,
    a: Spec,
    b: Spec,
    c: Spec,
    ma: MeshHandle,
    mb: MeshHandle,
    mc: MeshHandle,
}

/// A and C prefer B; A and C are partitioned from each other.
async fn three() -> ThreeNodes {
    three_with(None, 1).await
}

/// [`three`] on a network where every message takes `latency_ms` to
/// `latency_ms + 50`, with the replication timers scaled by `scale`.
async fn three_with(latency_ms: Option<u64>, scale: u64) -> ThreeNodes {
    let net = MemNet::new(7);
    if let Some(ms) = latency_ms {
        net.delay_ms(ms..=ms + 50);
    }
    let (a, b, c) = (
        spec(&net, "a", 0xa1),
        spec(&net, "b", 0xb2),
        spec(&net, "c", 0xc3),
    );
    learn(&a, &b);
    learn(&c, &b);
    learn(&b, &a);
    learn(&b, &c);
    learn(&a, &c);
    learn(&c, &a);
    net.partition(a.dest, c.dest, true);
    let go = |s: &Spec, prefer: Vec<[u8; 16]>| {
        Mesh::start(config_scaled(s, s.layer.clone(), prefer, scale))
    };
    let ma = go(&a, vec![b.dest]).await.unwrap();
    let mb = go(&b, vec![]).await.unwrap();
    let mc = go(&c, vec![b.dest]).await.unwrap();
    eventually("a and c attributed to b", || async {
        ma.knows_peer(&b.me) && mc.knows_peer(&b.me) && mb.knows_peer(&a.me) && mb.knows_peer(&c.me)
    })
    .await;
    ThreeNodes {
        net,
        a,
        b,
        c,
        ma,
        mb,
        mc,
    }
}

/// Would catch a runtime that does not compose: rows cross a relay byte for
/// byte, an audience is kept, a held row is released by the row it waits
/// for, and nothing is booked as a refusal.
#[tokio::test]
async fn node_three_nodes_rows_audiences_and_held_rows_converge_without_refusals() {
    let t = three().await;
    let (a, b, c) = (&t.a, &t.b, &t.c);

    // An open row crosses B to C, byte for byte.
    put(a, &t.ma, b"row-one").await;
    eventually("c holds row-one", || async { holds(c, b"row-one").await }).await;
    let (id, _) = a.store.ids_for(b"row-one").unwrap();
    assert_eq!(&*c.store.get(&id).await.unwrap().unwrap().bytes, b"row-one");
    assert!(t.ma.peers().iter().any(|p| p.peer.as_ref() == Some(&b.me)));

    // A row for A and C only: not at B, not at C without a direct link.
    let (_, r2) = a.store.ids_for(b"row-two").unwrap();
    let only: BTreeSet<PeerRef> = [a.me.clone(), c.me.clone()].into_iter().collect();
    a.store.set_audience(r2, Audience::Keys(only.clone()));
    c.store.set_audience(r2, Audience::Keys(only));
    put(a, &t.ma, b"row-two").await;

    // A held row waits for the row it names, then is admitted.
    let (_, r3) = a.store.ids_for(b"row-three").unwrap();
    let (_, r4) = a.store.ids_for(b"row-four").unwrap();
    c.store.hold_until(r3, r4);
    put(a, &t.ma, b"row-three").await;
    eventually("c holds row-three as held", || async {
        c.store.held_reason(&r3).await.unwrap().is_some()
    })
    .await;
    put(a, &t.ma, b"row-four").await;
    eventually("row-three admitted after row-four", || async {
        holds(c, b"row-four").await && c.store.held_reason(&r3).await.unwrap().is_none()
    })
    .await;

    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!holds(b, b"row-two").await);
    assert!(!holds(c, b"row-two").await);

    // Second phase: a direct link between A and C carries it.
    t.net.partition(a.dest, c.dest, false);
    c.layer.dial(&Destination { hash: a.dest }).await.unwrap();
    eventually("c holds row-two", || async { holds(c, b"row-two").await }).await;
    assert!(!holds(b, b"row-two").await);

    for m in [&t.ma, &t.mb, &t.mc] {
        assert_eq!(refusals(m), 0, "{:?}", m.metrics_totals());
    }
    for s in [a, b, c] {
        assert_eq!(s.store.counters().refused, 0);
    }
    for m in [t.ma, t.mb, t.mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a host with no way to ask for a link under the announced rule:
/// two nodes that hold each other's route and dial no announced destination
/// stay unlinked, however long; `want_peer` links them, and a node with no
/// route held answers false.
#[tokio::test]
async fn node_a_wanted_peer_is_dialled_when_no_announced_destination_is() {
    let net = MemNet::new(11);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let never = |s: &Spec| {
        let mut c = config(s, s.layer.clone(), Vec::new());
        c.dialer.dial_announced = crate::mesh::dialer::DialAnnounced::Never;
        c
    };
    let ma = Mesh::start(never(&a)).await.unwrap();
    let mb = Mesh::start(never(&b)).await.unwrap();
    // Each hears the other's announce and dials nothing.
    eventually("the announce is heard and not dialled", || async {
        ma.metrics_totals()
            .get(crate::mesh::dialer::ANNOUNCED_NOT_DIALLED)
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(ma.peers().is_empty(), "{:?}", ma.peers());
    assert_eq!(dials(&ma).0, 0, "{:?}", ma.metrics_totals());
    // A node the store holds no route for cannot be wanted yet.
    let nobody = PeerRef::new(&ckt_urn(&sha(b"id:nobody")));
    assert!(!ma.want_peer(&nobody).await.unwrap());
    // The host wants B: the link comes up.
    assert!(ma.want_peer(&b.me).await.unwrap());
    eventually("a is linked to b", || async {
        ma.peers().iter().any(|p| p.peer.as_ref() == Some(&b.me))
    })
    .await;
    assert!(ma.unwant_peer(&b.me).await.unwrap());
    for m in [ma, mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

fn dials(m: &MeshHandle) -> (u64, u64) {
    let t = m.metrics_totals();
    (
        t.get("mesh_node_dial_started").copied().unwrap_or(0),
        t.get("mesh_dial_duplicate_link").copied().unwrap_or(0),
    )
}

/// Put six rows at A, drop the A-B link after the third, and wait until C
/// holds all six, polling every 50 ms up to `polls` times.
async fn drop_and_converge(t: ThreeNodes, polls: u32) {
    let rows: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("drop-row-{i}").into_bytes())
        .collect();
    for (i, r) in rows.iter().enumerate() {
        put(&t.a, &t.ma, r).await;
        if i == 2 {
            t.net.set_drop_link(t.a.dest, t.b.dest);
        }
    }
    for _ in 0..polls {
        let mut all = true;
        for r in &rows {
            all &= holds(&t.c, r).await;
        }
        if all {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut at_b = vec![];
    let mut at_c = vec![];
    for r in &rows {
        at_b.push(holds(&t.b, r).await);
        at_c.push(holds(&t.c, r).await);
    }
    for r in &rows {
        assert!(
            holds(&t.c, r).await,
            "at b {at_b:?} at c {at_c:?} missing {}\nA {:?}\n{:?}\nB {:?}\n{:?}\nC {:?}\n{:?}",
            String::from_utf8_lossy(r),
            t.ma.metrics_totals(),
            t.ma.peers(),
            t.mb.metrics_totals(),
            t.mb.peers(),
            t.mc.metrics_totals(),
            t.mc.peers()
        );
    }
    eprintln!(
        "DIALS A {:?} B {:?} C {:?}",
        dials(&t.ma),
        dials(&t.mb),
        dials(&t.mc)
    );
    assert_eq!(refusals(&t.mc), 0);
    for m in [t.ma, t.mb, t.mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a node that loses its place when a link drops: the link is
/// dropped mid-exchange and every row still arrives.
#[tokio::test]
async fn node_a_dropped_link_is_redialled_and_the_exchange_still_converges() {
    // Stock timers, no latency: 300 polls of 50 ms is 15 s.
    drop_and_converge(three().await, 300).await;
}

/// The same drop on a network where each message takes 150 to 200 ms.
///
/// The replication timers scale by 8 so the want timeout (2.4 s) is longer
/// than a round trip (at most 0.4 s plus processing). The wait follows from
/// them: bring-up is about six messages each way (at most 2.4 s), the redial
/// backoff is at most 0.2 s, a lost Have is advertised again within one
/// repeating pass of 1.6 s, and a row crosses a relay in three messages
/// (Have, Want, Row: at most 0.6 s) twice (A to B, B to C). Two missed passes
/// and two relays: 2.4 + 0.2 + 2 * 1.6 + 2 * 0.6 = 7 s. The wait is 40 s
/// (800 polls of 50 ms), a margin of five and a half times, not an open end.
#[tokio::test]
async fn node_under_150ms_latency_a_dropped_link_is_redialled_and_the_exchange_still_converges() {
    drop_and_converge(three_with(Some(150), 8).await, 800).await;
}

fn pinned_cfg(s: &Spec, row_id: [u8; 32]) -> MeshConfig {
    let mut c = config(s, s.layer.clone(), vec![]);
    c.link_keys.own_route = OwnRoute::Pinned { row_id };
    c
}

fn pinned_token(r: Result<MeshHandle, MeshError>) -> &'static str {
    match r {
        Err(MeshError::PinnedMismatch(t)) => t,
        Err(e) => panic!("another refusal: {e}"),
        Ok(_) => panic!("started"),
    }
}

/// Would catch a pinned node that starts on a route its row does not name:
/// each difference refuses with its own token.
#[tokio::test]
async fn node_a_pinned_node_refuses_to_start_on_each_kind_of_mismatch() {
    let net = MemNet::new(1);
    let s = spec(&net, "p", 0x11);
    let good = s.route.row_id.0;
    // A matching row starts.
    let m = Mesh::start(pinned_cfg(&s, good)).await.unwrap();
    m.shutdown(Duration::from_secs(1)).await;

    // A different row id.
    let s = spec(&net, "p2", 0x12);
    assert_eq!(
        pinned_token(Mesh::start(pinned_cfg(&s, [9; 32])).await),
        "own_route_pinned_mismatch_row_id"
    );
    // A different transit key in the stored route.
    let s = spec(&net, "p3", 0x13);
    let mut r = s.route.clone();
    *r.transit_xwing_pubkey = SoftStatic::from_seed(&[5; 32]).public();
    s.store.set_node_route(s.me.clone(), r.clone());
    assert_eq!(
        pinned_token(Mesh::start(pinned_cfg(&s, r.row_id.0)).await),
        "own_route_pinned_mismatch_transit_xwing"
    );
    // A different destination in the stored route.
    let s = spec(&net, "p4", 0x14);
    let mut r = s.route.clone();
    r.destination_hash = [0x99; 16];
    s.store.set_node_route(s.me.clone(), r.clone());
    assert_eq!(
        pinned_token(Mesh::start(pinned_cfg(&s, r.row_id.0)).await),
        "own_route_pinned_mismatch_destination_hash"
    );
    // No route at all.
    let s = spec(&net, "p5", 0x15);
    let mut c = pinned_cfg(&s, [1; 32]);
    c.store = Arc::new(MemStore::new(IdRule::Sha256));
    assert_eq!(
        pinned_token(Mesh::start(c).await),
        "own_route_pinned_missing"
    );
    // Publish with no route.
    let s = spec(&net, "p6", 0x16);
    let mut c = config(&s, s.layer.clone(), vec![]);
    c.store = Arc::new(MemStore::new(IdRule::Sha256));
    assert!(matches!(
        Mesh::start(c).await,
        Err(MeshError::OwnRouteMissing)
    ));
}

/// Would catch a split home (#1082) starting on an agent key's route: a node
/// whose store holds its key as an `agent` key, with a transport-bearing
/// route of its own, refuses to start by name; a node key's route starts as
/// before.
#[tokio::test]
async fn node_an_own_route_whose_key_is_not_a_node_key_refuses_to_start() {
    let net = MemNet::new(1);
    let s = spec(&net, "nk", 0x21);
    let m = Mesh::start(config(&s, s.layer.clone(), vec![]))
        .await
        .unwrap_or_else(|e| panic!("a node key's route starts: {} / {e}", e.token()));
    assert_eq!(
        m.metrics_totals().get(TOKEN_OWN_KEY_TYPE_WAITING),
        None,
        "a node key is no wait"
    );
    m.shutdown(Duration::from_secs(1)).await;

    let s = spec(&net, "ak", 0x22);
    s.store.set_key_types(s.me.clone(), &["agent"]);
    match Mesh::start(config(&s, s.layer.clone(), vec![])).await {
        Err(e @ MeshError::OwnRouteNotNode(why)) => {
            assert_eq!(e.token(), "mesh_node_own_route_not_node");
            assert_eq!(why, OWN_KEY_NOT_A_NODE);
        }
        Err(e) => panic!("another refusal: {} / {e}", e.token()),
        Ok(_) => panic!("an agent key's route started"),
    }
}

/// Would catch a node kept down by what its store cannot say yet (#1082):
/// with its key's identity type unknown to the store, the node starts, and
/// the wait is counted once.
#[tokio::test]
async fn node_an_own_key_type_the_store_cannot_say_yet_starts_and_is_counted() {
    let net = MemNet::new(1);
    let s = spec(&net, "kw", 0x23);
    s.store.clear_key_types(&s.me);
    let m = Mesh::start(config(&s, s.layer.clone(), vec![]))
        .await
        .unwrap_or_else(|e| panic!("a key-type wait starts: {} / {e}", e.token()));
    assert_eq!(
        m.metrics_totals().get(TOKEN_OWN_KEY_TYPE_WAITING).copied(),
        Some(1)
    );
    m.shutdown(Duration::from_secs(1)).await;
}

struct Recorder(StdMutex<Vec<IncomingRequest>>);

#[async_trait]
impl RequestHandler for Recorder {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        self.0.lock().unwrap().push(req);
        (Status::Ok, b"pong".to_vec())
    }
}

/// Would catch a request door that is not wired: a stranger's request is
/// handled with its key record, an unhandled kind is refused by name, and the
/// fourth request in a window is answered Busy.
#[tokio::test]
async fn node_a_stranger_request_is_handled_refused_without_a_handler_and_rate_limited() {
    let net = MemNet::new(3);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    // The stranger learns B from B's Hello; B never learns the stranger.
    learn(&s, &b);
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.clock = Arc::new(ManualClock::new(0));
    let mb = Mesh::start(cb).await.unwrap();
    let mut cs = config(&s, s.layer.clone(), vec![]);
    cs.clock = Arc::new(ManualClock::new(0));
    let ms = Mesh::start(cs).await.unwrap();
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(9, rec.clone());
    let key = b.kid;
    let t = Duration::from_secs(20);

    let (st, body) = ms
        .request(b.dest, &key, 9, b"ping".to_vec(), t)
        .await
        .unwrap();
    assert_eq!((st, body), (Status::Ok, b"pong".to_vec()));
    {
        let got = rec.0.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].payload, b"ping");
        assert_eq!(&*got[0].key_record, b"key-record:s");
        assert_eq!(got[0].sender_key_id, identity_ref_of("s"));
        assert_eq!(got[0].kind, 9);
        assert_eq!(got[0].peer, None);
    }
    let (st, _) = ms.request(b.dest, &key, 8, vec![], t).await.unwrap();
    assert_eq!(st, Status::Refused(NO_HANDLER.to_owned()));
    let (st, _) = ms
        .request(b.dest, &key, 9, b"again".to_vec(), t)
        .await
        .unwrap();
    assert_eq!(st, Status::Ok);
    // A stranger's refused request is answered with silence, not `Busy`:
    // the fourth in the window times out, and the handler never sees it.
    let fourth = ms
        .request(b.dest, &key, 9, b"fourth".to_vec(), Duration::from_secs(1))
        .await;
    assert!(matches!(fourth, Err(MeshError::Timeout)), "{fourth:?}");
    assert_eq!(rec.0.lock().unwrap().len(), 2);
    assert!(mb
        .metrics_totals()
        .keys()
        .any(|t| t.starts_with("mesh_request_rate")));
    // The stranger's links were closed after each request.
    eventually("the stranger holds no link", || async {
        ms.peers().is_empty()
    })
    .await;
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A link layer that loses its next send once armed: the answer a far end
/// never gets.
struct LoseOnce {
    inner: Arc<MemLink>,
    armed: Arc<AtomicBool>,
}

#[async_trait]
impl LinkLayer for LoseOnce {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }
}

/// Arms the layer to lose its next send, then answers: the answer is lost.
struct AnswerLost(Arc<AtomicBool>);

#[async_trait]
impl RequestHandler for AnswerLost {
    async fn handle(&self, _req: IncomingRequest) -> (Status, Vec<u8>) {
        self.0.store(true, Ordering::SeqCst);
        (Status::Ok, b"pong".to_vec())
    }
}

/// Would catch an asker that waits out its deadline for an answer the far end
/// sent and it never got (#1175's second shape: the owner answered on a link
/// that was gone at its end). The request is asked again with its id, and
/// the door answers the repeat with the answer it kept.
#[tokio::test]
async fn node_a_request_whose_answer_was_lost_is_asked_again_and_answered() {
    let net = MemNet::new(9);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let armed = Arc::new(AtomicBool::new(false));
    let lossy = Arc::new(LoseOnce {
        inner: b.layer.clone(),
        armed: Arc::clone(&armed),
    });
    let mb = Mesh::start(config(&b, lossy, vec![])).await.unwrap();
    let ms = start(&s, vec![]).await;
    mb.on_request(9, Arc::new(AnswerLost(Arc::clone(&armed))));
    let t0 = tokio::time::Instant::now();
    let got = ms
        .request(b.dest, &b.kid, 9, b"ping".to_vec(), Duration::from_secs(20))
        .await;
    assert_eq!(got.unwrap(), (Status::Ok, b"pong".to_vec()));
    let asked = ms
        .metrics_totals()
        .get(super::fold::TOKEN_ASKED_AGAIN)
        .copied()
        .unwrap_or(0);
    assert!(asked >= 1, "asked again: {:?}", ms.metrics_totals());
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A link layer whose sends can be made to hang for ever.
struct Stall {
    inner: Arc<MemLink>,
    stalled: AtomicBool,
}

#[async_trait]
impl LinkLayer for Stall {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if self.stalled.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }
}

/// Would catch a shutdown that waits for a send that never completes.
#[tokio::test]
async fn node_shutdown_returns_within_its_deadline_with_links_up_and_a_send_blocked() {
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let stall = Arc::new(Stall {
        inner: a.layer.clone(),
        stalled: AtomicBool::new(false),
    });
    let ma = Mesh::start(config(&a, stall.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = start(&b, vec![]).await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    stall.stalled.store(true, Ordering::SeqCst);
    for i in 0..5 {
        put(&a, &ma, format!("stalled-{i}").as_bytes()).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = tokio::time::Instant::now();
    ma.shutdown(Duration::from_millis(400)).await;
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a task that does not end when the node is told to stop, so
/// every shutdown runs out its deadline (CIRISServer#1085: a host's 5 s stop
/// always took 5 s). Two linked nodes, idle: every task ends by itself, well
/// inside the deadline, and none is aborted.
#[tokio::test]
async fn node_an_idle_linked_node_stops_with_every_task_ended_before_its_deadline() {
    let net = MemNet::new(8);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = tokio::time::Instant::now();
    let left = ma.shutdown_report(Duration::from_secs(3)).await;
    let took = t0.elapsed();
    assert!(left.is_empty(), "still running at the deadline: {left:?}");
    assert!(took < Duration::from_secs(1), "{took:?}");
    let left = mb.shutdown_report(Duration::from_secs(3)).await;
    assert!(left.is_empty(), "still running at the deadline: {left:?}");
}

/// Would catch a session that walks a slow store to its end before it takes
/// the peer's frames (a phone that never got the rows it asked for: its
/// inbound queue filled behind the walk). B's store answers each feed page
/// slowly and holds many rows, so B's walk toward A takes seconds; a row A
/// writes meanwhile is offered, wanted and held at B long before the walk ends.
#[tokio::test]
async fn node_a_slow_walk_still_takes_the_peers_frames_between_pages() {
    let net = MemNet::new(10);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    for i in 0..1_280u32 {
        b.store
            .put(Arc::from(format!("walk-{i}").as_bytes()), None)
            .await
            .unwrap();
    }
    b.store.set_feed_delay_ms(400);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // B's walk of its 1,280 rows, 64 a page at 400 ms a page, takes about 8 s.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t0 = tokio::time::Instant::now();
    put(&a, &ma, b"while-b-walks").await;
    let mut held = false;
    while t0.elapsed() < Duration::from_secs(3) {
        if holds(&b, b"while-b-walks").await {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        held,
        "B took A's row only after its walk: {:?}",
        mb.metrics_totals()
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a node that is not a serve seat walking its store for several
/// peers at once (a phone held at more than a core by walks toward its three
/// seats): its sessions read one page at a time across the node, and a
/// session that finds another walking waits its turn (counted).
#[tokio::test]
async fn node_a_non_seat_node_walks_for_one_peer_at_a_time() {
    let net = MemNet::new(11);
    let (a, b, c) = (
        spec(&net, "a", 0xa1),
        spec(&net, "b", 0xb2),
        spec(&net, "c", 0xc3),
    );
    for (x, y) in [(&a, &b), (&b, &a), (&a, &c), (&c, &a)] {
        learn(x, y);
    }
    for i in 0..640u32 {
        a.store
            .put(Arc::from(format!("walk-{i}").as_bytes()), None)
            .await
            .unwrap();
    }
    a.store.set_feed_delay_ms(100);
    let ma = start(&a, vec![b.dest, c.dest]).await;
    let mb = start(&b, vec![]).await;
    let mc = start(&c, vec![]).await;
    eventually("both linked", || async {
        ma.knows_peer(&b.me) && ma.knows_peer(&c.me)
    })
    .await;
    // Paced, the two walks still end: every row reaches both peers.
    eventually("both hold the last row", || async {
        holds(&b, b"walk-639").await && holds(&c, b"walk-639").await
    })
    .await;
    assert_eq!(
        a.store.max_concurrent_feed_reads(),
        1,
        "two walks read pages at once"
    );
    let busy = ma
        .metrics_totals()
        .get(crate::mesh::driver::TOKEN_WALK_GATE_BUSY)
        .copied()
        .unwrap_or(0);
    assert!(
        busy >= 1,
        "a session waited its turn: {:?}",
        ma.metrics_totals()
    );
    for m in [ma, mb, mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch `admitted()` that never bumps, or a host write that waits for
/// a tick: ticks are a minute apart here.
#[tokio::test]
async fn node_admitted_bumps_on_replication_and_store_changed_wakes_without_a_tick() {
    let net = MemNet::new(6);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let slow = ReplicateConfig {
        readvertise_ms: 3_600_000,
        ..fast()
    };
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.driver = driver_cfg(60_000, slow.clone());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.driver = driver_cfg(60_000, slow);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut seen = mb.admitted();
    let before = *seen.borrow();
    // Written but not announced: it waits for a wake.
    a.store.put(Arc::from(&b"quiet"[..]), None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!holds(&b, b"quiet").await);
    ma.store_changed();
    eventually("b holds the row", || async { holds(&b, b"quiet").await }).await;
    tokio::time::timeout(Duration::from_secs(5), seen.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(*seen.borrow() > before);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a surface that drops a counter: the summed snapshot has the
/// bring-up's counters beside the driver's.
#[tokio::test]
async fn node_metrics_sum_every_layer() {
    let t = three().await;
    put(&t.a, &t.ma, b"metric-row").await;
    eventually("c holds it", || async { holds(&t.c, b"metric-row").await }).await;
    let m = t.mb.metrics_totals();
    assert!(
        m.get("mesh_peer_apply_admitted").copied().unwrap_or(0) >= 1,
        "{m:?}"
    );
    assert!(
        m.get("mesh_row_admitted").copied().unwrap_or(0) >= 1,
        "{m:?}"
    );
    for m in [t.ma, t.mb, t.mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

struct BadSigner;

impl RequestSigner for BadSigner {
    fn sign(&self, _preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        Ok(vec![7; 32])
    }
}

fn scoped(m: &MeshHandle, token: &str) -> Vec<(Scope, u64)> {
    m.metrics_snapshot()
        .into_iter()
        .filter(|((t, _), _)| *t == token)
        .map(|((_, s), n)| (s, n))
        .collect()
}

async fn drain(rx: &mut mpsc::Receiver<TelemetryEvent>, token: &str) -> Vec<TelemetryEvent> {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut out = vec![];
    while let Ok(e) = rx.try_recv() {
        if e.token == token {
            out.push(e);
        }
    }
    out
}

/// Would catch a refusal that is counted under the node or the wrong scope,
/// or streamed twice: a bad proof on an attributed link is one count under its
/// peer and one event.
#[tokio::test]
async fn node_a_refusal_on_an_attributed_link_is_counted_under_its_peer_and_streamed_once() {
    let net = MemNet::new(11);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.signer = Arc::new(BadSigner);
    // One request and no other: the node asks nothing by itself.
    ca.wire.streams = crate::mesh::node::streams::Streams::Off;
    let ma = Mesh::start(ca).await.unwrap();
    let mb = start(&b, vec![]).await;
    let mut ev = mb.events().unwrap();
    assert!(mb.events().is_none());
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    let r = ma
        .request(b.dest, &b.kid, 9, vec![], Duration::from_millis(800))
        .await;
    assert!(matches!(r, Err(MeshError::Timeout)));
    let got = drain(&mut ev, "mesh_request_bad_proof").await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].scope, Scope::Peer(a.me.clone()));
    assert_eq!(
        scoped(&mb, "mesh_request_bad_proof"),
        vec![(Scope::Peer(a.me.clone()), 1)]
    );
    assert_eq!(
        totals(&mb, "mesh_request_bad_proof_other"),
        1,
        "by its kind"
    );
    // Whoever made it can see that it does not hold, and says so (#1279).
    assert_eq!(totals(&ma, TOKEN_OWN_PROOF), 1);
    assert_eq!(totals(&mb, TOKEN_OWN_PROOF), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a stranger's refusal that names a peer: it carries the link
/// handle only.
#[tokio::test]
async fn node_a_refusal_on_an_unattributed_link_carries_the_link_and_no_peer() {
    let net = MemNet::new(12);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let mb = start(&b, vec![]).await;
    let mut cs = config(&s, s.layer.clone(), vec![]);
    cs.signer = Arc::new(BadSigner);
    // One request and no other: the node asks nothing by itself.
    cs.wire.streams = crate::mesh::node::streams::Streams::Off;
    let ms = Mesh::start(cs).await.unwrap();
    let mut ev = mb.events().unwrap();
    let r = ms
        .request(b.dest, &b.kid, 9, vec![], Duration::from_secs(2))
        .await;
    assert!(matches!(r, Err(MeshError::Timeout)), "{r:?}");
    let got = drain(&mut ev, "mesh_request_bad_proof").await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(matches!(got[0].scope, Scope::Link(_)), "{:?}", got[0]);
    let sc = scoped(&mb, "mesh_request_bad_proof");
    assert_eq!(sc.len(), 1);
    assert!(matches!(sc[0].0, Scope::Link(_)));
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a refusal stream that slows the transport: 10,000 refusals
/// with nobody reading drop events, and replication still flows.
#[tokio::test]
async fn node_a_slow_reader_loses_events_and_never_slows_a_link() {
    let net = MemNet::new(13);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    for _ in 0..10_000 {
        mb.sh
            .rec
            .refused("mesh_request_bad_proof", Scope::Peer(a.me.clone()));
    }
    put(&a, &ma, b"after-the-flood").await;
    eventually("b holds the row", || async {
        holds(&b, b"after-the-flood").await
    })
    .await;
    let totals = mb.metrics_totals();
    assert_eq!(totals["mesh_request_bad_proof"], 10_000);
    assert!(totals["mesh_telemetry_events_dropped"] >= 10_000 - 1_024 - 8);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a table that grows without bound or loses a node counter when
/// full: 10,000 link scopes stay inside the cap and fold into the node.
#[tokio::test]
async fn node_the_telemetry_table_holds_its_bound_and_folds_closed_links() {
    use crate::mesh::gauge::{CLOSED_LINK_GRACE_MS as FOLD_AFTER_MS, MAX_COUNTERS as TABLE_CAP};
    use crate::mesh::metrics::Recorder;
    let clock = Arc::new(ManualClock::new(0));
    let rec = Recorder::new(clock.clone());
    // The token's node row exists, as it does once a door has counted
    // anything node-wide: a full table folds new link scopes into it.
    rec.count("mesh_request_rate_link", Scope::Node);
    for i in 0..10_000u64 {
        rec.count("mesh_request_rate_link", Scope::Link(LinkHandle(i)));
    }
    // The cap is on link and peer rows; the node's one row sits beside them.
    assert_eq!(rec.entries(), TABLE_CAP + 1);
    let t = rec.totals();
    assert_eq!(t["mesh_request_rate_link"], 10_001);
    assert_eq!(t["mesh_telemetry_scope_folded"], 10_000 - TABLE_CAP as u64);
    // A token with no row yet, once the table is full, still gets its node
    // row, whether it is counted under the node or under a new peer: a seat
    // that has met many peers loses no count for the next one.
    rec.count("mesh_node_dial_failed", Scope::Node);
    rec.count_by(
        "mesh_row_served_bytes",
        Scope::Peer(PeerRef::new("urn:peer:late")),
        512,
    );
    let t = rec.totals();
    assert_eq!(t["mesh_node_dial_failed"], 1);
    assert_eq!(t["mesh_row_served_bytes"], 512);
    assert!(!t.contains_key("mesh_telemetry_counts_lost"));
    assert_eq!(rec.entries(), TABLE_CAP + 3);
    // A closed link folds into the node after the delay, not before.
    let rec = Recorder::new(clock.clone());
    rec.count("mesh_peer_x", Scope::Link(LinkHandle(1)));
    rec.link_closed(LinkHandle(1));
    clock.advance(FOLD_AFTER_MS - 1);
    assert!(rec
        .snapshot()
        .contains_key(&("mesh_peer_x", Scope::Link(LinkHandle(1)))));
    clock.advance(1);
    let s = rec.snapshot();
    assert_eq!(s.get(&("mesh_peer_x", Scope::Node)), Some(&1));
    assert!(!s.contains_key(&("mesh_peer_x", Scope::Link(LinkHandle(1)))));
}

/// Would catch a host verdict the door never reads: a refusal pushed for
/// unknown links silences a stranger's request, counted under its link and
/// streamed, and clearing it lets the next request through.
#[tokio::test]
async fn node_the_hosts_gate_verdict_is_read_by_the_door() {
    let net = MemNet::new(14);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let mb = start(&b, vec![]).await;
    let ms = start(&s, vec![]).await;
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(9, rec.clone());
    let mut ev = mb.events().unwrap();
    mb.set_gate(
        Scope::UnknownLink,
        GateVerdict::Refuse("mesh_gate_probe"),
        Duration::from_mins(10),
    )
    .unwrap();
    let r = ms
        .request(b.dest, &b.kid, 9, vec![], Duration::from_secs(2))
        .await;
    assert!(matches!(r, Err(MeshError::Timeout)), "{r:?}");
    assert!(rec.0.lock().unwrap().is_empty());
    let got = drain(&mut ev, "mesh_gate_probe").await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(matches!(got[0].scope, Scope::Link(_)));
    mb.clear_gate(&Scope::UnknownLink);
    let (st, _) = ms
        .request(b.dest, &b.kid, 9, vec![], Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(st, Status::Ok);
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

fn is_miss(f: &Frame) -> bool {
    matches!(f, Frame::Miss { .. })
}

fn miss() -> Frame {
    Frame::Miss {
        ids: vec![],
        retry_after_ms: 0,
    }
}

async fn next_link(rx: &mut mpsc::Receiver<LinkOut>) -> AttributedLink {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("a link event in time")
            .expect("the stream is open");
        if let LinkOut::Up(u) = ev {
            return *u;
        }
    }
}

/// Would catch a link stream that is not wired or hands over no media: each
/// attributed link comes up once with its frame sender, its path and its
/// media endpoint, a datagram crosses, and the link goes down once.
#[tokio::test]
async fn node_the_link_stream_hands_over_each_attributed_link_with_its_media() {
    let net = MemNet::new(41);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    let mut la = ma.links().unwrap();
    let mut lb = mb.links().unwrap();
    assert!(ma.links().is_none());
    let mut ua = next_link(&mut la).await;
    let mut ub = next_link(&mut lb).await;
    assert_eq!(ua.peer, b.me);
    assert_eq!(ub.peer, a.me);
    assert_eq!(ua.path, PathKind::Unknown);
    assert!(ua.link_id.is_some() && ua.link_id == ub.link_id);
    let (send_side, recv_side) = (ua.media.take().unwrap(), ub.media.as_mut().unwrap());
    send_side.port.try_send(b"hello-media").unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), recv_side.inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.bytes, b"hello-media");
    // The shared seal's phase watch and hop keys are reachable.
    let _ = recv_side.seal.phase_watch();
    let _ = recv_side.seal.hop_keys();
    // Closing the link reports it down once.
    a.layer.close(ua.link).await;
    let down = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(LinkOut::Down { peer, link }) = la.recv().await {
                if link == ua.link {
                    return peer;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(down, b.me);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a demultiplexer that sends a consumer's kind to replication,
/// lets a full consumer stall replication, or leaves a gone consumer
/// uncounted.
#[tokio::test]
async fn node_frames_route_to_their_consumer_and_a_full_one_does_not_delay_replication() {
    let net = MemNet::new(42);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    let mut la = ma.links().unwrap();
    let mut slow = mb
        .register_consumer(ConsumerSpec {
            name: "miss-slow",
            accepts: is_miss,
            capacity: 1,
            when_full: WhenFull::Drop,
        })
        .unwrap();
    assert!(matches!(
        mb.register_consumer(ConsumerSpec {
            name: "miss-slow",
            accepts: is_miss,
            capacity: 1,
            when_full: WhenFull::Drop,
        }),
        Err(MeshError::ConsumerExists)
    ));
    let ua = next_link(&mut la).await;
    // The frame reaches the consumer, marked with its peer, and not
    // replication.
    ua.frames_out.send(miss()).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), slow.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.peer, Some(a.me.clone()));
    assert!(!mb.metrics_totals().contains_key("mesh_miss_received"));
    // Flood the consumer past its queue (nobody reads it) and replicate a
    // row meanwhile: it arrives, and the overflow is counted.
    for _ in 0..50 {
        ua.frames_out.send(miss()).await.unwrap();
    }
    put(&a, &ma, b"through-the-flood").await;
    eventually("b holds the row", || async {
        holds(&b, b"through-the-flood").await
    })
    .await;
    assert!(mb.metrics_totals()["mesh_node_consumer_full"] >= 40);
    // A consumer that is gone is counted and forgotten; replication then
    // owns the kind again.
    drop(slow);
    ua.frames_out.send(miss()).await.unwrap();
    eventually("the gone consumer is counted", || async {
        mb.metrics_totals()
            .get("mesh_peer_no_consumer")
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch an accord set that does not travel both ways on a new link, or
/// that does not reach an end that is not attributed: A (which knows B)
/// dials B (which never learns A, so B stays unattributed). Each end holds
/// an accord set, and each store receives the other's, in the order given,
/// through its door.
#[tokio::test]
async fn node_the_accord_set_goes_both_ways_first_even_to_an_unattributed_end() {
    let net = MemNet::new(51);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    a.store
        .set_accord_items(&[(0, b"accord:a-bundle"), (1, b"accord:a-halt")]);
    // One accord object (a bundle of two statements) beside the rows.
    a.store
        .add_accord_object(0, &[b"accord:a-object-1", b"accord:a-object-2"]);
    b.store.set_accord_items(&[
        (0, b"accord:b-bundle"),
        (0, b"accord:b-halt"),
        (1, b"accord:b-note"),
    ]);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    eventually("a holds b's accord set", || async {
        holds(&a, b"accord:b-bundle").await
            && holds(&a, b"accord:b-halt").await
            && holds(&a, b"accord:b-note").await
    })
    .await;
    eventually("b holds a's accord set", || async {
        holds(&b, b"accord:a-bundle").await
            && holds(&b, b"accord:a-halt").await
            && holds(&b, b"accord:a-object-1").await
            && holds(&b, b"accord:a-object-2").await
    })
    .await;
    // B never learned A's route, so the link is unattributed at B for good:
    // its accord rows came through the unattributed door.
    assert!(!mb.knows_peer(&a.me));
    // The unattributed path counts what the session path counts for the same
    // set: two rows and one object received and applied.
    let totals = mb.metrics_totals();
    let n = |t: &str| totals.get(t).copied().unwrap_or(0);
    assert_eq!(n("mesh_accord_row_received"), 2, "{totals:?}");
    assert_eq!(n("mesh_accord_row_applied"), 2, "{totals:?}");
    assert_eq!(n("mesh_accord_object_received"), 1, "{totals:?}");
    assert_eq!(n("mesh_accord_object_applied"), 1, "{totals:?}");
    // In the order given.
    let order = |s: &Spec, rows: &[&[u8]]| -> Vec<usize> {
        let page = futures::executor::block_on(s.store.since(None, 1000)).unwrap();
        let ids: Vec<_> = page.items.iter().map(|i| i.statement_id).collect();
        rows.iter()
            .map(|r| {
                let (id, _) = s.store.ids_for(r).unwrap();
                ids.iter().position(|x| *x == id).unwrap()
            })
            .collect()
    };
    let at_a = order(
        &a,
        &[b"accord:b-bundle", b"accord:b-halt", b"accord:b-note"],
    );
    assert!(at_a.windows(2).all(|w| w[0] < w[1]), "{at_a:?}");
    let at_b = order(&b, &[b"accord:a-bundle", b"accord:a-halt"]);
    assert!(at_b.windows(2).all(|w| w[0] < w[1]), "{at_b:?}");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The system's clock, and what a test adds to it.
#[derive(Debug)]
struct Leap(crate::mesh::driver::SystemClock, AtomicU64);

impl crate::mesh::driver::Clock for Leap {
    fn now_ms(&self) -> u64 {
        self.0.now_ms() + self.1.load(Ordering::SeqCst)
    }

    fn wall_ms(&self) -> i64 {
        self.0.wall_ms()
    }
}

/// Would catch a link that begins with the accord set again though the peer
/// was handed it minutes ago (CIRISEdge#1210: what a person had just written
/// waited behind nine rows), and one that keeps a new accord row back.
#[tokio::test]
async fn node_a_new_link_to_a_known_peer_begins_with_only_the_accord_rows_it_lacks() {
    use crate::mesh::accord::{ACCORD_CROSSED_MS, TOKEN_ACCORD_SHOWN};
    const SENT: &str = "mesh_accord_row_sent";
    let net = MemNet::new(53);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let first: [(u8, &[u8]); 2] = [(0, b"accord:one"), (1, b"accord:two")];
    a.store.set_accord_items(&first);
    let clock = Arc::new(Leap(
        crate::mesh::driver::SystemClock::default(),
        AtomicU64::new(0),
    ));
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.clock = clock.clone();
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.clock = clock.clone();
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("b holds the set", || async {
        holds(&b, b"accord:one").await && holds(&b, b"accord:two").await
    })
    .await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // Both ends may have dialled, and the set went out once per link.
    let sent = totals(&ma, SENT);
    let relink = || {
        clock.1.fetch_add(ACCORD_CROSSED_MS, Ordering::SeqCst);
        net.close_newest(a.dest, b.dest);
    };
    relink();
    eventually("a new link, and nothing handed over again", || async {
        totals(&ma, TOKEN_ACCORD_SHOWN) >= 2
    })
    .await;
    assert_eq!(totals(&ma, SENT), sent);
    a.store
        .put(Arc::from(&b"row:after"[..]), None)
        .await
        .unwrap();
    eventually("what is written next arrives", || async {
        holds(&b, b"row:after").await
    })
    .await;
    // A row more in the set: it goes, alone.
    a.store
        .set_accord_items(&[first[0], first[1], (1, b"accord:three")]);
    relink();
    eventually("the new row", || async { holds(&b, b"accord:three").await }).await;
    assert_eq!(totals(&ma, SENT), sent + 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Forty accord rows from a stranger: the node's planes are told, so its other
/// links offer them on, and told of the set, not of each row. Then silence.
/// Catches an intake that tells nobody, and one that wakes every session for
/// every row a stranger sends.
#[tokio::test]
async fn node_an_accord_set_wakes_the_node_for_the_set_not_for_each_row() {
    let net = MemNet::new(53);
    let (a, b) = (spec(&net, "a", 0xa3), spec(&net, "b", 0xb4));
    learn(&a, &b);
    let rows: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("accord:row-{i}").into_bytes())
        .collect();
    let items: Vec<(u8, &[u8])> = rows.iter().map(|r| (1, r.as_slice())).collect();
    a.store.set_accord_items(&items);
    let mb = start(&b, vec![]).await;
    let before = mb.change_count();
    let ma = start(&a, vec![b.dest]).await;
    for r in &rows {
        eventually("b holds the row", || async { holds(&b, r).await }).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!mb.knows_peer(&a.me), "through the unattributed door");
    let after = mb.change_count();
    assert!(
        (1..=4).contains(&(after - before)),
        "{} wakes for 40 rows",
        after - before
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(mb.change_count(), after, "silence");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a feed that guesses what a refusal is from a token's spelling:
/// a count never reaches the feed, even with `refus` in its name, and a
/// refusal always does, whatever its name.
#[tokio::test]
async fn node_only_a_refusal_is_an_event_whatever_its_token_says() {
    let clock = Arc::new(ManualClock::new(0));
    let rec = crate::mesh::metrics::Recorder::new(clock);
    let mut rx = rec.take_events().unwrap();
    rec.count("mesh_refused_in_name_only", Scope::Node);
    rec.refused("mesh_plain_name", Scope::Node);
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.token, "mesh_plain_name");
    assert!(rx.try_recv().is_err());
    assert_eq!(rec.refusal_totals().get("mesh_plain_name"), Some(&1));
    assert!(!rec
        .refusal_totals()
        .contains_key("mesh_refused_in_name_only"));
}

fn is_call(f: &Frame) -> bool {
    matches!(f, Frame::Call { .. })
}

/// Would catch a `Frame::Call` that replication swallows or that no consumer
/// sees: a consumer registered for it gets it, with its peer, and replication
/// is not told.
#[tokio::test]
async fn node_a_call_frame_reaches_its_registered_consumer() {
    let net = MemNet::new(71);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    let mut la = ma.links().unwrap();
    let mut calls = mb
        .register_consumer(ConsumerSpec {
            name: "call",
            accepts: is_call,
            capacity: 8,
            when_full: WhenFull::Drop,
        })
        .unwrap();
    let ua = next_link(&mut la).await;
    let frame = Frame::Call {
        bytes: b"call-bytes".to_vec(),
    };
    ua.frames_out.send(frame.clone()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.frame, frame);
    assert_eq!(got.peer, Some(a.me.clone()));
    assert!(!mb.metrics_totals().contains_key("mesh_peer_no_consumer"));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a `CloseLink` policy that only counts: a consumer whose queue
/// is full closes the link the frame came on.
#[tokio::test]
async fn node_a_full_close_link_consumer_closes_its_link() {
    let net = MemNet::new(72);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![]).await;
    let mut la = ma.links().unwrap();
    let mut lb = mb.links().unwrap();
    let _calls = mb
        .register_consumer(ConsumerSpec {
            name: "call",
            accepts: is_call,
            capacity: 1,
            when_full: WhenFull::CloseLink,
        })
        .unwrap();
    let ua = next_link(&mut la).await;
    let ub = next_link(&mut lb).await;
    for _ in 0..20 {
        let _ = ua
            .frames_out
            .send(Frame::Call {
                bytes: b"x".to_vec(),
            })
            .await;
    }
    let down = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(LinkOut::Down { link, .. }) = lb.recv().await {
                if link == ub.link {
                    return;
                }
            }
        }
    })
    .await;
    assert!(down.is_ok(), "the link was not closed");
    assert!(mb.metrics_totals()["mesh_node_consumer_full"] >= 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

fn started(m: &MeshHandle) -> u64 {
    m.metrics_totals()
        .get("mesh_node_repl_started")
        .copied()
        .unwrap_or(0)
}

/// Would catch a session started on a crossing link the dial policy then
/// closes: A and B both prefer each other, so both dial at once. After the
/// tie-break each node has one surviving link and has started one session,
/// and every attributed link the policy closed was counted as skipped.
#[tokio::test]
async fn node_a_forced_crossing_starts_one_session_per_surviving_link() {
    let net = MemNet::new(81);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let with_settle = |s: &Spec, prefer| {
        let mut c = config(s, s.layer.clone(), prefer);
        c.session.crossing_settle_ms = 400;
        Mesh::start(c)
    };
    let ma = with_settle(&a, vec![b.dest]).await.unwrap();
    let mb = with_settle(&b, vec![a.dest]).await.unwrap();
    // The settle is 400 ms: wait for both sessions, then check none was
    // started on a link that did not survive.
    eventually("each node started its session", || async {
        started(&ma) >= 1 && started(&mb) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(ma.peers().len(), 1);
    assert_eq!(mb.peers().len(), 1);
    let dups = |m: &MeshHandle| {
        m.metrics_totals()
            .get("mesh_dial_duplicate_link")
            .copied()
            .unwrap_or(0)
    };
    assert!(dups(&ma) + dups(&mb) > 0, "no crossing happened");
    assert_eq!(started(&ma), 1, "{:?}", ma.metrics_totals());
    assert_eq!(started(&mb), 1, "{:?}", mb.metrics_totals());
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch an idle reap or a local close that starts a failure backoff,
/// or a failure that does not: every reason maps to the event the dial
/// policy needs.
#[test]
fn node_each_close_reason_maps_to_its_dial_event() {
    use crate::mesh::dialer::DialEvent as E;
    let l = LinkHandle(7);
    let clean = |r| matches!(close_event(Some(r), l, 5), E::LinkClosedClean { .. });
    assert!(clean(CloseReason::IdleReap));
    assert!(clean(CloseReason::LocalClose));
    for r in [
        CloseReason::PeerClosed,
        CloseReason::StallGuard,
        CloseReason::Vanished,
        CloseReason::Unknown,
    ] {
        assert!(!clean(r), "{r:?} is a failure");
    }
    // A close the layer did not explain follows the failure path.
    assert!(matches!(close_event(None, l, 5), E::LinkClosed { .. }));
}

/// A link layer that records how it was dialled, and can answer a keyed dial
/// with `IdentityMismatch`.
struct DialRec {
    inner: Arc<MemLink>,
    keyed: StdMutex<Vec<([u8; 16], PeerKeys)>>,
    plain: AtomicUsize,
    mismatch: AtomicBool,
}

#[async_trait]
impl LinkLayer for DialRec {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.plain.fetch_add(1, Ordering::SeqCst);
        self.inner.dial(to).await
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.keyed.lock().unwrap().push((to.hash, *keys));
        if self.mismatch.load(Ordering::SeqCst) {
            return Err(LinkError::IdentityMismatch);
        }
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }
}

/// Would catch a dial that ignores the route row's Reticulum keys, and a key
/// mismatch that is retried at once or hidden: A holds B's route, so its dial
/// carries both keys; when the layer says they do not make the destination,
/// the outcome is named, counted as a refusal, and not retried in a tight loop.
#[tokio::test]
async fn node_a_dial_carries_the_route_rows_keys_and_a_mismatch_is_named() {
    let net = MemNet::new(91);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let rec = Arc::new(DialRec {
        inner: a.layer.clone(),
        keyed: StdMutex::new(vec![]),
        plain: AtomicUsize::new(0),
        mismatch: AtomicBool::new(true),
    });
    let ma = Mesh::start(config(&a, rec.clone(), vec![b.dest]))
        .await
        .unwrap();
    let _mb = start(&b, vec![]).await;
    eventually("a dialled with the keys", || async {
        !rec.keyed.lock().unwrap().is_empty()
    })
    .await;
    let (dest, keys) = rec.keyed.lock().unwrap()[0];
    assert_eq!(dest, b.dest);
    assert_eq!(keys.reticulum_x25519, b.route.reticulum_x25519_pubkey);
    assert_eq!(keys.reticulum_ed25519, b.route.reticulum_ed25519_pubkey);
    assert_eq!(rec.plain.load(Ordering::SeqCst), 0, "no plain dial");
    eventually("the mismatch is counted as a refusal", || async {
        ma.refusal_totals().contains_key("link_identity_mismatch")
    })
    .await;
    // Backed off: not a tight loop of retries.
    let n = rec.keyed.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(rec.keyed.lock().unwrap().len() <= n + 1);
    // With the keys right it comes up.
    rec.mismatch.store(false, Ordering::SeqCst);
    eventually("attributed after the keys are right", || async {
        ma.knows_peer(&b.me)
    })
    .await;
}

/// Would catch a node that starts on a layer whose idle reaper would close a
/// healthy quiet link every cycle: start refuses it, by name, and accepts a
/// bound that covers replication's longest quiet interval.
#[tokio::test]
async fn node_start_refuses_an_idle_timeout_shorter_than_replications_quiet_interval() {
    let net = MemNet::new(92);
    let a = spec(&net, "a", 0xa1);
    let mut c = config(&a, a.layer.clone(), vec![]);
    c.driver.replicate.readvertise_max_ms = 600_000;
    c.layer_idle_timeout = Some(Duration::from_mins(5));
    assert!(matches!(
        Mesh::start(c).await,
        Err(MeshError::IdleTimeoutTooShort)
    ));
    let mut c = config(&a, a.layer.clone(), vec![]);
    c.driver.replicate.readvertise_max_ms = 600_000;
    c.layer_idle_timeout = Some(Duration::from_mins(15));
    let m = Mesh::start(c).await.unwrap();
    m.shutdown(Duration::from_secs(1)).await;
    assert_eq!(
        MeshError::IdleTimeoutTooShort.token(),
        "mesh_node_idle_timeout_too_short"
    );
}

/// Would catch a node that truncates its own hello set: 33 statements are
/// over the bound, and the start fails by name.
#[tokio::test]
async fn node_an_own_hello_set_over_the_bound_refuses_start() {
    let net = MemNet::new(11);
    let s = spec(&net, "over", 0x77);
    let mut route = s.route.clone();
    route.statements = (0..=crate::mesh::frame::MAX_HELLO_STATEMENTS)
        .map(|i| {
            let bytes = format!("stmt-{i}");
            let (statement_id, row_id) = s.store.ids_for(bytes.as_bytes()).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(bytes.as_bytes()),
            }
        })
        .collect();
    s.store.set_node_route(s.me.clone(), route);
    let r = Mesh::start(config(&s, s.layer.clone(), vec![])).await;
    assert!(matches!(r, Err(MeshError::OwnHelloSetOverBound)));
    assert_eq!(
        MeshError::OwnHelloSetOverBound.token(),
        "mesh_node_own_hello_over_bound"
    );
}

#[tokio::test]
async fn node_the_blob_plane_is_present_only_when_configured_and_starts_and_stops() {
    let net = MemNet::new(81);
    let a = spec(&net, "blob-a", 0xB1);
    let off = start(&a, vec![]).await;
    assert!(off.blobs().is_none());
    assert!(off.call().is_none());
    off.shutdown(Duration::from_secs(2)).await;

    let b = spec(&net, "blob-b", 0xB2);
    let mut cfg = config(&b, b.layer.clone(), vec![]);
    cfg.wire.blob = Some(crate::mesh::wire::blob::BlobWireConfig::default());
    let on = Mesh::start(cfg).await.unwrap();
    assert!(on.blobs().is_some());
    on.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn node_a_stranger_request_that_is_not_a_join_is_answered_with_no_confirm() {
    let net = MemNet::new(5);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.clock = Arc::new(ManualClock::new(0));
    let mb = Mesh::start(cb).await.unwrap();
    let mut cs = config(&s, s.layer.clone(), vec![]);
    cs.clock = Arc::new(ManualClock::new(0));
    let ms = Mesh::start(cs).await.unwrap();
    // The host listens for pairing events, so a join request WOULD be held.
    let _events = mb.pairing_events().expect("events taken once");
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(9, rec.clone());
    let (st, body) = ms
        .request(b.dest, &b.kid, 9, b"ping".to_vec(), Duration::from_secs(20))
        .await
        .unwrap();
    assert_eq!((st, body), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1);
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn node_a_join_request_with_no_pairing_listener_is_refused_by_name() {
    let net = MemNet::new(5);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.clock = Arc::new(ManualClock::new(0));
    let mb = Mesh::start(cb).await.unwrap();
    let mut cs = config(&s, s.layer.clone(), vec![]);
    cs.clock = Arc::new(ManualClock::new(0));
    let ms = Mesh::start(cs).await.unwrap();
    // The owner's host never takes `pairing_events()`: nobody can confirm.
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(JOIN_REQUEST_KIND, rec.clone());
    let (st, _) = ms
        .request(
            b.dest,
            &b.kid,
            JOIN_REQUEST_KIND,
            b"join".to_vec(),
            Duration::from_secs(20),
        )
        .await
        .unwrap();
    assert_eq!(st, Status::Refused(TOKEN_PAIRING_NO_LISTENER.to_owned()));
    assert!(rec.0.lock().unwrap().is_empty(), "never delivered");
    assert!(mb
        .metrics_totals()
        .keys()
        .any(|t| *t == TOKEN_PAIRING_NO_LISTENER));
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn node_a_join_request_on_an_attributed_link_is_held_until_confirm() {
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = start(&a, vec![b.dest]).await;
    let mb = start(&b, vec![a.dest]).await;
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    let mut events = mb.pairing_events().expect("taken once");
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(JOIN_REQUEST_KIND, rec.clone());
    let req = ma.request(
        b.dest,
        &b.kid,
        JOIN_REQUEST_KIND,
        b"join".to_vec(),
        Duration::from_secs(20),
    );
    let drive = async {
        let link = loop {
            match events.recv().await {
                Some(PairingEvent::Show(c)) => break c.link,
                Some(_) => {}
                None => panic!("no code shown"),
            }
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(rec.0.lock().unwrap().is_empty(), "held until the confirm");
        mb.confirm_pairing(link).await.unwrap();
    };
    let (r, ()) = tokio::join!(req, drive);
    assert_eq!(r.unwrap().0, Status::Ok);
    assert_eq!(rec.0.lock().unwrap().len(), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[path = "wire_witness_blob_direct.rs"]
mod wire_witness_blob_direct;
#[path = "wire_witness_call.rs"]
pub(crate) mod wire_witness_call;
#[path = "wire_witness_fold.rs"]
mod wire_witness_fold;
#[path = "wire_witness_onion.rs"]
mod wire_witness_onion;
#[path = "wire_witness_pacer_pairing.rs"]
mod wire_witness_pacer_pairing;
#[path = "wire_witness_restart.rs"]
mod wire_witness_restart;
#[path = "wire_witness_shutdown.rs"]
mod wire_witness_shutdown;
#[path = "wire_witness_strangers.rs"]
mod wire_witness_strangers;
#[path = "wire_witness_streams.rs"]
mod wire_witness_streams;

/// One envelope handed to the host: its id, its recipient and its bytes.
type Delivered = ([u8; 16], [u8; RECIPIENT_LEN], Vec<u8>);

/// A mailbox host that remembers what it was given.
#[derive(Default)]
struct MailLog {
    delivered: StdMutex<Vec<Delivered>>,
    outcomes: StdMutex<Vec<([u8; 16], SendOutcome)>>,
}

impl MailHost for MailLog {
    fn deliver(&self, id: [u8; 16], recipient: [u8; RECIPIENT_LEN], bytes: Arc<[u8]>) {
        self.delivered
            .lock()
            .unwrap()
            .push((id, recipient, bytes.to_vec()));
    }
    fn outcome(&self, id: [u8; 16], outcome: SendOutcome) {
        self.outcomes.lock().unwrap().push((id, outcome));
    }
    fn count(&self, _token: &'static str) {}
    fn is_forwarder(&self, _peer: &PeerRef) -> bool {
        true
    }
    fn is_carrier(&self, _peer: &PeerRef) -> bool {
        false
    }
}

#[tokio::test]
async fn node_a_sealed_envelope_goes_through_the_mailbox_and_is_delivered_once() {
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let (log_a, log_b) = (Arc::new(MailLog::default()), Arc::new(MailLog::default()));
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.mail_host = Some(log_a.clone());
    let mut cb = config(&b, b.layer.clone(), vec![a.dest]);
    cb.wire.mail_host = Some(log_b.clone());
    cb.owned = true;
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    let recipient = [0x77u8; RECIPIENT_LEN];
    mb.set_identity_recipients(vec![recipient]).unwrap();
    let id = [0x11u8; 16];
    let body: Arc<[u8]> = Arc::from(&b"sealed-envelope"[..]);
    ma.send_sealed(id, recipient, 60, SealedScope::Stranger, body)
        .unwrap();
    eventually("delivered at the recipient's node", || async {
        !log_b.delivered.lock().unwrap().is_empty()
    })
    .await;
    // Once, however long it takes to settle.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let got = log_b.delivered.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, id);
    assert_eq!(got[0].1, recipient);
    assert_eq!(got[0].2, b"sealed-envelope".to_vec());
    eventually("the sender hears an outcome", || async {
        !log_a.outcomes.lock().unwrap().is_empty()
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a blocked person whose node goes on being answered (CC 5.4.6,
/// ignore and block; CIRISEdge#1181), and a refusal they could see: a request
/// of theirs gets nothing, as from a node that is away. Once it is lifted they
/// are answered again.
#[tokio::test]
async fn node_a_request_of_a_refused_peer_gets_no_answer_until_the_refusal_is_lifted() {
    use crate::store_port::Refuses;
    let net = MemNet::new(9);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    let mb = start(&b, vec![]).await;
    let ms = start(&s, vec![]).await;
    let asked = Arc::new(Recorder(StdMutex::new(Vec::new())));
    mb.on_request(9, asked.clone());
    b.store.set_refuses(s.me.clone(), Refuses::Yes);
    let wait = Duration::from_secs(2);
    let got = ms.request(b.dest, &b.kid, 9, b"ping".to_vec(), wait).await;
    assert!(got.is_err(), "no answer at all: {got:?}");
    assert!(asked.0.lock().unwrap().is_empty(), "the handler never ran");
    assert!(totals(&mb, super::TOKEN_REQUEST_REFUSED_PEER) >= 1);
    b.store.set_refuses(s.me.clone(), Refuses::No);
    let wait = Duration::from_secs(20);
    let got = ms.request(b.dest, &b.kid, 9, b"ping".to_vec(), wait).await;
    assert_eq!(got.unwrap().0, Status::Ok);
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a blocked person who is answered because they sign the request
/// with a fresh key: it came on the link of the node that is refused.
#[tokio::test]
async fn node_a_request_on_a_refused_peers_link_gets_no_answer_whoever_signed_it() {
    use crate::store_port::Refuses;
    let net = MemNet::new(11);
    let (b, s) = (spec(&net, "b", 0xb2), spec(&net, "s", 0x5e));
    learn(&s, &b);
    learn(&b, &s);
    let mb = start(&b, vec![]).await;
    let mut cs = config(&s, s.layer.clone(), vec![b.dest]);
    cs.signer = Arc::new(FakeSigner(b"fresh".to_vec()));
    cs.own_key_record = Arc::from(&b"fresh"[..]);
    let ms = Mesh::start(cs).await.unwrap();
    eventually("attributed", || async { mb.knows_peer(&s.me) }).await;
    let asked = Arc::new(Recorder(StdMutex::new(Vec::new())));
    mb.on_request(9, asked.clone());
    let ask = |secs| {
        ms.request(
            b.dest,
            &b.kid,
            9,
            b"ping".to_vec(),
            Duration::from_secs(secs),
        )
    };
    assert_eq!(ask(20).await.unwrap().0, Status::Ok);
    {
        let got = asked.0.lock().unwrap();
        assert_eq!(got[0].sender_key_id, "fresh");
        assert_eq!(got[0].peer.as_ref(), Some(&s.me));
    }
    b.store.set_refuses(s.me.clone(), Refuses::Yes);
    // Past what one key may ask in a window, too: the door's own "busy" would
    // be an answer.
    for i in 0..super::super::request::DEFAULT_PER_LINK_PER_WINDOW + 2 {
        let got = ms
            .request(
                b.dest,
                &b.kid,
                9,
                b"ping".to_vec(),
                Duration::from_millis(400),
            )
            .await;
        assert!(got.is_err(), "no answer at all, ask {i}: {got:?}");
    }
    assert_eq!(asked.0.lock().unwrap().len(), 1, "the handler never ran");
    assert!(totals(&mb, super::TOKEN_REQUEST_REFUSED_PEER) >= 1);
    ms.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch sealed mail of a blocked person that still arrives, and a
/// refusal that reaches into a room both are in: there their messages are
/// taken (CC 3.4), and hiding them is the client's.
#[tokio::test]
async fn node_sealed_mail_of_a_refused_peer_is_taken_only_for_a_room_both_are_in() {
    use crate::store_port::{NodeStanding, Refuses, RoomMember};
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let log = Arc::new(MailLog::default());
    let mut cb = config(&b, b.layer.clone(), vec![a.dest]);
    cb.wire.mail_host = Some(log.clone());
    cb.owned = true;
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.mail_host = Some(Arc::new(MailLog::default()));
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    let (own, room_key, room) = (
        [0x77u8; RECIPIENT_LEN],
        [0x78u8; RECIPIENT_LEN],
        [0x66u8; 32],
    );
    mb.set_identity_recipients(vec![own, room_key]).unwrap();
    b.store.set_room_of_key(own, None);
    b.store.set_room_of_key(room_key, Some(room));
    for node in [&a.me, &b.me] {
        b.store.set_node_member(
            room,
            crate::store_port::peer_thumbprint(node).unwrap(),
            NodeStanding::Itself(RoomMember::Member {
                identity: "m".into(),
                verifying_key: vec![1, 2, 3],
                over: [7; 32],
            }),
        );
    }
    b.store.set_refuses(a.me.clone(), Refuses::Yes);
    let send = |n: u8, to: [u8; RECIPIENT_LEN]| {
        let body: Arc<[u8]> = Arc::from(&b"sealed"[..]);
        ma.send_sealed([n; 16], to, 60, SealedScope::Stranger, body)
            .unwrap();
    };
    let arrived = |n: u8| log.delivered.lock().unwrap().iter().any(|d| d.0 == [n; 16]);
    send(1, own);
    send(2, room_key);
    eventually("the room's message is taken", || async { arrived(2) }).await;
    eventually("the other is dropped", || async {
        totals(&mb, super::TOKEN_MAIL_REFUSED_PEER) >= 1
    })
    .await;
    assert!(!arrived(1));
    b.store.set_refuses(a.me.clone(), Refuses::No);
    send(3, own);
    eventually("taken again once lifted", || async { arrived(3) }).await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a first call's answer lost for 30 s (CIRISEdge#1164): the caller's
/// room key is claimed before the row that ties it to the caller's node is
/// here, so the claim is refused. The row lands a moment later, and a
/// `RoomBody` must get through in seconds: the running node asks again by
/// itself, with no new link and no new claim.
#[tokio::test]
async fn node_a_room_body_gets_through_soon_after_a_refused_claim_is_proven() {
    use crate::store_port::{NodeStanding, RoomMember, RowId};
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let (key, room) = ([0x77u8; RECIPIENT_LEN], [0x66u8; 32]);
    let node = crate::store_port::peer_thumbprint(&b.me).unwrap();
    a.store.set_room_of_key(key, Some(room));
    a.store.set_node_member(room, node, NodeStanding::NotMember);
    let log = Arc::new(MailLog::default());
    let mut cb = config(&b, b.layer.clone(), vec![a.dest]);
    cb.wire.mail_host = Some(log.clone());
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    mb.set_identity_recipients(vec![key]).unwrap();
    // Both dial, so for a moment there can be two links with a claim each.
    eventually_dumping("the claim is refused", &[&ma, &mb], &[&a, &b], || async {
        totals(&ma, crate::mesh::wire::mailbox::TOKEN_CLAIM_REFUSED) >= 1
    })
    .await;
    let send = |n: u8| {
        let body: Arc<[u8]> = Arc::from(&b"answered"[..]);
        ma.send_sealed([n; 16], key, 45, SealedScope::RoomBody, body)
            .unwrap();
    };
    send(1);
    eventually("no route while it is refused", || async {
        totals(&ma, crate::mesh::mailbox::TOKEN_ROOM_BODY_NO_ROUTE) == 1
    })
    .await;
    // The row lands.
    let member = RoomMember::Member {
        identity: "m".into(),
        verifying_key: vec![1, 2, 3],
        over: [7; 32],
    };
    a.store.set_node_member(
        room,
        node,
        NodeStanding::Through {
            binding: RowId([5; 32]),
            member,
            signing_key: None,
        },
    );
    ma.store_changed();
    let landed = std::time::Instant::now();
    for n in 2..=20u8 {
        send(n);
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !log.delivered.lock().unwrap().is_empty() {
            break;
        }
    }
    assert!(
        !log.delivered.lock().unwrap().is_empty(),
        "still no route {:?} after the row",
        landed.elapsed()
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A link layer that reports every link as one hop, so the shaping book
/// finds it shapeable. Everything else is the in-memory layer's.
pub(crate) struct OneHop {
    pub(crate) inner: Arc<MemLink>,
}

#[async_trait]
impl LinkLayer for OneHop {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }
    fn path_of(&self, _link: LinkHandle, _peer: [u8; 16]) -> PathKind {
        PathKind::Neighbour
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.inner.dial_with_identity(to, keys).await
    }
    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> {
        self.inner.datagram_mtu(link)
    }
    fn try_send_datagram(
        &self,
        link: LinkHandle,
        bytes: &[u8],
    ) -> Result<u32, crate::mesh::link::DatagramError> {
        self.inner.try_send_datagram(link, bytes)
    }
    fn take_datagrams(&self) -> Option<mpsc::Receiver<crate::mesh::link::Datagram>> {
        self.inner.take_datagrams()
    }
    fn link_profile(&self, link: LinkHandle) -> crate::mesh::link::LinkProfile {
        self.inner.link_profile(link)
    }
    async fn open_stream(
        &self,
        link: LinkHandle,
        options: crate::mesh::link::StreamOptions,
        meta: crate::mesh::link::StreamMeta,
    ) -> Result<Box<dyn crate::mesh::link::StreamOut>, crate::mesh::link::StreamError> {
        self.inner.open_stream(link, options, meta).await
    }
    fn set_stream_key(
        &self,
        link: LinkHandle,
        key: &[u8; 32],
    ) -> Result<(), crate::mesh::link::StreamError> {
        self.inner.set_stream_key(link, key)
    }
    fn take_streams(&self) -> Option<mpsc::Receiver<Box<dyn crate::mesh::link::StreamIn>>> {
        self.inner.take_streams()
    }
}

#[allow(clippy::unnecessary_wraps)] // the config field is an `Option`
pub(crate) fn shaping_on() -> Option<ShapingPolicy> {
    Some(ShapingPolicy {
        offers_by_default: true,
        ..ShapingPolicy::default()
    })
}

async fn shaping_pair(a_on: bool, b_on: bool) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let net = MemNet::new(5);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let la: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: a.layer.clone(),
    });
    let lb: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: b.layer.clone(),
    });
    let mut ca = config(&a, la, vec![b.dest]);
    ca.shaping = a_on.then(shaping_on).flatten();
    // A node's own key id is the thumbprint its identity reference names, as
    // in production: the bulk statement two shaping nodes send is addressed by
    // it (the default fixture's separate `kid` would make its proof fail).
    ca.own_kid = crate::store_port::peer_thumbprint(&a.me).unwrap();
    let mut cb = config(&b, lb, vec![]);
    cb.shaping = b_on.then(shaping_on).flatten();
    cb.own_kid = crate::store_port::peer_thumbprint(&b.me).unwrap();
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    (a, b, ma, mb)
}

#[tokio::test]
async fn node_two_shaping_nodes_negotiate_and_carry_a_row_in_shaped_cells() {
    let (a, b, ma, mb) = shaping_pair(true, true).await;
    eventually("both ends shaped", || async {
        ma.shaped_links() == 1 && mb.shaped_links() == 1
    })
    .await;
    put(&a, &ma, b"chat-row").await;
    eventually("b holds the row", || async { holds(&b, b"chat-row").await }).await;
    put(&b, &mb, b"answer-row").await;
    eventually("a holds the row", || async {
        holds(&a, b"answer-row").await
    })
    .await;
    assert_eq!(refusals(&ma), 0, "{:?}", ma.refusal_totals());
    assert_eq!(refusals(&mb), 0, "{:?}", mb.refusal_totals());
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn node_one_shaping_node_and_one_plain_node_exchange_rows_unshaped() {
    for (a_on, b_on) in [(true, false), (false, true)] {
        let (a, b, ma, mb) = shaping_pair(a_on, b_on).await;
        put(&a, &ma, b"row-from-a").await;
        eventually("b holds the row", || async {
            holds(&b, b"row-from-a").await
        })
        .await;
        put(&b, &mb, b"row-from-b").await;
        eventually("a holds the row", || async {
            holds(&a, b"row-from-b").await
        })
        .await;
        assert_eq!((ma.shaped_links(), mb.shaped_links()), (0, 0));
        ma.shutdown(Duration::from_secs(2)).await;
        mb.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch an accord set sent at keying on a link the dial policy then
/// closes as the duplicate: A and B dial each other, each holds an accord
/// set, and each ends with the other's, on the one surviving link.
#[tokio::test]
async fn node_a_forced_crossing_sends_the_accord_set_on_the_surviving_link() {
    let net = MemNet::new(82);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    a.store
        .set_accord_items(&[(0, b"accord:a-bundle"), (1, b"accord:a-halt")]);
    b.store
        .set_accord_items(&[(0, b"accord:b-bundle"), (1, b"accord:b-note")]);
    let with_settle = |s: &Spec, prefer| {
        let mut c = config(s, s.layer.clone(), prefer);
        c.session.crossing_settle_ms = 400;
        Mesh::start(c)
    };
    let ma = with_settle(&a, vec![b.dest]).await.unwrap();
    let mb = with_settle(&b, vec![a.dest]).await.unwrap();
    // A red run says which way the dial policy went on each node, and what
    // each store holds.
    let (both, specs) = ([&ma, &mb], [&a, &b]);
    eventually_dumping("a holds b's accord set", &both, &specs, || async {
        holds(&a, b"accord:b-bundle").await && holds(&a, b"accord:b-note").await
    })
    .await;
    eventually_dumping("b holds a's accord set", &both, &specs, || async {
        holds(&b, b"accord:a-bundle").await && holds(&b, b"accord:a-halt").await
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let dups = |m: &MeshHandle| {
        m.metrics_totals()
            .get("mesh_dial_duplicate_link")
            .copied()
            .unwrap_or(0)
    };
    assert!(dups(&ma) + dups(&mb) > 0, "no crossing happened");
    assert_eq!((ma.peers().len(), mb.peers().len()), (1, 1));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch an accord object outcome counted nowhere: Held is KEPT and
/// counts applied once (it completes by itself), only a wait or a retryable
/// refusal is tried again, and any other refusal is refused by name.
#[test]
fn node_an_accord_object_outcome_is_always_applied_retried_or_refused() {
    use crate::store_port::{RefusalName, WaitKind};
    let wait = || WaitKind::Other(Arc::from("x"));
    let r = |retryable| PutOutcome::Refused {
        name: RefusalName(Arc::from("n")),
        retryable,
    };
    assert_eq!(
        accord_object_verdict(&PutOutcome::Admitted),
        ObjectVerdict::Applied
    );
    assert_eq!(
        accord_object_verdict(&PutOutcome::AlreadyHeld),
        ObjectVerdict::Applied
    );
    assert_eq!(
        accord_object_verdict(&PutOutcome::Held { waiting_on: wait() }),
        ObjectVerdict::Applied
    );
    assert_eq!(
        accord_object_verdict(&PutOutcome::Waiting { on: wait() }),
        ObjectVerdict::Retry
    );
    assert_eq!(accord_object_verdict(&r(true)), ObjectVerdict::Retry);
    assert_eq!(accord_object_verdict(&r(false)), ObjectVerdict::Refused);
}

/// Rows over a shaped link on the in-memory store (where the audience answer
/// is Yes): several rows, the last bigger than one cell so it crosses as
/// fragments, all held at the other end with nothing refused.
///
/// The ORDER of admission at the receiver is not asserted, because
/// replication does not promise one: rows are wanted and served as a set (the
/// serve table is keyed by statement id, and classes are served in class
/// order), so rows written close together may be admitted in another order.
/// The store keeps a row that waits on another, and a reader orders chat by
/// the rows' own instants. An earlier form of this witness asserted the
/// written order and failed once in the release gate for that reason.
#[tokio::test]
async fn node_shaped_rows_with_one_bigger_than_a_cell_all_deliver() {
    let (a, b, ma, mb) = shaping_pair(true, true).await;
    eventually("both ends shaped", || async {
        ma.shaped_links() == 1 && mb.shaped_links() == 1
    })
    .await;
    let rows: Vec<Vec<u8>> = [20usize, 40, 2_000]
        .iter()
        .enumerate()
        .map(|(n, size)| format!("chat-{n}-{}", "x".repeat(*size)).into_bytes())
        .collect();
    for r in &rows {
        put(&a, &ma, r).await;
    }
    for r in &rows {
        eventually("b holds the row", || async { holds(&b, r).await }).await;
    }
    let page = b.store.since(None, 1000).await.unwrap();
    for r in &rows {
        let (id, _) = b.store.ids_for(r).unwrap();
        assert_eq!(
            page.items.iter().filter(|i| i.statement_id == id).count(),
            1,
            "each row is held exactly once"
        );
    }
    assert_eq!(refusals(&ma), 0, "{:?}", ma.refusal_totals());
    assert_eq!(refusals(&mb), 0, "{:?}", mb.refusal_totals());
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A shaped pair where A hands the shaper each row's family and size
/// (`WireConfig::row_facts`), with `a_only` making A shaped-only.
async fn row_facts_pair(a_only: bool, row_facts: bool) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let net = MemNet::new(7);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let la: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: a.layer.clone(),
    });
    let lb: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: b.layer.clone(),
    });
    let mut ca = config(&a, la, vec![b.dest]);
    ca.shaping = Some(ShapingPolicy {
        offers_by_default: true,
        shaped_only: a_only,
        ..ShapingPolicy::default()
    });
    ca.wire.row_facts = row_facts;
    // No bulk link, ever: neither end carries replication on one, as a
    // 47.0.0 pair. Left on, the two agree on it and a large row goes there.
    ca.wire.bulk_repl = false;
    let mut cb = config(&b, lb, vec![]);
    cb.shaping = shaping_on();
    // No bulk link comes up beside the shaped one.
    (ca.wire.bulk_repl, cb.wire.bulk_repl) = (false, false);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("both ends shaped", || async {
        ma.shaped_links() == 1 && mb.shaped_links() == 1
    })
    .await;
    (a, b, ma, mb)
}

/// Would catch a row over a shaped-only link's frame limit that rides it, or
/// one whose refusal ends the session: the row is refused by name at the
/// sender, never reaches the peer, and the next row crosses the same link.
#[tokio::test]
async fn node_a_row_over_the_shaped_only_limit_is_refused_by_name_and_the_session_continues() {
    let (a, b, ma, mb) = row_facts_pair(true, true).await;
    let big = format!("big-{}", "x".repeat(70_000)).into_bytes();
    put(&a, &ma, &big).await;
    eventually_dumping("a refused it by name", &[&ma, &mb], &[&a, &b], || async {
        ma.refusal_totals()
            .get("mesh_plane_refused_frame_limit")
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;
    put(&a, &ma, b"small-row-after").await;
    eventually("b holds the small row", || async {
        holds(&b, b"small-row-after").await
    })
    .await;
    assert!(!holds(&b, &big).await, "the refused row never crossed");
    assert!(
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me),
        "the link stayed"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a pair with no bulk link that treats files other than as a
/// 47.0.0 pair does (CC 5.3, kernel 0.6.7): with the plane rule on and no bulk
/// link a file's row rides the shaped link like any row, and a row over
/// 64 KiB by its encoded length is refused by the plane rule's name and not
/// sent (a file's row carries no bytes over 16 KiB, so it is never that large;
/// its bytes are refused where they are fetched).
#[tokio::test]
async fn node_with_no_bulk_link_a_small_file_rides_shaped_and_a_row_over_64_kib_is_refused_by_name()
{
    let (a, b, ma, mb) = row_facts_pair(false, true).await;
    let small = b"file-row-bytes".to_vec();
    let large = format!("file-large-{}", "x".repeat(70_000)).into_bytes();
    for f in [&small, &large] {
        let (id, _) = a.store.ids_for(f).unwrap();
        a.store.set_family_of_statement(id, "file:v1");
    }
    put(&a, &ma, &small).await;
    put(&a, &ma, &large).await;
    eventually("b holds the small file row", || async {
        holds(&b, &small).await
    })
    .await;
    eventually_dumping(
        "the large one is refused by name",
        &[&ma, &mb],
        &[&a, &b],
        || async {
            ma.refusal_totals()
                .get("mesh_plane_refused_no_bulk_link")
                .copied()
                .unwrap_or(0)
                >= 1
        },
    )
    .await;
    // Long enough for a second link to come up and carry it, if one could.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !holds(&b, &large).await,
        "a row over 64 KiB never crosses shaped"
    );
    assert_eq!(ma.metrics_totals().get("mesh_media_link_up"), None);
    assert_eq!(refused(&ma, "mesh_shape_file_too_large"), 0);
    assert_eq!(
        ma.refusal_totals()
            .get("mesh_wire_shape_needs_unshaped_link")
            .copied()
            .unwrap_or(0),
        0
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A shaped pair where each end says whether it carries replication on the
/// bulk link (`a_bulk`, `b_bulk`; an end with it off is a 47.0.0 end: it has no
/// handler for the bulk statement and runs no bulk session), whether A is
/// shaped-only, and whether the plane rule runs on A's rows.
#[allow(clippy::fn_params_excessive_bools)]
async fn bulk_pair(
    a_bulk: bool,
    b_bulk: bool,
    a_only: bool,
    row_facts: bool,
    blobs: bool,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
    bulk_pair_full(a_bulk, b_bulk, a_only, row_facts, blobs, true).await
}

/// [`bulk_pair`], and whether the nodes' request proofs are good: with `signs`
/// false no bulk statement is ever answered (its proof is refused), so the
/// agreement stays pending and is retried, never declined.
#[allow(clippy::fn_params_excessive_bools)]
async fn bulk_pair_full(
    a_bulk: bool,
    b_bulk: bool,
    a_only: bool,
    row_facts: bool,
    blobs: bool,
    signs: bool,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let net = MemNet::new(8);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let la: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: a.layer.clone(),
    });
    let lb: Arc<dyn LinkLayer> = Arc::new(OneHop {
        inner: b.layer.clone(),
    });
    let mut ca = config(&a, la, vec![b.dest]);
    ca.shaping = Some(ShapingPolicy {
        offers_by_default: true,
        shaped_only: a_only,
        ..ShapingPolicy::default()
    });
    // A node's own key id is the thumbprint its identity reference names, as
    // it is in production: the bulk statement is addressed by it.
    ca.own_kid = crate::store_port::peer_thumbprint(&a.me).unwrap();
    ca.wire.row_facts = row_facts;
    ca.wire.bulk_repl = a_bulk;
    if !signs {
        ca.signer = Arc::new(BadSigner);
    }
    ca.wire.blob = blobs.then(crate::mesh::wire::blob::BlobWireConfig::default);
    let mut cb = config(&b, lb, vec![]);
    cb.shaping = shaping_on();
    cb.own_kid = crate::store_port::peer_thumbprint(&b.me).unwrap();
    cb.wire.row_facts = row_facts;
    cb.wire.bulk_repl = b_bulk;
    if !signs {
        cb.signer = Arc::new(BadSigner);
    }
    cb.wire.blob = blobs.then(crate::mesh::wire::blob::BlobWireConfig::default);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("both ends shaped", || async {
        ma.shaped_links() == 1 && mb.shaped_links() == 1
    })
    .await;
    (a, b, ma, mb)
}

fn totals(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

fn refused(m: &MeshHandle, token: &str) -> u64 {
    m.refusal_totals().get(token).copied().unwrap_or(0)
}

/// Would catch a file that has no path to an offering peer: two nodes that
/// both carry replication on the bulk link agree, the lower destination dials
/// the bulk link, and a file row (a family the kernel puts on the bulk plane)
/// over 64 KiB, which the shaped link can never carry, arrives there.
#[tokio::test]
async fn node_a_file_row_rides_the_bulk_link_end_to_end() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, false).await;
    eventually_dumping(
        "the bulk link is up at both ends",
        &[&ma, &mb],
        &[&a, &b],
        || async {
            totals(&ma, "mesh_bulk_repl_started") >= 1 && totals(&mb, "mesh_bulk_repl_started") >= 1
        },
    )
    .await;
    let file = format!("file-large-{}", "y".repeat(70_000)).into_bytes();
    let (id, _) = a.store.ids_for(&file).unwrap();
    a.store.set_family_of_statement(id, "file:v1");
    put(&a, &ma, &file).await;
    eventually_dumping(
        "b holds the large file row",
        &[&ma, &mb],
        &[&a, &b],
        || async { holds(&b, &file).await },
    )
    .await;
    // It did not cross the shaped link: nothing was refused there, and the
    // shaped link is still the only identity link.
    assert_eq!(refused(&ma, "mesh_shape_file_too_large"), 0);
    assert_eq!(refused(&ma, "mesh_wire_shape_needs_unshaped_link"), 0);
    assert_eq!((ma.peers().len(), mb.peers().len()), (1, 1));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a large row of a family the kernel does not list advertised by
/// the identity session: between two offering nodes with a bulk link up, a
/// non-file row over 64 KiB by its encoded length (the feed item's `size`)
/// goes to the bulk session, arrives, and is counted as served on the bulk
/// link; nothing is refused.
#[tokio::test]
async fn node_a_large_non_file_row_rides_the_bulk_session_between_an_offering_pair() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, false).await;
    eventually_dumping(
        "the bulk link is up at both ends",
        &[&ma, &mb],
        &[&a, &b],
        || async {
            totals(&ma, "mesh_bulk_repl_started") >= 1 && totals(&mb, "mesh_bulk_repl_started") >= 1
        },
    )
    .await;
    let row = format!("scores-large-{}", "w".repeat(70_000)).into_bytes();
    let (id, _) = a.store.ids_for(&row).unwrap();
    a.store.set_family_of_statement(id, "scores:test");
    put(&a, &ma, &row).await;
    eventually_dumping("b holds the large row", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, &row).await
    })
    .await;
    assert!(
        totals(&ma, "mesh_bulk_row_served") >= 1,
        "served on the bulk link"
    );
    assert_eq!(refused(&ma, "mesh_plane_refused_no_bulk_link"), 0);
    assert_eq!(refused(&ma, "mesh_wire_shape_needs_unshaped_link"), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a lost or doubled row when the bulk link drops: the link is
/// closed while file rows cross; every row ends up held at B exactly once
/// (the identity session carries what the bulk session had not, and the bulk
/// link comes back), and the drop was seen by name.
#[tokio::test]
async fn node_the_bulk_link_dropping_loses_and_duplicates_no_row() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, false).await;
    eventually_dumping("the bulk link is up", &[&ma, &mb], &[&a, &b], || async {
        totals(&ma, "mesh_bulk_repl_started") >= 1 && ma.media_links() == 1
    })
    .await;
    let rows: Vec<Vec<u8>> = (0..12)
        .map(|n| format!("file-{n}-{}", "z".repeat(1_500)).into_bytes())
        .collect();
    for r in &rows {
        let (id, _) = a.store.ids_for(r).unwrap();
        a.store.set_family_of_statement(id, "file:v1");
    }
    for r in &rows[..6] {
        put(&a, &ma, r).await;
    }
    // The bulk link goes away with rows in flight.
    let links: Vec<LinkHandle> = ma
        .sh
        .media
        .lock()
        .unwrap()
        .entries()
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    for l in links {
        ma.sh.layer.close(l).await;
    }
    for r in &rows[6..] {
        put(&a, &ma, r).await;
    }
    for r in &rows {
        eventually_dumping("b holds the row", &[&ma, &mb], &[&a, &b], || async {
            holds(&b, r).await
        })
        .await;
    }
    let page = b.store.since(None, 1000).await.unwrap();
    for r in &rows {
        let (id, _) = b.store.ids_for(r).unwrap();
        assert_eq!(
            page.items.iter().filter(|i| i.statement_id == id).count(),
            1,
            "each row is held exactly once"
        );
    }
    assert!(
        totals(&ma, "mesh_bulk_repl_ended") >= 1,
        "the drop was seen"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node with two peers, a bulk link to each, and 300 rows that both hold. The bulk link to
/// one of them goes and is back at once, three times. The sessions with the other peer go on
/// where they were. Of those with this one only the bulk session offers again what its short
/// link may have lost.
///
/// Would catch: a bulk link that goes or comes, for which each session with each peer reads
/// its whole feed again (#1060). The transport closes an unused one every quarter of an hour,
/// so on a seat with many peers that never ended.
#[tokio::test]
async fn node_a_bulk_link_that_goes_and_comes_walks_no_feed() {
    let net = MemNet::new(8);
    let three = [("a", 0xa1), ("b", 0xb2), ("c", 0xc3)].map(|(n, seed)| spec(&net, n, seed));
    for x in &three {
        for y in three.iter().filter(|y| y.me != x.me) {
            learn(x, y);
        }
    }
    let [a, b, c] = &three;
    let rows: Vec<Vec<u8>> = (0..300).map(|n| format!("row-{n}").into_bytes()).collect();
    for r in &rows {
        a.store.put(Arc::from(r.as_slice()), None).await.unwrap();
    }
    let mut on = Vec::new();
    for (s, dials) in [(a, vec![b.dest, c.dest]), (b, vec![]), (c, vec![])] {
        let layer: Arc<dyn LinkLayer> = Arc::new(OneHop {
            inner: s.layer.clone(),
        });
        let mut cfg = config(s, layer, dials);
        cfg.shaping = shaping_on();
        cfg.own_kid = crate::store_port::peer_thumbprint(&s.me).unwrap();
        cfg.wire.row_facts = true;
        cfg.wire.bulk_repl = true;
        // No repeats on a timer: only what the links do counts.
        cfg.driver.replicate.readvertise_ms = 3_600_000;
        on.push(Mesh::start(cfg).await.unwrap());
    }
    let ma = &on[0];
    eventually("two bulk sessions, and both hold every row", || async {
        let mut held = totals(ma, "mesh_bulk_repl_started") >= 2 && ma.media_links() == 2;
        for r in &rows {
            held = held && holds(b, r).await && holds(c, r).await;
        }
        held
    })
    .await;
    // One that closes sooner counts as refused, and is not dialled again at once.
    let stands = Duration::from_millis(MEDIA_EARLY_CLOSE_MS + 1_000);
    tokio::time::sleep(stands).await;
    let rewinds = |p: &Spec| -> u64 {
        let of = scoped(ma, "mesh_advertise_rewind");
        let its = of.iter().filter(|(s, _)| *s == Scope::Peer(p.me.clone()));
        its.map(|(_, n)| n).sum()
    };
    let (of_b, of_c, pages) = (rewinds(b), rewinds(c), a.store.feed_reads());
    for _ in 0..3 {
        let started = totals(ma, "mesh_bulk_repl_started");
        let to_b = ma.sh.media.lock().unwrap().link_to(&b.dest).unwrap();
        ma.sh.layer.close(to_b).await;
        eventually("the bulk link is back", || async {
            totals(ma, "mesh_bulk_repl_started") > started && ma.media_links() == 2
        })
        .await;
        tokio::time::sleep(stands).await;
    }
    let (of_b, of_c) = (rewinds(b) - of_b, rewinds(c) - of_c);
    let pages = a.store.feed_reads() - pages;
    println!("back to the start: {of_b} with b, {of_c} with c; {pages} pages read");
    assert_eq!(of_c, 0, "nothing happened to its links");
    assert!(of_b <= 6, "once or twice for each new link: {of_b}");
    assert_eq!(totals(ma, TOKEN_BULK_GIVEN_BACK), 0);
    for m in on {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a bulk link opened toward a peer that asks for shaping: a pair
/// with a shaped-only end is not an offering pair, so no bulk statement is
/// sent, no bulk link is dialled and no bulk session runs.
#[tokio::test]
async fn node_a_shaped_only_pair_never_opens_a_bulk_session() {
    let (_a, _b, ma, mb) = bulk_pair(true, true, true, true, false).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(totals(&ma, "mesh_bulk_not_offering") >= 1);
    for m in [&ma, &mb] {
        assert_eq!(m.media_links(), 0);
        assert_eq!(totals(m, "mesh_bulk_repl_started"), 0);
        assert_eq!(totals(m, "mesh_bulk_dial_started"), 0);
        assert_eq!(totals(m, "mesh_bulk_agreed"), 0);
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a 47.0.0 peer broken by a newer one (CC 5.3): B speaks only v1
/// (it has no bulk statement handler), so A's statement is declined by name,
/// no plane-1 link opens, nothing is sent on one, the shaped link keeps
/// working, a small file row rides it as it did, and a row over 64 KiB toward
/// B is refused by the plane rule's name and not sent.
#[tokio::test]
async fn node_a_v1_only_peer_keeps_its_shaped_link_and_gets_no_bulk_rows() {
    let (a, b, ma, mb) = bulk_pair(true, false, false, true, false).await;
    eventually_dumping("a read the decline", &[&ma, &mb], &[&a, &b], || async {
        totals(&ma, "mesh_bulk_declined") >= 1
    })
    .await;
    let small = b"file-small".to_vec();
    let large = format!("file-large-{}", "w".repeat(70_000)).into_bytes();
    for f in [&small, &large] {
        let (id, _) = a.store.ids_for(f).unwrap();
        a.store.set_family_of_statement(id, "file:v1");
    }
    put(&a, &ma, &small).await;
    put(&a, &ma, &large).await;
    eventually_dumping(
        "b holds the small file row",
        &[&ma, &mb],
        &[&a, &b],
        || async { holds(&b, &small).await },
    )
    .await;
    eventually_dumping(
        "the large row is refused by name",
        &[&ma, &mb],
        &[&a, &b],
        || async { refused(&ma, "mesh_plane_refused_no_bulk_link") >= 1 },
    )
    .await;
    assert!(!holds(&b, &large).await);
    for m in [&ma, &mb] {
        assert_eq!(m.media_links(), 0);
        assert_eq!(totals(m, "mesh_bulk_repl_started"), 0);
        assert_eq!(refused(m, "mesh_peer_media_plane_frame"), 0);
    }
    assert_eq!(ma.shaped_links(), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a `No` that holds for the whole link: A holds rows B may not
/// receive; a membership row (class 1) then lands on A and B's audience
/// widens; B ends up holding the rows with the same link, because the
/// repeating pass is an hour away and only the re-ask can have sent them.
#[tokio::test]
async fn node_rows_withheld_from_a_peer_are_sent_when_a_membership_row_widens_its_audience() {
    let net = MemNet::new(11);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let slow = ReplicateConfig {
        readvertise_ms: 3_600_000,
        readvertise_max_ms: 3_600_000,
        reask_min_interval_ms: 50,
        ..fast()
    };
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.driver = driver_cfg(60_000, slow.clone());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.driver = driver_cfg(60_000, slow);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;

    // Rows for A alone: B is outside the audience.
    let only_a: BTreeSet<PeerRef> = [a.me.clone()].into_iter().collect();
    for name in [&b"room-row-1"[..], &b"room-row-2"[..]] {
        let (_, row) = a.store.ids_for(name).unwrap();
        a.store.set_audience(row, Audience::Keys(only_a.clone()));
    }
    put(&a, &ma, b"room-row-1").await;
    put(&a, &ma, b"room-row-2").await;
    // The node's own route row is withheld too: wait for it and both rows.
    eventually_dumping("a withheld both rows", &[&ma, &mb], &[&a, &b], || async {
        ma.metrics_totals()
            .get("mesh_advertise_withheld")
            .copied()
            .unwrap_or(0)
            >= 3
    })
    .await;
    assert!(!holds(&b, b"room-row-1").await && !holds(&b, b"room-row-2").await);

    // B joins the room: its audience widens, and a membership row (class 1)
    // lands on A.
    let both: BTreeSet<PeerRef> = [a.me.clone(), b.me.clone()].into_iter().collect();
    for name in [&b"room-row-1"[..], &b"room-row-2"[..]] {
        let (_, row) = a.store.ids_for(name).unwrap();
        a.store.set_audience(row, Audience::Keys(both.clone()));
    }
    let (member_id, _) = a.store.ids_for(b"membership-row").unwrap();
    a.store.set_class_of_statement(member_id, 1);
    put(&a, &ma, b"membership-row").await;

    eventually_dumping("b holds both rows", &[&ma, &mb], &[&a, &b], || async {
        holds(&b, b"room-row-1").await && holds(&b, b"room-row-2").await
    })
    .await;
    let m = ma.metrics_totals();
    assert!(
        m.get("mesh_advertise_reask_yes").copied().unwrap_or(0) >= 2,
        "{m:?}"
    );
    assert!(ma.knows_peer(&b.me), "the link was never dropped");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a re-ask that only a new class 0 or 1 feed item can start: here
/// the audience widens on A with NO new row at all (a further voice on a held
/// statement concluding looks like this), and the host's `store_changed`
/// wake alone must send the withheld rows. The repeating pass is an hour away.
#[tokio::test]
async fn node_a_wake_alone_sends_rows_withheld_when_the_audience_widens_with_no_new_row() {
    let net = MemNet::new(12);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    let withheld = |m: &MeshHandle| {
        m.metrics_totals()
            .get("mesh_advertise_withheld")
            .copied()
            .unwrap_or(0)
    };
    learn(&a, &b);
    learn(&b, &a);
    let slow = ReplicateConfig {
        readvertise_ms: 3_600_000,
        readvertise_max_ms: 3_600_000,
        reask_min_interval_ms: 50,
        ..fast()
    };
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.driver = driver_cfg(20, slow.clone());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.driver = driver_cfg(20, slow);
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;

    // Only the node's own route row is withheld so far: wait for it, so the
    // count after the put is the flip row's.
    eventually("a withheld its route row", || async { withheld(&ma) >= 1 }).await;
    let only_a: BTreeSet<PeerRef> = [a.me.clone()].into_iter().collect();
    let (_, row) = a.store.ids_for(b"flip-row").unwrap();
    a.store.set_audience(row, Audience::Keys(only_a));
    put(&a, &ma, b"flip-row").await;
    eventually("a withheld the flip row", || async { withheld(&ma) >= 2 }).await;
    assert!(!holds(&b, b"flip-row").await);
    let windows = |m: &MeshHandle| {
        m.metrics_totals()
            .get("mesh_accord_window_opened")
            .copied()
            .unwrap_or(0)
    };
    let links_before = windows(&ma);

    // The answer flips to Yes; the only signal is the host's wake.
    let both: BTreeSet<PeerRef> = [a.me.clone(), b.me.clone()].into_iter().collect();
    a.store.set_audience(row, Audience::Keys(both));
    ma.store_changed();
    for _ in 0..600 {
        if holds(&b, b"flip-row").await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        holds(&b, b"flip-row").await,
        "b never held the row: {:?}",
        ma.metrics_totals()
    );
    // On the same link only the re-ask can have sent it (a new link walks the
    // feed afresh and would send it without one).
    let m = ma.metrics_totals();
    if windows(&ma) == links_before {
        assert!(
            m.get("mesh_advertise_reask_yes").copied().unwrap_or(0) >= 1,
            "{m:?}"
        );
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A provisional media link is kept only with an attributed identity link,
/// once per peer, and within the bound; the refusals come in that order.
#[test]
fn provisional_media_refusals_are_three_and_ordered() {
    use super::provisional_refusal as r;
    assert_eq!(r(true, false, 0, 8), None);
    assert_eq!(r(true, false, 7, 8), None, "one below the bound is kept");
    assert_eq!(
        r(false, false, 0, 8),
        Some("mesh_media_refused_no_identity_link")
    );
    assert_eq!(
        r(true, true, 0, 8),
        Some("mesh_media_refused_provisional_peer")
    );
    assert_eq!(
        r(true, false, 8, 8),
        Some("mesh_media_refused_provisional_full")
    );
    // Over several at once the first of the three names it.
    assert_eq!(
        r(false, true, 9, 8),
        Some("mesh_media_refused_no_identity_link")
    );
    assert_eq!(
        r(true, true, 9, 8),
        Some("mesh_media_refused_provisional_peer")
    );
    assert_eq!(
        r(true, false, 1, 0),
        Some("mesh_media_refused_provisional_full")
    );
}

/// Two nodes that never exchanged contacts and are both unannounced: the
/// dialled end sends no plain Hello (its route is for its dialler only), the
/// dialler has no route for it, so neither end can start a handshake. Each
/// end dials the other once, names its two deadlines (no route at the
/// dialling end, dialler silent at the dialled end), holds the destination,
/// and dials no more: no timer redials it. A route landing in the store (the
/// derived reading's "something changes") lets the link key.
#[tokio::test]
async fn node_two_unannounced_strangers_dial_once_name_the_cause_hold_and_key_when_a_record_lands()
{
    let net = MemNet::new(21);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    let timeout = |s: &Spec, prefer: Vec<[u8; 16]>| {
        let mut c = config(s, s.layer.clone(), prefer);
        c.announced = false;
        c.session.handshake_timeout_ms = 300;
        c
    };
    let ma = Mesh::start(timeout(&a, vec![])).await.unwrap();
    let mb = Mesh::start(timeout(&b, vec![])).await.unwrap();
    let count = |m: &MeshHandle, t: &str| m.metrics_totals().get(t).copied().unwrap_or(0);
    // Whichever end's deadline fires first closes the link, so how many
    // deadlines each end counts is not fixed; that each end holds the other is.
    // The whole named outcome at both ends: the close of one end reaches the
    // other asynchronously, so the hold and both causes are awaited together.
    let outcome = || {
        [&ma, &mb].iter().all(|m| {
            count(m, "mesh_node_dial_held_no_anchor") >= 1
                && count(m, "mesh_peer_handshake_timeout_no_route") >= 1
                && count(m, "mesh_peer_handshake_timeout_dialler_silent") >= 1
        })
    };
    for _ in 0..600 {
        if outcome() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        outcome(),
        "A: {:?} B: {:?}",
        ma.metrics_totals(),
        mb.metrics_totals()
    );
    for m in [&ma, &mb] {
        assert_eq!(count(m, "mesh_peer_handshake_timeout_no_route"), 1);
        assert_eq!(count(m, "mesh_peer_handshake_timeout_dialler_silent"), 1);
        assert_eq!(count(m, "mesh_node_dial_held_no_anchor"), 1);
        assert_eq!(count(m, "mesh_peer_promotion_timeout"), 0);
        assert_eq!(count(m, "mesh_peer_no_route_after_hello"), 0);
    }
    // No timer redials: the window is far longer than the redial backoff
    // (50 to 200 ms) plus a deadline (300 ms).
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        for m in [&ma, &mb] {
            assert_eq!(
                count(m, "mesh_node_dial_started"),
                1,
                "{:?}",
                m.metrics_totals()
            );
        }
    }
    assert!(!ma.knows_peer(&b.me) && !mb.knows_peer(&a.me));

    // A record lands: the hold ends, the dial is tried again and keys.
    know(&a, &b);
    know(&b, &a);
    ma.store_changed();
    mb.store_changed();
    eventually(
        "the link keys once each holds the other's route",
        || async { ma.knows_peer(&b.me) && mb.knows_peer(&a.me) },
    )
    .await;
    assert!(
        count(&ma, "mesh_node_dial_held_released") >= 1
            || count(&mb, "mesh_node_dial_held_released") >= 1
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The identity link of `m` to a peer: the link a bulk statement goes on.
fn identity_link(m: &MeshHandle) -> LinkHandle {
    let g = m.sh.lock();
    *g.links
        .iter()
        .find(|(_, i)| i.plane == 0 && matches!(i.state, LinkState::Attributed { .. }))
        .map(|(l, _)| l)
        .expect("an attributed identity link")
}

/// Would catch a shaped-only node that carries the bulk plane: it refuses a
/// received bulk statement with a specific name (not `no_handler`), the link
/// stays up and shaped, and a requester that reads that name counts a final
/// decline by name. Neither end dials or runs a bulk session.
#[tokio::test]
async fn node_a_shaped_only_node_refuses_the_bulk_statement_by_name_and_the_link_stays() {
    use crate::mesh::bulk::{BULK_STATEMENT_KIND, BULK_STATEMENT_V1};
    let (a, b, ma, mb) = bulk_pair(true, true, true, true, false).await;
    // B asks A directly (B's own probe is skipped: one end is shaped-only).
    let kid_a = crate::store_port::peer_thumbprint(&a.me).unwrap();
    let (st, _) = mb
        .request(
            a.dest,
            &kid_a,
            BULK_STATEMENT_KIND,
            BULK_STATEMENT_V1.to_vec(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(st, Status::Refused("bulk_refused_shaped_only".to_owned()));
    assert_eq!(totals(&ma, "mesh_bulk_refused_shaped_only"), 1);
    // The requester's own path reads the same name as a final decline.
    super::probe_bulk(Arc::clone(&mb.sh), identity_link(&mb)).await;
    assert_eq!(totals(&mb, "mesh_bulk_declined_shaped_only"), 1);
    assert_eq!(
        totals(&mb, "mesh_bulk_declined"),
        0,
        "not read as no_handler"
    );
    assert_eq!((ma.shaped_links(), mb.shaped_links()), (1, 1), "link stays");
    for m in [&ma, &mb] {
        assert_eq!(m.media_links(), 0);
        assert_eq!(totals(m, "mesh_bulk_repl_started"), 0);
        assert_eq!(totals(m, "mesh_bulk_dial_started"), 0);
    }
    let _ = b;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a file's ROW refused on a shaped link by its file's size
/// (kernel 0.6.7): toward or from a shaped-only end a file's row crosses as any
/// row does, whatever the file, and nothing is refused
/// `mesh_shape_file_too_large` (only the bytes of a file over 16 KiB are, where
/// they are fetched: the blob tests).
#[tokio::test]
async fn node_a_file_row_crosses_a_shaped_only_link_as_a_row_whatever_the_file() {
    let (a, b, ma, mb) = bulk_pair(true, true, true, true, false).await;
    let small = |who: &str| format!("file-small-{who}-{}", "s".repeat(10_000)).into_bytes();
    let large = |who: &str| format!("file-large-{who}-{}", "l".repeat(20_000)).into_bytes();
    for (spec, f) in [
        (&a, small("a")),
        (&a, large("a")),
        (&b, small("b")),
        (&b, large("b")),
    ] {
        let (id, _) = spec.store.ids_for(&f).unwrap();
        spec.store.set_family_of_statement(id, "file:v1");
    }
    put(&a, &ma, &small("a")).await;
    put(&b, &mb, &small("b")).await;
    put(&a, &ma, &large("a")).await;
    put(&b, &mb, &large("b")).await;
    eventually("every file row crosses as a row", || async {
        holds(&b, &small("a")).await
            && holds(&a, &small("b")).await
            && holds(&b, &large("a")).await
            && holds(&a, &large("b")).await
    })
    .await;
    assert_eq!(refused(&ma, "mesh_shape_file_too_large"), 0);
    assert_eq!(refused(&mb, "mesh_shape_file_too_large"), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a file row over 16 KiB refused toward an offering peer that did
/// not agree to BULK (a v1-only peer) by its file's size (kernel 0.6.7): its row
/// crosses the shaped link as any row does, a 12 KiB one too.
#[tokio::test]
async fn node_with_bulk_declined_a_20_kib_file_row_crosses_as_a_row() {
    let (a, b, ma, mb) = bulk_pair(true, false, false, true, false).await;
    eventually("a read the decline", || async {
        totals(&ma, "mesh_bulk_declined") >= 1
    })
    .await;
    let small = format!("file-12k-{}", "s".repeat(12_000)).into_bytes();
    let large = format!("file-20k-{}", "l".repeat(20_000)).into_bytes();
    for f in [&small, &large] {
        let (id, _) = a.store.ids_for(f).unwrap();
        a.store.set_family_of_statement(id, "file:v1");
    }
    put(&a, &ma, &small).await;
    put(&a, &ma, &large).await;
    eventually("both file rows cross the shaped link", || async {
        holds(&b, &small).await && holds(&b, &large).await
    })
    .await;
    assert_eq!(refused(&ma, "mesh_shape_file_too_large"), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a chat or file row that rides the shaped link between two
/// offering nodes with the bulk link up: both arrive, small as they are, and
/// the rows the identity session served do not move for them: they crossed on
/// the bulk session.
#[tokio::test]
async fn node_small_chat_and_file_rows_between_offering_nodes_ride_the_bulk_link() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, false).await;
    eventually("the bulk session runs at both ends", || async {
        totals(&ma, "mesh_bulk_repl_started") >= 1 && totals(&mb, "mesh_bulk_repl_started") >= 1
    })
    .await;
    // Let what the nodes exchange on their own settle, then read the counters.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let identity_served = |m: &MeshHandle| {
        totals(m, "mesh_row_served").saturating_sub(totals(m, "mesh_bulk_row_served"))
    };
    let before = (identity_served(&ma), totals(&ma, "mesh_bulk_row_served"));
    let chat = b"chat-small-row".to_vec();
    let file = b"file-small-row".to_vec();
    for (bytes, fam) in [(&chat, "chat:message:v1"), (&file, "file:v1")] {
        let (id, _) = a.store.ids_for(bytes).unwrap();
        a.store.set_family_of_statement(id, fam);
        put(&a, &ma, bytes).await;
    }
    eventually("b holds both small rows", || async {
        holds(&b, &chat).await && holds(&b, &file).await
    })
    .await;
    assert!(totals(&ma, "mesh_bulk_row_served") >= before.1 + 2);
    assert_eq!(
        identity_served(&ma),
        before.0,
        "the shaped link's row counter did not move for them"
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// First contact with an ANNOUNCED node reached with no route held keys by
/// the plain Hello and holds nothing: the gate never applies to it.
#[tokio::test]
async fn node_first_contact_with_an_announced_node_keys_and_holds_nothing() {
    let net = MemNet::new(22);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(config(&b, b.layer.clone(), vec![]))
        .await
        .unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    for m in [&ma, &mb] {
        let t = m.metrics_totals();
        assert_eq!(
            t.get("mesh_node_dial_held_no_anchor").copied().unwrap_or(0),
            0
        );
        assert_eq!(
            t.get("mesh_peer_handshake_timeout").copied().unwrap_or(0),
            0
        );
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The hold is long and growing, never permanent: a held stranger is not
/// dialled by an announce heard before its delay, and is dialled again by one
/// heard after it; the next no-anchor outcome is held again. Time is the
/// injected clock, moved by the test; no real wait is longer than a poll.
#[tokio::test]
async fn node_a_held_stranger_is_dialled_again_only_by_an_announce_after_its_delay() {
    let net = MemNet::new(23);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    let clock = Arc::new(ManualClock::new(0));
    let cfg = |s: &Spec| {
        let mut c = config(s, s.layer.clone(), vec![]);
        c.announced = false;
        c.session.handshake_timeout_ms = 300;
        c.clock = clock.clone();
        c.dialer.announce_every_ms = 5_000;
        c.dialer.announce_min_gap_ms = 0;
        c
    };
    let ma = Mesh::start(cfg(&a)).await.unwrap();
    let mb = Mesh::start(cfg(&b)).await.unwrap();
    let count = |m: &MeshHandle, t: &str| m.metrics_totals().get(t).copied().unwrap_or(0);
    let held = |n: u64| {
        let (ma, mb, clock) = (&ma, &mb, &clock);
        async move {
            [ma, mb].iter().all(|m| {
                m.metrics_totals()
                    .get("mesh_node_dial_held_no_anchor")
                    .copied()
                    .unwrap_or(0)
                    >= n
            }) || {
                clock.advance(400);
                false
            }
        }
    };
    // Past the handshake deadline: both ends held the other once.
    eventually("held once", || held(1)).await;
    for m in [&ma, &mb] {
        assert_eq!(count(m, "mesh_node_dial_started"), 1);
    }
    // 10 s later (inside the 48 to 72 s delay) the periodic announces are
    // heard: nothing is dialled.
    clock.advance(10_000);
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        for m in [&ma, &mb] {
            assert_eq!(count(m, "mesh_node_dial_started"), 1);
        }
    }
    // Past the delay: the next announce heard dials once more.
    clock.advance(80_000);
    eventually("dialled again", || async {
        count(&ma, "mesh_node_dial_started") >= 2 && count(&mb, "mesh_node_dial_started") >= 2
    })
    .await;
    // Both dials are of a destination only heard announcing, and the second
    // read nothing: the store did not change between them, so the answer the
    // first dial read (no route) was kept.
    eventually("the second dial took the kept answer", || async {
        count(&ma, "mesh_node_dial_keys_memo") >= 1 && count(&mb, "mesh_node_dial_keys_memo") >= 1
    })
    .await;
    for m in [&ma, &mb] {
        assert!(count(m, "mesh_node_dial_heard_announce") >= 2);
        assert_eq!(count(m, "mesh_node_dial_keys_read"), 1);
        assert_eq!(count(m, "mesh_node_dial_preferred"), 0);
        assert_eq!(count(m, "mesh_node_dial_wanted"), 0);
    }
    // That dial times out as well and is held again, for twice as long.
    eventually("held twice", || held(2)).await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Both ends dial each other at once with nothing settling the crossing (the
/// harness session config settles none): the duplicate rule closes one link,
/// a session may have started on it and then ends. Each end must end with
/// exactly one LIVE replication session (started minus ended), and rows
/// written at either end must reach the other.
#[tokio::test]
async fn node_crossed_dials_leave_one_live_session_per_end_and_rows_cross() {
    let net = MemNet::new(24);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(config(&b, b.layer.clone(), vec![a.dest]))
        .await
        .unwrap();
    let live = |m: &MeshHandle| {
        let t = m.metrics_totals();
        let n = |k: &str| t.get(k).copied().unwrap_or(0);
        n("mesh_node_repl_started").saturating_sub(n("mesh_node_repl_ended"))
    };
    eventually("one live session at each end", || async {
        live(&ma) == 1 && live(&mb) == 1
    })
    .await;
    put(&a, &ma, b"crossed-from-a").await;
    put(&b, &mb, b"crossed-from-b").await;
    eventually("rows cross both ways", || async {
        holds(&b, b"crossed-from-a").await && holds(&a, b"crossed-from-b").await
    })
    .await;
    assert_eq!(live(&ma), 1, "{:?}", ma.metrics_totals());
    assert_eq!(live(&mb), 1, "{:?}", mb.metrics_totals());
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a named cause that is only counted when the end's OWN deadline
/// closes the link: here A's deadline (1 s) always fires before B's (1.5 s), so
/// at B both links are closed by the far end, and B must still count each
/// cause once (no route at its dialler link, dialler silent at its dialled
/// link), and both ends hold the other.
#[tokio::test]
async fn node_a_cause_is_counted_when_the_far_end_closes_first() {
    let net = MemNet::new(25);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    let cfg = |s: &Spec, deadline_ms: u64| {
        let mut c = config(s, s.layer.clone(), vec![]);
        c.announced = false;
        c.session.handshake_timeout_ms = deadline_ms;
        c
    };
    let ma = Mesh::start(cfg(&a, 1_000)).await.unwrap();
    let mb = Mesh::start(cfg(&b, 1_500)).await.unwrap();
    let count = |m: &MeshHandle, t: &str| m.metrics_totals().get(t).copied().unwrap_or(0);
    let done = || {
        [&ma, &mb].iter().all(|m| {
            count(m, "mesh_node_dial_held_no_anchor") >= 1
                && count(m, "mesh_peer_handshake_timeout_no_route") >= 1
                && count(m, "mesh_peer_handshake_timeout_dialler_silent") >= 1
        })
    };
    for _ in 0..600 {
        if done() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        done(),
        "A: {:?} B: {:?}",
        ma.metrics_totals(),
        mb.metrics_totals()
    );
    for m in [&ma, &mb] {
        assert_eq!(count(m, "mesh_peer_handshake_timeout_no_route"), 1);
        assert_eq!(count(m, "mesh_peer_handshake_timeout_dialler_silent"), 1);
    }
    // B's own deadline never fired: the far end closed both of its links.
    assert_eq!(count(&mb, "mesh_peer_handshake_timeout"), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;

// ---- disclosure sets on the bulk link (CC 2.6.1.10) ------------------------

/// A set over 16 KiB, as two disclosures of 10 KiB each.
fn big_set() -> Vec<Vec<u8>> {
    vec![vec![0x5a; 10 * 1024], vec![0xa5; 10 * 1024]]
}

/// A bulk pair whose bulk link is up at both ends, with the blob wire on.
async fn disclosure_pair() -> (Spec, Spec, MeshHandle, MeshHandle) {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, true).await;
    eventually("the bulk link carries replication at both ends", || async {
        totals(&ma, "mesh_bulk_repl_started") >= 1 && totals(&mb, "mesh_bulk_repl_started") >= 1
    })
    .await;
    (a, b, ma, mb)
}

/// Both stores hold the one row; returns its id. A holds `set` for it.
async fn row_with_set(a: &Spec, b: &Spec, set: Vec<Vec<u8>>) -> crate::store_port::RowId {
    let bytes = b"row with a blind note".to_vec();
    let (_, row) = a.store.ids_for(&bytes).unwrap();
    a.store.put(Arc::from(&bytes[..]), None).await.unwrap();
    b.store.put(Arc::from(&bytes[..]), None).await.unwrap();
    a.store.hold_disclosures(row, set);
    row
}

/// Would catch a set over 16 KiB that cannot cross: a member holding the row
/// bare fetches the set from the holder on the bulk link, the holder serves it
/// in pieces, and the store keeps it from the holder as the presenter.
#[tokio::test]
async fn a_member_fetches_a_set_over_16_kib_on_the_bulk_link_and_the_store_keeps_it() {
    let (a, b, ma, mb) = disclosure_pair().await;
    let set = big_set();
    let row = row_with_set(&a, &b, set.clone()).await;
    assert_eq!(mb.fetch_disclosures(row).await, 1);
    eventually("B keeps the set", || async {
        b.store.disclosures_of(&row) == Some(set.clone())
    })
    .await;
    assert_eq!(totals(&mb, "mesh_disclosure_fetch_sent"), 1);
    assert_eq!(totals(&ma, "mesh_disclosure_fetch_served"), 1);
    assert_eq!(totals(&mb, "mesh_disclosure_set_kept"), 1);
    let puts = b.store.disclosure_puts();
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].0, a.me, "the holder is the presenter");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch the one holder of a chat struck off for good (#1230): the
/// store cannot see yet that the holder is in the row's audience, so it keeps
/// nothing. That is a wait, not a refusal. The holder is asked again, and
/// what it sends is kept once its place in the room is known.
#[tokio::test]
async fn a_fetched_set_whose_sender_cannot_be_judged_yet_is_asked_for_again() {
    let (a, b, ma, mb) = disclosure_pair().await;
    let row = row_with_set(&a, &b, big_set()).await;
    b.store.set_audience(
        row,
        Audience::Keys(BTreeSet::from([PeerRef::new("urn:somebody-else")])),
    );
    assert_eq!(mb.fetch_disclosures(row).await, 1);
    eventually("the set waits", || async {
        totals(&mb, "mesh_disclosure_set_waits") == 1
    })
    .await;
    assert_eq!(b.store.disclosures_of(&row), None, "nothing is kept yet");
    assert_eq!(totals(&mb, "mesh_disclosure_set_refused"), 0);
    b.store
        .set_audience(row, Audience::Keys(BTreeSet::from([a.me.clone()])));
    assert_eq!(mb.fetch_disclosures(row).await, 1, "asked again");
    eventually("the set is kept", || async {
        totals(&mb, "mesh_disclosure_set_kept") == 1
    })
    .await;
    assert_eq!(b.store.disclosures_of(&row), Some(big_set()));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a set kept under a tombstone, and its sender asked again: the
/// store says erased, nothing is kept, the refusal is counted, and the same
/// peer is not asked for that row again.
#[tokio::test]
async fn a_fetched_set_under_a_tombstone_is_not_kept() {
    let (a, b, ma, mb) = disclosure_pair().await;
    let row = row_with_set(&a, &b, big_set()).await;
    b.store.erase_disclosures(row);
    assert_eq!(mb.fetch_disclosures(row).await, 1);
    eventually("the set is refused", || async {
        totals(&mb, "mesh_disclosure_set_refused") == 1
    })
    .await;
    assert_eq!(b.store.disclosures_of(&row), None);
    assert_eq!(totals(&mb, "mesh_disclosure_set_kept"), 0);
    assert_eq!(mb.fetch_disclosures(row).await, 0, "not asked again");
    assert_eq!(totals(&mb, "mesh_disclosure_fetch_sent"), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a refusal that tells why: a peer the row is not placed for and
/// a row the holder does not hold get the same answer, counted the same, and
/// no set moves.
#[tokio::test]
async fn a_stranger_fetching_a_set_gets_the_same_refusal_as_an_unknown_row() {
    let (a, b, ma, mb) = disclosure_pair().await;
    let row = row_with_set(&a, &b, big_set()).await;
    a.store.set_audience(
        row,
        Audience::Keys(BTreeSet::from([PeerRef::new("urn:somebody-else")])),
    );
    let unknown = crate::store_port::RowId([0xee; 32]);
    assert_eq!(mb.fetch_disclosures(row).await, 1);
    assert_eq!(mb.fetch_disclosures(unknown).await, 1);
    eventually("both are refused alike", || async {
        totals(&ma, "mesh_disclosure_fetch_refused") == 2
            && totals(&mb, "mesh_disclosure_fetch_missed") == 2
    })
    .await;
    assert_eq!(totals(&ma, "mesh_disclosure_fetch_served"), 0);
    assert_eq!(b.store.disclosures_of(&row), None);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a fetch sent on a shaped link: with no bulk link up, the only
/// link is shaped, the fetch is not sent, and it ends by name.
#[tokio::test]
async fn no_disclosure_fetch_is_sent_on_a_shaped_link() {
    let (a, b, ma, mb) = bulk_pair(false, false, false, true, true).await;
    let row = row_with_set(&a, &b, big_set()).await;
    assert_eq!(mb.fetch_disclosures(row).await, 0);
    assert_eq!(totals(&mb, "mesh_disclosure_fetch_no_bulk_link"), 1);
    assert_eq!(totals(&mb, "mesh_disclosure_fetch_sent"), 0);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(totals(&ma, "mesh_disclosure_fetch_served"), 0);
    assert_eq!(totals(&ma, "mesh_disclosure_fetch_refused"), 0);
    assert_eq!(b.store.disclosures_of(&row), None);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a fetch that waits for a link that is not there: a node with no
/// link at all ends the fetch by name at once.
#[tokio::test]
async fn a_disclosure_fetch_without_a_bulk_link_ends_by_name() {
    let net = MemNet::new(83);
    let a = spec(&net, "fetch-alone", 0xB3);
    let mut cfg = config(&a, a.layer.clone(), vec![]);
    cfg.wire.blob = Some(crate::mesh::wire::blob::BlobWireConfig::default());
    let m = Mesh::start(cfg).await.unwrap();
    assert_eq!(
        m.fetch_disclosures(crate::store_port::RowId([1; 32])).await,
        0
    );
    assert_eq!(totals(&m, "mesh_disclosure_fetch_no_bulk_link"), 1);
    m.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a late reader that never asks: a row held bare that the store
/// lists as wanted is asked of the peers again, once its set is readable, and
/// the holder serves it through `get_for_peer`.
#[tokio::test]
async fn a_late_reader_wants_a_row_again_once_its_disclosure_is_readable() {
    let (a, b, ma, mb) = bulk_pair(true, true, false, true, false).await;
    let bytes = b"late row".to_vec();
    let (_, row) = a.store.ids_for(&bytes).unwrap();
    a.store.put(Arc::from(&bytes[..]), None).await.unwrap();
    b.store.put(Arc::from(&bytes[..]), None).await.unwrap();
    let before = a.store.counters().gets_for_peer;
    // The store lists the row as wanted: B may now read its set.
    b.store.want_disclosures(row);
    mb.store_changed();
    eventually("B asked its peer for the row again", || async {
        totals(&mb, "mesh_disclosure_rewant") >= 1 && a.store.counters().gets_for_peer > before
    })
    .await;
    assert_eq!(a.store.counters().gets, 0, "served through get_for_peer");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}
