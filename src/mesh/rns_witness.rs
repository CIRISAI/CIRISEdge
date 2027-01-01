//! Runtime witnesses over the REAL link layer: two [`Mesh`] nodes, each on its
//! own [`RnsLink`] (leviculum, loopback), each on a [`MemStore`].
//!
//! Every other runtime witness runs on `MemNet`, which gives the runtime
//! things a real layer does not: instant announces, a link id that is the
//! same at both ends, a part size that never falls, and a close that is
//! always reported. These tests are the shape of
//! `node_admitted_bumps_on_replication_and_store_changed_wakes_without_a_tick`
//! in `node/tests.rs` (two nodes, A prefers B, both learn each other's route
//! row) with the layer swapped, and with its assertions kept: the link is
//! attributed at both ends, rows cross byte for byte, and nothing is booked as
//! a refusal. One more is added, that a plaintext frame on a keyed link is
//! refused by name and its row is never admitted.
//!
//! # The waits, with their arithmetic
//!
//! The in-memory witnesses wait up to 30 s (600 x 50 ms) for each step. Here
//! the real path needs, per step on loopback:
//!
//! - the client's TCP connect, or a UDP socket binding: a few ms;
//! - B's announce reaching A. B announces at start, and again every
//!   `ANNOUNCE_MS` (500 ms) because the first can leave before the interface
//!   is connected: at most one period, 0.5 s;
//! - the link request and proof: a few ms;
//! - the handshake (a first message of about 2.4 KB in parts, an answer of
//!   about 2.3 KB, a confirmation) and the hello: tens of ms;
//! - the first `Have` after the 200 ms re-advertise period, and one want,
//!   one row: 0.3 s.
//!
//! About 1.5 s in all. Each wait here is `WAIT_MS` (20 s), more than ten times
//! that and below the memory witnesses' 30 s. A test that needs more than 20 s
//! is not slow, it is stuck, and its trace says where.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::dialer::DialerConfig;
use super::driver::{Counters, DriverConfig, SystemClock};
use super::frame::Frame;
use super::handshake::{SoftStatic, StaticDecap};
use super::keys::{NodeLinkKeys, OwnRoute, StaticKeySource};
use super::link::{DatagramError, LinkHandle, LinkLayer};
use super::node::{LinkOut, Mesh, MeshConfig, MeshHandle, RequestSigner, WireConfig};
use super::peer::SessionConfig;
use super::replicate::ReplicateConfig;
use super::request::{ProofVerifier, RequestDoorConfig};
use super::rns::{InterfaceConfig, RnsConfig, RnsDirectConfig, RnsIdentity, RnsLink};
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{MayShow, NodeRoute, PeerRef, RowId, Statement, StorePort};

/// How often a node announces, so a first announce lost to a connecting
/// interface is repeated.
const ANNOUNCE_MS: u64 = 500;
/// How long any one step may take: ten times the path's own arithmetic.
const WAIT_MS: u64 = 20_000;

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn ckt_urn(thumbprint: &[u8; 32]) -> String {
    use base64::Engine as _;
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(thumbprint)
    )
}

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

struct FakeVerifier;

impl ProofVerifier for FakeVerifier {
    fn verify(
        &self,
        key_record: &[u8],
        preimage: &[u8],
        proof: &[u8],
    ) -> Result<String, &'static str> {
        if proof == fake_proof(key_record, preimage) {
            Ok(String::from_utf8_lossy(key_record).into_owned())
        } else {
            Err("bad")
        }
    }
}

/// One node: its store, its Reticulum layer and the route row it publishes.
struct Side {
    name: &'static str,
    me: PeerRef,
    seed: [u8; 32],
    store: Arc<MemStore>,
    layer: Arc<RnsLink>,
    route: NodeRoute,
    _dir: tempfile::TempDir,
}

fn rns_config(dir: &std::path::Path, ifaces: Vec<InterfaceConfig>) -> RnsConfig {
    let mut c = RnsConfig::new(
        RnsIdentity::File {
            path: dir.join("identity"),
        },
        "ciris",
        &["edge", "rns-witness"],
    );
    c.interfaces = ifaces;
    c
}

/// A node on `layer` with its route row in its own store. The route row's
/// destination and Reticulum keys are the layer's real ones: a dial checks
/// that the keys make the destination.
async fn side(name: &'static str, dir: tempfile::TempDir, layer: RnsLink) -> Side {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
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
    let keys = layer.own_keys();
    let route = NodeRoute {
        reticulum_x25519_pubkey: keys.reticulum_x25519,
        reticulum_ed25519_pubkey: keys.reticulum_ed25519,
        destination_hash: layer.own_destination(),
        app_name: "ciris".to_owned(),
        aspects: vec!["edge".to_owned(), "rns-witness".to_owned()],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements,
    };
    store.set_node_route(me.clone(), route.clone());
    Side {
        name,
        me,
        seed,
        store,
        layer: Arc::new(layer),
        route,
        _dir: dir,
    }
}

/// `at` learns the route of `of` when it applies of's route row.
fn learn(at: &Side, of: &Side) {
    at.store.route_on_apply(
        format!("route:{}", of.name).as_bytes(),
        of.me.clone(),
        of.route.clone(),
    );
}

fn mesh_config(s: &Side, prefer: Vec<[u8; 16]>) -> MeshConfig {
    let key_record = format!("key-record:{}", s.name).into_bytes();
    let layer: Arc<dyn LinkLayer> = s.layer.clone();
    MeshConfig {
        store: s.store.clone(),
        layer,
        me: s.me.clone(),
        // As in production: the thumbprint the identity reference names.
        own_kid: sha(format!("id:{}", s.name).as_bytes()),
        link_keys: NodeLinkKeys {
            transit: StaticKeySource::Seed(Zeroizing::new(s.seed)),
            onion_hop: None,
            own_route: OwnRoute::Publish,
        },
        prefer,
        dialer: DialerConfig {
            redial_min_ms: 50,
            redial_max_ms: 200,
            announce_every_ms: ANNOUNCE_MS,
            ..DialerConfig::default()
        },
        driver: DriverConfig {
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
            replicate: ReplicateConfig {
                readvertise_ms: 200,
                want_timeout_ms: 300,
                waiting_retry_ms: 20,
                min_retry_ms: 10,
                max_retry_ms: 50,
                ..ReplicateConfig::default()
            },
            tick_ms: 5,
            store_retry_ms: 2,
            counters: Arc::new(Counters::default()),
        },
        session: SessionConfig::default(),
        request_door: RequestDoorConfig::default(),
        admit: crate::mesh::admit::AdmitConfig::default(),
        wire: WireConfig::default(),
        signer: Arc::new(FakeSigner(key_record.clone())),
        verifier: Arc::new(FakeVerifier),
        own_key_record: Arc::from(key_record),
        clock: Arc::new(SystemClock::new()),
        announced: true,
        owned: false,
        mail_opt_out: false,
        shaping: None,
        onion: None,
        layer_idle_timeout: None,
    }
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..(WAIT_MS / 50) {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

async fn holds(s: &Side, bytes: &[u8]) -> bool {
    let (id, _) = s.store.ids_for(bytes).unwrap();
    s.store.has(&id).await.unwrap()
}

async fn put(s: &Side, m: &MeshHandle, bytes: &[u8]) {
    s.store.put(Arc::from(bytes), None).await.unwrap();
    m.store_changed();
}

fn refusals(m: &MeshHandle) -> BTreeMap<&'static str, u64> {
    m.refusal_totals()
}

/// Both sides' state, for the failure message: where it stopped.
fn trace(a: &Side, ma: &MeshHandle, b: &Side, mb: &MeshHandle) -> String {
    format!(
        "A {} knows B: {} counters {:?} peers {:?} rns {:?}\nB {} knows A: {} counters {:?} peers {:?} rns {:?}",
        a.name,
        ma.knows_peer(&b.me),
        ma.metrics_totals(),
        ma.peers(),
        a.layer.counters(),
        b.name,
        mb.knows_peer(&a.me),
        mb.metrics_totals(),
        mb.peers(),
        b.layer.counters(),
    )
}

/// The witness, whatever the interfaces: `la` and `lb` are the two nodes'
/// Reticulum layers, built over the interfaces under test, `da` and `db` the
/// directories holding their identities.
async fn two_nodes_converge(
    (da, la): (tempfile::TempDir, RnsLink),
    (db, lb): (tempfile::TempDir, RnsLink),
) {
    let a = side("a", da, la).await;
    let b = side("b", db, lb).await;
    learn(&a, &b);
    learn(&b, &a);
    // A prefers B, as the seat. B starts first and dials nobody.
    let mb = Mesh::start(mesh_config(&b, vec![])).await.unwrap();
    let ma = Mesh::start(mesh_config(&a, vec![b.route.destination_hash]))
        .await
        .unwrap();

    // The handshake completes at both ends: each holds an ATTRIBUTED link to
    // the other.
    let mut waited = 0;
    for _ in 0..(WAIT_MS / 50) {
        if ma.knows_peer(&b.me) && mb.knows_peer(&a.me) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }
    assert!(
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me),
        "no attributed link at both ends after {waited} polls\n{}",
        trace(&a, &ma, &b, &mb)
    );

    // Rows cross both ways, byte for byte.
    put(&a, &ma, b"row-from-a").await;
    put(&b, &mb, b"row-from-b").await;
    eventually("b holds the row admitted at a", || async {
        holds(&b, b"row-from-a").await
    })
    .await;
    eventually("a holds the row admitted at b", || async {
        holds(&a, b"row-from-b").await
    })
    .await;
    let (id, _) = a.store.ids_for(b"row-from-a").unwrap();
    assert_eq!(
        &*b.store.get(&id).await.unwrap().unwrap().bytes,
        b"row-from-a"
    );

    // Telemetry names no refusal, at either node or either store, and a link
    // closed on purpose is not among them.
    for (n, m) in [("a", &ma), ("b", &mb)] {
        assert!(refusals(m).is_empty(), "{n}: {:?}", refusals(m));
    }
    assert_eq!(a.store.counters().refused, 0);
    assert_eq!(b.store.counters().refused, 0);
    assert!(
        mb.metrics_totals()
            .get("mesh_row_admitted")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        mb.metrics_totals()
    );

    // Sealing is on the path: a plaintext frame on the keyed link is refused
    // by name at the far end and its row is never admitted.
    let link = ma
        .peers()
        .into_iter()
        .find(|p| p.peer.as_ref() == Some(&b.me))
        .expect("a's link to b")
        .link;
    let (sid, rid) = a.store.ids_for(b"injected-plain-row").unwrap();
    let plain = Frame::Row {
        row_id: super::frame::RowId(rid.0),
        statement_id: super::frame::StatementId(sid.0),
        statement: Arc::from(&b"injected-plain-row"[..]),
    }
    .encode()
    .unwrap();
    a.layer.send(link, plain).await.unwrap();
    eventually("b refuses the plaintext frame by name", || async {
        mb.metrics_totals()
            .get("mesh_peer_plain_after_keyed")
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;
    assert!(
        !holds(&b, b"injected-plain-row").await,
        "a plaintext row was admitted"
    );

    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

fn lo(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Would catch a runtime that works on `MemNet` and not on the real layer:
/// two nodes over Reticulum on TCP loopback (B listens on an OS-assigned port,
/// A connects) come up attributed at both ends, converge in both directions,
/// seal every frame, and book no refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_two_nodes_over_rns_tcp_loopback_come_up_and_converge() {
    // Another test can take a port between finding it and binding it: try
    // again on another when the bind fails, as the layer's own tests do.
    for _ in 0..20 {
        let port = free_tcp_port();
        let db = tempfile::tempdir().unwrap();
        let Ok(lb) = RnsLink::new(rns_config(
            db.path(),
            vec![InterfaceConfig::TcpServer {
                listen: lo(port),
                transit: None,
                ifac: None,
                max_per_source: None,
            }],
        ))
        .await
        else {
            continue;
        };
        let da = tempfile::tempdir().unwrap();
        let la = RnsLink::new(rns_config(
            da.path(),
            vec![InterfaceConfig::TcpClient {
                target: lo(port),
                transit: None,
                ifac: None,
            }],
        ))
        .await
        .unwrap();
        two_nodes_converge((da, la), (db, lb)).await;
        return;
    }
    panic!("no free tcp port");
}

/// A row of `n` bytes that no other test writes.
fn long_row(tag: u8, n: usize) -> Vec<u8> {
    let mut b = format!("rns-row-{tag:02x}:").into_bytes();
    b.extend((0..n).map(|i| u8::try_from((i * 31 + usize::from(tag)) % 251).unwrap()));
    b
}

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// The link at `m` that is attributed to `peer`.
fn link_to(m: &MeshHandle, peer: &PeerRef) -> Option<LinkHandle> {
    let mut links = m.peers().into_iter();
    links
        .find(|p| p.peer.as_ref() == Some(peer))
        .map(|p| p.link)
}

/// Two whole nodes over real leviculum: a stream runs under the key that the
/// link's own handshake gave. Each end's carrier has been told a key for the
/// link's streams, it is the key that end's seal derives from the handshake
/// (`link_carrier_key`), and both ends have the same one. Rows cross on the
/// link's stream of frames, one of them on a stream of its own, and arrive byte
/// for byte.
///
/// Would catch a carrier that is told no key, or another than the seal's; two ends
/// whose keys differ; and a stream that does not arrive under them. That the key
/// is there before a stream opens is the carrier's to hold: the node is built so
/// that no stream opens on a link without one (`bulk_needs_key`), and leviculum
/// lets neither end hear a stream of the other's under another key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_a_stream_runs_under_the_key_of_the_links_handshake_over_rns() {
    use super::streams::frames::{TOKEN_FRAMES_OPENED, TOKEN_FRAME_IN, TOKEN_FRAME_OUT};
    for _ in 0..20 {
        let port = free_tcp_port();
        let db = tempfile::tempdir().unwrap();
        let Ok(lb) = RnsLink::new(rns_config(
            db.path(),
            vec![InterfaceConfig::TcpServer {
                listen: lo(port),
                transit: None,
                ifac: None,
                max_per_source: None,
            }],
        ))
        .await
        else {
            continue;
        };
        let da = tempfile::tempdir().unwrap();
        let la = RnsLink::new(rns_config(
            da.path(),
            vec![InterfaceConfig::TcpClient {
                target: lo(port),
                transit: None,
                ifac: None,
            }],
        ))
        .await
        .unwrap();
        let a = side("a", da, la).await;
        let b = side("b", db, lb).await;
        learn(&a, &b);
        learn(&b, &a);
        let mb = Mesh::start(mesh_config(&b, vec![])).await.unwrap();
        let ma = Mesh::start(mesh_config(&a, vec![b.route.destination_hash]))
            .await
            .unwrap();
        // Each end has a link to the other on which a stream may be opened: the
        // handshake is over and the peer has said that it reads streams.
        eventually("a stream may be opened at both ends", || async {
            let at = |m: &MeshHandle, peer: &PeerRef| {
                link_to(m, peer).and_then(|l| m.carrier_key_for_test(l))
            };
            at(&ma, &b.me).is_some() && at(&mb, &a.me).is_some()
        })
        .await;
        let (link_a, link_b) = (link_to(&ma, &b.me).unwrap(), link_to(&mb, &a.me).unwrap());
        let key_a = ma.carrier_key_for_test(link_a).expect("a's seal");
        let key_b = mb.carrier_key_for_test(link_b).expect("b's seal");
        assert_eq!(key_a, key_b, "both ends derive one key from the handshake");
        assert_ne!(key_a, [0; 32]);
        assert_eq!(
            a.layer.stream_key_told(link_a),
            Some(key_a),
            "a's carrier was told the key a's seal derives"
        );
        assert_eq!(
            b.layer.stream_key_told(link_b),
            Some(key_b),
            "b's carrier was told the key b's seal derives"
        );
        // A short row, and one of eight units, which goes on a stream of its own.
        let rows = [long_row(1, 40), long_row(2, 120_000)];
        for r in &rows {
            put(&a, &ma, r).await;
        }
        for r in &rows {
            eventually("b holds the row", || async { holds(&b, r).await }).await;
            let (id, _) = a.store.ids_for(r).unwrap();
            assert_eq!(&*b.store.get(&id).await.unwrap().unwrap().bytes, &r[..]);
        }
        assert!(
            total(&ma, TOKEN_FRAMES_OPENED) >= 1,
            "the rows went on a stream: {:?}",
            ma.metrics_totals()
        );
        assert!(total(&ma, TOKEN_FRAME_OUT) >= 2);
        assert_eq!(
            total(&mb, TOKEN_FRAME_IN),
            total(&ma, TOKEN_FRAME_OUT),
            "every frame written to a stream was read from one"
        );
        assert_eq!(
            a.layer.stream_key_told(link_a),
            Some(key_a),
            "and the carrier's key is still the one the seal derives"
        );
        for (n, m) in [("a", &ma), ("b", &mb)] {
            assert!(refusals(m).is_empty(), "{n}: {:?}", refusals(m));
        }
        ma.shutdown(Duration::from_secs(2)).await;
        mb.shutdown(Duration::from_secs(2)).await;
        return;
    }
    panic!("no free tcp port");
}

/// The same witness over WebSocket loopback: B accepts `ws://` where the
/// system put it, A dials the URL, and the full stack runs over it. Would
/// catch a WebSocket interface that comes up and carries no link, and one
/// whose packets the seal or the replication cannot use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_two_nodes_over_rns_websocket_loopback_come_up_and_converge() {
    let db = tempfile::tempdir().unwrap();
    let mut cb = rns_config(db.path(), vec![]);
    cb.listen_ws = vec![lo(0)];
    let lb = RnsLink::new(cb).await.unwrap();
    let at = lb.websocket_listen_addrs();
    assert_eq!(at.len(), 1, "one WebSocket server");
    assert_ne!(at[0].port(), 0, "the port the system gave");
    let da = tempfile::tempdir().unwrap();
    let mut ca = rns_config(da.path(), vec![]);
    ca.bootstrap_ws = vec![format!("ws://{}/reticulum", at[0])];
    let la = RnsLink::new(ca).await.unwrap();
    assert!(la.websocket_listen_addrs().is_empty(), "A runs no server");
    two_nodes_converge((da, la), (db, lb)).await;
}

/// A WebSocket peer and a TCP peer reach each other through one node: C
/// accepts both and forwards. This is how a browser node meets the mesh.
/// Would catch a WebSocket interface that is an island.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_a_websocket_node_reaches_a_tcp_node_through_a_third() {
    for _ in 0..20 {
        let port = free_tcp_port();
        let dc = tempfile::tempdir().unwrap();
        let mut cc = rns_config(dc.path(), vec![]);
        cc.enable_transport = true;
        cc.listen = vec![lo(port)];
        cc.listen_ws = vec![lo(0)];
        let Ok(hub) = RnsLink::new(cc).await else {
            continue;
        };
        let ws = hub.websocket_listen_addrs()[0];
        let db = tempfile::tempdir().unwrap();
        let mut cb = rns_config(db.path(), vec![]);
        cb.bootstrap = vec![lo(port)];
        let lb = RnsLink::new(cb).await.unwrap();
        let da = tempfile::tempdir().unwrap();
        let mut ca = rns_config(da.path(), vec![]);
        ca.bootstrap_ws = vec![format!("ws://{ws}")];
        let la = RnsLink::new(ca).await.unwrap();
        two_nodes_converge((da, la), (db, lb)).await;
        drop(hub);
        return;
    }
    panic!("no free tcp port");
}

/// The same witness over UDP loopback: each side listens on its own port and
/// forwards to the other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_two_nodes_over_rns_udp_loopback_come_up_and_converge() {
    let (pa, pb) = (free_udp_port(), free_udp_port());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let la = RnsLink::new(rns_config(
        da.path(),
        vec![InterfaceConfig::Udp {
            listen: lo(pa),
            forward: lo(pb),
        }],
    ))
    .await
    .unwrap();
    let lb = RnsLink::new(rns_config(
        db.path(),
        vec![InterfaceConfig::Udp {
            listen: lo(pb),
            forward: lo(pa),
        }],
    ))
    .await
    .unwrap();
    two_nodes_converge((da, la), (db, lb)).await;
}

/// Two nodes that reach each other only through a server between them, and the
/// server, which can be restarted on its port and its folder.
struct Through {
    port: u16,
    /// The port the server answers address probes on: then the two may go
    /// direct.
    probes: Option<u16>,
    hub_dir: tempfile::TempDir,
    hub: Option<RnsLink>,
    a: Side,
    b: Side,
    ma: MeshHandle,
    mb: MeshHandle,
}

async fn hub_on(port: u16, dir: &std::path::Path, probes: Option<u16>) -> Option<RnsLink> {
    let mut c = rns_config(dir, vec![]);
    c.enable_transport = true;
    c.listen = vec![lo(port)];
    c.direct = probes.map(|p| RnsDirectConfig {
        serve_facilitator: Some(p),
        ..RnsDirectConfig::default()
    });
    RnsLink::new(c).await.ok()
}

impl Through {
    /// Both nodes name each other as wanted and run on the shipped timers.
    async fn up() -> Self {
        Self::up_with(None).await
    }

    /// [`Self::up`]; with `probes` the two have standing to know each other's
    /// address, and punch a path of their own beside the server.
    async fn up_with(probes: Option<u16>) -> Self {
        let hub_dir = tempfile::tempdir().unwrap();
        let (port, hub) = loop {
            let port = free_tcp_port();
            if let Some(h) = hub_on(port, hub_dir.path(), probes).await {
                break (port, h);
            }
        };
        let mut sides = Vec::new();
        for name in ["a", "b"] {
            let dir = tempfile::tempdir().unwrap();
            let mut c = rns_config(dir.path(), vec![]);
            c.bootstrap = vec![lo(port)];
            c.direct = probes.map(|p| RnsDirectConfig {
                facilitator: Some(lo(p).to_string()),
                ..RnsDirectConfig::default()
            });
            let layer = RnsLink::new(c).await.unwrap();
            sides.push(side(name, dir, layer).await);
        }
        let (b, a) = (sides.pop().unwrap(), sides.pop().unwrap());
        learn(&a, &b);
        learn(&b, &a);
        if probes.is_some() {
            a.store.set_may_show(b.me.clone(), MayShow::Yes);
            b.store.set_may_show(a.me.clone(), MayShow::Yes);
        }
        // Where they go direct, one of them dials: of two links that crossed
        // one is closed, and a proposal under way on it costs a minute
        // (CIRISEdge#1240).
        let dials = |s: &Side| probes.is_none() || s.name == "a";
        let shipped = |s: &Side, of: &Side| {
            let mut c = mesh_config(s, vec![of.route.destination_hash]);
            c.prefer.retain(|_| dials(s));
            c.dialer = DialerConfig::default();
            c.driver.replicate = ReplicateConfig::default();
            c.driver.tick_ms = 250;
            c
        };
        let mb = Mesh::start(shipped(&b, &a)).await.unwrap();
        let ma = Mesh::start(shipped(&a, &b)).await.unwrap();
        eventually("attributed at both ends", || async {
            ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
        })
        .await;
        Self {
            port,
            probes,
            hub_dir,
            hub: Some(hub),
            a,
            b,
            ma,
            mb,
        }
    }

    /// [`Self::up_with`], once the two are on a path of their own. A proposal
    /// that comes before the peer has attributed the link is refused, and the
    /// next one is a minute off (CIRISEdge#1240): then another pair is set up.
    async fn up_direct() -> Self {
        for _ in 0..3 {
            let t = Self::up_with(Some(free_udp_port())).await;
            for _ in 0..(WAIT_MS / 50) {
                if t.ma.direct_links() > 0 && t.mb.direct_links() > 0 {
                    return t;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for (m, peer) in [(&t.ma, &t.b.me), (&t.mb, &t.a.me)] {
                let of = m.metrics_totals();
                let of: Vec<_> = of.iter().filter(|(k, _)| k.contains("direct")).collect();
                println!("{:?} {of:?}", m.direct_status(peer).await);
            }
            t.ma.shutdown(Duration::from_secs(2)).await;
            t.mb.shutdown(Duration::from_secs(2)).await;
        }
        panic!("three pairs, and none went direct");
    }

    async fn restart_hub(&mut self) {
        drop(self.hub.take());
        for _ in 0..200 {
            if let Some(h) = hub_on(self.port, self.hub_dir.path(), self.probes).await {
                self.hub = Some(h);
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the server's port did not come free");
    }
}

/// Would catch two people who stay apart after the server between them
/// restarted (CIRISEdge#1214): both held a link through it that was gone, and
/// the one with nothing to say found out last, up to 44 s later. It drops it
/// when it is connected again, and what was written then arrives. (The end that
/// writes may find out by itself before that.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_two_nodes_are_together_again_soon_after_the_server_between_them_restarts() {
    let mut t = Through::up().await;
    put(&t.a, &t.ma, b"before").await;
    eventually("b holds the first row", || async {
        holds(&t.b, b"before").await
    })
    .await;
    for (i, row) in [&b"after one"[..], b"after two"].iter().enumerate() {
        // A connection that stood for ten seconds is tried again quickly, one
        // that did not after five (leviculum's `QUICK_AFTER`).
        tokio::time::sleep(Duration::from_secs(11)).await;
        let quiet = if i == 0 { &t.b } else { &t.a };
        let before = quiet.layer.counters().carrier_closed;
        t.restart_hub().await;
        let t0 = std::time::Instant::now();
        // The quiet end is a different one each time.
        let quiet = if i == 0 {
            put(&t.a, &t.ma, row).await;
            &t.b
        } else {
            put(&t.b, &t.mb, row).await;
            &t.a
        };
        eventually("the row written after the restart", || async {
            holds(quiet, row).await
        })
        .await;
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
        let closed = quiet.layer.counters().carrier_closed;
        assert!(closed > before, "{}: {closed} after {before}", quiet.name);
    }
    t.ma.shutdown(Duration::from_secs(2)).await;
    t.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a node that ends its own direct link (CIRISEdge#1214, found by
/// CIRISAgent: calls that never rang). What ends the links of a connection that
/// is back must not touch a link that has just moved onto a path of its own:
/// that interface is new, and its announces are repeated after one and after
/// four seconds, each time as an interface that came up. And when the server
/// restarts, the two who go direct are not parted by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_a_direct_link_stays_when_its_path_is_new_and_when_the_server_restarts() {
    let mut t = Through::up_direct().await;
    // Past both repeats, and long enough for a quick way back to the server.
    for _ in 0..110 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            t.ma.direct_links() > 0 && t.mb.direct_links() > 0,
            "a direct link was lost: {:?} {:?}",
            t.a.layer.counters().carrier_closed,
            t.b.layer.counters().carrier_closed
        );
    }
    t.restart_hub().await;
    let back = |m: &MeshHandle| m.metrics_totals().get("mesh_node_carrier_back").copied();
    eventually("both are back at the server", || async {
        back(&t.ma) >= Some(1) && back(&t.mb) >= Some(1)
    })
    .await;
    put(&t.a, &t.ma, b"after the restart").await;
    eventually("the row crosses", || async {
        holds(&t.b, b"after the restart").await
    })
    .await;
    for (s, m) in [(&t.a, &t.ma), (&t.b, &t.mb)] {
        assert!(m.direct_links() > 0, "{} lost its direct link", s.name);
        assert_eq!(s.layer.counters().carrier_closed, 0, "{}", s.name);
    }
    t.ma.shutdown(Duration::from_secs(2)).await;
    t.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch what the network layer loses of a call going uncounted
/// (CIRISServer#1122): more packets at once than the queue to an interface
/// holds. The node says how many, by their class.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_what_the_network_layer_refuses_is_counted() {
    let t = Through::up().await;
    let layer = &t.a.layer;
    let up = || {
        (0..64)
            .map(LinkHandle)
            .find(|l| layer.datagram_mtu(*l).is_some())
    };
    let mut link = up().expect("a link");
    let end = std::time::Instant::now() + Duration::from_millis(WAIT_MS);
    // A slow rate, so that the queue to the interface fills on any machine. It is set again
    // and again, for the node may set one of its own meanwhile.
    let mut sent = 0;
    while sent < 20_000 {
        if sent % 100 == 0 {
            layer.set_egress(Some(64_000), 4_000, 800);
        }
        if layer.try_send_datagram(link, &[7; 300]) == Err(DatagramError::Closed) {
            // Both had dialled, and this was the one of two links that is closed.
            assert!(std::time::Instant::now() < end, "no link stays up");
            tokio::time::sleep(Duration::from_millis(20)).await;
            link = up().unwrap_or(link);
            continue;
        }
        sent += 1;
        tokio::task::yield_now().await;
    }
    eventually("the node counts what was refused", || async {
        let of = t.ma.metrics_totals();
        let counted = of.get("mesh_egress_refused_video").copied().unwrap_or(0);
        let lost = layer.egress_lost();
        lost.refused_video > 0 && counted == lost.refused_video
    })
    .await;
    t.ma.shutdown(Duration::from_secs(2)).await;
    t.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch link requests that the layer's rule leaves unanswered and
/// that no operator ever sees: a flood from one address would then show
/// nowhere. B answers one request on a loopback connection in a window. A's
/// node comes up on it; one more request on the same connection gets no
/// answer, and B's node counts it under its token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_a_link_request_over_its_window_is_counted() {
    use super::link::Destination;
    use super::rns::RequestLimits;
    for _ in 0..20 {
        let port = free_tcp_port();
        let db = tempfile::tempdir().unwrap();
        let mut cb = rns_config(db.path(), vec![]);
        cb.listen = vec![lo(port)];
        cb.link_requests = Some(RequestLimits {
            // Longer than the test: a new window would answer again.
            window_ms: 3_600_000,
            per_source: 1,
            per_interface: 1,
            sources_tracked: 16,
        });
        let Ok(lb) = RnsLink::new(cb).await else {
            continue;
        };
        let da = tempfile::tempdir().unwrap();
        let mut ca = rns_config(da.path(), vec![]);
        ca.bootstrap = vec![lo(port)];
        ca.dial_timeout_with_path = Duration::from_secs(3);
        let la = RnsLink::new(ca).await.unwrap();

        let a = side("a", da, la).await;
        let b = side("b", db, lb).await;
        learn(&a, &b);
        learn(&b, &a);
        // One link between the two and no second: a bulk link would be a
        // request of its own.
        let quiet = |s: &Side, prefer| {
            let mut c = mesh_config(s, prefer);
            c.wire.bulk_repl = false;
            c
        };
        let mb = Mesh::start(quiet(&b, vec![])).await.unwrap();
        let ma = Mesh::start(quiet(&a, vec![b.route.destination_hash]))
            .await
            .unwrap();
        eventually("each knows the other", || async {
            ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
        })
        .await;
        // Who dialled is the order of two tasks: B hears A's announce on the
        // connection and dials what it hears directly, so the link the two
        // know each other by can be B's, and then B's rule has answered
        // nothing yet (seen twice on one slow macOS host, where this line
        // asserted that it had). A request of A's own takes the window's one
        // answer then, unless the dial of A's node, still on its way, does.
        let to_b = Destination {
            hash: b.route.destination_hash,
        };
        if b.layer.request_counters().answered == 0 {
            let _ = a.layer.dial(&to_b).await;
        }
        eventually("b's rule answered one request", || async {
            b.layer.request_counters().answered == 1
        })
        .await;

        let more = a.layer.dial(&to_b).await;
        assert!(
            more.is_err(),
            "the second request is not answered: {more:?}"
        );
        eventually("b's node counts the request it did not answer", || async {
            let counted = mb
                .metrics_totals()
                .get("mesh_link_request_over_interface")
                .copied()
                .unwrap_or(0);
            let layer = b.layer.request_counters().over_interface;
            layer >= 1 && counted == layer
        })
        .await;
        assert!(mb.knows_peer(&a.me), "the link that was answered lives");
        assert_eq!(
            ma.metrics_totals().get("mesh_link_request_over_interface"),
            None
        );
        ma.shutdown(Duration::from_secs(2)).await;
        mb.shutdown(Duration::from_secs(2)).await;
        return;
    }
    panic!("no free tcp port");
}

/// Would catch a peer that goes on with a link this node closed on its direct
/// path (CIRISEdge#1030): the notice was lost with the path, and the peer sent
/// into the closed link for ten seconds and more. It hears of it, and what is
/// written then crosses on a new link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_a_direct_link_closed_at_one_end_is_closed_at_the_other() {
    const BY_PEER: &str = "link_closed_peer";
    let t = Through::up_direct().await;
    let told = || t.mb.metrics_totals().get(BY_PEER).copied().unwrap_or(0);
    let before = told();
    let mut events = t.ma.links().unwrap();
    let mut links = Vec::new();
    while let Ok(ev) = events.try_recv() {
        match ev {
            LinkOut::Up(up) => links.push(up.link),
            LinkOut::Down { link: gone, .. } => links.retain(|l| *l != gone),
        }
    }
    assert!(!links.is_empty(), "a link to b");
    for link in links {
        t.a.layer.close(link).await;
    }
    let t0 = std::time::Instant::now();
    while told() == before {
        assert!(t0.elapsed() < Duration::from_secs(3), "b was not told");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    put(&t.b, &t.mb, b"after the close").await;
    eventually("the row crosses", || async {
        holds(&t.a, b"after the close").await
    })
    .await;
    t.ma.shutdown(Duration::from_secs(2)).await;
    t.mb.shutdown(Duration::from_secs(2)).await;
}

/// How long two people are apart when the server between them restarts: a row
/// put the moment it is back, and when the other holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, minutes long: run it by name"]
async fn node_measure_a_restart_of_the_server_between_two_nodes() {
    let rounds: u32 = std::env::var("ROUNDS").map_or(8, |v| v.parse().unwrap());
    let stand: u64 = std::env::var("STAND_S").map_or(20, |v| v.parse().unwrap());
    let mut t = Through::up().await;
    for i in 0..rounds {
        tokio::time::sleep(Duration::from_secs(stand)).await;
        let before = [t.ma.metrics_totals(), t.mb.metrics_totals()];
        t.restart_hub().await;
        let t0 = std::time::Instant::now();
        let row = format!("written after restart {i}").into_bytes();
        let from_a = i % 2 == 0;
        if from_a {
            put(&t.a, &t.ma, &row).await;
        } else {
            put(&t.b, &t.mb, &row).await;
        }
        let to = if from_a { &t.b } else { &t.a };
        let mut seen: Vec<String> = Vec::new();
        let mut last = before.clone();
        while !holds(to, &row).await && t0.elapsed() < Duration::from_secs(90) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            for (n, m, l) in [("a", &t.ma, 0), ("b", &t.mb, 1)] {
                let now = m.metrics_totals();
                for (k, v) in &now {
                    let was = last[l].get(k).copied().unwrap_or(0);
                    let told = [
                        "link_",
                        "carrier",
                        "handshake",
                        "stale",
                        "duplicate",
                        "dial_f",
                    ];
                    let all = std::env::var_os("ALL").is_some()
                        && !["load_", "walk_gate", "uplink"]
                            .iter()
                            .any(|w| k.contains(w));
                    if *v > was && (all || told.iter().any(|w| k.contains(w))) {
                        seen.push(format!(
                            "{:.1}s {n} {k}+{}",
                            t0.elapsed().as_secs_f32(),
                            v - was
                        ));
                    }
                }
                last[l] = now;
            }
        }
        let (ca, cb) = (t.a.layer.counters(), t.b.layer.counters());
        println!(
            "restart {i} from {}: {:.1} s, closed {}/{}, asked again {}/{}\n    {}",
            if from_a { "a" } else { "b" },
            t0.elapsed().as_secs_f32(),
            ca.carrier_closed,
            cb.carrier_closed,
            ca.dial_reasked,
            cb.dial_reasked,
            seen.join("\n    ")
        );
    }
    t.ma.shutdown(Duration::from_secs(2)).await;
    t.mb.shutdown(Duration::from_secs(2)).await;
}
