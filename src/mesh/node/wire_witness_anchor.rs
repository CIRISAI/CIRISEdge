//! Node-level witness of the contact-code dial: `MeshHandle::dial_contact_code`
//! through `Mesh::start`, on `MemNet` and `MemStore`.
//!
//! The integrator adds, beside `mod tests;` in `node.rs`:
//! `#[cfg(test)] mod wire_witness_anchor;`.
//!
//! The file is self-contained: it builds its own nodes (a copy of
//! `tests.rs`'s `spec` and `config` with the node's Reticulum keys as a
//! parameter, since the stock helper gives every node the same keys) and
//! reaches the hook through `MeshHandle`'s private `sh.anchors`, which a child
//! module of `node` may read. No accessor is needed.
//!
//! Each test says in its doc what it would catch.

#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::mesh::anchor::CODE_NODE_KEY_MISMATCH;
use crate::mesh::handshake::{SoftStatic, StaticDecap};
use crate::mesh::keys::StaticKeySource;
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::{LinkEvent, PeerKeys};
use crate::mesh::replicate::ReplicateConfig;
use crate::mesh::wire::anchor::{CodeDialNotice, CodeDialStatus, DialError, WAIT_STORE};
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{
    AnchorOutcome, Audience, ContactCode, ContactKind, DialHints, NodeRoute, RouteAnswer, Statement,
};

const WALL: i64 = 1_700_000_000_000;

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

/// One test node before it is started.
struct N {
    name: &'static str,
    me: PeerRef,
    kid: [u8; 32],
    dest: [u8; 16],
    seed: [u8; 32],
    store: Arc<MemStore>,
    layer: Arc<MemLink>,
    route: NodeRoute,
    keys: PeerKeys,
}

fn keys_of(n: u8) -> PeerKeys {
    PeerKeys {
        reticulum_x25519: [n; 32],
        reticulum_ed25519: [n ^ 0x80; 32],
    }
}

fn node(net: &MemNet, name: &'static str, dest_byte: u8, keys: PeerKeys) -> N {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    store.audience_when(Arc::new(|b: &[u8]| {
        b.starts_with(b"route:")
            .then(|| Audience::Keys(BTreeSet::new()))
    }));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = [dest_byte; 16];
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
        reticulum_x25519_pubkey: keys.reticulum_x25519,
        reticulum_ed25519_pubkey: keys.reticulum_ed25519,
        destination_hash: dest,
        app_name: "test".to_owned(),
        aspects: vec![],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements,
    };
    store.set_node_route(me.clone(), route.clone());
    N {
        name,
        me,
        // As in production: the thumbprint the identity reference names.
        kid: sha(format!("id:{name}").as_bytes()),
        dest,
        seed,
        store,
        layer: net.node_with_keys(dest, keys),
        route,
        keys,
    }
}

/// `at` learns the route of `of` when it applies of's route row (the hello).
fn learn(at: &N, of: &N) {
    at.store.route_on_apply(
        format!("route:{}", of.name).as_bytes(),
        of.me.clone(),
        of.route.clone(),
    );
}

fn cfg(s: &N, layer: Arc<dyn LinkLayer>) -> MeshConfig {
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
        prefer: vec![],
        dialer: DialerConfig {
            redial_min_ms: 50,
            redial_max_ms: 200,
            announce_every_ms: 1 << 40,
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
        session: SessionConfig {
            crossing_settle_ms: 0,
            ..SessionConfig::default()
        },
        request_door: RequestDoorConfig::default(),
        admit: AdmitConfig::default(),
        wire: WireConfig::default(),
        signer: Arc::new(FakeSigner(key_record.clone())),
        verifier: Arc::new(FakeVerifier),
        own_key_record: Arc::from(key_record),
        clock: Arc::new(crate::mesh::driver::SystemClock::with_wall_base(WALL)),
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
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {what}");
}

/// A node's link layer: it announces to nobody; how it was dialled is recorded, and the destination the
/// layer names for a code's keys can be forced (so a key mismatch is the
/// layer's own answer, not a missing node).
struct Rec {
    inner: Arc<MemLink>,
    keyed: StdMutex<Vec<([u8; 16], PeerKeys)>>,
    plain: AtomicUsize,
    names: Option<[u8; 16]>,
}

impl Rec {
    fn new(inner: Arc<MemLink>, names: Option<[u8; 16]>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            keyed: StdMutex::new(vec![]),
            plain: AtomicUsize::new(0),
            names,
        })
    }
}

#[async_trait]
impl LinkLayer for Rec {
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
        self.inner.dial_with_identity(to, keys).await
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
    async fn announce(&self, _app_data: Vec<u8>) -> Result<(), LinkError> {
        // Nobody hears this node: the dial policy dials every announced
        // destination it hears (rule 4), route known or not, and that dial
        // would run beside the code dial. The code dial is the only way in.
        Ok(())
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }
    fn destination_for(&self, keys: &PeerKeys) -> Option<Destination> {
        match self.names {
            Some(hash) => Some(Destination { hash }),
            None => self.inner.destination_for(keys),
        }
    }
}

fn code() -> ContactCode {
    ContactCode::new(b"node-code-of-b")
}

fn hints_for(b: &N, keys: PeerKeys) -> DialHints {
    let mut id = [0u8; 64];
    id[..32].copy_from_slice(&keys.reticulum_x25519);
    id[32..].copy_from_slice(&keys.reticulum_ed25519);
    DialHints {
        node: b.me.clone(),
        transport_identity: Box::new(id),
        hints: vec![],
        identity: None,
        kind: Some(ContactKind::Node),
    }
}

/// Everything the host was told so far, accumulated across calls.
fn told(m: &MeshHandle, seen: &mut Vec<CodeDialNotice>) {
    seen.extend(m.code_dial_notices());
}

/// Whether the node holds any attributed link.
fn attributed(m: &MeshHandle) -> bool {
    m.peers().iter().any(|p| p.peer.is_some())
}

struct World {
    a: N,
    b: N,
    ma: MeshHandle,
    mb: MeshHandle,
    rec: Arc<Rec>,
    _net: MemNet,
}

/// A dials by code; B never gets a prefer list and A never hears a route for
/// B before the dial. `names`: force the destination A's layer names.
async fn world(names: Option<[u8; 16]>) -> World {
    let net = MemNet::new(5);
    let a = node(&net, "a", 0xa1, keys_of(0x11));
    let b = node(&net, "b", 0xb2, keys_of(0x22));
    // Neither node holds the other's route and neither hears the other's
    // announce (both layers swallow theirs): the dial policy dials any
    // announced destination, and that dial would run beside the code dial.
    // Each learns the other's route only by applying its hello (first contact
    // at B, promoted once A's hello is in).
    learn(&b, &a);
    learn(&a, &b);
    let rec = Rec::new(a.layer.clone(), names);
    let rec_b = Rec::new(b.layer.clone(), None);
    let ma = Mesh::start(cfg(&a, rec.clone())).await.unwrap();
    let mb = Mesh::start(cfg(&b, rec_b)).await.unwrap();
    World {
        a,
        b,
        ma,
        mb,
        rec,
        _net: net,
    }
}

async fn done(w: World) {
    w.ma.shutdown(Duration::from_secs(2)).await;
    w.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a code dial that goes out plain (B never announced a route A
/// holds), or one whose link does not key: a code carrying B's keys dials
/// through `dial_with_identity`, the store anchors the hello, the link keys to
/// B and both ends attribute each other.
#[tokio::test]
async fn node_a_code_with_bs_keys_dials_b_with_no_route_heard_and_the_link_keys() {
    let w = world(None).await;
    w.a.store.program_hints(code(), hints_for(&w.b, w.b.keys));
    w.a.store.program_anchor(AnchorOutcome::Anchored {
        peer: w.b.me.clone(),
    });
    assert!(
        matches!(
            w.a.store.node_route(&w.b.me, WALL).await,
            Ok(RouteAnswer::NoRoute)
        ),
        "A holds no route of B before the dial"
    );
    w.ma.dial_contact_code(&code()).await.expect("dialled");
    eventually("a and b attribute each other", || async {
        w.ma.knows_peer(&w.b.me) && w.mb.knows_peer(&w.a.me)
    })
    .await;
    let keyed = w.rec.keyed.lock().unwrap().clone();
    // Every keyed dial of B carries B's keys, and the code dial made the first.
    // (The dial policy may redial B once the route is learned, before the code
    // link is attributed; the duplicate-link tie-break closes the spare, so
    // more than one keyed dial is not a fault, a dial with other keys is.)
    assert!(!keyed.is_empty(), "no keyed dial");
    assert!(
        keyed.iter().all(|k| *k == (w.b.dest, w.b.keys)),
        "dialled with B's keys: {keyed:?}"
    );
    assert_eq!(w.rec.plain.load(Ordering::SeqCst), 0, "no plain dial");
    // The store was asked once, with B's hello, before anything was keyed.
    let calls = w.a.store.anchor_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, code());
    assert!(!calls[0].1.is_empty());
    assert_eq!(w.a.store.hint_calls(), vec![code()]);
    // And no refusal was booked.
    assert!(w
        .ma
        .refusal_totals()
        .keys()
        .all(|t| !t.starts_with("code_")));
    done(w).await;
}

/// Would catch a code dial that goes out while suspended, or one booked as a
/// refusal: suspended, the dial answers `Link(Suspended)` (a wait, counted as
/// `link_suspended`, no refusal) and after resume the same dial goes through.
#[tokio::test]
async fn node_a_code_dial_while_suspended_is_a_wait_not_a_refusal() {
    let w = world(None).await;
    w.a.store.program_hints(code(), hints_for(&w.b, w.b.keys));
    w.a.store.program_anchor(AnchorOutcome::Anchored {
        peer: w.b.me.clone(),
    });
    assert!(w.ma.suspend(Duration::from_secs(2)).await);
    let r = w.ma.dial_contact_code(&code()).await;
    assert!(
        matches!(
            r,
            Err(DialError::Link(crate::mesh::link::LinkError::Suspended))
        ),
        "{r:?}"
    );
    assert!(
        w.ma.refusal_totals().is_empty(),
        "{:?}",
        w.ma.refusal_totals()
    );
    assert_eq!(
        w.ma.metrics_totals().get("link_suspended").copied(),
        Some(1),
        "one suspended dial is counted once: {:?}",
        w.ma.metrics_totals()
    );
    // An announce the suspend cut off is abandoned, never a failure.
    assert_eq!(
        w.ma.metrics_totals().get("mesh_node_announce_failed"),
        None,
        "{:?}",
        w.ma.metrics_totals()
    );
    w.ma.resume().await;
    w.ma.dial_contact_code(&code())
        .await
        .expect("dialled after resume");
    done(w).await;
}

/// Would catch a refused hello that keys the link anyway, applies the rows it
/// carried, or tells the host nothing: the store's token closes the link, the
/// host sees the close with that token, and B's rows reach no store.
#[tokio::test]
async fn node_a_hello_the_store_refuses_closes_the_link_with_the_stores_token() {
    let w = world(None).await;
    w.a.store.program_hints(code(), hints_for(&w.b, w.b.keys));
    w.a.store.program_anchor(AnchorOutcome::Refused {
        token: CODE_NODE_KEY_MISMATCH,
    });
    let link = w.ma.dial_contact_code(&code()).await.expect("dialled");
    let mut seen = Vec::new();
    eventually("the host sees the refusal", || {
        told(&w.ma, &mut seen);
        let hit = seen.iter().any(|n| {
            n.link == Some(link) && n.status == CodeDialStatus::Closed(CODE_NODE_KEY_MISMATCH)
        });
        async move { hit }
    })
    .await;
    assert!(
        w.ma.refusal_totals().get(CODE_NODE_KEY_MISMATCH).copied() >= Some(1),
        "{:?}",
        w.ma.refusal_totals()
    );
    assert!(!w.ma.knows_peer(&w.b.me) && !attributed(&w.ma));
    // Nothing B's hello carried was applied.
    assert!(matches!(
        w.a.store.node_route(&w.b.me, WALL).await,
        Ok(RouteAnswer::NoRoute)
    ));
    let (kid, _) = w.a.store.ids_for(b"key:b").unwrap();
    assert!(!w.a.store.has(&kid).await.unwrap());
    assert_eq!(w.a.store.anchor_calls().len(), 1);
    assert_eq!(
        w.ma.sh.anchors.refusal_counts().get(CODE_NODE_KEY_MISMATCH),
        Some(&1)
    );
    done(w).await;
}

/// Would catch a store that cannot answer being read as a refusal, a hello
/// applied while it waits, or a held dial that dies on the runtime's tick:
/// the host is told the wait by name, nothing is keyed or sealed for several
/// ticks, no `code_*` token is booked, and when the store answers the same dial
/// goes through.
#[tokio::test]
async fn node_a_store_whose_contact_code_verbs_are_unavailable_is_a_named_wait_and_nothing_is_sealed(
) {
    let w = world(None).await;
    // The hints answer; admit_dialled_hello is left unprogrammed: Unavailable.
    w.a.store.program_hints(code(), hints_for(&w.b, w.b.keys));
    let link = w.ma.dial_contact_code(&code()).await.expect("dialled");
    let mut seen = Vec::new();
    eventually("the host sees the named wait", || {
        told(&w.ma, &mut seen);
        let hit = seen
            .iter()
            .any(|n| n.link == Some(link) && n.status == CodeDialStatus::Waiting(WAIT_STORE));
        async move { hit }
    })
    .await;
    // Many runtime ticks pass: still held, nothing keyed, nothing applied.
    tokio::time::sleep(Duration::from_millis(600)).await;
    told(&w.ma, &mut seen);
    assert_eq!(
        w.ma.sh.anchors.status(link),
        Some(CodeDialStatus::Waiting(WAIT_STORE))
    );
    assert!(!w.ma.sh.anchors.hello_usable(link));
    assert!(!w.ma.knows_peer(&w.b.me) && !w.mb.knows_peer(&w.a.me));
    assert!(!attributed(&w.ma));
    assert!(w.ma.sh.anchors.refusal_counts().is_empty());
    assert!(w
        .ma
        .refusal_totals()
        .keys()
        .all(|t| !t.starts_with("code_")));
    assert!(!seen
        .iter()
        .any(|n| matches!(n.status, CodeDialStatus::Closed(_))));
    let (kid, _) = w.a.store.ids_for(b"key:b").unwrap();
    assert!(!w.a.store.has(&kid).await.unwrap(), "no hello row applied");
    // The store comes back: the held hello is released and the link keys.
    w.a.store.program_anchor(AnchorOutcome::Anchored {
        peer: w.b.me.clone(),
    });
    for _ in 0..600 {
        if w.ma.knows_peer(&w.b.me) && w.mb.knows_peer(&w.a.me) {
            return done(w).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    told(&w.ma, &mut seen);
    panic!(
        "the held dial never went through: status {:?}; a refusals {:?}; b refusals {:?}; \
         a metrics {:?}; b metrics {:?}; notices {:?}; store asked {} times",
        w.ma.sh.anchors.status(link),
        w.ma.refusal_totals(),
        w.mb.refusal_totals(),
        w.ma.metrics_totals(),
        w.mb.metrics_totals(),
        seen,
        w.a.store.anchor_calls().len(),
    );
}

/// Would catch keys that do not make the destination being dialled anyway, or
/// a mismatch left uncounted: the layer names B's destination for keys that
/// are not B's, answers `IdentityMismatch`, nothing reaches B, no dial is held,
/// and the refusal is counted by its name.
#[tokio::test]
async fn node_keys_that_do_not_make_the_destination_are_an_identity_mismatch_and_counted() {
    let w = world(Some([0xb2; 16])).await;
    w.a.store
        .program_hints(code(), hints_for(&w.b, keys_of(0x66)));
    let e = w.ma.dial_contact_code(&code()).await.unwrap_err();
    assert_eq!(e, DialError::Link(LinkError::IdentityMismatch));
    assert_eq!(e.token(), "link_identity_mismatch");
    assert!(!e.is_wait());
    assert_eq!(
        w.ma.sh
            .anchors
            .refusal_counts()
            .get("link_identity_mismatch"),
        Some(&1)
    );
    assert!(w.ma.sh.anchors.is_empty(), "no dial held");
    assert_eq!(w.rec.keyed.lock().unwrap().len(), 1, "one keyed dial tried");
    assert_eq!(w.rec.plain.load(Ordering::SeqCst), 0, "never a plain dial");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!attributed(&w.mb) && !w.mb.knows_peer(&w.a.me));
    assert!(w.a.store.anchor_calls().is_empty(), "no hello was ever put");
    done(w).await;
}
