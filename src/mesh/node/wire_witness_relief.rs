//! Node-level witnesses of seat relief (CIRISEdge#1108, CC rc24 at
//! c04f7bf8: 5.4.3 referrals, 5.2 two sources for revocations): referrals on
//! the request and replication planes, the relief lever, the `CSHR` receiver
//! and the two-source revocation check, through `Mesh::start`, on `MemNet`
//! and `MemStore`.
//!
//! A node's identity reference is the thumbprint of its `kid`, as in
//! production, so the ids a referral or a check offers go to the very peer the
//! link attributes. A node named by a referral is only rows in the referrer's
//! store and a report in its referrer: it needs no link of its own.
//!
//! Each test says in its doc what it would catch.

#![allow(clippy::too_many_lines)]

use std::future::Future;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::mesh::handshake::{SoftStatic, StaticDecap as _};
use crate::mesh::keys::StaticKeySource;
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::PeerKeys;
use crate::mesh::relief::{
    ReferralRefs, ReliefConfig, REFERRAL_ID, REVOCATION_IDS_KIND, TOKEN_PULL_SHED,
    TOKEN_REFERRAL_RECEIVED, TOKEN_REFERRAL_REPEAT_HELD, TOKEN_REFERRAL_ROWS_OFFERED,
    TOKEN_REFERRED, TOKEN_REVOCATION_CHECK, TOKEN_REVOCATION_SOURCE_REFUSED,
};
use crate::mesh::replicate::ReplicateConfig;
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{
    Cursor, DeviceClass, FeedItem, NodeRoute, RelayCandidate, RelayKind, Statement, StatementId,
};

const WALL: i64 = 1_700_000_000_000;
/// The request kind the witnesses ask with; nothing serves it.
const ASK_KIND: u32 = 0x7465_7374;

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

struct N {
    name: &'static str,
    me: PeerRef,
    kid: [u8; 32],
    dest: [u8; 16],
    seed: [u8; 32],
    store: Arc<MemStore>,
    layer: Arc<MemLink>,
    route: NodeRoute,
}

fn node(net: &MemNet, name: &'static str, dest_byte: u8) -> N {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = [dest_byte; 16];
    let rns_x = sha(&[seed.as_slice(), b"rns-x25519"].concat());
    let rns_e = sha(&[seed.as_slice(), b"rns-ed25519"].concat());
    let kid = sha(format!("kid-{name}").as_bytes());
    let me = PeerRef::new(&ckt_urn(&kid));
    let route = NodeRoute {
        reticulum_x25519_pubkey: rns_x,
        reticulum_ed25519_pubkey: rns_e,
        destination_hash: dest,
        app_name: "test".to_owned(),
        aspects: vec![],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements: route_statements(&store, name),
    };
    store.set_node_route(me.clone(), route.clone());
    N {
        name,
        me,
        kid,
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

/// The ordered set a stranger needs to admit `name`'s route: its key record,
/// then its route row, as `node_route` hands them.
fn route_statements(store: &MemStore, name: &str) -> Vec<Statement> {
    [format!("key:{name}"), format!("route:{name}")]
        .iter()
        .map(|s| {
            let (statement_id, row_id) = store.ids_for(s.as_bytes()).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(s.as_bytes()),
            }
        })
        .collect()
}

fn cfg(s: &N, prefer: Vec<[u8; 16]>, door: RequestDoorConfig) -> MeshConfig {
    let key_record = format!("key-record:{}", s.name).into_bytes();
    MeshConfig {
        store: s.store.clone(),
        layer: s.layer.clone(),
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
        driver: DriverConfig {
            link_rate: None,
            row_book: None,
            lane: None,
            lane_changed: None,
            offers: None,
            rewants: None,
            finals: None,
            pulse: None,
            replicate: ReplicateConfig {
                want_timeout_ms: 300,
                waiting_retry_ms: 20,
                min_retry_ms: 10,
                max_retry_ms: 50,
                serve_miss_retry_ms: 50,
                ..ReplicateConfig::default()
            },
            tick_ms: 5,
            store_retry_ms: 2,
            counters: Arc::new(Counters::default()),
            relief: None,
        },
        session: SessionConfig {
            crossing_settle_ms: 0,
            ..SessionConfig::default()
        },
        request_door: door,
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
        relief: ReliefConfig::default(),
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

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// A door that answers every verified request `Busy`: the throttle of a seat
/// under load.
fn throttling_door() -> RequestDoorConfig {
    RequestDoorConfig {
        per_key_per_window: 0,
        ..RequestDoorConfig::default()
    }
}

/// `at` holds `of`'s key record and route row, admitted, with its route.
async fn hold_route(at: &N, of: &N) {
    for s in &of.route.statements {
        at.store.put(Arc::clone(&s.bytes), None).await.unwrap();
    }
    at.store.set_node_route(of.me.clone(), of.route.clone());
}

/// `c` is a node `b` may name: a relay candidate in `b`'s store, a fresh
/// report of `free` slots and `dials` dials in `b`'s referrer, and its rows.
async fn eligible_at(b: &N, mb: &MeshHandle, c: &N, free: u8, dials: u16) {
    hold_route(b, c).await;
    b.store.set_relay_candidates(vec![RelayCandidate::announced(
        c.kid,
        RelayKind::Home,
        DeviceClass::Laptop,
    )]);
    super::relief::note_slots(&mb.sh, c.me.clone(), free, dials);
    // The relief task reads the candidates at start; a node started before
    // they were programmed reads them now.
    super::relief::refresh_candidates(&mb.sh).await;
}

async fn pair(door_b: RequestDoorConfig) -> (MemNet, N, N, MeshHandle, MeshHandle) {
    let net = MemNet::new(5);
    let (a, b) = (node(&net, "a", 0xa1), node(&net, "b", 0xb2));
    a.store.set_node_route(b.me.clone(), b.route.clone());
    b.store.set_node_route(a.me.clone(), a.route.clone());
    let ma = Mesh::start(cfg(&a, vec![b.dest], RequestDoorConfig::default()))
        .await
        .unwrap();
    let mb = Mesh::start(cfg(&b, vec![], door_b)).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (net, a, b, ma, mb)
}

/// Catches a `Busy` throttle that sends no referral, a referral that names a
/// node with no fresh report or with rows the asker may not have, one that
/// carries anything but the node's own report and its route's rows, a second
/// referral inside the window, and an asker that drops the referral instead
/// of wanting the rows it lacks from the peer that sent it. The status stays
/// `Busy`, so an old asker sees the refusal it always saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_refusal_carries_a_referral_and_the_asker_wants_its_rows() {
    let (net, a, b, ma, mb) = pair(throttling_door()).await;
    let c = node(&net, "c", 0xc3);
    eligible_at(&b, &mb, &c, 3, 7).await;
    let (status, payload) = ma
        .request(b.dest, &b.kid, ASK_KIND, vec![], Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(status, Status::Busy);
    let refs = ReferralRefs::decode(&payload).expect("the Busy carries a CSRI");
    assert_eq!(refs.entries.len(), 1);
    let e = &refs.entries[0];
    assert_eq!((e.free_slots, e.inbound_dials), (3, 7));
    let want: Vec<(RowId, StatementId)> = c
        .route
        .statements
        .iter()
        .map(|s| (s.row_id, s.statement_id))
        .collect();
    assert_eq!(e.rows, want, "the route's rows, in the store's order");
    assert_eq!(total(&mb, TOKEN_REFERRED), 1);
    // The asker keeps it and wants C's rows from B, which serves them.
    eventually("a kept b's referral", || async {
        ma.referrals_received()
            .iter()
            .any(|(p, r)| *p == b.me && *r == refs)
    })
    .await;
    assert!(total(&ma, TOKEN_REFERRAL_RECEIVED) >= 1);
    eventually("a holds c's route rows", || async {
        for s in &c.route.statements {
            if !a.store.has(&s.statement_id).await.unwrap() {
                return false;
            }
        }
        true
    })
    .await;
    // Whether a row came by the offer or by the plain feed first is a race
    // (B serves them to A either way); the offer alone is witnessed in
    // `a_referral_offers_the_rows_the_asker_lacks_to_the_referrer`.
    assert!(total(&ma, TOKEN_REFERRAL_ROWS_OFFERED) <= 2);
    // One referral per window: the next Busy is bare.
    let (status, payload) = ma
        .request(b.dest, &b.kid, ASK_KIND, vec![], Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(status, Status::Busy);
    assert!(payload.is_empty());
    assert_eq!(total(&mb, TOKEN_REFERRAL_REPEAT_HELD), 1);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a received referral whose rows are not wanted from the referrer,
/// a row the asker already holds wanted again, or a referral taken from a
/// `Busy` under any id but the reserved one being kept from its waiter. The
/// rows named here are held by no one, so only the offer can want them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_referral_offers_the_rows_the_asker_lacks_to_the_referrer() {
    let (_net, a, b, ma, mb) = pair(RequestDoorConfig::default()).await;
    let held = b"key:already-held".to_vec();
    a.store.put(Arc::from(&held[..]), None).await.unwrap();
    let (held_id, held_row) = a.store.ids_for(&held).unwrap();
    let lacking: Vec<(RowId, StatementId)> = (0u8..3)
        .map(|i| (RowId(sha(&[b'r', i])), StatementId(sha(&[b's', i]))))
        .collect();
    let mut rows = lacking.clone();
    rows.push((held_row, held_id));
    let refs = ReferralRefs {
        entries: vec![crate::mesh::relief::RefEntry {
            free_slots: 1,
            inbound_dials: 0,
            rows,
        }],
    };
    let link = link_to(&ma, &b.me).await;
    let frame = Frame::Response {
        request_id: REFERRAL_ID,
        status: Status::Busy,
        payload: refs.encode().unwrap(),
    };
    assert!(super::relief::note_response(&ma.sh, link, &frame));
    eventually("the lacking rows were offered to b", || async {
        total(&ma, TOKEN_REFERRAL_ROWS_OFFERED) == 3
    })
    .await;
    assert_eq!(ma.referrals_received(), vec![(b.me.clone(), refs.clone())]);
    // Under any other id the response is its waiter's: noted, not taken.
    let other = Frame::Response {
        request_id: [7; 16],
        status: Status::Busy,
        payload: refs.encode().unwrap(),
    };
    assert!(!super::relief::note_response(&ma.sh, link, &other));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a stale report, or a candidate the store does not list, that is
/// still named: the `Busy` then goes bare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_refusal_names_no_node_the_store_does_not_list() {
    let (net, _a, b, ma, mb) = pair(throttling_door()).await;
    let c = node(&net, "c", 0xc3);
    hold_route(&b, &c).await;
    b.store.set_relay_candidates(vec![]);
    super::relief::refresh_candidates(&mb.sh).await;
    super::relief::note_slots(&mb.sh, c.me.clone(), 3, 0);
    let (status, payload) = ma
        .request(b.dest, &b.kid, ASK_KIND, vec![], Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(status, Status::Busy);
    assert!(payload.is_empty(), "c is no relay candidate");
    assert_eq!(total(&mb, TOKEN_REFERRED), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a relief lever that sheds a class 0 row, sends no referral after
/// a shed `Miss`, sends a referral under an id a waiter could take, or keeps
/// shedding once released (the asker's want then never lands).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relief_lever_misses_a_class_2_pull_then_refers_and_releases() {
    let (net, a, b, ma, mb) = pair(RequestDoorConfig::default()).await;
    let c = node(&net, "c", 0xc3);
    eligible_at(&b, &mb, &c, 2, 0).await;
    assert_eq!(
        mb.pull_shed_pulls(Duration::from_mins(1)),
        Duration::from_mins(1)
    );
    assert!(mb.shed_pulls_on());
    let (bulk, ident) = (b"chat:shed-me".to_vec(), b"key:kept".to_vec());
    for (bytes, class) in [(&bulk, 2u8), (&ident, 0u8)] {
        // The class is read when the statement enters the feed.
        let (sid, _) = b.store.ids_for(bytes).unwrap();
        b.store.set_class_of_statement(sid, class);
        b.store.put(Arc::from(&bytes[..]), None).await.unwrap();
    }
    let (bulk_id, _) = b.store.ids_for(&bulk).unwrap();
    let (ident_id, _) = b.store.ids_for(&ident).unwrap();
    mb.store_changed();
    eventually("the class 0 row is served under the lever", || async {
        a.store.has(&ident_id).await.unwrap()
    })
    .await;
    eventually("the class 2 want was shed and referred", || async {
        total(&mb, TOKEN_PULL_SHED) >= 1 && total(&ma, TOKEN_REFERRAL_RECEIVED) >= 1
    })
    .await;
    assert!(!a.store.has(&bulk_id).await.unwrap());
    let got = ma.referrals_received();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, b.me);
    assert_eq!(got[0].1.entries[0].free_slots, 2);
    // Released: the want, retried after the Miss's hint, lands.
    mb.pull_shed_pulls(Duration::ZERO);
    assert!(!mb.shed_pulls_on());
    eventually(
        "the class 2 row lands once the lever is released",
        || async { a.store.has(&bulk_id).await.unwrap() },
    )
    .await;
    assert_ne!(REFERRAL_ID, [0; 16]);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a shed with an empty referral set (the owner's rule: with no
/// eligible node the lever serves, never a bare refusal): the lever holds,
/// no node is eligible, and the class 2 row is served with nothing shed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relief_lever_serves_when_no_node_can_be_named() {
    let (_net, a, b, ma, mb) = pair(RequestDoorConfig::default()).await;
    b.store.set_relay_candidates(vec![]);
    super::relief::refresh_candidates(&mb.sh).await;
    mb.pull_shed_pulls(Duration::from_mins(1));
    let bulk = b"chat:serve-me".to_vec();
    let (sid, _) = b.store.ids_for(&bulk).unwrap();
    b.store.set_class_of_statement(sid, 2);
    b.store.put(Arc::from(&bulk[..]), None).await.unwrap();
    mb.store_changed();
    eventually("the class 2 row is served", || async {
        a.store.has(&sid).await.unwrap()
    })
    .await;
    assert_eq!(total(&mb, TOKEN_PULL_SHED), 0);
    assert!(ma.referrals_received().is_empty());
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a relief lever a host can set and leave: a pull holds for its
/// lease and, unrenewed, walks back to off by itself, and a lease over the
/// lever bound is cut to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relief_lever_walks_back_to_off_when_not_renewed() {
    let (_net, _a, _b, ma, mb) = pair(RequestDoorConfig::default()).await;
    assert!(!mb.shed_pulls_on(), "off at start");
    assert_eq!(
        mb.pull_shed_pulls(Duration::from_hours(1)),
        crate::load_levers::LEASE_MAX
    );
    mb.pull_shed_pulls(Duration::from_millis(300));
    assert!(mb.shed_pulls_on());
    eventually("the lease ran out", || async { !mb.shed_pulls_on() }).await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Catches a `CSHR` (a referral inline, before a shaping refusal) that the
/// node drops instead of keeping, keeps under any peer but the one its link
/// attributes, keeps with ids other than its statements', or a malformed one
/// that takes the link down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shaping_referral_is_kept_and_a_malformed_one_closes_nothing() {
    use crate::mesh::relief::{RefEntry, TOKEN_REFERRAL_MALFORMED, TOKEN_SHAPE_REFERRAL_RECEIVED};
    use crate::mesh::shape::cell::{Referral, ReferralEntry};
    let (net, a, b, ma, mb) = pair(RequestDoorConfig::default()).await;
    let c = node(&net, "c", 0xc3);
    let rows: Vec<(crate::mesh::frame::RowId, Arc<[u8]>)> = c
        .route
        .statements
        .iter()
        .map(|s| (crate::mesh::frame::RowId(s.row_id.0), Arc::clone(&s.bytes)))
        .collect();
    let (cshr, _) = Referral {
        entries: vec![ReferralEntry {
            free_slots: 3,
            inbound_dials: 2,
            rows,
        }],
    }
    .encode_within(usize::MAX)
    .unwrap();
    let link = link_to(&ma, &b.me).await;
    super::relief::note_shape_referral(&ma.sh, link, &cshr);
    eventually("a kept b's shaping referral", || async {
        !ma.referrals_received().is_empty()
    })
    .await;
    let want = ReferralRefs {
        entries: vec![RefEntry {
            free_slots: 3,
            inbound_dials: 2,
            rows: c
                .route
                .statements
                .iter()
                .map(|s| (s.row_id, a.store.ids_for(&s.bytes).unwrap().0))
                .collect(),
        }],
    };
    assert_eq!(ma.referrals_received(), vec![(b.me.clone(), want)]);
    assert_eq!(total(&ma, TOKEN_SHAPE_REFERRAL_RECEIVED), 1);
    let link = link_to(&ma, &b.me).await;
    super::relief::note_shape_referral(&ma.sh, link, b"CSHR\x01\x09");
    assert_eq!(total(&ma, TOKEN_REFERRAL_MALFORMED), 1);
    assert!(ma.knows_peer(&b.me) && mb.knows_peer(&a.me));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// `m`'s one link, attributed to `peer`. A crossing at bring-up supersedes
/// one of two links, and a message on the superseded one is rightly dropped,
/// so this waits for the survivor: one link, attributed.
async fn link_to(m: &MeshHandle, peer: &PeerRef) -> LinkHandle {
    let one = || {
        let g = m.sh.lock();
        let mut it = g.links.iter();
        match (it.next(), it.next()) {
            (Some((l, i)), None) if matches!(&i.state, LinkState::Attributed { peer: p } if p == peer) => {
                Some(*l)
            }
            _ => None,
        }
    };
    eventually("one attributed link", || async { one().is_some() }).await;
    one().expect("one attributed link")
}

fn rev_item(store: &MemStore, bytes: &[u8], n: i64) -> FeedItem {
    let (statement_id, row_id) = store.ids_for(bytes).unwrap();
    FeedItem {
        cursor: Cursor {
            admitted_us: n,
            statement_id: statement_id.0,
        },
        statement_id,
        row_id,
        class: 0,
        family: Arc::from("key:revocation"),
        size: bytes.len(),
    }
}

/// A handler that refuses every request, as a node with no handler for the
/// kind does: an old peer.
struct OldPeer;

#[async_trait::async_trait]
impl RequestHandler for OldPeer {
    async fn handle(&self, _req: IncomingRequest) -> (Status, Vec<u8>) {
        (Status::Refused("no_handler".to_owned()), Vec::new())
    }
}

/// Witnesses `CLM-revocation-two-sources` (CC 5.2, rc24 c04f7bf8) at the
/// node: each check asks a reachable serve seat and a peer, a different peer
/// each check. Catches a revocation check that asks one source while two are
/// up, skips the reachable serve seat, asks the same peer twice in a row
/// while another is up, or lists what a source holds without wanting what
/// this node lacks; and an old peer's refusal that stops the check or goes
/// uncounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clm_revocation_two_sources_a_check_asks_a_seat_and_a_new_peer() {
    let net = MemNet::new(5);
    let (a, s, p, q) = (
        node(&net, "a", 0xa1),
        node(&net, "s", 0x51),
        node(&net, "p", 0x71),
        node(&net, "q", 0x81),
    );
    for o in [&s, &p, &q] {
        a.store.set_node_route(o.me.clone(), o.route.clone());
        o.store.set_node_route(a.me.clone(), a.route.clone());
    }
    let ma = Mesh::start(cfg(
        &a,
        vec![s.dest, p.dest, q.dest],
        RequestDoorConfig::default(),
    ))
    .await
    .unwrap();
    let mut others = Vec::new();
    for o in [&s, &p, &q] {
        others.push(
            Mesh::start(cfg(o, vec![], RequestDoorConfig::default()))
                .await
                .unwrap(),
        );
    }
    eventually("a attributed to all three", || async {
        [&s, &p, &q].iter().all(|o| ma.knows_peer(&o.me))
    })
    .await;
    ma.set_serve_seats(vec![s.me.clone()]);
    // Each source holds one revocation A lacks; the seat's is withheld by no
    // one, the peers' differ.
    let revs: Vec<(Vec<u8>, &N)> = vec![
        (b"revocation:by-seat".to_vec(), &s),
        (b"revocation:by-p".to_vec(), &p),
        (b"revocation:by-q".to_vec(), &q),
    ];
    for (bytes, o) in &revs {
        o.store.put(Arc::from(&bytes[..]), None).await.unwrap();
        o.store.set_revocations(vec![rev_item(&o.store, bytes, 1)]);
    }
    let first = ma.check_revocations_now().await;
    assert_eq!(first.len(), 2);
    assert_eq!(first[0], s.me, "a reachable seat is asked first");
    let second = ma.check_revocations_now().await;
    assert_eq!(second[0], s.me);
    assert_ne!(second[1], first[1], "the peer changes at each check");
    assert_eq!(total(&ma, TOKEN_REVOCATION_CHECK), 2);
    for (bytes, _) in &revs {
        let (id, _) = a.store.ids_for(bytes).unwrap();
        eventually("a holds each source's revocation", || async {
            a.store.has(&id).await.unwrap()
        })
        .await;
    }
    // Old peers: each source refuses, each refusal is counted, and the check
    // still asks two.
    for m in &others {
        m.on_request(REVOCATION_IDS_KIND, Arc::new(OldPeer));
    }
    let third = ma.check_revocations_now().await;
    assert_eq!(third.len(), 2);
    assert_eq!(total(&ma, TOKEN_REVOCATION_SOURCE_REFUSED), 2);
    ma.shutdown(Duration::from_secs(2)).await;
    for m in others {
        m.shutdown(Duration::from_secs(2)).await;
    }
}
