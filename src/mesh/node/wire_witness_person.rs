//! Node-level witnesses of PERSON_ROWS: `MeshHandle::fetch_person` against a
//! node serving `person_rows_handler`, through `Mesh::start`, on `MemNet` and
//! `MemStore`.
//!
//! The file builds its own nodes (a copy of `tests.rs`'s `spec` and `config`),
//! with two differences that make the witnesses mean something:
//!
//! * a node's identity reference is the thumbprint of its `kid`, as in
//!   production, so a fetch offers ids to the very peer the link attributes;
//! * the serving node does not re-advertise: its replication reads its feed
//!   once, at link-up, and the person's statements are put into its store
//!   AFTER that, without waking it. A row reaches the asker only through the
//!   fetch's offer (or an explicit wake), never by ordinary replication.
//!
//! Each test says in its doc what it would catch.

#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::mesh::driver::ManualClock;
use crate::mesh::handshake::{SoftStatic, StaticDecap as _};
use crate::mesh::keys::StaticKeySource;
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::PeerKeys;

use crate::mesh::person_rows::{decode_answer, Answer};
use crate::mesh::replicate::ReplicateConfig;
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{Audience, NodeRoute, PersonRowOut, Statement, StatementId};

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
    // A statement's row is its first eight bytes: one person's cosigners share
    // a row.
    let store = Arc::new(MemStore::new(IdRule::RowPrefix(8)));
    store.audience_when(Arc::new(|b: &[u8]| {
        b.starts_with(b"route:")
            .then(|| Audience::Keys(BTreeSet::new()))
    }));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = [dest_byte; 16];
    let rns_x = sha(&[seed.as_slice(), b"rns-x25519"].concat());
    let rns_e = sha(&[seed.as_slice(), b"rns-ed25519"].concat());
    let kid = sha(format!("kid-{name}").as_bytes());
    let me = PeerRef::new(&ckt_urn(&kid));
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

/// `at` learns the route of `of` when it applies of's route row (the hello).
fn learn(at: &N, of: &N) {
    at.store.route_on_apply(
        format!("route:{}", of.name).as_bytes(),
        of.me.clone(),
        of.route.clone(),
    );
}

/// `at` already holds the route of `of`.
fn know(at: &N, of: &N) {
    at.store.set_node_route(of.me.clone(), of.route.clone());
}

fn cfg(s: &N, prefer: Vec<[u8; 16]>, clock: Option<Arc<dyn Clock>>) -> MeshConfig {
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
            first: None,
            finals: None,
            strangers: None,
            pulse: None,
            replicate: ReplicateConfig {
                // Nothing is advertised again on a timer: a row reaches the
                // asker through the fetch, or through a wake the test makes.
                readvertise_ms: 1 << 40,
                readvertise_max_ms: 1 << 40,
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
        // A wide person lane: a fetch of many pages runs at test speed. The
        // lane's own numbers are pinned in `request.rs` and by the burst
        // witness below, which restores them.
        request_door: RequestDoorConfig {
            lanes: vec![(
                PERSON_ROWS_KIND,
                crate::mesh::request::LaneBudget {
                    per_key_per_window: 10_000,
                    per_link_per_window: 10_000,
                    max_pending: 8,
                },
            )],
            ..RequestDoorConfig::default()
        },
        admit: AdmitConfig::default(),
        wire: WireConfig {
            person_pace_ms: 50,
            ..WireConfig::default()
        },
        signer: Arc::new(FakeSigner(key_record.clone())),
        verifier: Arc::new(FakeVerifier),
        own_key_record: Arc::from(key_record),
        clock: clock
            .unwrap_or_else(|| Arc::new(crate::mesh::driver::SystemClock::with_wall_base(WALL))),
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

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

struct World {
    a: N,
    b: N,
    ma: MeshHandle,
    mb: MeshHandle,
    _net: MemNet,
}

/// A and B attributed to each other; B serves PERSON_ROWS.
async fn world() -> World {
    // A controlled clock: while the pair comes up the fixture advances it
    // itself (the dial and handshake retries need time to pass), and once the
    // pair is up it is frozen, so no want timer, retry or window moves unless
    // a test moves it and every count is exact under any host load.
    let clock = Arc::new(ManualClock::with_wall(0, WALL));
    world_setup(Some(clock.clone()), false, Some(clock)).await
}

async fn world_with(clock: Option<Arc<dyn Clock>>) -> World {
    world_door(clock, false).await
}

async fn world_door(clock: Option<Arc<dyn Clock>>, stock_door: bool) -> World {
    world_setup(clock, stock_door, None).await
}

/// `advance`: a manual clock the fixture moves 50 ms per poll while it waits
/// for the pair to attribute (the dial and handshake timers run on it).
async fn world_setup(
    clock: Option<Arc<dyn Clock>>,
    stock_door: bool,
    advance: Option<Arc<ManualClock>>,
) -> World {
    let net = MemNet::new(5);
    let (a, b) = (node(&net, "a", 0xa1), node(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    know(&a, &b);
    let mut cb = cfg(&b, vec![], clock.clone());
    if stock_door {
        cb.request_door = RequestDoorConfig::default();
    }
    let ma = Mesh::start(cfg(&a, vec![b.dest], clock)).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    mb.on_request(PERSON_ROWS_KIND, mb.person_rows_handler());
    eventually("a and b attributed to each other", || async {
        if let Some(c) = &advance {
            c.advance(50);
        }
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // Let the feed reads finish before anything is put. A node reads its feed
    // at link-up (`mesh_advertise_ids_first_sync`), holds back one
    // statement (`mesh_advertise_withheld`), and asks about it again in one
    // re-ask pass after a store change (`mesh_advertise_reask_pass`); a read
    // that came after the test had put the person's rows would advertise them
    // and A would hold them before the fetch asked. (A real-time sleep here
    // only guessed at this.)
    let read_once = |m: &MeshHandle| {
        total(m, "mesh_advertise_ids_first_sync") >= 1 && total(m, "mesh_advertise_withheld") >= 1
    };
    eventually("both nodes have read their feed once", || async {
        read_once(&ma) && read_once(&mb)
    })
    .await;
    // Whether admitting the other's key statement came before that read or
    // after it is the order of two tasks: a walk gives way to the peer's
    // frames, so it often came before, and then no pass is owed. A change made
    // now, after the read, owes the pass either way.
    for m in [&ma, &mb] {
        if total(m, "mesh_advertise_reask_trigger") == 0 {
            m.store_changed();
        }
    }
    let settled = |m: &MeshHandle| {
        total(m, "mesh_advertise_ids_first_sync") >= 1 && total(m, "mesh_advertise_reask_pass") >= 1
    };
    eventually("both nodes have read their feed", || async {
        settled(&ma) && settled(&mb)
    })
    .await;
    // A node can owe a second pass: its own trigger came just after the check
    // above had made one. That pass would read the feed after a test had put
    // the person's rows, and A would hold them before the fetch asked (seen
    // once, on Windows).
    still(&ma, &mb).await;
    World {
        a,
        b,
        ma,
        mb,
        _net: net,
    }
}

/// Wait until neither node has counted anything for a second: whatever
/// replication still owed is done. The nodes' clock stands, so nothing starts
/// by itself afterwards. A test that compares counts, or that needs a row to
/// travel one way and no other, takes its first reading after this.
async fn still(ma: &MeshHandle, mb: &MeshHandle) {
    let read = || (ma.metrics_totals(), mb.metrics_totals());
    let mut last = read();
    let mut quiet = 0;
    for _ in 0..1200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = read();
        if now == last {
            quiet += 1;
            if quiet == 20 {
                return;
            }
        } else {
            quiet = 0;
            last = now;
        }
    }
    panic!("the nodes never stood still: {last:?}");
}

async fn done(w: World) {
    w.ma.shutdown(Duration::from_secs(2)).await;
    w.mb.shutdown(Duration::from_secs(2)).await;
}

fn identity(n: u8) -> String {
    ckt_urn(&sha(&[b'p', n]))
}

/// One row to hold and script: its family, class, and statement bytes. All of
/// a row's statements begin with the same eight bytes.
struct Spec(&'static str, u8, Vec<Vec<u8>>);

/// Put the statements into `b`'s store and script `person_rows` for
/// `identity`. Returns every statement id. Its replication is not woken, and
/// no read of its feed sees them, whatever wakes it later: on a busy machine
/// one did, and brought rows before the fetch asked for them (#1303).
/// [`MemStore::open_feed`] lets the feed give them out.
async fn serve(b: &N, identity: &str, specs: Vec<Spec>) -> (Vec<StatementId>, Vec<PersonRowOut>) {
    b.store.shut_feed();
    let mut rows = Vec::new();
    let mut all = Vec::new();
    for Spec(family, class, statements) in specs {
        let mut ids = Vec::new();
        let mut row = None;
        for bytes in &statements {
            b.store.put(Arc::from(&bytes[..]), None).await.unwrap();
            let (sid, rid) = b.store.ids_for(bytes).unwrap();
            ids.push(sid);
            row = Some(rid);
        }
        ids.sort();
        all.extend(ids.iter().copied());
        rows.push(PersonRowOut {
            row: row.unwrap(),
            family: Arc::from(family),
            statements: ids,
            class,
        });
    }
    b.store.set_person_rows(identity, rows.clone());
    all.sort();
    (all, rows)
}

/// The three rows that make a person reachable, plus `extra`.
fn basic(tag: u8) -> Vec<Spec> {
    vec![
        Spec(
            "key:record",
            0,
            vec![format!("KEYREC{tag:02}-v").into_bytes()],
        ),
        Spec(
            "ownership:responsible_party:node:v1",
            0,
            vec![format!("OWNBND{tag:02}-v").into_bytes()],
        ),
        Spec(
            "identity:occurrence",
            0,
            vec![format!("OCCUR{tag:03}-v").into_bytes()],
        ),
    ]
}

fn cosigners(tag: u8, n: usize) -> Spec {
    Spec(
        "membership:cosigned",
        1,
        (0..n)
            .map(|i| format!("COSIGN{tag}-{i:05}").into_bytes())
            .collect(),
    )
}

async fn a_holds_all(w: &World, ids: &[StatementId]) {
    eventually("the asker holds every listed statement", || async {
        for id in ids {
            if !w.a.store.has(id).await.unwrap() {
                return false;
            }
        }
        true
    })
    .await;
}

fn fetched(r: &PersonFetch) -> (u32, u32, u32, bool) {
    match r {
        PersonFetch::Fetched {
            pages,
            offered,
            already_held,
            complete,
            ..
        } => (*pages, *offered, *already_held, *complete),
        other => panic!("not a fetch: {other:?}"),
    }
}

/// Would catch a fetch whose offered ids are not wanted, or whose rows do not
/// arrive through the door: the three rows of a reachable person are listed,
/// offered to B's session, wanted lowest class first and held by A, each
/// applied as B's.
#[tokio::test]
async fn node_a_person_fetch_wants_the_answered_ids_and_the_rows_arrive_with_the_peer_as_presenter()
{
    let w = world().await;
    let who = identity(1);
    let (ids, _) = serve(&w.b, &who, basic(1)).await;
    let applies = w.a.store.counters().applies;
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert_eq!(fetched(&r), (1, 3, 0, true));
    a_holds_all(&w, &ids).await;
    assert!(
        w.a.store.counters().applies >= applies + 3,
        "each row entered the store's door through apply"
    );
    assert_eq!(total(&w.ma, "mesh_person_rows_offered"), 3);
    assert_eq!(total(&w.mb, "mesh_person_rows_served"), 1);
    done(w).await;
}

/// The node there is not the recipient the caller names: the far end would refuse the proof,
/// and say nothing.
///
/// Would catch: a request that is sent and asked again until its deadline of half a minute,
/// and begun anew by its caller, for days (#1279).
#[tokio::test]
async fn node_a_request_for_another_recipient_ends_at_once_by_name() {
    let w = world().await;
    let began = tokio::time::Instant::now();
    let r = w.ma.fetch_person(w.b.dest, &w.a.kid, &identity(1)).await;
    assert!(matches!(r, Err(MeshError::OtherRecipient)), "{r:?}");
    assert!(began.elapsed() < Duration::from_secs(1));
    assert_eq!(total(&w.ma, TOKEN_OTHER_RECIPIENT), 1);
    assert_eq!(
        total(&w.mb, "mesh_request_bad_proof"),
        0,
        "nothing was sent"
    );
    done(w).await;
}

/// Would catch a fetch that stops after one page, or repeats one: 300 rows
/// are two pages (192 and 108), and every id is offered once.
#[tokio::test]
async fn node_a_person_fetch_pages_until_the_cursor_is_none() {
    let w = world().await;
    let who = identity(2);
    let mut specs = basic(2);
    for i in 0..297u16 {
        specs.push(Spec(
            "membership:cosigned",
            1,
            vec![format!("ONEROW{i:03}").into_bytes()],
        ));
    }
    let (ids, _) = serve(&w.b, &who, specs).await;
    assert_eq!(ids.len(), 300);
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert_eq!(fetched(&r), (2, 300, 0, true));
    a_holds_all(&w, &ids).await;
    assert_eq!(total(&w.mb, "mesh_person_rows_served"), 2);
    done(w).await;
}

/// Would catch a fetch that truncates a counted row: 500 cosigners arrive
/// whole over three answers, each answer starting strictly after the last id
/// of the one before, the store asked for the same row again each time, and
/// every statement id Wanted exactly once.
#[tokio::test]
async fn node_a_500_signer_row_arrives_whole_over_three_answers() {
    let w = world().await;
    let who = identity(3);
    let mut specs = basic(3);
    specs.push(cosigners(3, 500));
    let (ids, _) = serve(&w.b, &who, specs).await;
    assert_eq!(ids.len(), 503);
    let wants = total(&w.ma, "mesh_want_ids_sent");
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    // The ordinary exchange runs beside it, and may have brought some before they are asked for.
    let (pages, offered, held, complete) = fetched(&r);
    assert!(complete && offered + held == 503, "{r:?}");
    assert!(
        pages >= 4,
        "three chunks of the big row and the others: {r:?}"
    );
    a_holds_all(&w, &ids).await;
    assert_eq!(
        total(&w.ma, "mesh_want_ids_sent") - wants,
        503,
        "every statement id Wanted exactly once"
    );
    // The store was asked for the big row's chunks with one row cursor and a
    // moving last id: the request cursor repeats while the answer moves.
    let asked = w.b.store.person_asked();
    let repeats = asked
        .windows(2)
        .filter(|p| p[0].cursor == p[1].cursor)
        .count();
    assert!(
        repeats >= 2,
        "the same row asked again for each chunk: {asked:?}"
    );
    done(w).await;
}

type Hook = Box<dyn Fn(Answer) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// A handler that runs another and then a hook with the answer it gave.
struct After {
    inner: Arc<dyn RequestHandler>,
    hook: Hook,
}

#[async_trait]
impl RequestHandler for After {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let (st, body) = self.inner.handle(req).await;
        if let Some(a) = decode_answer(&body) {
            (self.hook)(a).await;
        }
        (st, body)
    }
}

/// A statement of the 500-signer row whose id sorts on the wanted side of
/// `bound`.
fn cosigner_by(tag: u8, bound: StatementId, above: bool) -> Vec<u8> {
    for k in 0..100_000u32 {
        let bytes = format!("COSIGN{tag}-x{k:06}").into_bytes();
        let id = StatementId(sha(&bytes));
        if (id > bound) == above {
            return bytes;
        }
    }
    panic!("no id on that side");
}

async fn mid_fetch(above: bool) {
    let w = world().await;
    let tag = if above { 4 } else { 5 };
    let who = identity(tag);
    let mut specs = basic(tag);
    specs.push(cosigners(tag, 500));
    let wants0 = total(&w.ma, "mesh_want_ids_sent");
    let (ids, rows) = serve(&w.b, &who, specs).await;
    // The big row's ids, ascending: the late id sorts above the first chunk's
    // last id (so a later answer carries it) or below it (so this fetch has
    // passed its place).
    let mut big: Vec<StatementId> = (0..500)
        .map(|i| StatementId(sha(format!("COSIGN{tag}-{i:05}").as_bytes())))
        .collect();
    big.sort();
    let late_bytes = if above {
        cosigner_by(tag, big[300], true)
    } else {
        cosigner_by(tag, big[10], false)
    };
    let late = StatementId(sha(&late_bytes));
    // Admitted after the first chunk answered (above) or the second (below).
    let chunks = Arc::new(AtomicUsize::new(0));
    let when = if above { 1 } else { 2 };
    let (store, who2) = (w.b.store.clone(), who.clone());
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(After {
            inner: w.mb.person_rows_handler(),
            hook: Box::new(move |a| {
                let (store, who2, lb, mut rows, n) = (
                    store.clone(),
                    who2.clone(),
                    late_bytes.clone(),
                    rows.clone(),
                    chunks.clone(),
                );
                Box::pin(async move {
                    let chunk = a.next.is_some_and(|c| c.last_sid.is_some());
                    if chunk && n.fetch_add(1, Ordering::SeqCst) + 1 == when {
                        store.put(Arc::from(&lb[..]), None).await.unwrap();
                        let (sid, _) = store.ids_for(&lb).unwrap();
                        for r in &mut rows {
                            if r.statements.len() > 100 {
                                r.statements.push(sid);
                                r.statements.sort();
                            }
                        }
                        store.set_person_rows(&who2, rows);
                    }
                })
            }),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    let (_, offered, _, complete) = fetched(&r);
    assert!(complete, "{r:?}");
    // The id above the last one sent is in a later answer, once; the one
    // below is not in this fetch.
    assert_eq!(offered, if above { 504 } else { 503 }, "{r:?}");
    // Either way it reaches the asker: by the fetch, or (below) by ordinary
    // replication once the serving node advertises. No id is wanted twice.
    if !above {
        w.b.store.open_feed();
        w.mb.store_changed();
    }
    let mut every = ids.clone();
    every.push(late);
    a_holds_all(&w, &every).await;
    assert_eq!(
        total(&w.ma, "mesh_want_ids_sent") - wants0,
        504,
        "504 distinct ids, each Wanted once"
    );
    done(w).await;
}

/// Would catch a fetch that skips or repeats a cosigner admitted mid-fetch
/// when its id is above the last one sent: it is in a later answer, once.
#[tokio::test]
async fn node_a_cosigner_admitted_mid_fetch_above_the_last_id_arrives_once() {
    mid_fetch(true).await;
}

/// Would catch a fetch that goes back for a cosigner admitted below the last
/// id sent: this fetch does not carry it; it arrives by ordinary replication
/// within the session's want timeout, and no id is wanted twice.
#[tokio::test]
async fn node_a_cosigner_admitted_mid_fetch_below_the_last_id_arrives_by_replication() {
    mid_fetch(false).await;
}

/// A handler that answers from a script, one entry per request.
struct Script {
    answers: Vec<(Status, Vec<u8>)>,
    n: AtomicUsize,
}

#[async_trait]
impl RequestHandler for Script {
    async fn handle(&self, _req: IncomingRequest) -> (Status, Vec<u8>) {
        let i = self.n.fetch_add(1, Ordering::SeqCst);
        self.answers
            .get(i)
            .or_else(|| self.answers.last())
            .cloned()
            .unwrap()
    }
}

fn answer_bytes(entries: &[(u16, u8)], next: Option<WireCursor>) -> Vec<u8> {
    prow::encode_answer(&Answer {
        entries: entries
            .iter()
            .map(|(i, c)| {
                let mut b = [0u8; 32];
                b[..2].copy_from_slice(&i.to_be_bytes());
                (StatementId(b), *c)
            })
            .collect(),
        next,
    })
}

/// Would catch a fetch that never ends: the serving node's answers go on for
/// ever, so the fetch stops at 32 answers by name and hands back the cursor to
/// resume from.
#[tokio::test]
async fn node_a_person_fetch_stops_at_the_page_cap_by_name_and_returns_the_resume_cursor() {
    let w = world().await;
    let who = identity(6);
    let mut cursors = Vec::new();
    for i in 0..40u8 {
        cursors.push((
            Status::Ok,
            answer_bytes(
                &[(u16::from(i) + 1, 2)],
                Some(WireCursor {
                    row: Some([i + 1; 32]),
                    last_sid: None,
                }),
            ),
        ));
    }
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(Script {
            answers: cursors,
            n: AtomicUsize::new(0),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    let PersonFetch::Fetched {
        pages,
        complete,
        resume,
        ..
    } = r
    else {
        panic!("{r:?}")
    };
    assert_eq!(pages, 32);
    assert!(!complete);
    assert_eq!(resume.and_then(|c| c.row), Some([32; 32]));
    assert_eq!(total(&w.ma, "mesh_person_rows_page_cap"), 1);
    done(w).await;
}

/// Would catch a fetch that loops on a server whose answer's cursor is the
/// cursor it was asked with.
#[tokio::test]
async fn node_a_repeated_cursor_stops_the_fetch_by_name() {
    let w = world().await;
    let who = identity(7);
    let c = WireCursor {
        row: Some([9; 32]),
        last_sid: None,
    };
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(Script {
            answers: vec![(Status::Ok, answer_bytes(&[(1, 2)], Some(c)))],
            n: AtomicUsize::new(0),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    let PersonFetch::Fetched {
        pages,
        complete,
        resume,
        ..
    } = r
    else {
        panic!("{r:?}")
    };
    assert_eq!((pages, complete, resume), (2, false, Some(c)));
    assert_eq!(total(&w.ma, "mesh_person_rows_cursor_stuck"), 1);
    done(w).await;
}

/// Would catch a fetch that gives up on a busy page, or asks for the next
/// cursor instead of the same one: the first answer is Busy, and the page is
/// asked again with the same cursor after the pace.
#[tokio::test]
async fn node_a_rate_refused_page_is_asked_again_with_the_same_cursor_after_the_window() {
    let w = world().await;
    let who = identity(8);
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(Script {
            answers: vec![
                (Status::Busy, Vec::new()),
                (Status::Ok, answer_bytes(&[(1, 2)], None)),
            ],
            n: AtomicUsize::new(0),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert_eq!(fetched(&r), (1, 1, 0, true));
    assert_eq!(total(&w.ma, "mesh_person_rows_paced"), 1);
    done(w).await;
}

/// Would catch a fetch that makes a stranger out of an attributed link, or the
/// other way: a node that answers in the wrong shape ends the fetch by name.
#[tokio::test]
async fn node_a_malformed_answer_ends_the_fetch_by_name() {
    let w = world().await;
    let who = identity(9);
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(Script {
            answers: vec![(Status::Ok, b"not an answer".to_vec())],
            n: AtomicUsize::new(0),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await;
    assert!(
        matches!(&r, Err(MeshError::PersonRows(t)) if t == "person_rows_answer_malformed"),
        "{r:?}"
    );
    done(w).await;
}

/// Would catch a fetch that tells a self-only person from one that does not
/// exist: both end `NotReachableWithoutCode`, in one round each, with the same
/// frames each way, the same counts and the same store work.
#[tokio::test]
async fn node_a_self_only_person_and_a_nonexistent_identity_cannot_be_told_apart() {
    let w = world().await;
    let (unknown, self_only) = (identity(10), identity(11));
    // The self-only person holds rows, none of which a stranger may receive.
    let (ids, _) = serve(&w.b, &self_only, basic(11)).await;
    w.b.store.hide_person(&self_only);
    // Those rows also travel by ordinary replication, whenever it next runs.
    // It runs now and is waited for: inside one of the two fetches it would
    // be counted as a difference between them (seen on slow hosts, always in
    // the first). Holding the rows is not its end: the asker then advertises
    // them itself, which on Windows fell into the first fetch.
    w.b.store.open_feed();
    w.mb.store_changed();
    a_holds_all(&w, &ids).await;
    still(&w.ma, &w.mb).await;
    let wants = total(&w.ma, "mesh_want_ids_sent");
    let before_a = w.ma.metrics_totals();
    let before_b = w.mb.metrics_totals();
    let one =
        w.ma.fetch_person(w.b.dest, &w.b.kid, &unknown)
            .await
            .unwrap();
    let mid_a = w.ma.metrics_totals();
    let mid_b = w.mb.metrics_totals();
    let two =
        w.ma.fetch_person(w.b.dest, &w.b.kid, &self_only)
            .await
            .unwrap();
    let after_a = w.ma.metrics_totals();
    let after_b = w.mb.metrics_totals();
    assert_eq!(one, PersonFetch::NotReachableWithoutCode);
    assert_eq!(one, two, "the same outcome");
    let delta = |x: &std::collections::BTreeMap<&'static str, u64>,
                 y: &std::collections::BTreeMap<&'static str, u64>| {
        let mut d = std::collections::BTreeMap::new();
        for (k, v) in y {
            let n = v - x.get(k).copied().unwrap_or(0);
            if n > 0 {
                d.insert(*k, n);
            }
        }
        d
    };
    assert_eq!(
        delta(&before_a, &mid_a),
        delta(&mid_a, &after_a),
        "the asker's counts"
    );
    assert_eq!(
        delta(&before_b, &mid_b),
        delta(&mid_b, &after_b),
        "the server's counts"
    );
    assert_eq!(total(&w.ma, "mesh_person_not_reachable_without_code"), 2);
    // One round each: one request, one response, no Want.
    assert_eq!(total(&w.ma, "mesh_want_ids_sent"), wants);
    let asked = w.b.store.person_asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].work, asked[1].work, "equal store work");
    done(w).await;
}

/// Would catch a fetch that checks for a session before it reads the answer:
/// on a node with no replication session to the target, a first page with
/// nothing in it still ends `NotReachableWithoutCode`, not `NoSession`.
#[tokio::test]
async fn node_not_reachable_without_code_is_decided_before_any_session_check() {
    let net = MemNet::new(3);
    let (a, b) = (node(&net, "a", 0xa1), node(&net, "b", 0xb2));
    // A learns B's route from B's hello but B never learns A: A is a
    // stranger, and its link is closed after the request.
    learn(&a, &b);
    let ma = Mesh::start(cfg(&a, vec![], None)).await.unwrap();
    let mb = Mesh::start(cfg(&b, vec![], None)).await.unwrap();
    mb.on_request(PERSON_ROWS_KIND, mb.person_rows_handler());
    let r = ma
        .fetch_person(b.dest, &b.kid, &identity(12))
        .await
        .unwrap();
    assert_eq!(r, PersonFetch::NotReachableWithoutCode);
    assert_eq!(total(&ma, "mesh_person_rows_no_session"), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a fetch that offers ids to nobody: B answers with ids A lacks,
/// and between the answer and the offer the route between A and B is cut (the
/// links close, so A has no session to B and no keyed link; the test gate
/// holds the fetch at exactly that point). The fetch ends `NoSession` by name
/// (`mesh_person_rows_no_session`), offers nothing, and does not report the
/// fetch complete. (MemNet attributes a dialled peer before the request
/// returns, so only a gate can order this.)
#[tokio::test]
async fn node_ids_answered_to_a_node_with_no_session_end_no_session_by_name() {
    let w = world().await;
    let who = identity(21);
    let (_ids, _rows) = serve(&w.b, &who, basic(21)).await;
    let reached = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    let World {
        a,
        b,
        ma,
        mb,
        _net: net,
    } = w;
    *ma.sh
        .offer_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((reached.clone(), proceed.clone()));
    let ma = Arc::new(ma);
    let (ma2, id2) = (ma.clone(), who.clone());
    let (dest, kid) = (b.dest, b.kid);
    let fetch = tokio::spawn(async move { ma2.fetch_person(dest, &kid, &id2).await });
    reached.notified().await;
    net.partition(a.dest, b.dest, true);
    eventually("a has no session to b and no keyed link", || async {
        !ma.sh.offers.has_session(&b.me) && ma.keyed_link_to(&b.dest).is_none()
    })
    .await;
    proceed.notify_one();
    let r = fetch.await.unwrap().unwrap();
    assert_eq!(r, PersonFetch::NoSession, "{r:?}");
    assert_eq!(total(&ma, "mesh_person_rows_no_session"), 1);
    assert_eq!(total(&ma, "mesh_person_rows_offered"), 0);
    let Ok(ma) = Arc::try_unwrap(ma) else {
        panic!("the fetch task has ended");
    };
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch an id the answer lists that the peer never serves being treated
/// as anything but an ordinary want: it is Wanted, the peer misses, and the
/// want times out into the owed set like any other. The fetch itself ends.
#[tokio::test]
async fn node_an_id_the_answer_lists_but_the_peer_never_serves_times_out_as_an_ordinary_want() {
    let w = world().await;
    let who = identity(14);
    // An id B does not hold.
    w.mb.on_request(
        PERSON_ROWS_KIND,
        Arc::new(Script {
            answers: vec![(Status::Ok, answer_bytes(&[(7, 0)], None))],
            n: AtomicUsize::new(0),
        }),
    );
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert_eq!(fetched(&r), (1, 1, 0, true));
    eventually("the want for the unserved id timed out", || async {
        total(&w.ma, "mesh_want_timeout_owed")
            + total(&w.ma, "mesh_want_timeout_retry")
            + total(&w.ma, "mesh_miss_received")
            >= 1
    })
    .await;
    done(w).await;
}

/// Would catch a fetch repeated at once for the same identity from the same
/// target: the second is suppressed and counted, and the store is not asked
/// again; after a minute it is asked.
#[tokio::test]
async fn node_the_same_identity_is_not_re_fetched_from_one_target_within_60_s() {
    let clock = Arc::new(ManualClock::new(0));
    let w = world_with(Some(clock.clone())).await;
    let who = identity(15);
    serve(&w.b, &who, basic(15)).await;
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert!(fetched(&r).3);
    let asked = w.b.store.person_asked().len();
    let again = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert_eq!(fetched(&again), (0, 0, 0, true));
    assert_eq!(
        w.b.store.person_asked().len(),
        asked,
        "the store is not asked"
    );
    assert_eq!(total(&w.ma, "mesh_person_rows_reask_suppressed"), 1);
    clock.advance(61_000);
    let third = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert!(fetched(&third).0 >= 1);
    assert!(w.b.store.person_asked().len() > asked);
    done(w).await;
}

/// Would catch the person rows lane sharing the bulk agreement's budget: a
/// burst of person lookups from one key on one link leaves the bulk statement
/// answered `Ok`.
#[tokio::test]
async fn node_a_burst_of_person_fetches_leaves_the_bulk_agreement_answered_ok() {
    let w = world_door(None, true).await;
    let kid = w.b.kid;
    for i in 0..20u8 {
        let who = identity(100 + i);
        let _ =
            w.ma.request(
                w.b.dest,
                &kid,
                PERSON_ROWS_KIND,
                prow::encode_request(&who, None),
                Duration::from_secs(2),
            )
            .await;
    }
    let (st, body) =
        w.ma.request(
            w.b.dest,
            &kid,
            crate::mesh::bulk::BULK_STATEMENT_KIND,
            crate::mesh::bulk::BULK_STATEMENT_V1.to_vec(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(st, Status::Ok);
    assert_eq!(body, crate::mesh::bulk::BULK_STATEMENT_V1.to_vec());
    done(w).await;
}

/// A mail host that remembers what it was given.
#[derive(Default)]
struct Mail {
    delivered: std::sync::Mutex<Vec<([u8; 16], Vec<u8>)>>,
    outcomes: std::sync::Mutex<Vec<SendOutcome>>,
}

impl MailHost for Mail {
    fn deliver(&self, id: [u8; 16], _recipient: [u8; RECIPIENT_LEN], bytes: Arc<[u8]>) {
        self.delivered.lock().unwrap().push((id, bytes.to_vec()));
    }
    fn outcome(&self, _id: [u8; 16], outcome: SendOutcome) {
        self.outcomes.lock().unwrap().push(outcome);
    }
    fn count(&self, _token: &'static str) {}
    fn is_forwarder(&self, _peer: &PeerRef) -> bool {
        true
    }
    fn is_carrier(&self, _peer: &PeerRef) -> bool {
        false
    }
}

/// Would catch a fetch that does not leave the contact request a way to B:
/// after the fetch brings B's rows, A sends the sealed contact request to B's
/// identity key (`SealedScope::Stranger`), it reaches B's node once, and B's
/// sealed acceptance comes back the same way. Edge only carries the envelopes
/// and never opens them.
#[tokio::test]
async fn node_after_a_fetch_a_sealed_contact_request_reaches_bs_announced_node_and_the_sealed_acceptance_returns(
) {
    let net = MemNet::new(5);
    let (a, b) = (node(&net, "a", 0xa1), node(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    know(&a, &b);
    let (mail_a, mail_b) = (Arc::new(Mail::default()), Arc::new(Mail::default()));
    let mut ca = cfg(&a, vec![b.dest], None);
    ca.wire.mail_host = Some(mail_a.clone());
    let mut cb = cfg(&b, vec![], None);
    cb.wire.mail_host = Some(mail_b.clone());
    cb.owned = true;
    let (ma, mb) = (
        Mesh::start(ca).await.unwrap(),
        Mesh::start(cb).await.unwrap(),
    );
    mb.on_request(PERSON_ROWS_KIND, mb.person_rows_handler());
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    let who = identity(40);
    serve(&b, &who, basic(40)).await;
    let r = ma.fetch_person(b.dest, &b.kid, &who).await.unwrap();
    assert!(fetched(&r).3);
    // B is addressed by its identity key's thumbprint; A by its own.
    let (rec_b, rec_a) = ([0x77u8; RECIPIENT_LEN], [0x66u8; RECIPIENT_LEN]);
    mb.set_identity_recipients(vec![rec_b]).unwrap();
    ma.set_identity_recipients(vec![rec_a]).unwrap();
    let request: Arc<[u8]> = Arc::from(&b"sealed contact request"[..]);
    ma.send_sealed([0x11; 16], rec_b, 60, SealedScope::Stranger, request)
        .unwrap();
    eventually("the request reaches B's node", || async {
        !mail_b.delivered.lock().unwrap().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        *mail_b.delivered.lock().unwrap(),
        vec![([0x11; 16], b"sealed contact request".to_vec())],
        "once, byte for byte"
    );
    let accept: Arc<[u8]> = Arc::from(&b"sealed acceptance"[..]);
    mb.send_sealed([0x22; 16], rec_a, 60, SealedScope::Stranger, accept)
        .unwrap();
    eventually("the acceptance returns to A's node", || async {
        !mail_a.delivered.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(
        mail_a.delivered.lock().unwrap()[0],
        ([0x22; 16], b"sealed acceptance".to_vec())
    );
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a fetch whose future the host drops mid-way leaving its
/// identity marked under way: every later fetch of it from that target then
/// answered "fetched, nothing new" without asking, until restart.
#[tokio::test]
async fn node_a_person_fetch_dropped_mid_way_leaves_the_identity_fetchable() {
    let w = world().await;
    let who = identity(31);
    serve(&w.b, &who, basic(31)).await;
    let reached = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    *w.ma
        .sh
        .offer_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((reached.clone(), proceed.clone()));
    {
        let fetch = w.ma.fetch_person(w.b.dest, &w.b.kid, &who);
        tokio::pin!(fetch);
        tokio::select! {
            _ = &mut fetch => panic!("the gate holds the fetch"),
            () = reached.notified() => {}
        }
        // The host gives up on it here: the future is dropped.
    }
    let asked = w.b.store.person_asked().len();
    let r = w.ma.fetch_person(w.b.dest, &w.b.kid, &who).await.unwrap();
    assert!(fetched(&r).0 >= 1, "{r:?}");
    assert!(
        w.b.store.person_asked().len() > asked,
        "the target is asked again"
    );
    assert_eq!(total(&w.ma, "mesh_person_rows_reask_suppressed"), 0);
    done(w).await;
}

/// A handler that answers after a pause, so a request stays pending at the
/// door while another comes.
struct Slow(Arc<dyn RequestHandler>);

#[async_trait]
impl RequestHandler for Slow {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.0.handle(req).await
    }
}

/// Would catch two fetches of different people from one target overlapping:
/// the target's door holds one pending request per asker key and refuses the
/// second as busy, and the asker waited out the person pace (a minute in a
/// node) before asking again. They take turns now, and neither is paced.
#[tokio::test]
async fn node_two_person_fetches_to_one_target_take_turns_and_neither_is_paced() {
    let w = world().await;
    let (one, two) = (identity(32), identity(33));
    serve(&w.b, &one, basic(32)).await;
    serve(&w.b, &two, basic(33)).await;
    w.mb.on_request(PERSON_ROWS_KIND, Arc::new(Slow(w.mb.person_rows_handler())));
    let (r1, r2) = tokio::join!(
        w.ma.fetch_person(w.b.dest, &w.b.kid, &one),
        w.ma.fetch_person(w.b.dest, &w.b.kid, &two),
    );
    assert!(fetched(&r1.unwrap()).3);
    assert!(fetched(&r2.unwrap()).3);
    assert_eq!(
        total(&w.ma, prow::TOKEN_PACED),
        0,
        "no fetch waited out the pace"
    );
    assert_eq!(
        total(&w.mb, "mesh_request_person_rows_key_pending"),
        0,
        "the target refused nothing as pending"
    );
    done(w).await;
}
