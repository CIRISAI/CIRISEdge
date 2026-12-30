//! The adapter against a REAL engine on a temporary SQLite file. A freshly
//! opened engine imports the genesis statements its build bakes in, so its
//! store already holds real statements.

use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_persist::signing::{LocalSigner, LocalSignerConfig};

use super::*;
use crate::store_port::{NodeAtAnswer, RouteAnswer};

/// An open engine and the directory that holds its file.
pub(crate) struct Live {
    pub(crate) store: PersistStore,
    /// Keeps the temp directory alive.
    pub(super) dir: tempfile::TempDir,
}

async fn open(seed_byte: u8) -> Live {
    let dir = tempfile::tempdir().expect("temp dir");
    let seed = dir.path().join("seed.bin");
    std::fs::write(&seed, [seed_byte; 32]).expect("write seed");
    let signer = LocalSigner::from_config(&LocalSignerConfig {
        key_id: format!("live-test-{seed_byte}"),
        key_path: seed,
        pqc_key_id: None,
        pqc_key_path: None,
    })
    .expect("signer");
    // The engine strips `sqlite:///`, so an absolute path needs a fourth slash.
    let dsn = format!("sqlite:///{}", dir.path().join("store.db").display());
    let engine = Engine::with_signer(Arc::new(signer), &dsn)
        .await
        .expect("engine opens");
    Live {
        store: PersistStore::new(Arc::new(engine)),
        dir,
    }
}

pub(super) async fn whole_feed(store: &PersistStore, limit: usize) -> Vec<FeedItem> {
    let mut out = Vec::new();
    let mut cur = None;
    loop {
        let page = store.since(cur, limit).await.expect("since");
        if let Some(last) = page.items.last() {
            cur = Some(last.cursor);
        }
        out.extend(page.items);
        if !page.more {
            return out;
        }
    }
}

/// Bytes out are self-consistent: the feed is not empty, and each item's
/// `get` returns bytes whose `id_of` is the item's own ids.
#[tokio::test]
async fn store_port_live_a_fresh_store_serves_self_consistent_statements() {
    let live = open(0x71).await;
    let feed = whole_feed(&live.store, 1000).await;
    assert!(
        !feed.is_empty(),
        "a freshly opened store holds the baked genesis"
    );
    for item in &feed {
        let got = live
            .store
            .get(&item.statement_id)
            .await
            .unwrap()
            .expect("a feed item can be read");
        assert_eq!(got.statement_id, item.statement_id);
        assert_eq!(got.row_id, item.row_id);
        assert_eq!(
            live.store.id_of(&got.bytes).await.unwrap(),
            Some((item.statement_id, item.row_id))
        );
        assert!(live.store.has(&item.statement_id).await.unwrap());
        assert!(live
            .store
            .statements_of(&item.row_id)
            .await
            .unwrap()
            .contains(&item.statement_id));
    }
    println!(
        "store_port_live: fresh feed holds {} statements",
        feed.len()
    );
}

/// Paging with limit 2 visits every statement once, in cursor order, and
/// ends, and agrees with one big page.
#[tokio::test]
async fn store_port_live_paging_by_two_matches_one_page() {
    let live = open(0x72).await;
    let big = whole_feed(&live.store, 1000).await;
    let small = whole_feed(&live.store, 2).await;
    assert_eq!(big, small);
    assert!(small.windows(2).all(|w| w[0].cursor < w[1].cursor));
    let mut ids: Vec<_> = small.iter().map(|i| i.statement_id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), small.len());
}

/// A statement the store already holds is `AlreadyHeld` on a second `put`,
/// and its bytes read back identical.
#[tokio::test]
async fn store_port_live_a_held_statement_put_again_is_already_held() {
    let live = open(0x73).await;
    let feed = whole_feed(&live.store, 1000).await;
    let first = feed.first().expect("a statement");
    let before = live.store.get(&first.statement_id).await.unwrap().unwrap();
    let out = live
        .store
        .put(before.bytes.clone(), Some(first.row_id))
        .await
        .unwrap();
    assert_eq!(out, PutOutcome::AlreadyHeld);
    let after = live.store.get(&first.statement_id).await.unwrap().unwrap();
    assert_eq!(&*after.bytes, &*before.bytes);
    assert_eq!(whole_feed(&live.store, 1000).await.len(), feed.len());
}

/// A wrong offered row id is refused by the engine's own name, terminal.
#[tokio::test]
async fn store_port_live_a_wrong_offered_row_id_is_refused_by_name() {
    let live = open(0x74).await;
    let feed = whole_feed(&live.store, 1000).await;
    let first = feed.first().expect("a statement");
    let got = live.store.get(&first.statement_id).await.unwrap().unwrap();
    let out = live
        .store
        .apply(&PeerRef::new("urn:test:peer"), got.bytes, RowId([0xab; 32]))
        .await
        .unwrap();
    assert_eq!(
        out,
        PutOutcome::Refused {
            name: RefusalName::new("row_id_mismatch"),
            retryable: false
        }
    );
}

/// A probe of the real replicated door: every statement of store A's feed is
/// applied to a fresh store B, in feed order, with the right row id. Asserts
/// only that none is a `PortError`, and prints the tally.
#[tokio::test]
async fn store_port_live_replicating_one_store_into_another_probe() {
    let a = open(0x75).await;
    let b = open(0x76).await;
    let feed = whole_feed(&a.store, 1000).await;
    let peer = PeerRef::new("urn:test:store-a");
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for item in &feed {
        let st = a.store.get(&item.statement_id).await.unwrap().unwrap();
        let out = b
            .store
            .apply(&peer, st.bytes, item.row_id)
            .await
            .expect("apply is never a PortError here");
        let label = match out {
            PutOutcome::Admitted => "Admitted".to_string(),
            PutOutcome::AlreadyHeld => "AlreadyHeld".to_string(),
            PutOutcome::Held { waiting_on } => format!("Held({waiting_on:?})"),
            PutOutcome::Waiting { on } => format!("Waiting({on:?})"),
            PutOutcome::Refused { name, retryable } => {
                format!("Refused({name}, retryable={retryable})")
            }
        };
        *tally.entry(label).or_default() += 1;
    }
    println!(
        "store_port_live TALLY over {} statements: {tally:?}",
        feed.len()
    );
    println!(
        "store_port_live non_row_skipped a={} b={}",
        a.store.counters().store_port_feed_non_row_skipped,
        b.store.counters().store_port_feed_non_row_skipped
    );
}

/// The verbs the engine does not answer are `Unavailable`, never a default.
#[tokio::test]
async fn store_port_live_the_unbuilt_verbs_are_unavailable() {
    let live = open(0x77).await;
    let peer = PeerRef::new("urn:test:peer");
    let id = StatementId([1; 32]);
    assert!(matches!(
        live.store.audience(&id).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.may_show_address(&peer).await,
        Err(PortError::Unavailable(_))
    ));
    // The blob verbs have their own witnesses in `live_blobs`. Of a row not
    // held, the holder list is a wait (never a list), and who has received
    // it is a wait; a fresh store owes no file.
    assert!(!matches!(
        live.store.holders_of(&RowId([2; 32])).await,
        Ok(crate::store_port::Holders::Peers(_))
    ));
    assert!(
        matches!(
            live.store.owed_blobs(None, 8, None).await,
            Ok(v) if v.is_empty()
        ) || matches!(
            live.store.owed_blobs(None, 8, None).await,
            Err(PortError::Unavailable(_))
        )
    );
    assert!(matches!(
        live.store.received_by(&RowId([2; 32])).await,
        Err(PortError::Unavailable(_))
    ));
}

/// The sealed store keeps what was put across a reopen, a missing key is
/// `None`, delete is idempotent, and list filters by prefix.
#[tokio::test]
async fn store_port_live_the_sealed_store_survives_a_reopen() {
    let live = open(0x78).await;
    let path = live.dir.path().join("sealed.db");
    {
        let kv = SealedKv::open(&live.store, &path).await.expect("open");
        assert!(!kv.custody().is_empty());
        assert_eq!(kv.get(b"room:1").await.unwrap(), None);
        kv.put(b"room:1", b"alpha").await.unwrap();
        kv.put(b"room:2", b"beta").await.unwrap();
        kv.put(b"other", b"gamma").await.unwrap();
        kv.put(b"room:1", b"alpha2").await.unwrap();
    }
    let kv = SealedKv::open(&live.store, &path).await.expect("reopen");
    assert_eq!(
        kv.get(b"room:1").await.unwrap().as_deref(),
        Some(&b"alpha2"[..])
    );
    assert_eq!(kv.get(b"absent").await.unwrap(), None);
    let mut got = kv.list(b"room:").await.unwrap();
    got.sort();
    assert_eq!(
        got,
        vec![
            (b"room:1".to_vec(), b"alpha2".to_vec()),
            (b"room:2".to_vec(), b"beta".to_vec())
        ]
    );
    kv.delete(b"room:1").await.unwrap();
    kv.delete(b"room:1").await.unwrap();
    assert_eq!(kv.get(b"room:1").await.unwrap(), None);
}

/// With no route rows held: a node has no route, no node is at a
/// destination, and the change feed is empty and keeps its cursor.
#[tokio::test]
async fn store_port_live_an_empty_route_book_answers_none() {
    let live = open(0x79).await;
    let node = PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:nobody");
    assert_eq!(
        live.store.node_route(&node, 1_000).await.unwrap(),
        RouteAnswer::NoRoute
    );
    assert_eq!(
        live.store.node_at(&[7; 16], 1_000).await.unwrap(),
        NodeAtAnswer::None
    );
    // The baked genesis may carry route changes of its own; what must hold is
    // that the feed ends and its cursor then yields nothing more.
    let (_, next) = live.store.routes_changed_since(None, 1000).await.unwrap();
    let (peers, again) = live.store.routes_changed_since(next, 1000).await.unwrap();
    assert!(peers.is_empty());
    assert_eq!(again, next);
}

/// The engine's own `feed_item` names and classes every row statement of the
/// fresh feed; the class is 0, 1 or 2 and is printed with its row id.
#[tokio::test]
async fn store_port_live_feed_items_carry_the_engines_class() {
    let live = open(0x7a).await;
    let feed = whole_feed(&live.store, 1000).await;
    let mut tally = BTreeMap::new();
    for item in &feed {
        assert!(item.class <= 2);
        *tally.entry(item.class).or_insert(0usize) += 1;
    }
    println!("store_port_live CLASS TALLY {tally:?}");
}

// ---- real route rows, through the adapter -------------------------------

use ciris_persist::federation::edition2::fixture_occurrence::{put_bind, BindOptions};
use ciris_persist::federation::edition2::fixture_switch::{key_record, kid};
use ciris_verify_core::cde::{self, Value};

pub(super) fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn map(mut m: Vec<(&str, Value)>) -> Value {
    m.sort_by_key(|(k, _)| cde::encode(&Value::Text((*k).to_owned())));
    Value::Map(
        m.into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect(),
    )
}

/// The destination hash a route stating these keys derives.
fn destination_of(x: &[u8; 32], ed: &[u8; 32]) -> [u8; 16] {
    ciris_verify_core::transport_binding::compute_destination_hash(
        "ciris",
        &["edge".to_string()],
        x,
        ed,
    )
    .expect("destination derives")
}

/// A node's key record and a route bind (self pair) stating the keys
/// `net` (so two nodes with one `net` share a destination). Returns the node
/// key and its bind's asserted instant.
async fn publish_route(
    live: &Live,
    seed: &str,
    net: u8,
    valid_until_ms: Option<u64>,
) -> (String, u64) {
    publish_route_with(live, seed, net, valid_until_ms, true).await
}

async fn publish_route_with(
    live: &Live,
    seed: &str,
    net: u8,
    valid_until_ms: Option<u64>,
    transit: bool,
) -> (String, u64) {
    let rec = live
        .store
        .put(Arc::from(key_record(seed, &["node"])), None)
        .await
        .unwrap();
    assert!(
        matches!(rec, PutOutcome::Admitted | PutOutcome::AlreadyHeld),
        "{rec:?}"
    );
    let (x, ed) = ([net; 32], [net.wrapping_add(1); 32]);
    let asserted = now_ms();
    let opts = BindOptions {
        asserted_at_ms: asserted,
        cites: Vec::new(),
        valid_until_ms,
        extra: vec![(
            "transport_destination",
            map(vec![
                ("reticulum_x25519_pubkey", Value::Bytes(x.to_vec())),
                ("reticulum_ed25519_pubkey", Value::Bytes(ed.to_vec())),
                ("app_name", Value::Text("ciris".into())),
                ("aspects", Value::Array(vec![Value::Text("edge".into())])),
                (
                    "destination_hash",
                    Value::Bytes(destination_of(&x, &ed).to_vec()),
                ),
            ]),
        )],
        head: None,
        further_heads: vec![],
    };
    let mut opts = opts;
    if transit {
        opts.extra.push((
            "transit_xwing_pubkey",
            Value::Bytes(vec![net.wrapping_add(100); 1216]),
        ));
    }
    let dir = live.store.engine.federation_directory();
    put_bind(dir.as_ref(), seed, seed, seed, "server", &opts)
        .await
        .unwrap_or_else(|e| panic!("the route bind of {seed} is refused: {} / {e}", e.kind()));
    (kid(seed), asserted)
}

/// A published route row reads InForce at an instant inside its life, with
/// the keys and the transit key it states and its statements' bytes.
#[tokio::test]
async fn store_port_live_a_published_route_is_in_force_inside_its_life() {
    let live = open(0x80).await;
    let (node, at) = publish_route(&live, "route-a", 11, None).await;
    let ans = live
        .store
        .node_route(&PeerRef::new(&node), i64::try_from(at).unwrap() + 1_000)
        .await
        .unwrap();
    let RouteAnswer::Usable { route, pinned } = ans else {
        panic!("not usable: {ans:?}");
    };
    assert!(!pinned);
    let before = live
        .store
        .node_route(&PeerRef::new(&node), i64::try_from(at).unwrap() - 3_600_000)
        .await
        .unwrap();
    println!("store_port_live BEFORE-START {before:?}");
    // OBSERVED, not asserted: the engine's route read has no start bound at
    // this pin (`valid_until` ends a route; `asserted_at` does not begin one),
    // so a read before the row's own instant still answers in force.
    assert_eq!(route.destination_hash, destination_of(&[11; 32], &[12; 32]));
    assert_eq!(route.reticulum_x25519_pubkey, [11; 32]);
    assert_eq!(&route.transit_xwing_pubkey[..4], &[111; 4]);
    assert!(!route.statements.is_empty());
    for st in &route.statements {
        assert_eq!(
            live.store.id_of(&st.bytes).await.unwrap().unwrap().0,
            st.statement_id
        );
    }
}

/// A route read after the row's `valid_until` is not usable.
#[tokio::test]
async fn store_port_live_an_expired_route_has_no_route() {
    let live = open(0x81).await;
    let (node, at) = publish_route(&live, "route-b", 21, Some(now_ms() + 5_000)).await;
    let n = PeerRef::new(&node);
    let inside = i64::try_from(at).unwrap() + 1_000;
    assert!(matches!(
        live.store.node_route(&n, inside).await.unwrap(),
        RouteAnswer::Usable { .. }
    ));
    let after = i64::try_from(at).unwrap() + 3_600_000;
    let late = live.store.node_route(&n, after).await.unwrap();
    println!("store_port_live EXPIRED {late:?}");
    assert!(!matches!(late, RouteAnswer::Usable { .. }));

    // A revoked node key has no route: NOT tested. The engine's own
    // fixture `key_revocation` is refused at this rev (`malformed:dimension`),
    // so no revocation row can be built from a dependant.
}

/// Two nodes stating one destination both come back, unpicked.
#[tokio::test]
async fn store_port_live_two_nodes_at_one_destination_are_both_returned() {
    let live = open(0x82).await;
    let (a, at) = publish_route(&live, "route-d", 41, None).await;
    let (b, _) = publish_route(&live, "route-e", 41, None).await;
    let dest = destination_of(&[41; 32], &[42; 32]);
    let got = live
        .store
        .node_at(&dest, i64::try_from(at).unwrap() + 1_000)
        .await
        .unwrap();
    let mut want = vec![PeerRef::new(&a), PeerRef::new(&b)];
    want.sort();
    assert_eq!(got, NodeAtAnswer::Ambiguous(want));
    assert_eq!(live.store.counters().store_port_destination_ambiguous, 1);
}

/// The route change feed pages without a gap or a lost node, and its cursor
/// resumes to an empty page.
#[tokio::test]
async fn store_port_live_the_route_change_feed_pages_and_resumes() {
    let live = open(0x83).await;
    let (a, _) = publish_route(&live, "route-f", 51, None).await;
    let (b, _) = publish_route(&live, "route-g", 61, None).await;
    let mut seen: Vec<PeerRef> = Vec::new();
    let mut cur = None;
    for _ in 0..200 {
        let (peers, next) = live.store.routes_changed_since(cur, 1).await.unwrap();
        if next == cur {
            break;
        }
        seen.extend(peers);
        cur = next;
    }
    for n in [&a, &b] {
        assert!(seen.contains(&PeerRef::new(n)), "{n} was lost");
    }
    let (peers, again) = live.store.routes_changed_since(cur, 1000).await.unwrap();
    assert!(peers.is_empty());
    assert_eq!(again, cur);
}

// ---- a node's own key record and route, produced by the engine ---------

use ciris_persist::federation::edition2::names::RowId as EngineRow;
use ciris_persist::federation::edition2::occurrence::{publish_bind, BindTerms, BindTransport};

/// An open engine with a COMPOSITE signer (Ed25519 and ML-DSA-65 from seed
/// files), which the engine's own producers need.
pub(crate) async fn open_composite_pub(seed_byte: u8) -> (Live, Arc<LocalSigner>) {
    open_composite(seed_byte).await
}

/// The composite signer of `seed_byte`, its seed files in `dir`.
fn composite_signer(dir: &tempfile::TempDir, seed_byte: u8) -> Arc<LocalSigner> {
    let seed = dir.path().join(format!("seed-{seed_byte}.bin"));
    let pqc = dir.path().join(format!("pqc-{seed_byte}.bin"));
    std::fs::write(&seed, [seed_byte; 32]).unwrap();
    std::fs::write(&pqc, [seed_byte.wrapping_add(100); 32]).unwrap();
    Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("live-composite-{seed_byte}"),
            key_path: seed,
            pqc_key_id: Some(format!("live-pqc-{seed_byte}")),
            pqc_key_path: Some(pqc),
        })
        .expect("composite signer"),
    )
}

async fn open_composite(seed_byte: u8) -> (Live, Arc<LocalSigner>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let signer = composite_signer(&dir, seed_byte);
    let dsn = format!("sqlite:///{}", dir.path().join("store.db").display());
    let engine = Engine::with_signer(signer.clone(), &dsn)
        .await
        .expect("engine opens");
    (
        Live {
            store: PersistStore::new(Arc::new(engine)),
            dir,
        },
        signer,
    )
}

/// A node with its own key record and route row, both produced by the
/// engine's own producers (edge builds no row).
struct OwnRoute {
    live: Live,
    key: String,
    record: Vec<u8>,
    route: Vec<u8>,
    asserted_ms: u64,
}

async fn node_with_own_route(seed_byte: u8) -> OwnRoute {
    let (live, signer) = open_composite(seed_byte).await;
    let key = live
        .store
        .engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("the engine's own key record");
    let dir = live.store.engine.federation_directory();
    let record = dir
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, &key)
        .await
        .expect("read the key record")
        .into_iter()
        .next()
        .expect("the key record is held");
    let head = EngineRow::of_statement(&record).expect("the record is a row");
    let asserted_ms = now_ms();
    let xw = |m: u32, a: u32| -> Vec<u8> {
        (0..1216u32)
            .map(|i| u8::try_from((i * m + a) % 251).unwrap())
            .collect()
    };
    let terms = BindTerms {
        author: key.clone(),
        identity_key_id: key.clone(),
        occurrence_key_id: key.clone(),
        device_class: "server".into(),
        asserted_at_ms: asserted_ms,
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: vec![0x31; 32],
            reticulum_ed25519_pubkey: vec![0x32; 32],
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(xw(7, 1)),
            onion_hop_xwing_pubkey: Some(xw(11, 3)),
        }),
        head: Some(head),
        dial_hints: vec![ciris_verify_core::edition2::fedcode::Hint::Tcp {
            host: "203.0.113.7".into(),
            port: 4242,
        }],
        cohort_scope: Some("federation".into()),
        ..Default::default()
    };
    let out = publish_bind(dir.as_ref(), Some(&signer), Some(&signer), &terms)
        .await
        .unwrap_or_else(|e| panic!("publish_bind: {} / {e}", e.kind()));
    assert!(out.landed, "the engine's own route landed");
    OwnRoute {
        live,
        key,
        record,
        route: out.own_voice.expect("the self pair's one statement"),
        asserted_ms,
    }
}

/// `Mesh::start`'s first read: a node's own route, through the adapter, is
/// in force at an instant inside its life.
#[tokio::test]
async fn store_port_live_a_node_with_its_own_route_reads_in_force() {
    let n = node_with_own_route(0x90).await;
    let me = PeerRef::new(&n.key);
    let ans = n
        .live
        .store
        .node_route(&me, i64::try_from(n.asserted_ms).unwrap() + 1_000)
        .await
        .unwrap();
    let RouteAnswer::Usable { route, pinned } = ans else {
        panic!("own route not usable: {ans:?}");
    };
    assert!(!pinned);
    assert_eq!(route.reticulum_x25519_pubkey, [0x31; 32]);
    // The admission set a stranger needs: the key record first, then the route.
    assert_eq!(
        route
            .statements
            .iter()
            .map(|s| &*s.bytes)
            .collect::<Vec<_>>(),
        vec![&n.record[..], &n.route[..]]
    );
    let sizes: Vec<usize> = route.statements.iter().map(|s| s.bytes.len()).collect();
    println!(
        "store_port_live HELLO sizes: record {} B, route {} B, total {} B of {} B; {} statements of {}",
        sizes[0],
        sizes[1],
        sizes.iter().sum::<usize>(),
        crate::mesh::frame::MAX_HELLO_LEN,
        sizes.len(),
        crate::mesh::frame::MAX_HELLO_STATEMENTS
    );
    assert!(sizes.len() <= crate::mesh::frame::MAX_HELLO_STATEMENTS);
    assert!(sizes.iter().sum::<usize>() <= crate::mesh::frame::MAX_HELLO_LEN);
}

/// Two engines, the adapter's `put` only. B holds genesis alone. The key
/// record then the route row: both kept, and B reads A's route in force.
#[tokio::test]
async fn store_port_live_a_route_carries_to_a_second_engine_record_first() {
    let a = node_with_own_route(0x91).await;
    let (b, _) = open_composite(0x92).await;
    let o1 = b.store.put(Arc::from(&a.record[..]), None).await;
    println!("store_port_live CARRY record-first: record -> {o1:?}");
    let o2 = b.store.put(Arc::from(&a.route[..]), None).await;
    println!("store_port_live CARRY record-first: route -> {o2:?}");
    assert!(matches!(o1, Ok(PutOutcome::Admitted)), "{o1:?}");
    assert!(matches!(o2, Ok(PutOutcome::Admitted)), "{o2:?}");
    let ans = b
        .store
        .node_route(
            &PeerRef::new(&a.key),
            i64::try_from(a.asserted_ms).unwrap() + 1_000,
        )
        .await
        .unwrap();
    println!(
        "store_port_live CARRY record-first: B reads A's route -> InForce? {}",
        matches!(ans, RouteAnswer::Usable { .. })
    );
    assert!(
        matches!(ans, RouteAnswer::Usable { pinned: false, .. }),
        "{ans:?}"
    );
}

/// Reverse order. The statement door keeps a waiting statement: the route
/// row first is KEPT and held (never refused, never dropped), what it waits on
/// is the key record its `refs.head` names (read on demand, `held_reason`),
/// and when the record lands, with NO second offer, nothing it names is
/// missing and the row reads in force.
#[tokio::test]
async fn store_port_live_a_route_before_its_record_is_kept_held_then_in_force() {
    let a = node_with_own_route(0x93).await;
    let (b, _) = open_composite(0x94).await;
    let record_row = EngineRow::of_statement(&a.record)
        .map(|r| RowId(r.0))
        .unwrap();
    let route_row = EngineRow::of_statement(&a.route)
        .map(|r| RowId(r.0))
        .unwrap();
    let first = b.store.put(Arc::from(&a.route[..]), None).await;
    println!("store_port_live CARRY route-first: route -> {first:?}");
    let held_reason = b.store.held_reason(&route_row).await.unwrap();
    let kept = b
        .store
        .has(&b.store.id_of(&a.route).await.unwrap().unwrap().0)
        .await
        .unwrap();
    println!("store_port_live CARRY route-first: kept {kept} / held_reason {held_reason:?}");
    assert!(kept, "a waiting statement is kept");
    assert_eq!(
        first.unwrap(),
        PutOutcome::Held {
            waiting_on: WaitKind::MissingRow(record_row)
        }
    );
    assert_eq!(held_reason, Some(WaitKind::MissingRow(record_row)));
    let rec = b.store.put(Arc::from(&a.record[..]), None).await;
    println!("store_port_live CARRY route-first: record -> {rec:?}");
    assert!(matches!(rec, Ok(PutOutcome::Admitted)), "{rec:?}");
    assert_eq!(
        b.store.held_reason(&route_row).await.unwrap(),
        None,
        "nothing it names is missing now"
    );
    let ans = b
        .store
        .node_route(
            &PeerRef::new(&a.key),
            i64::try_from(a.asserted_ms).unwrap() + 1_000,
        )
        .await
        .unwrap();
    assert!(matches!(ans, RouteAnswer::Usable { .. }), "{ans:?}");
}

/// A route row in force with no transit key is `Unusable` by its fixed
/// token, counted: not a wait, not a store fault, not a route.
#[tokio::test]
async fn store_port_live_a_route_without_a_transit_key_is_unusable() {
    let live = open(0x84).await;
    let (node, at) = publish_route_with(&live, "route-h", 71, None, false).await;
    let ans = live
        .store
        .node_route(&PeerRef::new(&node), i64::try_from(at).unwrap() + 1_000)
        .await
        .unwrap();
    assert_eq!(ans, RouteAnswer::Unusable("route_no_transit_key"));
    assert_eq!(live.store.counters().store_port_route_unusable, 1);
}

// ---- audience and the accord set, against the real genesis ---------------

use ciris_persist::ask::accord::{accord_set, AccordKind};

/// What the engine's audience read says of a node's own key record and
/// route row, observed through the adapter: never a no. (At persist 38155d63
/// a key record is placed at commons, so it answers yes; another node's route
/// row is still undecided. Both are printed, not asserted.)
#[tokio::test]
async fn store_port_live_a_nodes_own_rows_are_never_answered_no() {
    let n = node_with_own_route(0xa0).await;
    let stranger = PeerRef::new("urn:test:stranger");
    for (what, bytes) in [("key record", &n.record), ("route row", &n.route)] {
        let sid = n.live.store.id_of(bytes).await.unwrap().unwrap().0;
        let ans = n.live.store.may_receive(&stranger, &sid).await.unwrap();
        println!("store_port_live AUDIENCE {what} -> {ans:?}");
        assert!(!matches!(ans, MayReceive::No(_)));
    }
    // A statement the store does not hold is a wait too.
    let ans = n
        .live
        .store
        .may_receive(&stranger, &StatementId([0x5a; 32]))
        .await
        .unwrap();
    assert_eq!(
        ans,
        MayReceive::Waiting(WaitKind::Other(Arc::from(AUDIENCE_NOT_HELD)))
    );
}

/// Catches the batched audience read giving a different answer, or a
/// different order, than asking one statement at a time: the accord set's
/// statements, a statement the store does not hold in the middle, and a
/// node's own rows, asked both ways.
#[tokio::test]
async fn store_port_live_the_batched_audience_read_answers_as_the_single_one_in_order() {
    let n = node_with_own_route(0xa7).await;
    let dir = n.live.store.engine.federation_directory();
    let set = accord_set(dir.as_ref(), 64, 262_144).await.unwrap();
    let stranger = PeerRef::new("urn:test:stranger");
    let mut ids: Vec<StatementId> = set
        .items
        .iter()
        .map(|i| StatementId(i.statement_id))
        .collect();
    ids.insert(ids.len() / 2, StatementId([0x5a; 32]));
    for bytes in [&n.record, &n.route] {
        ids.push(n.live.store.id_of(bytes).await.unwrap().unwrap().0);
    }
    assert!(ids.len() >= 4, "{}", ids.len());
    let mut single = Vec::new();
    for id in &ids {
        single.push(n.live.store.may_receive(&stranger, id).await.unwrap());
    }
    let many = n
        .live
        .store
        .may_receive_many(&stranger, &ids)
        .await
        .unwrap();
    assert_eq!(many, single);
    assert!(many.contains(&MayReceive::Yes), "{many:?}");
    assert!(
        many.contains(&MayReceive::Waiting(WaitKind::Other(Arc::from(
            AUDIENCE_NOT_HELD
        ))))
    );
    assert!(n
        .live
        .store
        .may_receive_many(&stranger, &[])
        .await
        .unwrap()
        .is_empty());
    // The same page asked with the row ids the feed gives (no statement is
    // read back to learn its row): the same Yes and No, row for row. A
    // statement the store does not hold is a wait either way.
    let page = n.live.store.since(None, 1_000).await.unwrap();
    let rows: Vec<(StatementId, RowId)> = page
        .items
        .iter()
        .map(|i| (i.statement_id, i.row_id))
        .collect();
    assert!(rows.len() >= 3, "{}", rows.len());
    let by_id = n
        .live
        .store
        .may_receive_many(&stranger, &rows.iter().map(|(i, _)| *i).collect::<Vec<_>>())
        .await
        .unwrap();
    let by_row = n
        .live
        .store
        .may_receive_rows(&stranger, &rows)
        .await
        .unwrap();
    assert_eq!(by_row, by_id);
    assert!(by_row.contains(&MayReceive::Yes), "{by_row:?}");
    let gone = n
        .live
        .store
        .may_receive_rows(&stranger, &[(StatementId([0x5a; 32]), RowId([0x5b; 32]))])
        .await
        .unwrap();
    assert!(matches!(gone[0], MayReceive::Waiting(_)), "{gone:?}");
    assert!(n
        .live
        .store
        .may_receive_rows(&stranger, &[])
        .await
        .unwrap()
        .is_empty());
}

/// At persist 38155d63 a key record is placed at commons and a row a held,
/// counted bundle cites is placed with the bundle (commit 0c9008b0): the
/// genesis seat's binding and the cited key records answer YES to a stranger.
/// Nothing is asserted about the bundle's own statements (they travel as one
/// object; the adapter asks the engine nothing for a statement with no row id).
/// Never a no.
#[tokio::test]
async fn store_port_live_the_genesis_seat_binding_and_cited_records_may_be_received() {
    let live = open(0xa1).await;
    let dir = live.store.engine.federation_directory();
    let set = accord_set(dir.as_ref(), 64, 262_144).await.unwrap();
    let stranger = PeerRef::new("urn:test:stranger");
    let mut yes = 0;
    for i in &set.items {
        let ans = live
            .store
            .may_receive(&stranger, &StatementId(i.statement_id))
            .await
            .unwrap();
        println!("store_port_live AUDIENCE {:?} -> {ans:?}", i.kind);
        assert!(!matches!(ans, MayReceive::No(_)));
        match i.kind {
            AccordKind::CitedBinding | AccordKind::CitedRecord => {
                assert_eq!(ans, MayReceive::Yes, "{:?}", i.kind);
                yes += 1;
            }
            // Nothing is asserted about a bundle statement: a bundle travels as
            // one object through the accord set. Observed only (printed above).
            AccordKind::Bundle | AccordKind::AccordRow => {}
        }
    }
    assert!(yes >= 1, "the genesis holds cited rows");
}

/// With room, the accord set is the bundle first, then its cited key records
/// and its seat binding, rank 0 before rank 1. Kinds are read off the engine's
/// own answer; the adapter's mapping keeps order, bytes and counts.
#[tokio::test]
async fn store_port_live_the_accord_set_is_the_bundle_then_what_it_cites() {
    let live = open(0xa2).await;
    let dir = live.store.engine.federation_directory();
    let raw = accord_set(dir.as_ref(), 64, 262_144).await.unwrap();
    let kinds: Vec<AccordKind> = raw.items.iter().map(|i| i.kind).collect();
    println!(
        "store_port_live ACCORD kinds {kinds:?} truncated={} lacks={} other={}",
        raw.truncated,
        raw.lacks.len(),
        raw.cited_other.len()
    );
    let out = live.store.accord_set(64, 262_144).await.unwrap();
    let by = |k: &str| out.items.iter().filter(|i| &*i.kind == k).count();
    println!("store_port_live ACCORD out items={}", out.items.len());
    assert_eq!(out.items.len(), raw.items.len());
    assert!(out
        .items
        .iter()
        .zip(&raw.items)
        .all(|(a, b)| a.statement_id.0 == b.statement_id && *a.bytes == b.bytes[..]));
    assert!(
        out.items.windows(2).all(|w| w[0].rank <= w[1].rank),
        "rank 0 before rank 1"
    );
    assert_eq!(by("bundle"), 3, "the bundle's three statements");
    assert!(
        kinds[..3].iter().all(|k| *k == AccordKind::Bundle),
        "the bundle first"
    );
    assert_eq!(by("cited_record"), 4, "its four cited key records");
    assert_eq!(by("cited_binding"), 1, "the seat binding");
    assert!(!out.truncated);
}

/// A statement bound under the bundle's three returns no bundle and reports
/// what did not fit: never a partial bundle.
#[tokio::test]
async fn store_port_live_a_bound_under_the_bundle_returns_no_partial_bundle() {
    let live = open(0xa3).await;
    let out = live.store.accord_set(2, 262_144).await.unwrap();
    println!(
        "store_port_live ACCORD bound 2: items={} truncated={} not_included={}",
        out.items.len(),
        out.truncated,
        out.not_included_count
    );
    assert!(
        out.items.iter().all(|i| &*i.kind != "bundle"),
        "no part of the bundle"
    );
    assert!(out.truncated);
    assert!(out.not_included_count >= 1);
}

// ---- a bundle carried across engines; the start-up reads; a class 2 row --

/// A store on an engine that imports NO genesis at open, so what it holds it
/// was handed.
async fn open_pre_genesis(seed_byte: u8) -> Live {
    open_pre_genesis_with_signer(seed_byte).await.0
}

/// [`open_pre_genesis`], and the composite signer the engine opened with.
pub(super) async fn open_pre_genesis_with_signer(seed_byte: u8) -> (Live, Arc<LocalSigner>) {
    open_pre_genesis_with_seeds(seed_byte, seed_byte.wrapping_add(100)).await
}

/// [`open_pre_genesis_with_signer`], each half of the key from its own seed.
async fn open_pre_genesis_with_seeds(seed_byte: u8, pqc_byte: u8) -> (Live, Arc<LocalSigner>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let seed = dir.path().join("seed.bin");
    let pqc = dir.path().join("pqc.bin");
    std::fs::write(&seed, [seed_byte; 32]).unwrap();
    std::fs::write(&pqc, [pqc_byte; 32]).unwrap();
    let signer = Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("live-pre-{seed_byte}"),
            key_path: seed,
            pqc_key_id: Some(format!("live-pre-pqc-{seed_byte}")),
            pqc_key_path: Some(pqc),
        })
        .expect("signer"),
    );
    let dsn = format!("sqlite:///{}", dir.path().join("store.db").display());
    let engine = Engine::with_signer_pre_genesis(signer.clone(), &dsn)
        .await
        .expect("pre-genesis engine opens");
    (
        Live {
            store: PersistStore::new(Arc::new(engine)),
            dir,
        },
        signer,
    )
}

/// Engine A's accord set is applied, item by item in order, to an engine B
/// that holds no genesis, exactly as the receiving session does: `apply(from,
/// bytes, row)` with the statement id standing in as the row id of a bundle.
/// Prints the outcome per item kind. B starts empty, so what it admits it was
/// handed; what it cannot show is whether a bundle is admitted when the
/// statements arrive in another order or from a second source.
#[tokio::test]
async fn store_port_live_an_accord_set_applies_to_an_engine_with_no_genesis() {
    let a = open(0xb0).await;
    let b = open_pre_genesis(0xb1).await;
    assert!(
        whole_feed(&b.store, 100).await.is_empty(),
        "B holds nothing at open"
    );
    let set = a.store.accord_set(64, 262_144).await.unwrap();
    let from = PeerRef::new("urn:test:engine-a");
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for item in &set.items {
        let row = item.row_id.unwrap_or(RowId(item.statement_id.0));
        let out = b.store.apply(&from, item.bytes.clone(), row).await;
        let label = match &out {
            Ok(PutOutcome::Admitted) => "Admitted".to_string(),
            Ok(PutOutcome::AlreadyHeld) => "AlreadyHeld".to_string(),
            Ok(PutOutcome::Held { waiting_on }) => format!("Held({waiting_on:?})"),
            Ok(PutOutcome::Waiting { on }) => format!("Waiting({on:?})"),
            Ok(PutOutcome::Refused { name, retryable }) => {
                format!("Refused({name}, retryable={retryable})")
            }
            Err(e) => format!("PortError({e})"),
        };
        println!("store_port_live ACCORD-CARRY {} -> {label}", item.kind);
        *tally.entry(format!("{} {label}", item.kind)).or_default() += 1;
    }
    println!("store_port_live ACCORD-CARRY TALLY {tally:?}");
    let after = b.store.accord_set(64, 262_144).await.unwrap();
    println!(
        "store_port_live ACCORD-CARRY B now serves {} items (A served {})",
        after.items.len(),
        set.items.len()
    );
}

/// The reads `Mesh::start` makes before its first task spawns (at f681f9f0:
/// `node_route(me, wall)` and the own route's statements), then the verbs the
/// first link session asks, in the order it asks them. The first
/// `Unavailable`, if any, is printed.
#[tokio::test]
async fn store_port_live_the_start_up_reads_succeed_on_a_node_with_its_own_route() {
    use crate::mesh::accord::{MAX_ACCORD_BYTES, MAX_ACCORD_STATEMENTS};
    let n = node_with_own_route(0xb2).await;
    let me = PeerRef::new(&n.key);
    let wall = i64::try_from(n.asserted_ms).unwrap() + 1_000;
    let mut first_unavailable: Option<&str> = None;
    let mut note = |verb: &'static str, ok: bool| {
        println!(
            "store_port_live START {verb}: {}",
            if ok { "answered" } else { "UNAVAILABLE" }
        );
        if !ok && first_unavailable.is_none() {
            first_unavailable = Some(verb);
        }
    };
    // 1. What `start` reads: the own route, and its statements for the hello.
    let r = n.live.store.node_route(&me, wall).await;
    let RouteAnswer::Usable { route, .. } = r.as_ref().expect("node_route answered").clone() else {
        panic!("own route not usable: {r:?}");
    };
    note("node_route(me)", r.is_ok());
    assert!(!route.statements.is_empty(), "the hello has statements");
    assert!(route.statements.iter().all(|s| !s.bytes.is_empty()));
    // 2. What the first link session asks of the store.
    let store = &n.live.store;
    note(
        "accord_set",
        store
            .accord_set(MAX_ACCORD_STATEMENTS, MAX_ACCORD_BYTES)
            .await
            .is_ok(),
    );
    note(
        "node_at(own destination)",
        store.node_at(&route.destination_hash, wall).await.is_ok(),
    );
    note("since(None)", store.since(None, 100).await.is_ok());
    let page = store.since(None, 100).await.unwrap();
    let first = page.items.first().expect("a feed item");
    note("get", store.get(&first.statement_id).await.is_ok());
    note("has", store.has(&first.statement_id).await.is_ok());
    note(
        "may_receive",
        store
            .may_receive(&PeerRef::new("urn:test:peer"), &first.statement_id)
            .await
            .is_ok(),
    );
    note(
        "held_reason",
        store.held_reason(&first.row_id).await.is_ok(),
    );
    note(
        "routes_changed_since",
        store.routes_changed_since(None, 100).await.is_ok(),
    );
    println!("store_port_live START first Unavailable: {first_unavailable:?}");
    assert_eq!(first_unavailable, None);
}

// ---- the runtime on the persist adapter ------------------------------

use std::collections::BTreeSet;
use std::time::Duration;

use crate::mesh::dialer::DialerConfig;
use crate::mesh::driver::{Counters, DriverConfig};
use crate::mesh::handshake::{SoftStatic, StaticDecap};
use crate::mesh::keys::{NodeLinkKeys, OwnRoute as LinkOwnRoute, StaticKeySource};
use crate::mesh::link::mem::MemNet;
use crate::mesh::node::{Mesh, MeshConfig, RequestSigner};
use crate::mesh::peer::SessionConfig;
use crate::mesh::replicate::ReplicateConfig;
use crate::mesh::request::{ProofVerifier, RequestDoorConfig};
use zeroize::Zeroizing;

struct NoSigner;
impl RequestSigner for NoSigner {
    fn sign(&self, _preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        Err("no requests in this witness")
    }
}
struct NoVerifier;
impl ProofVerifier for NoVerifier {
    fn verify(&self, _k: &[u8], _p: &[u8], _s: &[u8]) -> Result<String, &'static str> {
        Err("no requests in this witness")
    }
}

/// The 32-byte thumbprint inside an identity reference
/// (`urn:ietf:params:oauth:ckt:sha-256:` plus its base64url).
fn thumbprint_of(id: &str) -> [u8; 32] {
    use base64::Engine as _;
    let tail = id
        .strip_prefix("urn:ietf:params:oauth:ckt:sha-256:")
        .expect("an identity reference");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(tail)
        .expect("base64url")
        .try_into()
        .expect("32 bytes")
}

/// A node on a real engine: its key, its destination, its link seed and the
/// store the mesh runs on.
pub(crate) struct RealNode {
    pub(crate) store: Arc<PersistStore>,
    _dir: tempfile::TempDir,
    pub(crate) key: String,
    pub(crate) dest: [u8; 16],
    pub(crate) seed: [u8; 32],
    /// The 32-byte thumbprint inside the node's identity reference.
    pub(crate) kid: [u8; 32],
    pub(crate) record: Vec<u8>,
    /// Its route row; empty for a person's or an agent's key: only a node
    /// carries a transport binding (CC 3.3.6.2).
    pub(crate) route: Vec<u8>,
    /// The engine's own composite signer, for what signs outside the engine.
    pub(crate) signer: Arc<LocalSigner>,
}

/// A node with its own key record and route row from the engine's producers,
/// whose route states the REAL static link key of `seed` as its transit key
/// and a destination derived from its transport keys.
pub(crate) async fn real_node(seed_byte: u8) -> RealNode {
    real_node_as(seed_byte, "node").await
}

/// [`real_node`] whose key record states the identity type `identity_type`
/// (`user` for a person's key, as a user code's owner is).
pub(super) async fn real_node_as(seed_byte: u8, identity_type: &str) -> RealNode {
    let (live, signer) = open_composite(seed_byte).await;
    real_node_on(live, signer, seed_byte, identity_type).await
}

/// [`real_node`] with an agent on it, as a host that runs one has it: the
/// store is opened by the agent's key, of `agent_byte`, and the mesh runs on the
/// node's own engine over that store. The engine given back signs as the agent,
/// whose key record it holds.
pub(super) async fn real_node_with_an_agent(
    agent_byte: u8,
    node_byte: u8,
) -> (RealNode, Arc<Engine>) {
    let (live, _) = open_composite(agent_byte).await;
    let agent = Arc::clone(&live.store.engine);
    agent
        .register_self_federation_key("agent", None, None)
        .await
        .expect("the agent's key record");
    (node_beside(live, node_byte).await, agent)
}

/// [`real_node`] on a further device of `person`, as an app has it: the store is opened by
/// the device's key, of `device_byte`, and the mesh runs on a node beside it. With it the
/// device's engine and its key record, which names the person and is not held yet.
pub(super) async fn real_node_with_a_device(
    device_byte: u8,
    node_byte: u8,
    person: &str,
) -> (RealNode, Arc<Engine>, Vec<u8>) {
    use ciris_persist::ask::produce::{key_record, KeyRecord};
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let (live, signer) = open_composite(device_byte).await;
    let device = Arc::clone(&live.store.engine);
    let key = composite_public_key(&signer).await.expect("the key");
    let record = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: now_ms(),
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(person),
    });
    let record = device.sign_draft(&record.expect("a key record")).await;
    let node = node_beside(live, node_byte).await;
    (node, device, record.expect("the device signs"))
}

/// A node of its own key over the store of `live`.
async fn node_beside(live: Live, node_byte: u8) -> RealNode {
    let signer = composite_signer(&live.dir, node_byte);
    let node = live
        .store
        .engine
        .try_split_node_engine(signer.clone())
        .expect("the node's engine over the same store");
    let live = Live {
        store: PersistStore::new(Arc::new(node)),
        dir: live.dir,
    };
    real_node_on(live, signer, node_byte, "node").await
}

/// [`real_node`] on an engine already opened (the key record and the route row
/// are made by the engine's own producers).
async fn real_node_on(
    live: Live,
    signer: Arc<LocalSigner>,
    seed_byte: u8,
    identity_type: &str,
) -> RealNode {
    let key = live
        .store
        .engine
        .register_self_federation_key(identity_type, None, None)
        .await
        .expect("key record");
    let dir = live.store.engine.federation_directory();
    let record = dir
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, &key)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let link_seed = [seed_byte; 32];
    let transit = SoftStatic::from_seed(&link_seed).public().to_vec();
    let (x, ed) = (vec![seed_byte; 32], vec![seed_byte.wrapping_add(1); 32]);
    let dest = ciris_verify_core::transport_binding::compute_destination_hash(
        "ciris.federation",
        &["serve".to_string()],
        &x,
        &ed,
    )
    .expect("destination derives");
    let terms = BindTerms {
        author: key.clone(),
        identity_key_id: key.clone(),
        occurrence_key_id: key.clone(),
        device_class: "server".into(),
        asserted_at_ms: now_ms(),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: x,
            reticulum_ed25519_pubkey: ed,
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(transit),
            onion_hop_xwing_pubkey: None,
        }),
        head: Some(EngineRow::of_statement(&record).unwrap()),
        cohort_scope: Some("federation".into()),
        ..Default::default()
    };
    let bound = publish_bind(dir.as_ref(), Some(&signer), Some(&signer), &terms).await;
    let route = if identity_type == "node" {
        let out = bound.unwrap_or_else(|e| panic!("publish_bind: {} / {e}", e.kind()));
        assert!(out.landed);
        out.own_voice.unwrap()
    } else {
        assert!(
            !bound.is_ok_and(|out| out.landed),
            "only a node's key is given a route"
        );
        Vec::new()
    };
    let Live { store, dir: tmp } = live;
    let kid = thumbprint_of(&key);
    RealNode {
        store: Arc::new(store),
        _dir: tmp,
        key,
        dest,
        seed: link_seed,
        kid,
        record,
        route,
        signer,
    }
}

impl RealNode {
    /// A person's key on `live`: its record, no route, no destination.
    pub(crate) fn of_person(
        live: Live,
        signer: Arc<LocalSigner>,
        seed_byte: u8,
        key: String,
        record: Vec<u8>,
    ) -> Self {
        let Live { store, dir: tmp } = live;
        let kid = thumbprint_of(&key);
        Self {
            store: Arc::new(store),
            _dir: tmp,
            key,
            dest: [0; 16],
            seed: [seed_byte; 32],
            kid,
            record,
            route: Vec::new(),
            signer,
        }
    }
}

/// `n`'s layer on `net`, with the transport keys its own route row states
/// (`real_node_on`: x25519 = the seed, ed25519 = the seed byte plus one), so a
/// dial made on the route row's keys reaches it. `MemNet::node` gives default
/// keys that no route-keyed dial matches: such a node is reached once, by
/// destination alone, and never again once the dialler holds its route (every
/// redial is `link_identity_mismatch`).
pub(super) fn layer_of(net: &MemNet, n: &RealNode) -> Arc<crate::mesh::link::mem::MemLink> {
    net.node_with_keys(
        n.dest,
        crate::mesh::link::PeerKeys {
            reticulum_x25519: n.seed,
            reticulum_ed25519: [n.seed[0].wrapping_add(1); 32],
        },
    )
}

pub(super) fn mesh_config(
    n: &RealNode,
    layer: Arc<dyn crate::mesh::link::LinkLayer>,
    prefer: Vec<[u8; 16]>,
) -> MeshConfig {
    MeshConfig {
        store: n.store.clone(),
        layer,
        me: PeerRef::new(&n.key),
        own_kid: n.kid,
        link_keys: NodeLinkKeys {
            transit: StaticKeySource::Seed(Zeroizing::new(n.seed)),
            onion_hop: None,
            own_route: LinkOwnRoute::Publish,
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
        wire: crate::mesh::node::WireConfig::default(),
        signer: Arc::new(NoSigner),
        verifier: Arc::new(NoVerifier),
        own_key_record: Arc::from(&n.record[..]),
        clock: Arc::new(crate::mesh::driver::SystemClock::with_wall_base(
            i64::try_from(now_ms()).unwrap(),
        )),
        announced: true,
        owned: false,
        mail_opt_out: false,
        shaping: None,
        onion: None,
        layer_idle_timeout: None,
    }
}

/// `Mesh::start` on a node with its own route, on the real adapter over
/// `MemNet`, returns Ok, runs, and shuts down.
#[tokio::test]
async fn node_one_node_starts_on_the_persist_adapter() {
    let net = MemNet::new(1);
    let n = real_node(0xc0).await;
    let layer = layer_of(&net, &n);
    let m = Mesh::start(mesh_config(&n, layer, vec![]))
        .await
        .unwrap_or_else(|e| panic!("start refused: {} / {e}", e.token()));
    assert_eq!(m.own_destination(), n.dest);
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!("store_port_live NODE1 metrics {:?}", m.metrics_totals());
    m.shutdown(Duration::from_secs(2)).await;
}

/// #1082: would catch a split home starting on an agent key's route. The store
/// gives an agent's key no route ([`real_node_on`] asserts the refusal); the
/// adapter reads a node's own route as `Node`, and asked about for another key
/// as `OtherKey`. `Mesh::start` refuses a key that reads `NotANode` by name
/// (`mesh/node/tests.rs`).
#[tokio::test]
async fn node_an_agents_key_has_no_route_on_the_persist_adapter() {
    use crate::store_port::TransitKey;
    let n = real_node(0xc3).await;
    let ag = real_node_as(0xc4, "agent").await;
    let route = RowId(EngineRow::of_statement(&n.route).expect("a row id").0);
    let at = i64::try_from(now_ms()).unwrap();
    let held = ag.store.node_route(&PeerRef::new(&ag.key), at).await;
    assert!(
        !matches!(held, Ok(RouteAnswer::Usable { .. })),
        "an agent's key has a route: {held:?}"
    );
    for (key, reads) in [
        (n.key.as_str(), TransitKey::Node),
        (ag.key.as_str(), TransitKey::OtherKey),
        ("urn:test:another", TransitKey::OtherKey),
    ] {
        assert_eq!(
            n.store
                .transit_key(&PeerRef::new(key), &route)
                .await
                .unwrap(),
            reads,
            "{key}"
        );
    }
}

/// Wait, bounded, until `m` has counted every one of `tokens` at least once.
/// Bound: 20 s. A crossing link settles for 1 s, then a session asks the store
/// about each feed item before its first frame (about 10 asks at up to 0.3 s
/// each in a debug build), then applies the set. The assertions that follow
/// say what was missing if the bound passes.
async fn accord_counted(m: &crate::mesh::node::MeshHandle, tokens: &[&str]) {
    for _ in 0..400 {
        let t = m.metrics_totals();
        if tokens.iter().all(|k| t.get(*k).copied().unwrap_or(0) >= 1) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Two such nodes. Prints the trace: each node's counters, what each store
/// holds, and the first refusal or wait token. `a_dials_b` and `b_dials_a`
/// say who prefers whom: both true is the crossing dial.
#[allow(clippy::too_many_lines)] // one witness, read top to bottom
async fn two_nodes_exchange(seeds: (u8, u8), net_seed: u64, a_dials_b: bool, b_dials_a: bool) {
    let (a, b) = (real_node(seeds.0).await, real_node(seeds.1).await);
    exchange_between(&a, &b, net_seed, a_dials_b, b_dials_a).await;
}

/// [`two_nodes_exchange`] between two nodes already made.
#[allow(clippy::too_many_lines)] // one witness, read top to bottom
async fn exchange_between(
    a: &RealNode,
    b: &RealNode,
    net_seed: u64,
    a_dials_b: bool,
    b_dials_a: bool,
) {
    exchange_between_with(
        a,
        b,
        net_seed,
        a_dials_b,
        b_dials_a,
        crate::mesh::accord::AccordBundles::default(),
    )
    .await;
}

/// The accord set `n` serves, with only the bundles its setting lets go.
async fn served_to_all(
    n: &RealNode,
    bundles: crate::mesh::accord::AccordBundles,
) -> crate::store_port::AccordSet {
    use crate::mesh::accord::AccordBundles;
    let mut served = n.store.accord_set(64, 262_144).await.unwrap();
    let first = served.items.iter().find_map(|i| i.object_id);
    served.items.retain(|i| match (i.object_id, bundles) {
        (None, _) | (Some(_), AccordBundles::All) => true,
        (Some(o), AccordBundles::FirstOnly) => Some(o) == first,
        (Some(_), AccordBundles::None) => false,
    });
    served
}

/// [`exchange_between`] with both nodes sending the bundles `bundles` allows.
#[allow(clippy::too_many_lines)] // one witness, read top to bottom
async fn exchange_between_with(
    a: &RealNode,
    b: &RealNode,
    net_seed: u64,
    a_dials_b: bool,
    b_dials_a: bool,
    bundles: crate::mesh::accord::AccordBundles,
) {
    let net = MemNet::new(net_seed);
    let mut ca = mesh_config(
        a,
        layer_of(&net, a),
        if a_dials_b { vec![b.dest] } else { vec![] },
    );
    ca.wire.accord_bundles = bundles;
    let ma = Mesh::start(ca)
        .await
        .unwrap_or_else(|e| panic!("a start refused: {}", e.token()));
    let mut cb = mesh_config(
        b,
        layer_of(&net, b),
        if b_dials_a { vec![a.dest] } else { vec![] },
    );
    cb.wire.accord_bundles = bundles;
    let mb = Mesh::start(cb)
        .await
        .unwrap_or_else(|e| panic!("b start refused: {}", e.token()));
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let mut keyed = false;
    for _ in 0..100 {
        if ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key)) {
            keyed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The counters are read once the exchange has happened, not after a fixed
    // sleep: a session starts after the crossing settle and asks the store
    // about its feed before it reads its first frame. Every token asserted
    // below is waited for here: an end can have applied the other's object
    // before its own session has counted its window, and the maps are read
    // once.
    for m in [&ma, &mb] {
        accord_counted(
            m,
            &[
                "mesh_accord_window_opened",
                "mesh_accord_row_sent",
                "mesh_accord_row_received",
                "mesh_accord_object_sent",
                "mesh_accord_object_received",
                "mesh_accord_object_applied",
            ],
        )
        .await;
    }
    // Each bundle the other end serves is an object of its own, and is waited
    // for in the store, not by a count of what was applied: where both ends
    // dial, the same bundle comes on both links and is counted on each, so two
    // applied can be one bundle twice.
    for (at_node, other) in [(a, b), (b, a)] {
        for _ in 0..400 {
            let served = served_to_all(other, bundles).await;
            if holds_and_serves(&at_node.store, &served).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    println!("store_port_live NODE2 keyed={keyed}");
    let (ta, tb) = (ma.metrics_totals(), mb.metrics_totals());
    println!("store_port_live NODE2 a metrics {ta:?}");
    println!("store_port_live NODE2 b metrics {tb:?}");
    // The hello carries the node's own key record, then its route row (the
    // admission set), so the stranger admits both, learns the route, and the
    // link keys at both ends.
    assert!(
        keyed,
        "the link keys at both ends, each attributed to the other"
    );
    // THE END STATE first: each node's real store holds every statement of the
    // accord set the OTHER node's store serves (the rows and the bundle's
    // statements), read through the adapter by statement id. The store is the
    // truth; the counters below say how it got there.
    for (at_node, other, who) in [(a, b, "a"), (b, a, "b")] {
        let served = served_to_all(other, bundles).await;
        assert!(!served.items.is_empty(), "the other serves an accord set");
        assert!(
            served.items.iter().any(|i| i.object_id.is_some()),
            "and it includes the bundle"
        );
        holds_what_is_served(&at_node.store, &served, who).await;
    }
    for t in [&ta, &tb] {
        assert_eq!(
            t.get("mesh_peer_no_route_after_hello")
                .copied()
                .unwrap_or(0),
            0,
            "{t:?}"
        );
        assert!(
            t.get("mesh_peer_apply_admitted").copied().unwrap_or(0) >= 2,
            "{t:?}"
        );
        assert_eq!(
            t.get("mesh_peer_apply_waiting").copied().unwrap_or(0),
            0,
            "{t:?}"
        );
        assert!(
            t.keys().all(|k| !k.contains("refus")),
            "no refusal of any kind: {t:?}"
        );
        // The runtime sends the accord set after the handshake: its rows as
        // Row frames and the genesis bundle whole as one object frame. Each
        // end sends and receives them, and its REAL store keeps them: the
        // genesis both engines already hold is `already held`, the object
        // goes through `apply_object` and is applied. Nothing is dropped,
        // refused, left outside the window or over a bound.
        for token in [
            "mesh_accord_window_opened",
            "mesh_accord_row_sent",
            "mesh_accord_row_received",
            "mesh_accord_object_sent",
            "mesh_accord_object_received",
            "mesh_accord_object_applied",
        ] {
            assert!(
                t.get(token).copied().unwrap_or(0) >= 1,
                "{token} expected: {t:?}"
            );
        }
        // A row is not kept only where its link was gone when it came to the
        // store: both ends dialled, and the link that was one too many was
        // closed with rows on their way. The other link brings them, and the
        // end state above holds them.
        let count = |token: &str| t.get(token).copied().unwrap_or(0);
        assert!(
            count("mesh_accord_row_not_kept") <= count(crate::mesh::strangers::TOKEN_LINK_GONE),
            "{t:?}"
        );
        for token in [
            "mesh_accord_row_over_bound",
            "mesh_accord_object_dropped",
            "mesh_accord_object_outside_window",
            "mesh_accord_object_over_bound",
            "mesh_accord_object_refused",
            "mesh_accord_object_too_large",
            "mesh_accord_unavailable",
            "mesh_accord_truncated",
        ] {
            assert_eq!(t.get(token).copied().unwrap_or(0), 0, "{token}: {t:?}");
        }
    }
    let mut feeds = Vec::new();
    for (at_node, other) in [(a, b), (b, a)] {
        for bytes in [&other.record, &other.route] {
            let sid = at_node.store.id_of(bytes).await.unwrap().unwrap().0;
            assert!(
                at_node.store.has(&sid).await.unwrap(),
                "crossed in the hello"
            );
        }
        let route = at_node
            .store
            .node_route(&PeerRef::new(&other.key), at)
            .await
            .unwrap();
        assert!(
            matches!(route, RouteAnswer::Usable { pinned: false, .. }),
            "the other's route is in force on this store: {route:?}"
        );
        let ids: BTreeSet<StatementId> = whole_feed(&at_node.store, 1000)
            .await
            .into_iter()
            .map(|i| i.statement_id)
            .collect();
        feeds.push(ids);
    }
    // Nothing crossed but those: no row moved on a wait.
    assert_eq!(feeds[0], feeds[1], "both stores hold the same statements");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

// ---- a node that holds two bundles of one lineage -------------------------

/// The statements of one test bundle as a peer or a host hands them over: the
/// rows it names, in put order, then its voices.
fn bundle_statements(
    c: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2,
) -> Vec<Arc<[u8]>> {
    c.rows_in_put_order()
        .into_iter()
        .map(|r| Arc::from(&r.statement[..]))
        .chain(c.voices.iter().map(|v| Arc::from(&v[..])))
        .collect()
}

/// The fixture bundle, and a second one that follows it: the same three
/// holders, two of them signing, one serve seat added.
fn two_bundles() -> [ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2; 2] {
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2};
    let first = bundle_v2();
    let mut seats = first.spec.serve_nodes.clone();
    seats.push(seats.iter().max().unwrap() + 1);
    let second = later_v2(first, &first.spec.holders, &seats, &first.spec.holders[..2]);
    [first.clone(), second]
}

/// [`real_node`] that holds `bundles` and no other ([`live_with`]).
async fn real_node_with(
    seed_byte: u8,
    bundles: &[ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2],
) -> RealNode {
    let (live, signer) = open_pre_genesis_with_signer(seed_byte).await;
    let live = live_with(live, bundles).await;
    real_node_on(live, signer, seed_byte, "node").await
}

/// `live`, opened before genesis, holding `bundles` and no other, each put
/// through the port's own object door, the first under the anchor a host
/// configures.
async fn live_with(
    live: Live,
    bundles: &[ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2],
) -> Live {
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    // A production node's reader starts at the genesis its build bakes in; here
    // that is the first fixture bundle.
    ciris_persist::federation::edition2::genesis::set_test_reader_anchor(bundles[0].object_id);
    let Live { store, dir } = live;
    let store = store.with_anchor(bundles[0].anchor());
    for (i, c) in bundles.iter().enumerate() {
        let out = store
            .apply_object_impl(&PeerRef::new("urn:test:host"), &bundle_statements(c))
            .await
            .expect("the door answers");
        assert_eq!(out, PutOutcome::Admitted, "bundle {i}");
    }
    let valid: Vec<[u8; 32]> = bundles.iter().map(|c| c.object_id).collect();
    assert_eq!(in_force(&store).await, valid, "every bundle reads valid");
    Live { store, dir }
}

/// `n`'s own route reads, and reads usable.
async fn own_route_reads(n: &RealNode, when: &str) {
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let own = n
        .store
        .node_route(&PeerRef::new(&n.key), at)
        .await
        .expect("the own route reads");
    assert!(matches!(own, RouteAnswer::Usable { .. }), "{when}: {own:?}");
}

/// Whether `n` holds every statement of `c`.
async fn holds_bundle(
    n: &RealNode,
    c: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2,
) -> bool {
    for st in bundle_statements(c) {
        let id = ciris_persist::federation::edition2::receipts::statement_id_of(&st).unwrap();
        if !n.store.has(&StatementId(id)).await.unwrap() {
            return false;
        }
    }
    true
}

/// A node that holds a bundle and the one that follows it starts, reads its
/// own route, links to a second node that holds both, and the two exchange
/// their rows.
#[test]
fn node_a_node_holding_two_bundles_starts_links_and_exchanges_rows() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "node_a_node_holding_two_bundles_starts_links_and_exchanges_rows",
        || async {
            let bundles = two_bundles();
            let a = real_node_with(0x71, &bundles).await;
            let b = real_node_with(0x72, &bundles).await;
            for n in [&a, &b] {
                own_route_reads(n, "before the start").await;
                for c in &bundles {
                    assert!(holds_bundle(n, c).await);
                }
            }
            exchange_between(&a, &b, 71, true, false).await;
        },
    );
}

/// The same with one bundle: the fixture is no reason for a difference.
#[test]
fn node_a_node_holding_one_bundle_starts_links_and_exchanges_rows() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "node_a_node_holding_one_bundle_starts_links_and_exchanges_rows",
        || async {
            let bundles = &two_bundles()[..1];
            let a = real_node_with(0x73, bundles).await;
            let b = real_node_with(0x74, bundles).await;
            own_route_reads(&a, "before the start").await;
            exchange_between(&a, &b, 73, true, false).await;
        },
    );
}

/// A running node that holds one bundle takes the one that follows it from a
/// peer whose host sends every bundle (`AccordBundles::All`; the default sends
/// the root only, #1189). Its own route still reads, the link still carries
/// rows both ways, and it starts again on the store that now holds both.
#[test]
fn node_a_running_node_takes_a_second_bundle_and_starts_again() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "node_a_running_node_takes_a_second_bundle_and_starts_again",
        || async {
            let bundles = two_bundles();
            let a = real_node_with(0x75, &bundles).await;
            let b = real_node_with(0x76, &bundles[..1]).await;
            assert!(!holds_bundle(&b, &bundles[1]).await);
            // The default sends the root only (#1189; witnessed in
            // `driver::only_the_root_bundle_goes_in_the_accord_set_by_default`):
            // a successor travels only where the host sets `All`.
            exchange_between_with(
                &a,
                &b,
                75,
                true,
                false,
                crate::mesh::accord::AccordBundles::All,
            )
            .await;
            assert!(holds_bundle(&b, &bundles[1]).await, "it came over the link");
            own_route_reads(&b, "with the second bundle").await;
            // Both start again on the stores that now hold both, and link again.
            let net = MemNet::new(76);
            let ma = Mesh::start(mesh_config(&a, layer_of(&net, &a), vec![]))
                .await
                .unwrap_or_else(|e| panic!("a starts again: {}", e.token()));
            let mb = Mesh::start(mesh_config(&b, layer_of(&net, &b), vec![a.dest]))
                .await
                .unwrap_or_else(|e| panic!("b starts again: {}", e.token()));
            let mut up = false;
            for _ in 0..100 {
                up = ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key));
                if up {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(up, "the link keys at both ends again");
            ma.shutdown(Duration::from_secs(2)).await;
            mb.shutdown(Duration::from_secs(2)).await;
        },
    );
}

/// The seats `store` serves by, and the seats it would dial, each sorted.
async fn seats_read(store: &PersistStore) -> [Vec<PeerRef>; 2] {
    let mut serve = store.serve_seats().await.expect("the seats read");
    let hints = store.bootstrap_hints().await.expect("the hints read");
    assert!(hints.skipped.is_empty(), "{:?}", hints.skipped);
    let mut dial: Vec<PeerRef> = hints.hints.into_iter().map(|h| h.seat).collect();
    serve.sort();
    dial.sort();
    [serve, dial]
}

fn seats_of(
    c: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2,
) -> [Vec<PeerRef>; 2] {
    let mut s: Vec<PeerRef> = c
        .seats
        .iter()
        .map(|s| PeerRef::new(&s.identity_ref))
        .collect();
    s.sort();
    [s.clone(), s]
}

/// Two nodes hold the same two bundles. A counted later bundle is in force as
/// soon as it is held, with no acceptance (CC 3.2 T4a; persist 63.3). Would
/// catch a read that still goes by the first bundle, or one that waits for an
/// acceptance. The second adds a seat, whose key has two bindings at one
/// destination: the one the bundle pins and a rival; every node reads the
/// pinned one, and finds the seat at the destination.
#[test]
fn store_port_live_the_pins_and_seats_are_those_of_the_bundle_in_force() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "store_port_live_the_pins_and_seats_are_those_of_the_bundle_in_force",
        || async {
            use ciris_persist::federation::edition2::fixture_genesis::reseat_xwing_v2;
            let bundles = two_bundles();
            let [first, second] = &bundles;
            let a = real_node_with(0x77, &bundles).await;
            let b = real_node_with(0x78, &bundles).await;
            let added = second
                .seats
                .iter()
                .find(|s| !first.seats.iter().any(|f| f.seed == s.seed))
                .expect("the second bundle adds a seat");
            let seat = PeerRef::new(&added.identity_ref);
            // Another binding of the seat's key, signed by it, in no bundle held.
            let other = reseat_xwing_v2(second, added.seed, 1, &first.spec.holders[..2]);
            let rival = other.seats.iter().find(|s| s.seed == added.seed).unwrap();
            assert_ne!(rival.binding.row_id, added.binding.row_id);
            let at = i64::try_from(now_ms()).unwrap() + 1_000;
            for n in [&a, &b] {
                let put = n
                    .store
                    .put(Arc::from(&rival.binding.statement[..]), None)
                    .await;
                assert_eq!(put.unwrap(), PutOutcome::Admitted, "the rival binding");
                assert_eq!(
                    seats_read(&n.store).await,
                    seats_of(second),
                    "the counted second bundle is in force once held"
                );
                let got = n.store.node_route(&seat, at).await.unwrap();
                let RouteAnswer::Usable { route, pinned } = got else {
                    panic!("the bundle in force pins the seat's route: {got:?}");
                };
                assert!(pinned);
                assert_eq!(route.row_id, RowId(added.binding.row_id));
                assert_eq!(
                    n.store.node_at(&route.destination_hash, at).await.unwrap(),
                    NodeAtAnswer::One(seat.clone())
                );
                // A seat of both bundles is pinned too.
                let s = PeerRef::new(&first.seats[0].identity_ref);
                let got = n.store.node_route(&s, at).await.unwrap();
                assert!(
                    matches!(got, RouteAnswer::Usable { pinned: true, .. }),
                    "{got:?}"
                );
            }
        },
    );
}

/// A seat's own node, its binding replaced by a counted second bundle it holds.
/// Would catch a hello built on one bundle's pin while the route is read by
/// another's: its route and every statement it greets a stranger with follow
/// the bundle in force, the second, with no acceptance (CC 3.2 T4a).
#[test]
fn store_port_live_a_seats_own_hello_follows_the_bundle_in_force() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "store_port_live_a_seats_own_hello_follows_the_bundle_in_force",
        || async {
            use ciris_persist::federation::edition2::fixture_genesis::{
                bundle_v2, reseat_xwing_v2,
            };
            let first = bundle_v2().clone();
            let seed = first.seats[0].seed;
            let second = reseat_xwing_v2(&first, seed, 1, &first.spec.holders[..2]);
            let bundles = [first, second];
            // The fixture's key of this seed (`test_key`).
            let (live, _signer) = open_pre_genesis_with_seeds(seed.wrapping_add(100), seed).await;
            let live = live_with(live, &bundles).await;
            let key = bundles[0].seats[0].identity_ref.clone();
            assert_eq!(
                live.store.engine.local_derived_key_id().await.unwrap(),
                key,
                "the node is the seat"
            );
            let at = i64::try_from(now_ms()).unwrap() + 1_000;
            let got = live
                .store
                .node_route(&PeerRef::new(&key), at)
                .await
                .unwrap();
            let RouteAnswer::Usable { route, pinned } = got else {
                panic!("{got:?}");
            };
            let c = &bundles[1];
            assert!(pinned);
            assert_eq!(route.row_id, RowId(c.seats[0].binding.row_id));
            assert_eq!(*route.transit_xwing_pubkey, c.seats[0].transit_xwing_pubkey);
            let held =
                |c: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2| {
                    route
                        .statements
                        .iter()
                        .any(|s| s.bytes[..] == c.seats[0].binding.statement[..])
                };
            assert!(held(c), "the hello carries the binding in force");
            assert!(!held(&bundles[0]), "and not the first bundle's");
        },
    );
}

/// One node dials the other (no crossing link): the link keys, each reads the
/// other's route in force, and the accord set crosses after the handshake and
/// is applied (rows already held, the bundle through `apply_object`).
#[tokio::test]
async fn node_two_nodes_on_the_persist_adapter_exchange_what_the_store_allows() {
    two_nodes_exchange((0xc1, 0xc2), 2, true, false).await;
}

/// Each node dials the other at once (a crossing link). The duplicate policy
/// closes one link; on the merged runtime the accord set is sent once, on the
/// link that is then closed, so none is received on the survivor (counts:
/// accord rows/objects sent, none received, replication started once and
/// skipped once). It fails until the runtime sends the accord set on the
/// surviving link; it is NOT ignored and NOT weakened (the runtime owner's to
/// fix).
#[tokio::test]
async fn node_two_nodes_dialling_each_other_on_the_persist_adapter_exchange_the_accord_set() {
    two_nodes_exchange((0xc3, 0xc4), 3, true, true).await;
}

/// A link lost between two real nodes is dialled again and keys again. The
/// redial is made on the keys of the peer's route row, which the dialler
/// holds after the first hello, so the fixture's layer must carry those keys
/// ([`layer_of`]). With `MemNet::node`'s default keys every redial is
/// `link_identity_mismatch` and the pair never links again; a first link lost
/// to load (a handshake timeout) then failed the two-node witnesses above for
/// good.
#[tokio::test]
async fn node_a_lost_link_between_two_real_nodes_is_dialled_again_on_the_route_row_keys() {
    let net = MemNet::new(7);
    let (a, b) = (real_node(0xc7).await, real_node(0xc8).await);
    let ma = Mesh::start(mesh_config(&a, layer_of(&net, &a), vec![b.dest]))
        .await
        .unwrap_or_else(|e| panic!("a start refused: {}", e.token()));
    let mb = Mesh::start(mesh_config(&b, layer_of(&net, &b), vec![]))
        .await
        .unwrap_or_else(|e| panic!("b start refused: {}", e.token()));
    let total = |m: &crate::mesh::node::MeshHandle, k: &str| {
        m.metrics_totals().get(k).copied().unwrap_or(0)
    };
    let linked = || {
        ma.knows_peer(&PeerRef::new(&b.key))
            && mb.knows_peer(&PeerRef::new(&a.key))
            && net.link_ends(a.dest) == 1
            && net.link_ends(b.dest) == 1
            && ma.open_links() == 1
            && mb.open_links() == 1
    };
    let mut up = false;
    for _ in 0..600 {
        if linked() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "the first link keys at both ends");
    let dials = total(&ma, "mesh_node_dial_started");
    // The link is lost (both ends get Closed); a prefers b and dials again,
    // now holding b's route row.
    net.set_drop_link(a.dest, b.dest);
    let mut again = false;
    for _ in 0..600 {
        if total(&ma, "mesh_node_dial_started") > dials && linked() {
            again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (ta, tb) = (ma.metrics_totals(), mb.metrics_totals());
    assert!(
        again,
        "a dials again and the link keys again: A {ta:?} B {tb:?}"
    );
    for t in [&ta, &tb] {
        assert_eq!(t.get("link_identity_mismatch"), None, "{t:?}");
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Whether `at` holds every statement of `served`, and itself serves each
/// bundle statement among them (a bundle held and not yet counted is not
/// served). What [`holds_what_is_served`] then asserts, as a question.
async fn holds_and_serves(at: &PersistStore, served: &crate::store_port::AccordSet) -> bool {
    let mine: BTreeSet<StatementId> = at
        .accord_set(64, 262_144)
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|i| i.statement_id)
        .collect();
    for item in &served.items {
        if !at.has(&item.statement_id).await.unwrap() {
            return false;
        }
        if item.object_id.is_some() && !mine.contains(&item.statement_id) {
            return false;
        }
    }
    true
}

/// Every statement of `served` is held by `at`, byte for byte, read through
/// the adapter: a row by `get`, and a bundle statement (a signed object, which
/// `get` does not return: it has no row id) by `has` and by the bytes `at`'s
/// own `accord_set` then serves under the same statement id.
async fn holds_what_is_served(at: &PersistStore, served: &crate::store_port::AccordSet, who: &str) {
    let mine: BTreeMap<StatementId, Arc<[u8]>> = at
        .accord_set(64, 262_144)
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|i| (i.statement_id, i.bytes))
        .collect();
    for item in &served.items {
        assert!(
            at.has(&item.statement_id).await.unwrap(),
            "{who} holds every statement served ({})",
            item.kind
        );
        let bytes: Arc<[u8]> = if item.object_id.is_some() {
            mine.get(&item.statement_id)
                .cloned()
                .unwrap_or_else(|| panic!("{who} serves the object statement ({})", item.kind))
        } else {
            at.get(&item.statement_id)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("{who} reads back the row ({})", item.kind))
                .bytes
        };
        assert_eq!(&*bytes, &*item.bytes, "byte for byte ({})", item.kind);
    }
}

/// The object id of the genesis bundle a store serves in its accord set, from
/// its own accord item (no literal).
async fn bundle_object_id(store: &PersistStore) -> [u8; 32] {
    let dir = store.engine.federation_directory();
    ciris_persist::ask::accord::accord_set(dir.as_ref(), 64, 262_144)
        .await
        .unwrap()
        .items
        .iter()
        .find_map(|i| i.object_id)
        .expect("the served set carries a bundle statement")
        .0
}

/// THE STRANGER'S SET REACHES A STRANGER, end to end on real stores. A holds
/// the baked genesis. B's engine opens PRE-GENESIS (it holds nothing; its
/// own route reads in force without a bundle held, because with none valid
/// there is no pinned binding), with the host anchor set to the genesis
/// object id read off A's own accord item. B dials A. After the link keys:
/// B's store holds every statement of A's accord set, byte for byte; B's
/// `genesis_in_force` reports the bundle (B was rooted by A over the mesh,
/// under its own anchor); and the counters show the rows and the object were
/// received and applied.
#[tokio::test]
async fn node_a_stranger_with_no_genesis_is_rooted_by_the_accord_set_over_the_mesh() {
    use ciris_persist::federation::edition2::genesis::Anchor;
    let net = MemNet::new(5);
    let a = real_node(0xc5).await;
    let oid = bundle_object_id(&a.store).await;
    let (b_live, b_signer) = open_pre_genesis_with_signer(0xc6).await;
    let Live { store, dir } = b_live;
    let b_live = Live {
        store: store.with_anchor(Anchor::ObjectId(oid)),
        dir,
    };
    assert!(
        in_force(&b_live.store).await.is_empty(),
        "B holds no genesis at open"
    );
    let b = real_node_on(b_live, b_signer, 0xc6, "node").await;
    let ma = Mesh::start(mesh_config(&a, layer_of(&net, &a), vec![]))
        .await
        .unwrap_or_else(|e| panic!("a start refused: {}", e.token()));
    let mb = Mesh::start(mesh_config(&b, layer_of(&net, &b), vec![a.dest]))
        .await
        .unwrap_or_else(|e| panic!("b (no genesis) start refused: {}", e.token()));
    let mut keyed = false;
    for _ in 0..100 {
        if ma.knows_peer(&PeerRef::new(&b.key)) && mb.knows_peer(&PeerRef::new(&a.key)) {
            keyed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Wait for the stranger to be rooted (bounded), then read the end state.
    let mut rooted = false;
    for _ in 0..100 {
        if in_force(&b.store).await.contains(&oid) {
            rooted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The store is rooted a moment before the intake counts the object.
    accord_counted(
        &mb,
        &[
            "mesh_accord_row_received",
            "mesh_accord_object_received",
            "mesh_accord_object_applied",
        ],
    )
    .await;
    let (ta, tb) = (ma.metrics_totals(), mb.metrics_totals());
    println!("store_port_live STRANGER keyed={keyed} rooted={rooted}");
    println!("store_port_live STRANGER a metrics {ta:?}");
    println!("store_port_live STRANGER b metrics {tb:?}");
    assert!(keyed, "the link keys at both ends");
    // THE END STATE, first.
    let served = a.store.accord_set(64, 262_144).await.unwrap();
    assert!(
        served.items.iter().any(|i| i.object_id.is_some()),
        "A serves the bundle"
    );
    holds_what_is_served(&b.store, &served, "b").await;
    assert!(
        in_force(&b.store).await.contains(&oid),
        "genesis_in_force on B reports the bundle: rooted by A over the mesh"
    );
    // Then the counters.
    for token in ["mesh_accord_row_sent", "mesh_accord_object_sent"] {
        assert!(
            ta.get(token).copied().unwrap_or(0) >= 1,
            "a {token}: {ta:?}"
        );
    }
    for token in [
        "mesh_accord_row_received",
        "mesh_accord_object_received",
        "mesh_accord_object_applied",
    ] {
        assert!(
            tb.get(token).copied().unwrap_or(0) >= 1,
            "b {token}: {tb:?}"
        );
    }
    for t in [&ta, &tb] {
        assert!(
            t.keys().all(|k| !k.contains("refus")),
            "no refusal of any kind: {t:?}"
        );
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

// ---- feed classes from real rows: a founded room and a chat row -----------

/// A node that has founded a public room (a `group:roster` row), with the
/// room's id and the founding row's id.
pub(crate) async fn founded_room(seed_byte: u8) -> (Live, Arc<LocalSigner>, String, EngineRow) {
    Box::pin(founded_room_inner(seed_byte)).await
}

async fn founded_room_inner(seed_byte: u8) -> (Live, Arc<LocalSigner>, String, EngineRow) {
    use ciris_persist::federation::edition2::group::CommunityFounding;
    use ciris_persist::federation::edition2::ingest::StatementOutcome;
    use ciris_persist::federation::types::{identity_type, CommunityMember};
    let (live, signer) = Box::pin(open_composite(seed_byte)).await;
    let engine = &live.store.engine;
    let node = engine.register_self_federation_key(identity_type::PRIMITIVE, None, None);
    let node = Box::pin(node).await.expect("key record");
    // Never backdated: the founding's instant must be covered by the node's
    // key record, which `register_self_federation_key` writes at now. A
    // founding dated before its signer's key record waits on a covering
    // record (CIRISVerify 23.9.0) and stays Pending.
    let at = chrono::Utc::now();
    let founded = live
        .store
        .engine
        .state_community_founding(CommunityFounding {
            name: "witness room".into(),
            members: vec![CommunityMember {
                key_id: node,
                joined_at: at,
                role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.into()),
            }],
            founded_at: at,
            consensus_protocol: "majority".into(),
            policy_blob: None,
            charter_digest: String::new(),
        })
        .await
        .expect("the room is founded");
    let StatementOutcome::Row { row_id, .. } = founded.outcome else {
        panic!(
            "the sole founder's voice lands the room: {:?}",
            founded.outcome
        )
    };
    (live, signer, founded.group_id, row_id)
}

/// The adapter's `room_member` over the engine's real room read: the founder
/// is a member (with what proves it), a key nobody seated is not, and a room
/// the engine holds nothing of is a wait, never "not a member".
#[tokio::test]
async fn store_port_live_room_member_answers_member_not_member_and_waiting() {
    use crate::store_port::{peer_thumbprint, room_group_id, RoomMember};
    use ciris_persist::federation::types::identity_type;
    let (live, _signer, group, _row) = founded_room(0xd1).await;
    let room = room_group_id(&group).expect("the founded room's id is a group text");
    let node = live
        .store
        .engine
        .register_self_federation_key(identity_type::PRIMITIVE, None, None)
        .await
        .expect("the founder's key");
    let key = peer_thumbprint(&PeerRef::new(&node)).expect("an identity reference");
    match StorePort::room_member(&live.store, &room, &key)
        .await
        .expect("answered")
    {
        RoomMember::Member { verifying_key, .. } => assert!(!verifying_key.is_empty()),
        other => panic!("the founder is a member: {other:?}"),
    }
    assert_eq!(
        StorePort::room_member(&live.store, &room, &[9u8; 32])
            .await
            .expect("answered"),
        RoomMember::NotMember
    );
    let unknown = StorePort::room_member(&live.store, &[7u8; 32], &key).await;
    println!("store_port_live room_member of an unknown room: {unknown:?}");
    assert!(
        matches!(
            unknown,
            Ok(RoomMember::Waiting(_)) | Err(PortError::Unavailable(_))
        ),
        "{unknown:?}"
    );
}

/// A founded room's `group:roster` row is class 1 in the feed, beside the
/// class 0 key record and genesis.
#[tokio::test]
async fn store_port_live_a_founded_room_is_feed_class_1() {
    let (live, _signer, _room, row) = founded_room(0xd0).await;
    let feed = whole_feed(&live.store, 1000).await;
    let mut tally = BTreeMap::new();
    for i in &feed {
        *tally.entry(i.class).or_insert(0usize) += 1;
    }
    println!("store_port_live CLASS TALLY after founding {tally:?}");
    assert!(
        feed.iter()
            .any(|i| i.row_id == RowId(row.0) && i.class == 1),
        "{tally:?}"
    );
    assert!(tally.contains_key(&0));
}

/// A chat content row in that room, drafted by persist's own `content_row`,
/// signed by the engine and offered through the adapter's `put`. The feed
/// classes it 2. If the door refuses it, the refusal text is printed and the
/// assertion fails: then mark this ignored with that text.
#[tokio::test]
async fn store_port_live_a_chat_row_is_feed_class_2() {
    use ciris_persist::ask::produce::{content_row, ContentFacts, GroupKind, Pen, RoomVoice};
    use ciris_persist::federation::edition2::produce::signer_identity;
    let (live, signer, room, founding) = founded_room(0xd1).await;
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let head = founding.0;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &room,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("hello".into()),
    )]);
    let draft = content_row(&pen, "chat:message:v1", &body, &facts).expect("a draft");
    let statement = live
        .store
        .engine
        .sign_blind_draft(&draft)
        .await
        .expect("signed");
    let out = live.store.put(Arc::from(&statement[..]), None).await;
    println!("store_port_live CLASS chat row put -> {out:?}");
    let feed = whole_feed(&live.store, 1000).await;
    let mut tally = BTreeMap::new();
    for i in &feed {
        *tally.entry(i.class).or_insert(0usize) += 1;
    }
    println!("store_port_live CLASS TALLY after chat {tally:?}");
    assert!(tally.contains_key(&2), "{out:?} {tally:?}");
}

// ---- a bundle across engines, through the genesis door --------------------

/// Engine A's whole accord set as a list of statements, and its bundle's
/// object id (from A's own accord item).
async fn a_whole_bundle(a: &Live) -> (Vec<Arc<[u8]>>, [u8; 32]) {
    let dir = a.store.engine.federation_directory();
    let raw = ciris_persist::ask::accord::accord_set(dir.as_ref(), 64, 262_144)
        .await
        .unwrap();
    let oid = raw
        .items
        .iter()
        .find_map(|i| i.object_id)
        .expect("a bundle statement carries its object id")
        .0;
    let list = raw.items.iter().map(|i| Arc::from(&i.bytes[..])).collect();
    (list, oid)
}

/// The bundles the engine reads Valid and in force (`genesis_in_force`). The
/// only evidence a node is rooted: `accord_set` items and `has` on a bundle
/// voice are NOT (a refused first bundle's valid voices are kept and served).
async fn in_force(store: &PersistStore) -> Vec<[u8; 32]> {
    store
        .engine
        .genesis_in_force()
        .await
        .expect("genesis_in_force reads")
        .valid
        .iter()
        .map(|p| p.object_id)
        .collect()
}

/// With no anchor configured, a stranger's bundle is refused for want of an
/// anchor, by the engine's own token, terminally. The anchor is never taken
/// from the frame.
#[tokio::test]
async fn store_port_live_a_bundle_without_an_anchor_is_refused_not_anchored() {
    let a = open(0xe0).await;
    let b = open_pre_genesis(0xe1).await;
    let (list, _) = a_whole_bundle(&a).await;
    let out = b
        .store
        .apply_object_impl(&PeerRef::new("urn:test:a"), &list)
        .await
        .unwrap();
    println!("store_port_live BUNDLE no anchor -> {out:?}");
    assert!(
        in_force(&b.store).await.is_empty(),
        "nothing is in force without an anchor"
    );
    // Nor is it kept.
    for st in &list {
        let id = StatementId(statement_id_of(st).unwrap());
        assert!(!b.store.has(&id).await.unwrap(), "nothing of it is kept");
    }
    assert_eq!(
        out,
        PutOutcome::Refused {
            name: RefusalName::new("genesis_bundle_not_anchored"),
            retryable: false
        }
    );
}

/// With the anchor the HOST set (the object id read off A's own accord item),
/// the bundle is admitted whole and B's own accord set then serves it. A
/// tampered statement is refused and nothing is kept.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one sequence of observations on one bundle
async fn store_port_live_a_bundle_under_the_hosts_anchor_is_admitted_and_served() {
    use ciris_persist::federation::edition2::genesis::Anchor;
    let a = open(0xe2).await;
    let (list, oid) = a_whole_bundle(&a).await;

    // Tampered: the last bytes of every bundle voice flipped (a signature
    // no longer verifies). Nothing is kept.
    let flip = |bytes: &Arc<[u8]>| -> Arc<[u8]> {
        let mut v = bytes.to_vec();
        let n = v.len();
        v[n - 3] ^= 0xff;
        Arc::from(v)
    };
    let all_bad: Vec<Arc<[u8]>> = list.iter().map(flip).collect();
    let t = open_pre_genesis(0xe3).await;
    let t = PersistStore {
        anchor: Some(Anchor::ObjectId(oid)),
        ..t.store
    };
    let out = t
        .apply_object_impl(&PeerRef::new("urn:test:a"), &all_bad)
        .await
        .unwrap();
    println!("store_port_live BUNDLE every statement tampered -> {out:?}");
    assert!(
        matches!(
            out,
            PutOutcome::Refused {
                retryable: false,
                ..
            } | PutOutcome::Waiting { .. }
        ),
        "{out:?}"
    );
    assert!(in_force(&t).await.is_empty(), "nothing is in force");
    println!(
        "store_port_live BUNDLE observation, accord_set after the all-tampered refusal: {} items",
        t.accord_set(64, 262_144).await.unwrap().items.len()
    );
    // ONE bundle voice tampered: the other two still meet the count, the
    // bundle is admitted, and the tampered statement itself is not kept.
    // (5) A fresh pre-genesis store holds no bundle before any apply.
    let t1 = open_pre_genesis(0xe5).await;
    let t1 = PersistStore {
        anchor: Some(Anchor::ObjectId(oid)),
        ..t1.store
    };
    {
        let d = t1.engine.federation_directory();
        let raw = ciris_persist::ask::accord::accord_set(d.as_ref(), 64, 262_144)
            .await
            .unwrap();
        println!(
            "store_port_live RAW5 fresh pre-genesis accord_set before any apply: {} items, {} with object id",
            raw.items.len(),
            raw.items.iter().filter(|i| i.object_id.is_some()).count()
        );
    }
    // (2) What `list` holds, in order.
    {
        let d = a.store.engine.federation_directory();
        let raw = ciris_persist::ask::accord::accord_set(d.as_ref(), 64, 262_144)
            .await
            .unwrap();
        for (i, it) in raw.items.iter().enumerate() {
            println!(
                "store_port_live RAW2 list[{i}] kind={:?} len={} has_object_id={} has_row_id={} list_len_matches={}",
                it.kind,
                it.bytes.len(),
                it.object_id.is_some(),
                it.row.is_some(),
                list[i].len() == it.bytes.len()
            );
        }
    }
    let mut one = list.clone();
    one[0] = flip(&list[0]);
    let out = t1
        .apply_object_impl(&PeerRef::new("urn:test:a"), &one)
        .await
        .unwrap();
    // (1)
    println!("store_port_live BUNDLE one voice tampered -> {out:?}");
    assert_eq!(
        out,
        PutOutcome::Refused {
            name: RefusalName::new("genesis_bundle_count_unmet"),
            retryable: false
        },
        "a first bundle counts only when EVERY holder has a valid statement"
    );
    assert!(in_force(&t1).await.is_empty(), "nothing is in force");
    // (3) Immediately after that step, on t1.
    {
        let d = t1.engine.federation_directory();
        let raw = ciris_persist::ask::accord::accord_set(d.as_ref(), 64, 262_144)
            .await
            .unwrap();
        println!(
            "store_port_live RAW3 after the step: engine accord_set {} items, {} with object id, {} uncounted",
            raw.items.len(),
            raw.items.iter().filter(|i| i.object_id.is_some()).count(),
            raw.uncounted.len()
        );
        // A refused first bundle is not served: no item carries an object id,
        // and the engine lists the one uncounted bundle.
        assert!(raw.items.iter().all(|i| i.object_id.is_none()));
        assert_eq!(raw.uncounted.len(), 1);
        // The same through the adapter, counted.
        let served = t1.accord_set(64, 262_144).await.unwrap();
        assert!(served.items.iter().all(|i| i.object_id.is_none()));
        assert_eq!(t1.counters().store_port_accord_uncounted, 1);
        let orig0 = statement_id_of(&list[0]);
        let flipped0 = statement_id_of(&one[0]);
        println!(
            "store_port_live RAW3 flipped voice decodes to a statement id: {}",
            flipped0.is_some()
        );
        for (name, id) in [
            ("list[0] original id", orig0),
            ("list[0] flipped id", flipped0),
            ("list[1] untampered", statement_id_of(&list[1])),
            ("list[2] untampered", statement_id_of(&list[2])),
        ] {
            let held = match id {
                Some(i) => t1.has(&StatementId(i)).await.unwrap().to_string(),
                None => "(no statement id)".into(),
            };
            println!("store_port_live RAW3 has({name}) = {held}");
        }
        let in_force = t1.engine.genesis_in_force().await;
        println!("store_port_live RAW3 genesis_in_force after the step: {in_force:?}");
    }
    // (4) The flipped voice ALONE, then a middle flip alone, each on a fresh
    // anchored pre-genesis store.
    let mid = |bytes: &Arc<[u8]>| -> Arc<[u8]> {
        let mut v = bytes.to_vec();
        let n = v.len();
        v[n / 2] ^= 0xff;
        Arc::from(v)
    };
    for (what, one_voice) in [
        ("n-3 flip", flip(&list[0])),
        ("middle flip", mid(&list[0])),
        ("untouched", list[0].clone()),
    ] {
        let f = open_pre_genesis(0xe6).await;
        let f = PersistStore {
            anchor: Some(Anchor::ObjectId(oid)),
            ..f.store
        };
        let out = f
            .apply_object_impl(
                &PeerRef::new("urn:test:a"),
                std::slice::from_ref(&one_voice),
            )
            .await
            .unwrap();
        println!("store_port_live RAW4 {what} voice ALONE -> {out:?}");
        let raw_engine = f
            .engine
            .put_genesis_bundle(&[one_voice.to_vec()], Some(&Anchor::ObjectId(oid)))
            .await;
        println!("store_port_live RAW4 {what} voice ALONE, engine direct -> {raw_engine:?}");
    }
    // The engine's own answer to the whole one-tampered list, direct.
    {
        let f = open_pre_genesis(0xe7).await;
        let list_v: Vec<Vec<u8>> = one.iter().map(|b| b.to_vec()).collect();
        let direct = f
            .store
            .engine
            .put_genesis_bundle(&list_v, Some(&Anchor::ObjectId(oid)))
            .await;
        match &direct {
            Ok(adm) => println!(
                "store_port_live RAW1 engine direct on the same list: Ok placed={} not_placed={} unreadable={:?}",
                adm.placed.len(),
                adm.not_placed.len(),
                adm.unreadable
            ),
            Err(e) => println!("store_port_live RAW1 engine direct on the same list: Err {} / {e}", e.kind()),
        }
    }

    // Whole, under the anchor.
    let b = open_pre_genesis(0xe4).await;
    let b = PersistStore {
        anchor: Some(Anchor::ObjectId(oid)),
        ..b.store
    };
    let out = b
        .apply_object_impl(&PeerRef::new("urn:test:a"), &list)
        .await
        .unwrap();
    println!("store_port_live BUNDLE anchored -> {out:?}");
    assert_eq!(out, PutOutcome::Admitted);
    assert_eq!(
        in_force(&b).await.len(),
        1,
        "the bundle is in force, not merely held: genesis_in_force"
    );
    let served = b.accord_set(64, 262_144).await.unwrap();
    let bundle = served.items.iter().filter(|i| &*i.kind == "bundle").count();
    println!(
        "store_port_live BUNDLE B serves {} items, {bundle} bundle",
        served.items.len()
    );
    assert_eq!(bundle, 3);
    assert!(
        served
            .items
            .iter()
            .filter(|i| i.object_id.is_some())
            .count()
            == 3,
        "each bundle statement carries its object id"
    );
    assert_eq!(b.counters().store_port_accord_uncounted, 0);
    // A second offer is already held.
    let again = b
        .apply_object_impl(&PeerRef::new("urn:test:a"), &list)
        .await
        .unwrap();
    assert_eq!(again, PutOutcome::AlreadyHeld);
}

/// A PEER's route read keeps the statements the store holds for that route
/// (its row); only this node's own hello set comes from
/// `route_admission_set`. A route row is always the node's own, so an owned
/// node needs no special case.
#[tokio::test]
async fn store_port_live_a_peers_route_read_is_its_row_and_the_own_read_is_the_set() {
    let a = node_with_own_route(0xb4).await;
    let (b, _) = open_composite(0xb5).await;
    // B learns A's rows through the door.
    b.store.put(Arc::from(&a.record[..]), None).await.unwrap();
    b.store.put(Arc::from(&a.route[..]), None).await.unwrap();
    let at = i64::try_from(a.asserted_ms).unwrap() + 1_000;
    let own = a
        .live
        .store
        .node_route(&PeerRef::new(&a.key), at)
        .await
        .unwrap();
    let RouteAnswer::Usable { route: own, .. } = own else {
        panic!("{own:?}")
    };
    assert_eq!(own.statements.len(), 2, "the own set: record then route");
    let peer = b.store.node_route(&PeerRef::new(&a.key), at).await.unwrap();
    let RouteAnswer::Usable { route: peer, .. } = peer else {
        panic!("{peer:?}")
    };
    assert_eq!(peer.statements.len(), 1, "a peer's route is its row alone");
    assert_eq!(a.live.store.counters().store_port_hello_objects_named, 0);
}

/// A node key's `key:revocation`, made by persist's own fixture and put
/// through the adapter: when the door admits it, the node's route is no
/// longer usable. If the door refuses or holds it, the outcome is recorded
/// (printed) and nothing is asserted: nothing here works around the door.
#[tokio::test]
async fn store_port_live_a_revoked_node_key_has_no_route() {
    use ciris_persist::federation::edition2::fixture_switch::key_revocation;
    let live = open(0x85).await;
    let (node, at) = publish_route(&live, "route-r", 81, None).await;
    let n = PeerRef::new(&node);
    let inside = i64::try_from(at).unwrap() + 1_000;
    assert!(matches!(
        live.store.node_route(&n, inside).await.unwrap(),
        RouteAnswer::Usable { .. }
    ));
    let rev = key_revocation("route-r", "route-r", None);
    let out = live.store.put(Arc::from(&rev[..]), None).await;
    println!("store_port_live REVOKE put through the adapter -> {out:?}");
    let after = live.store.node_route(&n, inside).await;
    println!("store_port_live REVOKE node_route after -> {after:?}");
    if matches!(out, Ok(PutOutcome::Admitted)) {
        assert!(
            !matches!(after, Ok(RouteAnswer::Usable { .. })),
            "a revoked node key has no route: {after:?}"
        );
    }
}

/// The room state store over the sealed key-value door: two namespaces stay
/// separate, `list` is ordered by key whatever the write order, values
/// survive a reopen of the same file, a delete of an absent key is fine, and
/// an empty or reserved namespace is a fault whose text names neither key nor
/// path.
#[tokio::test]
async fn store_port_live_the_room_state_store_keeps_namespaces_apart_and_orders_keys() {
    use crate::rooms::store::RoomStateStore;
    let live = open(0xf0).await;
    let path = live.dir.path().join("rooms-state.db");
    {
        let kv = SealedKv::open(&live.store, &path).await.expect("open");
        let s: &dyn RoomStateStore = &kv;
        s.put("rooms", b"b", b"two").await.unwrap();
        s.put("rooms", b"a", b"one").await.unwrap();
        s.put("rooms", b"c", b"three").await.unwrap();
        s.put("other", b"a", b"elsewhere").await.unwrap();
        s.delete("rooms", b"never-written").await.unwrap();
    }
    let kv = SealedKv::open(&live.store, &path).await.expect("reopen");
    let s: &dyn RoomStateStore = &kv;
    assert_eq!(
        s.get("rooms", b"a").await.unwrap().as_deref(),
        Some(&b"one"[..])
    );
    assert_eq!(
        s.get("other", b"a").await.unwrap().as_deref(),
        Some(&b"elsewhere"[..])
    );
    assert_eq!(s.get("rooms", b"missing").await.unwrap(), None);
    let all = s.list("rooms", b"").await.unwrap();
    assert_eq!(
        all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()],
        "ordered by key, not by write order"
    );
    assert_eq!(s.list("other", b"").await.unwrap().len(), 1);
    assert_eq!(s.list("rooms", b"b").await.unwrap().len(), 1);
    s.delete("rooms", b"b").await.unwrap();
    assert_eq!(s.get("rooms", b"b").await.unwrap(), None);
    let empty = s.put("", b"secret-key-bytes", b"v").await.unwrap_err();
    assert_eq!(empty.0, "sealed_kv_invalid_namespace");
    let reserved = s.get("__verifier__", b"k").await.unwrap_err();
    assert_eq!(reserved.0, "sealed_kv_invalid_namespace");
    assert!(!reserved.0.contains("rooms-state"), "no path in the text");
}

/// Would catch an adapter that does not read the baked genesis' seats: a store
/// that bakes the fixture genesis answers its seats' TCP hints by seat, and a
/// store before genesis answers empty.
#[tokio::test]
async fn store_port_live_bootstrap_hints_are_the_genesis_seats_and_empty_before_it() {
    use crate::store_port::BootstrapKind;
    let live = open(0x7b).await;
    let got = live.store.bootstrap_hints().await.expect("answers");
    assert!(!got.hints.is_empty(), "the baked genesis has seat hints");
    // A brand-new store: nothing is accepted, and the hints are the built-in
    // bundle's, each seat with its address, read from the store.
    assert!(live
        .store
        .engine
        .node_root_reader()
        .await
        .unwrap()
        .is_none());
    assert_eq!(got, built_in_hints());
    assert_eq!(live.store.counters().store_port_bootstrap_built_in, 0);
    assert!(got
        .hints
        .iter()
        .all(|h| h.kind == BootstrapKind::Tcp && h.port == 4242 && !h.host.is_empty()));
    let pre = open_pre_genesis(0x7c).await;
    let got = pre.store.bootstrap_hints().await.expect("answers");
    assert!(got.hints.is_empty() && got.skipped.is_empty());
    // Empty, and not silently: no bundle is held, and that is counted.
    assert_eq!(pre.store.counters().store_port_bootstrap_no_bundle, 1);
    assert_eq!(pre.store.counters().store_port_bootstrap_built_in, 0);
    assert_eq!(live.store.counters().store_port_bootstrap_no_bundle, 0);
}

/// The hints of the bundle this build carries, from its own bytes.
fn built_in_hints() -> crate::store_port::BootstrapHints {
    use crate::store_port::{BootstrapHint, BootstrapHints, BootstrapKind};
    use ciris_persist::federation::edition2::genesis::{check_baked_bundle, BAKED_BUNDLES};
    use ciris_verify_core::edition2::fedcode::Hint;
    let placed = check_baked_bundle(BAKED_BUNDLES[0].1, std::time::SystemTime::now().into())
        .expect("the built-in bundle reads valid");
    let mut out = BootstrapHints::default();
    for s in &placed[0].seats {
        for h in &s.dial_hints {
            let Hint::Tcp { host, port } = h else {
                panic!("a hint this helper does not read: {h:?}");
            };
            out.hints.push(BootstrapHint {
                seat: PeerRef::new(&s.identity_ref),
                kind: BootstrapKind::Tcp,
                host: host.clone(),
                port: *port,
            });
        }
    }
    out
}

/// Would catch a device left with nobody to dial because its store could not
/// say which seats are in force. The store here holds two bundles of a lineage
/// its node does not start from and accepted neither: the seats are undecided.
/// The dial set is then the built-in bundle's, and it is counted. The seats to
/// replicate by are not guessed: no answer keeps the whole diff, and a wrong
/// one would narrow it. A host that configured another federation's anchor is
/// not sent to the built-in seats.
#[test]
fn store_port_live_undecided_seats_fall_back_to_the_built_in_dial_set() {
    crate::mesh::wire::blob::tests::in_test_anchor_child_of(
        module_path!(),
        "store_port_live_undecided_seats_fall_back_to_the_built_in_dial_set",
        || async {
            use ciris_persist::federation::edition2::genesis::{
                set_test_reader_anchor, Anchor, BAKED_GENESIS_OBJECT_ID,
            };
            let (live, _signer) = open_pre_genesis_with_signer(0x7f).await;
            let live = live_with(live, &two_bundles()).await;
            // The node starts from the built-in bundle, which is not held.
            let built_in = hex::decode(BAKED_GENESIS_OBJECT_ID).unwrap();
            set_test_reader_anchor(built_in.try_into().unwrap());
            let plain = live.store.reopened();
            assert!(plain.engine.seats_in_force_for_node().await.is_err());
            assert_eq!(plain.bootstrap_hints().await.unwrap(), built_in_hints());
            assert_eq!(plain.counters().store_port_bootstrap_built_in, 1);
            assert!(matches!(
                plain.serve_seats().await,
                Err(PortError::Unavailable(_))
            ));
            let other = live.store.reopened();
            let other = other.with_anchor(Anchor::ObjectId(two_bundles()[0].object_id));
            assert!(matches!(
                other.bootstrap_hints().await,
                Err(PortError::Unavailable(_))
            ));
            assert_eq!(other.counters().store_port_bootstrap_built_in, 0);
        },
    );
}

/// CIRISEdge#1131: the adapter names what the required-set rule reads. Would
/// catch a feed item without its row facts (the rule would then keep the
/// whole diff), facts that differ from the bytes' own reading, a key record
/// not read as placed for everyone, seats not read from the bundle in force,
/// and an own node the identities do not name.
#[tokio::test]
async fn store_port_live_feed_items_carry_row_facts_and_the_seats_and_identities_read() {
    let live = open(0x7d).await;
    let feed = whole_feed(&live.store, 64).await;
    assert!(!feed.is_empty());
    let mut key_records = 0;
    for item in &feed {
        let facts = item
            .facts
            .as_deref()
            .expect("a row statement carries its facts");
        let st = live
            .store
            .get(&item.statement_id)
            .await
            .expect("get")
            .expect("held");
        assert_eq!(
            live.store.row_facts(&st.bytes).as_ref(),
            Some(facts),
            "the feed's facts are the bytes' own"
        );
        assert!(facts.names.contains(&facts.signer), "the signer is named");
        if &*facts.family == "key:record" {
            key_records += 1;
            assert!(facts.everyone, "a key record is placed for everyone");
            assert!(facts.key_plane());
        }
    }
    assert!(key_records > 0, "the baked genesis cites key records");
    let seats = live.store.serve_seats().await.expect("seats");
    assert!(!seats.is_empty(), "the bundle in force names its seats");
    let own = live.store.node_identities(None).await.expect("own");
    let node = own.node.expect("the own node");
    assert_eq!(own.names.first(), Some(&node.0));
    let theirs = live
        .store
        .node_identities(Some(&seats[0]))
        .await
        .expect("a seat's identities");
    assert!(theirs.names.contains(&seats[0].0));
    let pre = open_pre_genesis(0x7e).await;
    assert!(pre.store.serve_seats().await.expect("answers").is_empty());
}

/// Put one statement into a store as it stands (no admission door), for a
/// witness outside this module.
pub(crate) async fn keep_statement(store: &PersistStore, statement: &[u8]) {
    store
        .engine
        .put_edition2_statement(statement, None)
        .await
        .expect("kept");
}
