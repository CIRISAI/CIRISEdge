//! The adapter against a REAL engine on a temporary SQLite file. A freshly
//! opened engine imports the genesis statements its build bakes in, so its
//! store already holds real statements.

use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_persist::signing::{LocalSigner, LocalSignerConfig};

use super::*;

/// An open engine and the directory that holds its file.
struct Live {
    store: PersistStore,
    /// Keeps the temp directory alive.
    dir: tempfile::TempDir,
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

async fn whole_feed(store: &PersistStore, limit: usize) -> Vec<FeedItem> {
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
        live.store.may_receive(&peer, &id).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.audience(&id).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.node_route(&peer).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.routes_changed_since(None, 10).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.node_at_impl(&[0; 16]).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.may_show_address(&peer).await,
        Err(PortError::Unavailable(_))
    ));
    assert!(matches!(
        live.store.blob_plan(&RowId([2; 32])).await,
        Err(PortError::Unavailable(_))
    ));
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
