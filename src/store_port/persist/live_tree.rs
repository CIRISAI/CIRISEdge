//! A file-tree manifest row (CC 5.3; persist 63 `ask::blobs::file_row_of`)
//! on three REAL engines, for the blob wire's witness (CIRISEdge#1128).
//!
//! The world is persist's own (`tests/tree_cache_evict.rs`): a node with the
//! fixture genesis in force, its owner's binding, a pipeline grant voiced by
//! two of the genesis holders, the owner's acceptance, and a tree row the
//! node signs over a `ciris-file-manifest/1` blob. That node is A and keeps
//! the blob. B and C are two more engines with the same genesis, each handed
//! every statement A holds; neither keeps the blob.

use std::sync::Arc;

use ciris_persist::ask::blobs::TreePutOutcome;
use ciris_persist::ask::produce::{
    file_manifest, further_voice, grant_acceptance, pipeline_grant, BindingScope, FileManifest, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId as EngineRow;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_verify_core::cde::{self, Value};
use sha2::{Digest, Sha256};

use super::live_tests::now_ms;
use super::*;

/// One of the three nodes: its store, its node key, and its temp directory.
pub(crate) struct TreeNode {
    pub(crate) store: PersistStore,
    pub(crate) key: String,
    _dir: tempfile::TempDir,
}

/// The three nodes and the tree row they all hold.
pub(crate) struct TreeWorld {
    /// Holds the row and the blob; its node key signed the row.
    pub(crate) a: TreeNode,
    /// Holds the row, not the blob.
    pub(crate) b: TreeNode,
    /// Holds the row, not the blob.
    pub(crate) c: TreeNode,
    pub(crate) row: RowId,
    pub(crate) blob: Vec<u8>,
    pub(crate) hash: [u8; 32],
}

fn composite(dir: &std::path::Path, seed: u8, name: &str) -> Arc<LocalSigner> {
    let s = dir.join(format!("{name}-seed.bin"));
    let p = dir.join(format!("{name}-pqc.bin"));
    std::fs::write(&s, [seed; 32]).unwrap();
    std::fs::write(&p, [seed.wrapping_add(100); 32]).unwrap();
    Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("tree-{name}-{seed}"),
            key_path: s,
            pqc_key_id: Some(format!("tree-{name}-pqc-{seed}")),
            pqc_key_path: Some(p),
        })
        .expect("composite signer"),
    )
}

/// A node on a fresh engine with the fixture genesis in force and its own
/// key record.
async fn genesis_node(seed: u8, name: &str) -> (TreeNode, Arc<LocalSigner>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let signer = composite(dir.path(), seed, name);
    let dsn = format!("sqlite:///{}", dir.path().join("store.db").display());
    let engine = Engine::with_signer_test_genesis(signer.clone(), &dsn)
        .await
        .expect("a test-genesis engine opens");
    let key = engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    (
        TreeNode {
            store: PersistStore::new(Arc::new(engine)),
            key,
            _dir: dir,
        },
        signer,
    )
}

fn holder_pen(seed: u8) -> Pen {
    Pen {
        kid: kid_of(seed),
        iss: identity_ref_of(seed),
    }
}

fn holder_sign(seed: u8, d: &Draft) -> Vec<u8> {
    d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
}

/// A `ciris-file-manifest/1` blob listing `paths`.
fn tree_blob(target: &str, paths: &[&str]) -> Vec<u8> {
    let text = |s: &str| Value::Text(s.to_owned());
    let files: Vec<Value> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let n = u8::try_from(i).unwrap_or(u8::MAX);
            sorted_map(vec![
                (text("path"), text(p)),
                (text("size"), Value::Uint(100 + u64::from(n))),
                (text("sha256"), Value::Bytes(vec![n.wrapping_add(1); 32])),
            ])
        })
        .collect();
    cde::encode(&sorted_map(vec![
        (text("format"), text("ciris-file-manifest/1")),
        (text("project"), text("agent")),
        (text("version"), text("3.0.2")),
        (text("target"), text(target)),
        (text("tool"), text("ciris-manifest-tool/23.6.0")),
        (text("files"), Value::Array(files)),
    ]))
}

/// Every statement `from` holds, in feed order.
async fn all_statements(from: &PersistStore) -> Vec<Arc<[u8]>> {
    let mut out = Vec::new();
    let mut cur = None;
    loop {
        let page = from.since(cur, 500).await.expect("since");
        for it in &page.items {
            let st = from
                .get(&it.statement_id)
                .await
                .expect("get")
                .expect("a feed item reads");
            out.push(st.bytes);
        }
        cur = page.items.last().map(|i| i.cursor);
        if !page.more {
            return out;
        }
    }
}

/// Hand `to` every statement in `sts` through the engine's statement door,
/// three passes (a row before its dependency waits and lands on a later pass).
async fn hand_over(to: &PersistStore, sts: &[Arc<[u8]>]) {
    for _ in 0..3 {
        for st in sts {
            let _ = to.engine.put_edition2_statement(st, None).await;
        }
    }
}

/// On `node`'s engine: its owner's key record and binding, a pipeline grant to
/// its key voiced by two of the genesis holders, and the owner's acceptance.
/// Returns the bundle in force and the acceptance row.
async fn accepted_grant(node: &TreeNode, seed: u8) -> ([u8; 32], EngineRow) {
    // The owner: a person's key on its own (pre-genesis) engine.
    let owner_dir = tempfile::tempdir().expect("temp dir");
    let owner_signer = composite(owner_dir.path(), seed, "owner");
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:")
        .await
        .expect("owner engine");
    let (kid, iss) = signer_identity(&owner_signer).await.expect("identity");
    let owner_pen = Pen { kid, iss };
    let key = composite_public_key(&owner_signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let owner_record = owner.sign_draft(&rec).await.expect("sign record");
    let engine = &node.store.engine;
    engine
        .put_edition2_statement(&owner_record, None)
        .await
        .expect("the owner's key record");
    // The owner binds the node key.
    let draft = engine
        .owner_binding_draft(
            &node.key,
            &["infra:attest".to_owned()],
            &owner_pen.iss,
            &hex::encode(owner_pen.kid),
            &BindingScope::Federation,
            None,
            now_ms() + 1_000,
        )
        .await
        .expect("binding draft");
    let signed = owner.sign_draft(&draft).await.expect("owner signs");
    let out = engine
        .submit_owner_binding(&signed)
        .await
        .expect("binding submitted");
    assert!(out.is_seated(), "the owner binding seats: {out:?}");
    let binding = EngineRow::of_statement(&signed).expect("binding row");
    // The pipeline grant, voiced by two of the genesis holders.
    let dir = engine.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    let grant_draft = pipeline_grant(
        &holder_pen(1),
        &node.key,
        &["infra:attest"],
        &["agent"],
        &bundle,
        now_ms(),
    )
    .expect("grant");
    let first = holder_sign(1, &grant_draft);
    let second = holder_sign(2, &further_voice(&first, &holder_pen(2)).expect("voice"));
    for st in [&first, &second] {
        engine
            .put_edition2_statement(st, None)
            .await
            .expect("grant");
    }
    let grant = EngineRow::of_statement(&first).expect("grant row");
    // The owner accepts it.
    let accept = grant_acceptance(
        &owner_pen,
        &node.key,
        &grant.0,
        &binding.0,
        now_ms() + 2_000,
    )
    .expect("acceptance");
    let accept = owner.sign_draft(&accept).await.expect("owner signs");
    engine
        .submit_voice(&accept)
        .await
        .unwrap_or_else(|err| panic!("the door admits the acceptance: {err}"));
    (
        bundle,
        EngineRow::of_statement(&accept).expect("acceptance row"),
    )
}

/// The world: A with the tree row and its blob, B and C with the row only.
/// `paths` sizes the manifest.
pub(crate) async fn tree_world(seed: u8, paths: &[&str]) -> TreeWorld {
    let (node_a, signer_a) = genesis_node(seed, "a").await;
    let (bundle, acceptance) = Box::pin(accepted_grant(&node_a, seed.wrapping_add(1))).await;
    let engine = &node_a.store.engine;
    // The tree row, signed by A's node key over the manifest blob.
    let blob = tree_blob("t-witness", paths);
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let (kid, iss) = signer_identity(&signer_a).await.expect("identity");
    let draft = file_manifest(
        &Pen { kid, iss },
        &FileManifest {
            target: "t-witness",
            project: "agent",
            version: "3.0.2",
            manifest_hash: &hash,
            manifest_size: u64::try_from(blob.len()).unwrap(),
            head: &bundle,
            stands_on: Some(&acceptance.0),
            cites: &[],
            supersedes: None,
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("tree row draft");
    let st = engine.sign_draft(&draft).await.expect("the pipeline signs");
    engine
        .submit_voice(&st)
        .await
        .unwrap_or_else(|err| panic!("the door admits the tree row: {err}"));
    let row = RowId(EngineRow::of_statement(&st).expect("tree row").0);
    // A keeps the blob.
    let out = engine
        .put_file_tree_bytes(&EngineRow(row.0), &blob)
        .await
        .expect("put");
    assert!(
        matches!(out, TreePutOutcome::Stored(held) if held == hash),
        "A keeps the manifest blob: {out:?}"
    );
    // B and C: the same genesis, every statement A holds, no blob.
    let (node_b, _) = genesis_node(seed.wrapping_add(2), "b").await;
    let (node_c, _) = genesis_node(seed.wrapping_add(3), "c").await;
    let held = all_statements(&node_a.store).await;
    hand_over(&node_b.store, &held).await;
    hand_over(&node_c.store, &held).await;
    // Every node holds the others' key records too (a peer's key is known).
    for (from, to) in [
        (&node_b, &node_a),
        (&node_c, &node_a),
        (&node_c, &node_b),
        (&node_b, &node_c),
    ] {
        let theirs = all_statements(&from.store).await;
        hand_over(&to.store, &theirs).await;
    }
    TreeWorld {
        a: node_a,
        b: node_b,
        c: node_c,
        row,
        blob,
        hash,
    }
}

/// `store` signs its own `here` for the tree row's blob and puts it; `None`
/// when the store will not draft one (what it answered, by name).
pub(crate) async fn tree_here(
    store: &PersistStore,
    row: &RowId,
    id: &BlobId,
) -> Result<Arc<[u8]>, String> {
    use crate::store_port::{OwnReceipt, ReceiptState};
    let d = match store.own_blob_receipt(row, id, ReceiptState::Here).await {
        Ok(OwnReceipt::Draft(d)) => d,
        Ok(other) => return Err(format!("{other:?}")),
        Err(e) => return Err(format!("{e:?}")),
    };
    let st = store
        .sign_blob_receipt(&d)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let out = store
        .put(st.clone(), None)
        .await
        .map_err(|e| format!("{e:?}"))?;
    if matches!(out, PutOutcome::Admitted | PutOutcome::AlreadyHeld) {
        Ok(st)
    } else {
        Err(format!("{out:?}"))
    }
}

/// Hand `to` the statement `st` through the engine's door.
pub(crate) async fn hand(to: &PersistStore, st: &[u8]) -> String {
    format!("{:?}", to.engine.put_edition2_statement(st, None).await)
}

/// Evict `store`'s file-tree cache down to `budget` bytes (persist 63
/// `Engine::evict_file_tree_cache`); the digests evicted.
pub(crate) async fn evict_tree_cache(store: &PersistStore, budget: u64) -> Vec<[u8; 32]> {
    store
        .engine
        .evict_file_tree_cache(budget)
        .await
        .expect("evict")
        .evicted
}

/// Whether `store`'s directory presents `row` as a file row (persist 63).
pub(crate) async fn presented_as_file(store: &PersistStore, row: &RowId) -> bool {
    let dir = store.engine.federation_directory();
    ciris_persist::ask::blobs::file_row_of(dir.as_ref(), &EngineRow(row.0))
        .await
        .expect("file_row_of")
        .is_some()
}
