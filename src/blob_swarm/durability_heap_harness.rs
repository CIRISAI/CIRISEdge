//! **Heap harness, phase (c) (perf/heap-v40)** — one durability pass
//! (CIRISEdge#763) over `HEAP_FILES` self files on real SQLite substrates,
//! measured with the counting allocator in
//! `replication::bridge::tests::heap_harness`.
//!
//! `cargo test --release --lib durability_heap_harness -- --ignored --nocapture`

use super::chunk_grants_779_tests::{
    cross_keys_except, device, edge_of, federate, publish_self_file_seeded, puller_of, Ident,
    Withhold, EPOCH_CHUNKS,
};
use crate::replication::bridge::tests::heap_harness::{begin, finish, knob, CUR};
use ciris_persist::federation::types::device_class;
use ciris_persist::federation::{FederationDirectory as _, SignedAttestation};
use std::sync::atomic::Ordering::Relaxed;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heap measurement harness; run explicitly"]
async fn durability_heap_harness() {
    let files = (knob("HEAP_FILES", 128) / knob("HEAP_DIV", 1).max(1)).max(1);
    let alice = Ident::new("alice-fed", 0x11);
    let alice_phone = Ident::new("alice-phone", 0x33);
    let alice_srv = Ident::new("alice-srv", 0x44);
    let ids = [&alice, &alice_phone, &alice_srv];
    let p = begin("c0_seed_files");
    let node_a = device(
        &ids,
        &alice,
        &alice,
        Some(EPOCH_CHUNKS),
        device_class::LAPTOP,
    )
    .await;
    let node_b = device(&ids, &alice, &alice_phone, None, device_class::PHONE).await;
    let node_s = device(&ids, &alice, &alice_srv, None, device_class::SERVER).await;
    for (x, y) in [
        (&node_a, &node_b),
        (&node_b, &node_a),
        (&node_a, &node_s),
        (&node_s, &node_a),
        (&node_b, &node_s),
        (&node_s, &node_b),
    ] {
        federate(x, y).await;
    }
    let mut first_sha: Option<[u8; 32]> = None;
    for i in 0..files {
        let f = publish_self_file_seeded(&node_a, &alice, 0x1000 + u32::try_from(i).unwrap()).await;
        first_sha.get_or_insert(f.sha);
        for to in [&node_b, &node_s] {
            loop {
                match to
                    .dir
                    .apply_replicated_attestation(SignedAttestation {
                        attestation: f.row.clone(),
                    })
                    .await
                {
                    Ok(_) => break,
                    Err(e) if format!("{e:?}").contains("RateLimited") => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    Err(e) => panic!("the device admits the crossed row: {e:?}"),
                }
            }
        }
    }
    // The helper reads the author's first 1000 rows only; past ~128 files it
    // would cross a partial set and trip the per-peer quota. The author's own
    // pass (c1/c2) needs no crossed keys.
    if knob("HEAP_CROSS_KEYS", 1) == 1 {
        for to in [&node_b, &node_s] {
            cross_keys_except(&node_a, to, &Withhold::none(), None).await;
        }
    }
    finish(p, 0, &format!("files={files}"));
    let (edge_a, edge_b, edge_s) = (edge_of(&node_a), edge_of(&node_b), edge_of(&node_s));
    let (pa, pb, ps) = (
        puller_of(&node_a, &edge_a),
        puller_of(&node_b, &edge_b),
        puller_of(&node_s, &edge_s),
    );
    let base = CUR.load(Relaxed);
    for (name, puller) in [
        ("c1_pass_author_first", &pa),
        ("c2_pass_author_again", &pa),
        ("c3_pass_phone_repairs", &pb),
        ("c4_pass_server", &ps),
    ] {
        let p = begin(name);
        let out = puller.durability_sweep().await;
        let extra = format!(
            "repairs={} reported_here={} not_in_audience={}",
            out.repairs.len(),
            out.reported_here.len(),
            out.not_in_audience
        );
        drop(out);
        finish(p, base, &extra);
    }
    // Attribution: ONE custody fold (persist `device_custody_of`) and the ONE
    // directory read inside it, alone.
    let sha = hex::encode(first_sha.expect("a file"));
    let p = begin("c6_one_custody_fold");
    let v = ciris_persist::federation::custody_ack::device_custody_of(
        &*node_a.dir,
        &node_a.me,
        &sha,
        None,
        chrono::Utc::now(),
    )
    .await
    .expect("custody fold");
    finish(p, base, &format!("state={:?}", v.state));
    let p = begin("c7_one_list_by_device");
    let rows = node_a
        .dir
        .list_attestations_by(&node_a.me)
        .await
        .expect("list");
    let n = rows.len();
    drop(rows);
    finish(p, base, &format!("rows_authored_by_device={n}"));
    let p = begin("c5_idle_after");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    finish(p, base, "");
}
