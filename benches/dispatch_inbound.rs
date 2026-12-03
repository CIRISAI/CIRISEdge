//! `dispatch_inbound` — 47 port. v44: a received envelope goes through verify,
//! ACK-match, attestation emit and handler dispatch, per `MessageType`. 47's
//! receive path is: a sealed frame on the link is opened, decoded, and the
//! store is asked (`Row` admits, `Have` and `Want` read). The slices are the
//! frame kinds, group name `dispatch_inbound` as in v44:
//!
//! - `Row`: open + decode + `apply` of a FRESH signed statement (the
//!   admission slice; compare to v44 `OpaqueEvent` / the verify-dominated
//!   types).
//! - `Have`: open + decode + `has` for each of 16 offered ids (the
//!   "do I already hold it" match, the ACK-match analogue).
//! - `Want`: open + decode + `get` for each of 16 asked ids (the serve read).
//! - `Miss`: open + decode only, no store call (the no-handler path, as v44
//!   `ContentFetch` with no handler).
//!
//! v44's `FederationAnnouncement` / `StewardDirective` (attestation-emitting
//! types) have no 47 counterpart: 47 emits no per-message delivery attestation
//! from edge. Not invented here.
//!
//! The sender seals every frame and the producer signs every statement
//! OUTSIDE the timer; only open + decode + the store call are timed.

#![allow(
    clippy::pedantic,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::items_after_statements,
    clippy::used_underscore_binding,
    clippy::field_reassign_with_default,
    clippy::needless_raw_string_hashes
)]

#[path = "common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use ciris_edge::mesh::frame::{Frame, HaveEntry, RowId as FrameRowId, StatementId as FrameSid};
use ciris_edge::mesh::seal::Lane;
use ciris_edge::store_port::{RowId, StatementId, StorePort};
use criterion::{black_box, criterion_group, criterion_main, Criterion};

use common::{sealed_pair, Rig};

const IDS: usize = 16;

fn bench_dispatch(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut rig = rt.block_on(Rig::new());
    let (mut tx, mut rx) = sealed_pair();

    // Statements B already holds, for Have / Want.
    let held: Vec<StatementId> = rt.block_on(async {
        let batch = rig.fresh_batch(IDS, 256).await;
        let mut ids = Vec::new();
        for (st, sid, row) in &batch {
            rig.admit(st, *row).await;
            ids.push(*sid);
        }
        ids
    });
    let have = Frame::Have {
        entries: held
            .iter()
            .map(|s| HaveEntry {
                id: FrameSid(s.0),
                class: 2,
            })
            .collect(),
    }
    .encode()
    .expect("encode have");
    let want = Frame::Want {
        ids: held.iter().map(|s| FrameSid(s.0)).collect(),
    }
    .encode()
    .expect("encode want");
    let miss = Frame::Miss {
        ids: held.iter().map(|s| FrameSid(s.0)).collect(),
        retry_after_ms: 2_000,
    }
    .encode()
    .expect("encode miss");

    let mut group = c.benchmark_group("dispatch_inbound");
    group
        .sample_size(10)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(8));

    group.bench_function("Row", |b| {
        b.iter_custom(|iters| {
            let n = usize::try_from(iters).expect("iters");
            rt.block_on(async {
                let batch = rig.fresh_batch(n, 256).await;
                let sealed: Vec<Vec<u8>> = batch
                    .iter()
                    .map(|(st, sid, row)| {
                        let f = Frame::Row {
                            row_id: FrameRowId(row.0),
                            statement_id: FrameSid(sid.0),
                            statement: st.clone(),
                        }
                        .encode()
                        .expect("encode row");
                        tx.seal(Lane::Channel, &f).expect("seal")
                    })
                    .collect();
                let start = Instant::now();
                for s in &sealed {
                    let pt = rx.open(Lane::Channel, s).expect("open");
                    if let Frame::Row {
                        row_id, statement, ..
                    } = Frame::decode(&pt).expect("decode")
                    {
                        black_box(
                            rig.b
                                .apply(&rig.from, statement, RowId(row_id.0))
                                .await
                                .expect("apply"),
                        );
                    }
                }
                start.elapsed()
            })
        });
    });

    for (label, plain) in [("Have", &have), ("Want", &want), ("Miss", &miss)] {
        group.bench_function(label, |b| {
            b.iter_custom(|iters| {
                let n = usize::try_from(iters).expect("iters");
                let sealed: Vec<Vec<u8>> = (0..n)
                    .map(|_| tx.seal(Lane::Channel, plain).expect("seal"))
                    .collect();
                rt.block_on(async {
                    let start = Instant::now();
                    for s in &sealed {
                        let pt = rx.open(Lane::Channel, s).expect("open");
                        match Frame::decode(&pt).expect("decode") {
                            Frame::Have { entries } => {
                                for e in &entries {
                                    black_box(rig.b.has(&StatementId(e.id.0)).await.expect("has"));
                                }
                            }
                            Frame::Want { ids } => {
                                for id in &ids {
                                    black_box(rig.b.get(&StatementId(id.0)).await.expect("get"));
                                }
                            }
                            other => {
                                black_box(other);
                            }
                        }
                    }
                    start.elapsed()
                })
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_dispatch);
criterion_main!(benches);
