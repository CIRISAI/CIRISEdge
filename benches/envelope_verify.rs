//! `envelope_verify` — 47 port. v44 ran the whole `VerifyPipeline::verify`
//! over a signed envelope; 47 has no envelope. A signed row is an opaque
//! statement and admission is persist's: `StorePort::apply`
//! (`Engine::apply_replicated_statement`), which checks the hybrid signature
//! against the signer's key record, resolves the room, and stores.
//!
//! Mapping (same group names, same shape):
//! - `envelope_verify_single/{size}`: one FRESH signed statement admitted to
//!   a store that already holds the room. Sizes 256 B, 1 KiB, 4 KiB, 16 KiB
//!   (the inline-file ceiling; v44's 64 KiB has no inline row in 47, a larger
//!   file rides the blob plane: see `content_fetch_roundtrip`).
//! - `envelope_verify_bulk/1k_256B`: 1 000 statements per iteration, as v44.
//!   Same caveat as v44: the first iteration admits fresh, later iterations
//!   replay the same pool (`AlreadyHeld`, the cheap path). It bounds hot-path
//!   throughput; the fresh cost is the `single` group.
//! - `envelope_verify_replay/{size}`: 47 only. A held statement offered
//!   again, every timed call asserted `AlreadyHeld`.
//!
//! The producer builds and signs each statement OUTSIDE the timer
//! (`iter_custom`); only `apply` is timed. Every fresh statement is applied
//! exactly once, so every timed call is a real admission.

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

use ciris_edge::store_port::PutOutcome;
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use common::Rig;

fn bench_verify_single(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut rig = rt.block_on(Rig::new());

    let mut group = c.benchmark_group("envelope_verify_single");
    group
        .sample_size(10)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(8));

    for size in [256usize, 1024, 4096, 16 * 1024] {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, &size| {
            b.iter_custom(|iters| {
                let n = usize::try_from(iters).expect("iters");
                rt.block_on(async {
                    let batch = rig.fresh_batch(n, size).await;
                    let start = Instant::now();
                    for (st, _sid, row) in &batch {
                        let out = rig.admit(st, *row).await;
                        black_box(&out);
                        assert!(
                            matches!(out, PutOutcome::Admitted),
                            "a fresh statement must be admitted: {out:?}"
                        );
                    }
                    start.elapsed()
                })
            });
        });
    }
    group.finish();
}

fn bench_verify_bulk(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut rig = rt.block_on(Rig::new());
    const N: usize = 1_000;
    const BODY: usize = 256;
    let pool = rt.block_on(rig.fresh_batch(N, BODY));

    let mut group = c.benchmark_group("envelope_verify_bulk");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(20));
    group.throughput(Throughput::Elements(N as u64));
    group.bench_function(BenchmarkId::from_parameter("1k_256B"), |b| {
        b.to_async(&rt).iter(|| async {
            for (st, _sid, row) in &pool {
                black_box(rig.admit(st, *row).await);
            }
        });
    });
    group.finish();
}

/// The replay path alone: a statement already held, offered again. Every
/// timed call must answer `AlreadyHeld`; the first admission of the pool is
/// paid outside the timer. The `bulk` group mixes its first pass (fresh) with
/// its later ones (replay); this one does not.
fn bench_verify_replay(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut rig = rt.block_on(Rig::new());
    const N: usize = 200;

    let mut group = c.benchmark_group("envelope_verify_replay");
    group
        .sample_size(10)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(8));
    for size in [256usize, 16 * 1024] {
        let pool = rt.block_on(async {
            let pool = rig.fresh_batch(N, size).await;
            for (st, _sid, row) in &pool {
                let out = rig.admit(st, *row).await;
                assert!(
                    matches!(out, PutOutcome::Admitted),
                    "the pool is admitted once before the timer: {out:?}"
                );
            }
            pool
        });
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter_custom(|iters| {
                let n = usize::try_from(iters).expect("iters");
                rt.block_on(async {
                    let start = Instant::now();
                    for i in 0..n {
                        let (st, _sid, row) = &pool[i % N];
                        let out = rig.admit(st, *row).await;
                        black_box(&out);
                        assert!(
                            matches!(out, PutOutcome::AlreadyHeld),
                            "a held statement offered again is already held: {out:?}"
                        );
                    }
                    start.elapsed()
                })
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_verify_single,
    bench_verify_replay,
    bench_verify_bulk
);
criterion_main!(benches);
