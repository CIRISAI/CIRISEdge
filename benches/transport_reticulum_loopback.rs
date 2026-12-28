//! `transport_reticulum_loopback` — 47 port of the Reticulum control. v44 drove
//! two `ReticulumTransport` instances over loopback TCP (B dials A, then B
//! sends envelopes to A). 47's link layer is `RnsLink` (Leviculum underneath):
//! two nodes in one process joined by a loopback TCP interface, one dialled
//! link, then a message of N bytes from the dialler to the peer, timed until
//! it arrives as one `LinkEvent::Data`. The cold start (announce, path, dial,
//! link up) is paid once at fixture build, outside the loop, as v44.
//!
//! Same group name, same sweep (256 B to 64 KiB, x4), same
//! `Throughput::Bytes`. Expected curve per v44: a step at the channel MDU
//! where fragmentation starts, then linear. Differences from v44: no envelope
//! JSON, no federation rooting, no per-send signature, so the absolute
//! numbers are the layer's alone; the shape is what compares. The `Data` event
//! is delivered by the link layer, below the seal, so this is the transport
//! control, not the sealed path.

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
#![cfg(feature = "transport-reticulum")]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ciris_edge::mesh::link::{Destination, LinkEvent, LinkHandle, LinkLayer};
use ciris_edge::mesh::rns::{RnsConfig, RnsIdentity, RnsLink};
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use tokio::sync::mpsc::Receiver;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local addr")
        .port()
}

fn config(dir: &std::path::Path) -> RnsConfig {
    RnsConfig::new(
        RnsIdentity::File {
            path: dir.join("identity"),
        },
        "ciris",
        &["edge", "bench"],
    )
}

struct Fixture {
    a: RnsLink,
    b: RnsLink,
    link_a: LinkHandle,
    eb: Receiver<LinkEvent>,
    _ea: Receiver<LinkEvent>,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn build() -> Fixture {
    let (da, db) = (
        tempfile::tempdir().expect("dir"),
        tempfile::tempdir().expect("dir"),
    );
    let mut cb = config(db.path());
    let port = free_port();
    cb.listen = vec![SocketAddr::from(([127, 0, 0, 1], port))];
    let b = RnsLink::new(cb).await.expect("node b");
    let mut ca = config(da.path());
    ca.bootstrap = vec![SocketAddr::from(([127, 0, 0, 1], port))];
    let a = RnsLink::new(ca).await.expect("node a");
    let ea = a.take_events().expect("events a");
    let mut eb = b.take_events().expect("events b");

    // Announce until the dialler has heard it.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !a.knows(b.own_destination()) {
        assert!(Instant::now() < deadline, "the announce never arrived");
        b.announce(b"bench".to_vec()).await.expect("announce");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let link_a = a
        .dial(&Destination {
            hash: b.own_destination(),
        })
        .await
        .expect("dial");
    // Wait for the link to be up at b so the first timed send is steady-state.
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(60), eb.recv())
            .await
            .expect("Up at b")
            .expect("events open");
        if matches!(ev, LinkEvent::Up { .. }) {
            break;
        }
    }
    Fixture {
        a,
        b,
        link_a,
        eb,
        _ea: ea,
        _dirs: (da, db),
    }
}

fn bench_reticulum(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut fx = rt.block_on(build());
    let _keep = &fx.b;

    let mut group = c.benchmark_group("transport_reticulum_loopback");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(20));

    for size in [256usize, 1024, 4096, 16 * 1024, 64 * 1024] {
        group.throughput(Throughput::Bytes(size as u64));
        let payload = vec![0x5Au8; size];
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |bch, _| {
            bch.iter_custom(|iters| {
                rt.block_on(async {
                    let start = Instant::now();
                    for _ in 0..iters {
                        fx.a.send(fx.link_a, payload.clone())
                            .await
                            .expect("send a -> b");
                        loop {
                            let ev = tokio::time::timeout(Duration::from_secs(30), fx.eb.recv())
                                .await
                                .expect("timed out waiting for data at b")
                                .expect("events closed");
                            if let LinkEvent::Data { bytes, .. } = ev {
                                black_box(bytes);
                                break;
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

criterion_group!(benches, bench_reticulum);
criterion_main!(benches);
