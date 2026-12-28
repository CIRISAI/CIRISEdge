//! `content_fetch_roundtrip` — 47 port onto the blob plane. v44: a
//! `ContentBody` envelope of N bytes is verified, its SHA-256 re-hashed
//! (AV-13), and dispatched. 47 has no whole-file envelope; a file is blobs
//! pulled in pieces. The measured round trip of one N-byte blob is:
//!
//! 1. the asker's `Want` into the serve core (`ServeBook`): ask the store
//!    (`MayServe::Yes`), read the bytes, offer pieces (the store answers are
//!    fed back in-process; no I/O, no persist, so this isolates the plane);
//! 2. each `Piece` is encoded, sealed on the link (`Lane::Resource`),
//!    opened by the peer, decoded, and copied into the reassembly buffer;
//! 3. the whole is SHA-256 re-hashed and compared to the blob id (the AV-13
//!    integrity re-hash).
//!
//! Same group name (`content_fetch_roundtrip`), same sweep as v44 (256 B to
//! 64 KiB, geometric x4), same `Throughput::Bytes`. Expected curve is linear
//! in size (hash + per-piece seal), as v44. Piece length is the one a 402-byte
//! link part gives (`piece_max(402)`), the size the real Reticulum channel
//! uses, so 64 KiB is a few hundred sealed pieces, the realistic cost.
//!
//! Not covered: the pull core (`PullBook`, needs the runtime's holder
//! discovery) and the persist read leg (the persist adapter keeps inline files
//! only, so a 64 KiB blob has no persist backing at this pin).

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

use std::time::Duration;

use ciris_edge::blob::serve::{ServeBook, ServeConfig, ServeIn, ServeOut};
use ciris_edge::blob::wire::{piece_max, BlobFrame, BlobWantEntry};
use ciris_edge::blob::LinkFacts;
use ciris_edge::mesh::frame::RowId;
use ciris_edge::mesh::link::LinkHandle;
use ciris_edge::mesh::seal::{Lane, LinkSeal};
use ciris_edge::store_port::{BlobId, MayServe, PeerRef};
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use sha2::{Digest, Sha256};

use common::sealed_pair;

/// One want, served to the end through the seal, reassembled and re-hashed.
fn fetch(
    tx: &mut LinkSeal,
    rx: &mut LinkSeal,
    blob: &std::sync::Arc<[u8]>,
    id: BlobId,
    facts: LinkFacts,
) -> Vec<u8> {
    let link = LinkHandle(1);
    let mut book = ServeBook::new(ServeConfig::default());
    let mut out = Vec::new();
    book.handle(
        ServeIn::Link {
            link,
            up: Some(facts),
        },
        &mut out,
    );
    book.handle(
        ServeIn::Want {
            from: PeerRef::new("urn:bench:asker"),
            link,
            row: RowId([7; 32]),
            wants: &[BlobWantEntry {
                tag: 1,
                blob_id: id,
                offset: 0,
            }],
        },
        &mut out,
    );
    let mut got: Vec<u8> = Vec::new();
    while !out.is_empty() {
        let step: Vec<ServeOut> = std::mem::take(&mut out);
        for o in step {
            match o {
                ServeOut::AskMayServe { ask, .. } => book.handle(
                    ServeIn::Answer {
                        ask,
                        may: MayServe::Yes {
                            stored_len: u32::try_from(blob.len()).expect("len"),
                        },
                    },
                    &mut out,
                ),
                ServeOut::Read {
                    read, from, len, ..
                } => book.handle(
                    ServeIn::Read {
                        read,
                        part: Some(ciris_edge::store_port::part_of(blob, u64::from(from), len)),
                    },
                    &mut out,
                ),
                ServeOut::Offer { ticket, frame, .. } => {
                    let wire = frame.encode().expect("encode piece");
                    let sealed = tx.seal(Lane::Resource, &wire).expect("seal");
                    let pt = rx.open(Lane::Resource, &sealed).expect("open");
                    if let BlobFrame::Piece { offset, bytes, .. } =
                        BlobFrame::decode(&pt).expect("decode piece")
                    {
                        debug_assert_eq!(offset as usize, got.len());
                        got.extend_from_slice(&bytes);
                    }
                    book.handle(ServeIn::Sent { ticket }, &mut out);
                }
                ServeOut::Send { .. } | ServeOut::Count(_) => {}
            }
        }
    }
    // AV-13: the integrity re-hash against the blob's own id.
    let digest: [u8; 32] = Sha256::digest(&got).into();
    assert_eq!(digest, id.0, "reassembled blob does not match its id");
    got
}

fn bench_content_fetch(c: &mut Criterion) {
    let (mut tx, mut rx) = sealed_pair();
    let facts = LinkFacts {
        path_rank: 0,
        piece_max: piece_max(402),
        shaped: false,
    };

    let mut group = c.benchmark_group("content_fetch_roundtrip");
    group
        .sample_size(20)
        .measurement_time(Duration::from_secs(10));

    for size in [256usize, 1024, 4096, 16 * 1024, 64 * 1024] {
        let blob: std::sync::Arc<[u8]> = std::sync::Arc::from(vec![0xABu8; size]);
        let id = BlobId(Sha256::digest(&blob[..]).into());
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| black_box(fetch(&mut tx, &mut rx, &blob, id, facts)));
        });
    }
    group.finish();
}

criterion_group!(benches, bench_content_fetch);
criterion_main!(benches);
