//! `icount` — DETERMINISTIC instruction-count benchmarks (iai-callgrind /
//! Valgrind Callgrind), 47 port of the v44 lane (CIRISEdge#461).
//!
//! v44 counted `canonicalize_envelope_for_signing`, the signing-preimage hot
//! path. 47 has no envelope and no canonicalizer: edge signs nothing and
//! carries rows as opaque bytes. The pure, synchronous hot functions that
//! replace it on the receive path, one per ported wall-clock bench:
//!
//! - `frame_decode` / `frame_encode` (`Frame::Row` at 256 B, 4 KiB, 16 KiB):
//!   the codec under `dispatch_inbound` and `envelope_verify`'s receive leg.
//! - `seal_open` (256 B, 4 KiB, 16 KiB): `LinkSeal::open`, the per-frame
//!   AES-GCM open + replay window under every received frame.
//! - `blob_piece_encode` / `blob_piece_decode` (256 B, 4 KiB, 16 KiB, the
//!   16 KiB ceiling): the codec under `content_fetch_roundtrip`.
//!
//! Async, store and I/O paths (persist admission, the link layer) stay on the
//! wall-clock lane, as in v44. Needs valgrind and a version-matched
//! `iai-callgrind-runner` to RUN; it compiles without them.
//!
//! Setup functions are NOT counted; only the benched function body is.

#![allow(clippy::pedantic, clippy::missing_panics_doc)]

#[path = "common/mod.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;

use ciris_edge::blob::wire::BlobFrame;
use ciris_edge::mesh::frame::{Frame, RowId, StatementId};
use ciris_edge::mesh::seal::{Lane, LinkSeal};
use iai_callgrind::{
    library_benchmark, library_benchmark_group, main, Callgrind, EventKind, LibraryBenchmarkConfig,
};

fn row_frame(size: usize) -> Frame {
    Frame::Row {
        row_id: RowId([0x11; 32]),
        statement_id: StatementId([0x22; 32]),
        statement: Arc::from(vec![0xABu8; size]),
    }
}

fn row_bytes(size: usize) -> Vec<u8> {
    row_frame(size).encode().expect("encode row")
}

// Setup: a responder seal and one sealed frame it will open (uncounted).
fn sealed_frame(size: usize) -> (LinkSeal, Vec<u8>) {
    let (mut tx, rx) = common::sealed_pair();
    let frame = tx
        .seal(Lane::Channel, &row_bytes(size))
        .expect("seal frame");
    (rx, frame)
}

fn piece_frame(size: usize) -> BlobFrame {
    BlobFrame::Piece {
        tag: 1,
        offset: 0,
        total: u32::try_from(size).expect("size"),
        bytes: Arc::from(vec![0xCDu8; size]),
    }
}

fn piece_bytes(size: usize) -> Vec<u8> {
    piece_frame(size).encode().expect("encode piece")
}

#[library_benchmark]
#[bench::b256(args = (256,), setup = row_bytes)]
#[bench::b4096(args = (4096,), setup = row_bytes)]
#[bench::b16384(args = (16384,), setup = row_bytes)]
fn frame_decode(bytes: Vec<u8>) -> Frame {
    Frame::decode(black_box(&bytes)).expect("decode")
}

#[library_benchmark]
#[bench::b256(args = (256,), setup = row_frame)]
#[bench::b4096(args = (4096,), setup = row_frame)]
#[bench::b16384(args = (16384,), setup = row_frame)]
fn frame_encode(frame: Frame) -> Vec<u8> {
    black_box(&frame).encode().expect("encode")
}

#[library_benchmark]
#[bench::b256(args = (256,), setup = sealed_frame)]
#[bench::b4096(args = (4096,), setup = sealed_frame)]
#[bench::b16384(args = (16384,), setup = sealed_frame)]
fn seal_open(input: (LinkSeal, Vec<u8>)) -> Vec<u8> {
    let (mut rx, frame) = input;
    rx.open(Lane::Channel, black_box(&frame)).expect("open")
}

#[library_benchmark]
#[bench::b256(args = (256,), setup = piece_bytes)]
#[bench::b4096(args = (4096,), setup = piece_bytes)]
#[bench::b16384(args = (16384,), setup = piece_bytes)]
fn blob_piece_decode(bytes: Vec<u8>) -> BlobFrame {
    BlobFrame::decode(black_box(&bytes)).expect("decode piece")
}

#[library_benchmark]
#[bench::b256(args = (256,), setup = piece_frame)]
#[bench::b4096(args = (4096,), setup = piece_frame)]
#[bench::b16384(args = (16384,), setup = piece_frame)]
fn blob_piece_encode(frame: BlobFrame) -> Vec<u8> {
    black_box(&frame).encode().expect("encode piece")
}

library_benchmark_group!(
    name = hot;
    benchmarks = frame_decode, frame_encode, seal_open, blob_piece_decode, blob_piece_encode
);

// The same gate as v44: fail if instruction reads regress more than 5% against
// the saved baseline. Deterministic, so a failure is always a real code change.
main!(
    config = LibraryBenchmarkConfig::default()
        .tool(Callgrind::default().soft_limits([(EventKind::Ir, 5_f64)]));
    library_benchmark_groups = hot
);
