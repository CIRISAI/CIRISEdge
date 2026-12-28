//! Tests for `Frame::Blob`, the blob-plane frames folded into the mesh frame.
//! The codec's own tests are in `crate::blob::wire`; these pin what folding
//! it in must not change: the golden bytes, the magics and their order.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::blob::wire::BlobWantEntry;
use crate::store_port::BlobId;

fn samples() -> Vec<Frame> {
    vec![
        Frame::Blob(BlobFrame::Want {
            row_id: RowId([0x11; ID_LEN]),
            wants: vec![BlobWantEntry {
                tag: 7,
                blob_id: BlobId([0x22; 32]),
                offset: 256,
            }],
        }),
        Frame::Blob(BlobFrame::Piece {
            tag: 7,
            offset: 256,
            total: 1000,
            bytes: Arc::from(&[1u8, 2, 3][..]),
        }),
        Frame::Blob(BlobFrame::Miss {
            tags: vec![7, 9],
            retry_after_ms: 2_000,
        }),
        Frame::Blob(BlobFrame::Cancel { tags: vec![1, 2] }),
        Frame::Blob(BlobFrame::DiscFetch {
            tag: 5,
            row_id: RowId([0x33; ID_LEN]),
        }),
        Frame::Blob(BlobFrame::DiscPiece {
            tag: 5,
            offset: 4,
            total: 20_000,
            bytes: Arc::from(&[9u8, 8][..]),
        }),
        Frame::Blob(BlobFrame::DiscMiss { tag: 5 }),
    ]
}

/// Folding the codec in changes no byte: every blob frame encodes through
/// `Frame` to exactly the bytes `BlobFrame` gives, decodes back to itself,
/// and is a mesh frame.
#[test]
fn a_blob_frame_through_frame_is_the_blob_codecs_bytes_and_round_trips() {
    for f in samples() {
        let Frame::Blob(inner) = &f else {
            panic!("a blob frame")
        };
        let bytes = f.encode().unwrap();
        assert_eq!(bytes, inner.encode().unwrap());
        assert_eq!(Frame::decode(&bytes).unwrap(), f);
        assert!(is_mesh_frame(&bytes));
        assert_eq!(f.kind_name(), inner.kind_name());
    }
}

/// Golden bytes of each blob frame as `Frame`, so a change to either side
/// shows here.
#[test]
fn the_blob_frames_have_their_golden_bytes_as_frame() {
    let g = |magic: &[u8; 4], body: &[u8]| {
        let mut v = magic.to_vec();
        v.push(FRAME_VERSION);
        v.extend_from_slice(body);
        v
    };
    let mut want = vec![0x11; 32];
    want.extend_from_slice(&[0, 1, 0, 0, 0, 7]);
    want.extend_from_slice(&[0x22; 32]);
    want.extend_from_slice(&[0, 0, 1, 0]);
    let golden = [
        g(b"CBWT", &want),
        g(
            b"CBPC",
            &[0, 0, 0, 7, 0, 0, 1, 0, 0, 0, 3, 0xE8, 0, 3, 1, 2, 3],
        ),
        g(b"CBMS", &[0, 0, 7, 0xD0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 9]),
        g(b"CBCN", &[0, 2, 0, 0, 0, 1, 0, 0, 0, 2]),
        g(b"CBDF", &{
            let mut v = vec![0, 0, 0, 5];
            v.extend_from_slice(&[0x33; 32]);
            v
        }),
        g(
            b"CBDP",
            &[0, 0, 0, 5, 0, 0, 0, 4, 0, 0, 0x4E, 0x20, 0, 2, 9, 8],
        ),
        g(b"CBDM", &[0, 0, 0, 5]),
    ];
    for (f, want) in samples().iter().zip(golden) {
        assert_eq!(f.encode().unwrap(), want, "{}", f.kind_name());
    }
}

/// The magics are all distinct, the four blob magics are known, and `CCAL`
/// stays last.
#[test]
fn the_magics_are_distinct_include_the_blob_seven_and_keep_the_call_magic_last() {
    let mut seen = HashSet::new();
    for m in ALL_MAGICS {
        assert!(seen.insert(m), "magic {m:?} repeats");
    }
    for m in [
        BLOB_WANT_MAGIC,
        BLOB_PIECE_MAGIC,
        BLOB_MISS_MAGIC,
        BLOB_CANCEL_MAGIC,
        DISC_FETCH_MAGIC,
        DISC_PIECE_MAGIC,
        DISC_MISS_MAGIC,
    ] {
        assert!(ALL_MAGICS.contains(&m));
        assert_eq!(Frame::peek_magic(&m), Some(m));
    }
    assert_eq!(ALL_MAGICS.last(), Some(&CALL_MAGIC));
}

/// A blob frame with bytes after it, or the wrong version, is refused through
/// `Frame::decode` by the same names as through the codec.
#[test]
fn a_blob_frame_with_trailing_bytes_or_a_wrong_version_is_refused_through_frame() {
    for f in samples() {
        let b = f.encode().unwrap();
        let mut t = b.clone();
        t.push(0);
        assert_eq!(Frame::decode(&t), Err(DecodeError::TrailingBytes));
        let mut v = b.clone();
        v[4] = 9;
        assert_eq!(Frame::decode(&v), Err(DecodeError::UnknownVersion));
        for cut in 0..b.len() {
            assert!(Frame::decode(&b[..cut]).is_err(), "cut {cut}");
        }
    }
}
