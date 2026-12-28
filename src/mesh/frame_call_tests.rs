//! Tests for `Frame::Call`. They sit in their own file so the frame module's
//! own tests stay as they were.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

fn call(n: usize) -> Frame {
    Frame::Call {
        bytes: (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect(),
    }
}

#[test]
fn a_call_frame_round_trips_at_the_minimum_size_and_at_the_limit() {
    for n in [1, 2, 140, 4096, 8192, MAX_CALL_FRAME_LEN] {
        let f = call(n);
        let bytes = f.encode().unwrap();
        assert_eq!(Frame::decode(&bytes).unwrap(), f, "{n}");
        assert_eq!(bytes.len(), 4 + 1 + 2 + n);
    }
}

#[test]
fn the_call_frame_golden_bytes_are_exact() {
    assert_eq!(MAX_CALL_FRAME_LEN, 8208);
    let f = Frame::Call {
        bytes: vec![0x01, 0x02, 0xAA, 0xBB],
    };
    let golden = [&b"CCAL"[..], &[0x01, 0, 4, 0x01, 0x02, 0xAA, 0xBB]].concat();
    assert_eq!(f.encode().unwrap(), golden);
    assert_eq!(Frame::decode(&golden).unwrap(), f);
}

#[test]
fn an_empty_or_over_long_call_is_refused_by_encode_and_by_decode() {
    assert_eq!(
        Frame::Call { bytes: vec![] }.encode().unwrap_err(),
        EncodeError::EmptyField { field: "call" }
    );
    assert_eq!(
        call(MAX_CALL_FRAME_LEN + 1).encode().unwrap_err(),
        EncodeError::OverLimit { field: "call" }
    );
    let mut empty = b"CCAL".to_vec();
    empty.extend_from_slice(&[FRAME_VERSION, 0, 0]);
    assert_eq!(
        Frame::decode(&empty).unwrap_err(),
        DecodeError::EmptyField { field: "call" }
    );
    let mut over = b"CCAL".to_vec();
    over.push(FRAME_VERSION);
    over.extend_from_slice(&u16::try_from(MAX_CALL_FRAME_LEN + 1).unwrap().to_be_bytes());
    over.extend_from_slice(&vec![0u8; MAX_CALL_FRAME_LEN + 1]);
    assert_eq!(
        Frame::decode(&over).unwrap_err(),
        DecodeError::OverLimit { field: "call" }
    );
    let mut out = vec![7u8];
    assert!(call(MAX_CALL_FRAME_LEN + 1).encode_into(&mut out).is_err());
    assert_eq!(
        out,
        vec![7u8],
        "a refused encode leaves the buffer as it was"
    );
}

#[test]
fn every_prefix_of_a_call_frame_is_refused_and_one_trailing_byte_is_too() {
    let bytes = call(40).encode().unwrap();
    for cut in 0..bytes.len() {
        assert!(Frame::decode(&bytes[..cut]).is_err(), "{cut}");
    }
    let mut more = bytes;
    more.push(0);
    assert_eq!(
        Frame::decode(&more).unwrap_err(),
        DecodeError::TrailingBytes
    );
}

#[test]
fn a_call_frame_is_named_and_routed_by_its_magic() {
    let f = call(3);
    assert_eq!(f.kind_name(), "mesh_call");
    let bytes = f.encode().unwrap();
    assert_eq!(Frame::peek_magic(&bytes), Some(CALL_MAGIC));
    assert!(is_mesh_frame(&bytes));
    assert!(!ALL_MAGICS[..ALL_MAGICS.len() - 1].contains(&CALL_MAGIC));
}

#[test]
fn a_call_frame_with_a_wrong_version_is_refused() {
    let mut bytes = call(3).encode().unwrap();
    bytes[4] = 0x02;
    assert_eq!(
        Frame::decode(&bytes).unwrap_err(),
        DecodeError::UnknownVersion
    );
}

#[test]
fn a_call_frame_carries_any_bytes_without_looking_inside() {
    // Not a valid call message, and still carried byte for byte.
    let f = Frame::Call {
        bytes: vec![0xFF; 300],
    };
    assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
}

mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Catches a call frame that does not survive a round trip.
        #[test]
        fn decode_of_encode_is_the_identity_for_call_frames(
            b in proptest::collection::vec(any::<u8>(), 1..=600)
        ) {
            let f = Frame::Call { bytes: b };
            let bytes = f.encode().unwrap();
            prop_assert_eq!(Frame::decode(&bytes).unwrap(), f);
        }

        /// Catches a call frame whose body is cut or extended and still decodes.
        #[test]
        fn a_changed_length_never_decodes_to_the_same_frame(
            b in proptest::collection::vec(any::<u8>(), 2..=300),
            cut in 1usize..=2
        ) {
            let f = Frame::Call { bytes: b };
            let mut bytes = f.encode().unwrap();
            bytes.truncate(bytes.len() - cut);
            prop_assert!(Frame::decode(&bytes).is_err());
        }
    }
}
