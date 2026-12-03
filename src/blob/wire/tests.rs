//! Tests of the blob frames. Run with `-- blob::wire`.

use super::*;

fn rid(n: u8) -> RowId {
    RowId([n; ID_LEN])
}

fn bid(n: u8) -> BlobId {
    BlobId([n; 32])
}

fn want_entry(tag: u32, n: u8, offset: u32) -> BlobWantEntry {
    BlobWantEntry {
        tag,
        blob_id: bid(n),
        offset,
    }
}

fn piece(tag: u32, offset: u32, total: u32, len: usize) -> BlobFrame {
    BlobFrame::Piece {
        tag,
        offset,
        total,
        bytes: Arc::from(vec![0xABu8; len]),
    }
}

fn round(f: &BlobFrame) {
    let b = f.encode().expect("encodes");
    assert_eq!(&BlobFrame::decode(&b).expect("decodes"), f);
    assert_eq!(
        BlobFrame::peek_magic(&b).map(|m| m.to_vec()),
        Some(b[..4].to_vec())
    );
}

fn tags_n(n: usize) -> Vec<u32> {
    (0..u32::try_from(n).unwrap_or(0)).map(|i| i + 1).collect()
}

fn wants_n(n: usize) -> Vec<BlobWantEntry> {
    (0..n)
        .map(|i| {
            let mut id = [0u8; 32];
            id[0] = u8::try_from(i).unwrap_or(0);
            BlobWantEntry {
                tag: u32::try_from(i).unwrap_or(0),
                blob_id: BlobId(id),
                offset: 0,
            }
        })
        .collect()
}

/// Each blob frame decodes to what was encoded, for every bound at its limit
/// and one past it.
#[test]
fn each_blob_frame_decodes_to_what_was_encoded_at_every_bound_and_one_past_it() {
    // At the limits.
    round(&BlobFrame::Want {
        row_id: rid(1),
        wants: wants_n(MAX_BLOB_ENTRIES),
    });
    round(&BlobFrame::Want {
        row_id: rid(1),
        wants: vec![want_entry(1, 1, MAX_BLOB_LEN - 1)],
    });
    round(&BlobFrame::Miss {
        tags: tags_n(MAX_BLOB_ENTRIES),
        retry_after_ms: u32::MAX,
    });
    round(&BlobFrame::Cancel {
        tags: tags_n(MAX_BLOB_ENTRIES),
    });
    round(&piece(u32::MAX, 0, 16 * 1024, MAX_PIECE_LEN));
    round(&piece(1, MAX_BLOB_LEN - 1, MAX_BLOB_LEN, 1));
    round(&piece(1, MAX_BLOB_LEN - 16, MAX_BLOB_LEN, 16));
    // One past, on encode.
    assert_eq!(
        BlobFrame::Want {
            row_id: rid(1),
            wants: wants_n(MAX_BLOB_ENTRIES + 1)
        }
        .encode(),
        Err(EncodeError::OverLimit { field: "wants" })
    );
    assert_eq!(
        BlobFrame::Want {
            row_id: rid(1),
            wants: vec![want_entry(1, 1, MAX_BLOB_LEN)]
        }
        .encode(),
        Err(EncodeError::OverLimit { field: "offset" })
    );
    assert_eq!(
        BlobFrame::Miss {
            tags: tags_n(MAX_BLOB_ENTRIES + 1),
            retry_after_ms: 0
        }
        .encode(),
        Err(EncodeError::OverLimit { field: "tags" })
    );
    assert_eq!(
        BlobFrame::Cancel {
            tags: tags_n(MAX_BLOB_ENTRIES + 1)
        }
        .encode(),
        Err(EncodeError::OverLimit { field: "tags" })
    );
    assert_eq!(
        piece(1, 0, MAX_BLOB_LEN, MAX_PIECE_LEN + 1).encode(),
        Err(EncodeError::OverLimit { field: "bytes" })
    );
    assert_eq!(
        piece(1, 0, MAX_BLOB_LEN + 1, 4).encode(),
        Err(EncodeError::OverLimit { field: "total" })
    );
    // Empty lists and empty pieces.
    assert_eq!(
        BlobFrame::Cancel { tags: vec![] }.encode(),
        Err(EncodeError::EmptyField { field: "tags" })
    );
    assert_eq!(
        BlobFrame::Want {
            row_id: rid(1),
            wants: vec![]
        }
        .encode(),
        Err(EncodeError::EmptyField { field: "wants" })
    );
    assert_eq!(
        piece(1, 0, 10, 0).encode(),
        Err(EncodeError::EmptyField { field: "bytes" })
    );
}

/// One past each bound on DECODE: the decoder, not only the encoder, refuses.
#[test]
fn a_decoder_refuses_every_bound_one_past_it_by_name() {
    // A want with 33 entries.
    let mut b = Vec::from(*b"CBWT\x01");
    b.extend_from_slice(&[1u8; 32]);
    b.extend_from_slice(&33u16.to_be_bytes());
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::OverLimit { field: "wants" })
    );
    // A want with none.
    let mut b = Vec::from(*b"CBWT\x01");
    b.extend_from_slice(&[1u8; 32]);
    b.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::EmptyField { field: "wants" })
    );
    // A want whose offset is at the blob limit.
    let mut b = Vec::from(*b"CBWT\x01");
    b.extend_from_slice(&[1u8; 32]);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(&[2u8; 32]);
    b.extend_from_slice(&MAX_BLOB_LEN.to_be_bytes());
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::OverLimit { field: "offset" })
    );
    // A piece over the piece limit, a total over the blob limit, an empty one.
    let head = |tag: u32, off: u32, total: u32, len: u16| {
        let mut b = Vec::from(*b"CBPC\x01");
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&off.to_be_bytes());
        b.extend_from_slice(&total.to_be_bytes());
        b.extend_from_slice(&len.to_be_bytes());
        b
    };
    let mut b = head(
        1,
        0,
        MAX_BLOB_LEN,
        u16::try_from(MAX_PIECE_LEN + 1).unwrap_or(0),
    );
    b.extend_from_slice(&vec![0u8; MAX_PIECE_LEN + 1]);
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::OverLimit { field: "bytes" })
    );
    let mut b = head(1, 0, MAX_BLOB_LEN + 1, 4);
    b.extend_from_slice(&[0u8; 4]);
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::OverLimit { field: "total" })
    );
    assert_eq!(
        BlobFrame::decode(&head(1, 0, 4, 0)),
        Err(DecodeError::EmptyField { field: "bytes" })
    );
    // Miss and cancel with 33 and with 0 tags.
    for magic in [*b"CBCN", *b"CBMS"] {
        for n in [0u16, 33] {
            let mut b = Vec::from(magic);
            b.push(1);
            if magic == *b"CBMS" {
                b.extend_from_slice(&0u32.to_be_bytes());
            }
            b.extend_from_slice(&n.to_be_bytes());
            let want = if n == 0 {
                DecodeError::EmptyField { field: "tags" }
            } else {
                DecodeError::OverLimit { field: "tags" }
            };
            assert_eq!(BlobFrame::decode(&b), Err(want));
        }
    }
}

/// A piece whose offset plus length passes its total is refused on decode.
#[test]
fn a_piece_whose_offset_plus_length_passes_its_total_is_refused_on_decode() {
    let mut b = Vec::from(*b"CBPC\x01");
    b.extend_from_slice(&5u32.to_be_bytes());
    b.extend_from_slice(&90u32.to_be_bytes()); // offset
    b.extend_from_slice(&100u32.to_be_bytes()); // total
    b.extend_from_slice(&11u16.to_be_bytes()); // 90 + 11 > 100
    b.extend_from_slice(&[7u8; 11]);
    assert_eq!(
        BlobFrame::decode(&b),
        Err(DecodeError::OverLimit { field: "piece" })
    );
    // One byte less is whole.
    let mut ok = b.clone();
    ok[17..19].copy_from_slice(&10u16.to_be_bytes());
    ok.pop();
    assert!(BlobFrame::decode(&ok).is_ok());
    // The encoder refuses it too, with the sum computed wide (no wrap).
    assert_eq!(
        piece(1, u32::MAX, MAX_BLOB_LEN, 8).encode(),
        Err(EncodeError::OverLimit { field: "piece" })
    );
}

/// A want that repeats a tag or a blob id is refused, on both sides; so is a
/// miss or a cancel that repeats a tag.
#[test]
fn a_want_that_repeats_a_tag_or_a_blob_id_is_refused() {
    let dup_tag = BlobFrame::Want {
        row_id: rid(1),
        wants: vec![want_entry(1, 1, 0), want_entry(1, 2, 0)],
    };
    let dup_id = BlobFrame::Want {
        row_id: rid(1),
        wants: vec![want_entry(1, 1, 0), want_entry(2, 1, 0)],
    };
    for f in [&dup_tag, &dup_id] {
        assert_eq!(f.encode(), Err(EncodeError::RepeatedId));
    }
    // Build the bytes by hand so the decoder is tested alone.
    for (t2, n2) in [(1u32, 2u8), (2u32, 1u8)] {
        let mut b = Vec::from(*b"CBWT\x01");
        b.extend_from_slice(&[1u8; 32]);
        b.extend_from_slice(&2u16.to_be_bytes());
        for (t, n) in [(1u32, 1u8), (t2, n2)] {
            b.extend_from_slice(&t.to_be_bytes());
            b.extend_from_slice(&[n; 32]);
            b.extend_from_slice(&0u32.to_be_bytes());
        }
        assert_eq!(BlobFrame::decode(&b), Err(DecodeError::RepeatedId));
    }
    for f in [
        BlobFrame::Miss {
            tags: vec![4, 4],
            retry_after_ms: 1,
        },
        BlobFrame::Cancel { tags: vec![4, 4] },
    ] {
        assert_eq!(f.encode(), Err(EncodeError::RepeatedId));
    }
    let mut b = Vec::from(*b"CBCN\x01");
    b.extend_from_slice(&2u16.to_be_bytes());
    b.extend_from_slice(&4u32.to_be_bytes());
    b.extend_from_slice(&4u32.to_be_bytes());
    assert_eq!(BlobFrame::decode(&b), Err(DecodeError::RepeatedId));
}

/// A miss carries no reason byte and its layout is exactly retry, count, tags.
/// Catches a miss that gains a reason or a cause-dependent field: a node must
/// not reveal whether it holds bytes the asker may not have.
#[test]
fn a_miss_carries_no_reason_and_its_layout_is_exactly_retry_count_tags() {
    let f = BlobFrame::Miss {
        tags: vec![7, 9],
        retry_after_ms: 2_000,
    };
    let b = f.encode().unwrap();
    let mut want = Vec::from(*b"CBMS");
    want.push(0x01);
    want.extend_from_slice(&[0, 0, 0x07, 0xD0]);
    want.extend_from_slice(&[0, 2]);
    want.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 9]);
    assert_eq!(b, want);
    assert_eq!(b.len(), 4 + 1 + 4 + 2 + 2 * 4, "no byte beyond the layout");
    // A longer buffer is trailing bytes, not a reason.
    let mut longer = b.clone();
    longer.push(0);
    assert_eq!(BlobFrame::decode(&longer), Err(DecodeError::TrailingBytes));
}

/// Known-answer bytes for each frame.
#[test]
fn each_blob_frame_has_its_known_answer_bytes() {
    let want = BlobFrame::Want {
        row_id: rid(0x11),
        wants: vec![want_entry(7, 0x22, 256)],
    };
    let mut g = Vec::from(*b"CBWT");
    g.push(1);
    g.extend_from_slice(&[0x11; 32]);
    g.extend_from_slice(&[0, 1]);
    g.extend_from_slice(&[0, 0, 0, 7]);
    g.extend_from_slice(&[0x22; 32]);
    g.extend_from_slice(&[0, 0, 1, 0]);
    assert_eq!(want.encode().unwrap(), g);

    let p = BlobFrame::Piece {
        tag: 7,
        offset: 256,
        total: 1000,
        bytes: Arc::from(&[1u8, 2, 3][..]),
    };
    let mut g = Vec::from(*b"CBPC");
    g.push(1);
    g.extend_from_slice(&[0, 0, 0, 7]);
    g.extend_from_slice(&[0, 0, 1, 0]);
    g.extend_from_slice(&[0, 0, 3, 0xE8]);
    g.extend_from_slice(&[0, 3]);
    g.extend_from_slice(&[1, 2, 3]);
    assert_eq!(p.encode().unwrap(), g);
    assert_eq!(g.len(), PIECE_HEADER_LEN + 3);

    let c = BlobFrame::Cancel { tags: vec![1, 2] };
    let mut g = Vec::from(*b"CBCN");
    g.push(1);
    g.extend_from_slice(&[0, 2, 0, 0, 0, 1, 0, 0, 0, 2]);
    assert_eq!(c.encode().unwrap(), g);
}

/// Truncation anywhere, trailing bytes, an unknown magic and an unknown
/// version are refused by name, and a magic of the row plane is not a blob
/// frame.
#[test]
fn truncated_trailing_unknown_magic_and_version_are_refused() {
    let frames = [
        BlobFrame::Want {
            row_id: rid(1),
            wants: vec![want_entry(1, 1, 0), want_entry(2, 2, 5)],
        },
        piece(3, 4, 40, 20),
        BlobFrame::Miss {
            tags: vec![1, 2, 3],
            retry_after_ms: 9,
        },
        BlobFrame::Cancel { tags: vec![1] },
    ];
    for f in &frames {
        let b = f.encode().unwrap();
        for cut in 0..b.len() {
            assert!(BlobFrame::decode(&b[..cut]).is_err(), "cut {cut}");
        }
        let mut t = b.clone();
        t.push(0);
        assert_eq!(BlobFrame::decode(&t), Err(DecodeError::TrailingBytes));
        let mut v = b.clone();
        v[4] = 2;
        assert_eq!(BlobFrame::decode(&v), Err(DecodeError::UnknownVersion));
    }
    assert_eq!(
        BlobFrame::decode(b"CWNT\x01\0\0"),
        Err(DecodeError::UnknownMagic)
    );
    assert_eq!(BlobFrame::peek_magic(b"CWNT\x01"), None);
    assert_eq!(BlobFrame::peek_magic(b"CB"), None);
    assert_eq!(BlobFrame::peek_magic(b"CBPC\x01"), Some(BLOB_PIECE_MAGIC));
}

/// The four blob magics collide with no OTHER mesh frame magic, and since the
/// codec is folded into `mesh::frame::Frame` they ARE mesh frame magics:
/// `is_mesh_frame` answers true for each, so the link layer routes them.
#[test]
fn the_blob_magics_collide_with_no_other_mesh_magic_and_are_mesh_frame_magics() {
    use crate::mesh::frame as f;
    let others = [
        f::HELLO_MAGIC,
        f::HAVE_MAGIC,
        f::WANT_MAGIC,
        f::ROW_MAGIC,
        f::MISS_MAGIC,
        f::REQUEST_MAGIC,
        f::RESPONSE_MAGIC,
        f::CALL_MAGIC,
        f::OBJECT_MAGIC,
        f::SEALED_MAGIC,
        f::SEALED_ACK_MAGIC,
        f::SEALED_RECIPIENTS_MAGIC,
    ];
    for (i, m) in ALL_BLOB_MAGICS.iter().enumerate() {
        assert!(
            !others.contains(m),
            "{m:?} collides with another mesh magic"
        );
        assert!(f::is_mesh_frame(m), "{m:?} is a mesh frame magic");
        assert_eq!(
            ALL_BLOB_MAGICS.iter().filter(|x| *x == m).count(),
            1,
            "blob magic {i} is unique"
        );
    }
}

/// B.1 arithmetic. Catches a piece cut too large for one Channel message: a
/// sealed piece at `piece_max` fits the link's part at MTU 500 and at 1400.
#[test]
fn a_sealed_piece_cut_at_piece_max_fits_one_channel_message_at_mtu_500_and_1400() {
    assert_eq!(SEAL_OVERHEAD, 26, "the design's arithmetic");
    // MTU 500: Channel payload 431 - 6 = 425; MTU 1400: 1327 - 6 = 1321.
    for (part, piece_len) in [(425usize, 380usize), (1321, 1276)] {
        assert_eq!(piece_max(part), piece_len);
        let f = piece(1, 0, MAX_BLOB_LEN, piece_len);
        let wire = f.encode().unwrap().len() + SEAL_OVERHEAD;
        assert!(wire <= part, "part {part}: sealed piece is {wire}");
    }
    // A tiny link still carries a piece; a huge one is capped.
    assert_eq!(piece_max(10), MIN_PIECE_LEN);
    assert_eq!(piece_max(1 << 30), MAX_PIECE_LEN);
}

mod props {
    use super::*;
    use proptest::prelude::*;

    fn arb() -> impl Strategy<Value = BlobFrame> {
        let want = (
            any::<[u8; 32]>(),
            proptest::collection::hash_set(any::<u32>(), 1..=MAX_BLOB_ENTRIES),
            proptest::collection::vec(0..MAX_BLOB_LEN, MAX_BLOB_ENTRIES),
        )
            .prop_map(|(row, tags, offs)| BlobFrame::Want {
                row_id: RowId(row),
                wants: tags
                    .into_iter()
                    .zip(offs)
                    .enumerate()
                    .map(|(i, (tag, offset))| {
                        let mut id = [0u8; 32];
                        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        BlobWantEntry {
                            tag,
                            blob_id: BlobId(id),
                            offset,
                        }
                    })
                    .collect(),
            });
        let pc = (
            any::<u32>(),
            proptest::collection::vec(any::<u8>(), 1..600),
            0u32..1000,
        )
            .prop_map(|(tag, bytes, slack)| {
                let len = u32::try_from(bytes.len()).unwrap_or(0);
                BlobFrame::Piece {
                    tag,
                    offset: slack,
                    total: slack + len + slack,
                    bytes: Arc::from(bytes),
                }
            });
        let miss = (
            proptest::collection::hash_set(any::<u32>(), 1..=MAX_BLOB_ENTRIES),
            any::<u32>(),
        )
            .prop_map(|(t, r)| BlobFrame::Miss {
                tags: t.into_iter().collect(),
                retry_after_ms: r,
            });
        let cancel =
            proptest::collection::hash_set(any::<u32>(), 1..=MAX_BLOB_ENTRIES).prop_map(|t| {
                BlobFrame::Cancel {
                    tags: t.into_iter().collect(),
                }
            });
        prop_oneof![want, pc, miss, cancel]
    }

    proptest! {
        /// Every blob frame round trips; and no buffer panics the decoder.
        #[test]
        fn blob_frames_round_trip(f in arb()) {
            let b = f.encode().unwrap();
            prop_assert_eq!(BlobFrame::decode(&b).unwrap(), f);
        }

        #[test]
        fn blob_decode_never_panics(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = BlobFrame::decode(&b);
        }
    }
}

/// A disclosure set encodes to its length-prefixed form and back, and nothing
/// that is not exactly one set within the bounds decodes.
#[test]
fn a_disclosure_set_round_trips_and_a_malformed_one_does_not_decode() {
    let set = vec![vec![1u8; 3], vec![2u8; 40_000], vec![3u8; 1]];
    let b = encode_set(&set).unwrap();
    assert_eq!(decode_set(&b), Some(set));
    assert_eq!(encode_set(&[]), None, "empty");
    assert_eq!(encode_set(&[vec![]]), None, "an empty disclosure");
    assert_eq!(encode_set(&vec![vec![1u8]; MAX_DISC_COUNT + 1]), None);
    assert!(encode_set(&[vec![0u8; MAX_DISC_SET_LEN as usize]]).is_none());
    assert_eq!(decode_set(&[]), None);
    assert_eq!(decode_set(&[0, 0]), None, "no count");
    let mut trailing = b.clone();
    trailing.push(0);
    assert_eq!(decode_set(&trailing), None);
    for cut in 0..b.len().min(60) {
        assert_eq!(decode_set(&b[..cut]), None, "cut {cut}");
    }
    // A length that runs past the end.
    assert_eq!(decode_set(&[0, 1, 0xff, 0xff, 0xff, 0xff, 1]), None);
}

/// The disclosure frames hold their bounds at the limit and one past it.
#[test]
fn the_disclosure_frames_round_trip_and_hold_their_bounds() {
    round(&BlobFrame::DiscFetch {
        tag: u32::MAX,
        row_id: rid(7),
    });
    round(&BlobFrame::DiscMiss { tag: 0 });
    let ok = BlobFrame::DiscPiece {
        tag: 1,
        offset: MAX_DISC_SET_LEN - 5,
        total: MAX_DISC_SET_LEN,
        bytes: Arc::from(vec![1u8; 5]),
    };
    round(&ok);
    for bad in [
        BlobFrame::DiscPiece {
            tag: 1,
            offset: 0,
            total: MAX_DISC_SET_LEN + 1,
            bytes: Arc::from(vec![1u8; 5]),
        },
        BlobFrame::DiscPiece {
            tag: 1,
            offset: 3,
            total: 5,
            bytes: Arc::from(vec![1u8; 5]),
        },
        BlobFrame::DiscPiece {
            tag: 1,
            offset: 0,
            total: 10,
            bytes: Arc::from(Vec::<u8>::new()),
        },
        BlobFrame::DiscPiece {
            tag: 1,
            offset: 0,
            total: MAX_DISC_SET_LEN,
            bytes: Arc::from(vec![1u8; MAX_PIECE_LEN + 1]),
        },
    ] {
        assert!(bad.encode().is_err(), "{bad:?}");
    }
    // The decoder refuses what the encoder would not have written.
    let mut piece = Vec::from(DISC_PIECE_MAGIC);
    piece.push(FRAME_VERSION);
    piece.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 5, 0, 5, 1, 2, 3, 4, 5]);
    assert!(BlobFrame::decode(&piece).is_err(), "piece past the total");
    let mut fetch = BlobFrame::DiscFetch {
        tag: 1,
        row_id: rid(1),
    }
    .encode()
    .unwrap();
    fetch.push(0);
    assert_eq!(BlobFrame::decode(&fetch), Err(DecodeError::TrailingBytes));
}
