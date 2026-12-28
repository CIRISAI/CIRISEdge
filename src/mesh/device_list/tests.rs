//! The device list's wire form, its pages and who is answered, on
//! [`MemStore`]. Each test says what it would catch.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::mesh::frame::MAX_OPAQUE_PAYLOAD;
use crate::store_port::mem::{IdRule, MemStore};

fn person(n: u8) -> PeerRef {
    PeerRef::new(&ciris_verify_core::edition2::identity_ref(&[n; 32]))
}

/// A statement of the row whose eight-byte name is `row`.
fn voice(row: &str, tag: &str, len: usize) -> Arc<[u8]> {
    assert_eq!(row.len(), 8);
    let mut v = format!("{row}{tag}").into_bytes();
    v.resize(v.len().max(len), b'.');
    Arc::from(v)
}

/// A store of person 1's node that owes peer 9 the rows of `voices`.
async fn node_of_one(voices: &[Arc<[u8]>]) -> (MemStore, Vec<RowId>) {
    let s = MemStore::new(IdRule::RowPrefix(8));
    let mut rows = Vec::new();
    for v in voices {
        s.put(Arc::clone(v), None).await.unwrap();
        let row = s.ids_for(v).unwrap().1;
        if !rows.contains(&row) {
            rows.push(row);
        }
    }
    s.set_own_person(Some(person(1)));
    s.set_device_list(&person(1), rows.clone());
    s.owe_device_list(&person(1), &person(9));
    (s, rows)
}

fn ask(seen: Option<[u8; 32]>, after: Option<After>) -> Vec<u8> {
    encode_ask(&Ask {
        person: person(1),
        seen,
        after,
    })
}

async fn answered(s: &MemStore, payload: &[u8]) -> Answer {
    let (status, body, _) = serve(s, Some(&person(9)), payload).await;
    assert_eq!(status, Status::Ok);
    assert!(body.len() <= MAX_OPAQUE_PAYLOAD, "{} bytes", body.len());
    assert!(body.len() <= ANSWER_BYTES, "{} bytes", body.len());
    decode_answer(&body).expect("an answer")
}

/// Ask until done; `between` runs before each ask after the first. Returns
/// the rows got, the list hash and the number of answers.
async fn take_all(
    s: &MemStore,
    mut between: impl FnMut(usize) -> Option<Arc<[u8]>>,
) -> (Vec<(RowId, Vec<Arc<[u8]>>)>, Option<[u8; 32]>, usize) {
    let (mut got, mut list, mut asm) = (Vec::new(), None, Assembler::default());
    let mut after = None;
    for n in 1..=64 {
        if n > 1 {
            if let Some(v) = between(n) {
                s.put(v, None).await.unwrap();
            }
        }
        let a = answered(s, &ask(None, after)).await;
        list = a.list.or(list);
        after = a.next;
        for p in a.pieces {
            match asm.take(p) {
                Took::Row(r, v) => got.push((r, v)),
                Took::More => {}
                Took::Again(row) => {
                    after = Some(After { row, offset: 0 });
                    break;
                }
                Took::Bad => panic!("a bad row"),
            }
        }
        if after.is_none() {
            return (got, list, n);
        }
    }
    panic!("never done");
}

/// Catches an ask, notice or answer that does not read back as written, and
/// another shape taken for one.
#[test]
fn device_list_frames_read_back_and_other_shapes_do_not() {
    for (seen, after) in [
        (None, None),
        (Some([3; 32]), None),
        (
            None,
            Some(After {
                row: RowId([4; 32]),
                offset: 70_000,
            }),
        ),
    ] {
        let a = Ask {
            person: person(1),
            seen,
            after,
        };
        assert_eq!(decode_ask(&encode_ask(&a)), Some(a));
    }
    assert_eq!(
        decode_notice(&encode_notice(&person(2), None)),
        Some((person(2), None))
    );
    assert_eq!(
        decode_notice(&encode_notice(&person(2), Some([7; 32]))),
        Some((person(2), Some([7; 32])))
    );
    let not_a_person = PeerRef::new("someone");
    assert_eq!(decode_notice(&encode_notice(&not_a_person, None)), None);
    assert_eq!(decode_ask(&encode_notice(&person(1), None)), None);
    assert_eq!(decode_ask(b""), None);
    assert_eq!(decode_answer(&empty_answer()), Some(Answer::default()));
    let piece = |total, offset, bytes: &[u8]| Answer {
        list: Some([1; 32]),
        pieces: vec![Piece {
            row: RowId([2; 32]),
            hash: [3; 32],
            total,
            offset,
            bytes: bytes.to_vec(),
        }],
        next: None,
    };
    let good = piece(5, 2, b"abc");
    assert_eq!(decode_answer(&encode_answer(&good)), Some(good));
    for bad in [
        piece(4, 2, b"abc"),
        piece(5, 2, b""),
        piece(MAX_ROW_BYTES + 1, 0, b"abc"),
    ] {
        assert_eq!(decode_answer(&encode_answer(&bad)), None);
    }
}

/// Catches a page that loses a voice, changes the order, or never gets a lone
/// row larger than an answer through.
#[tokio::test]
async fn a_device_list_arrives_whole_in_order_over_several_answers() {
    let vs = [
        voice("DEVROW-1", "a", 3_000),
        voice("DEVROW-1", "b", 3_000),
        voice("DEVROW-2", "a", 60_000),
        voice("DEVROW-3", "a", 10),
        voice("DEVROW-4", "a", 10),
    ];
    let (s, rows) = node_of_one(&vs).await;
    let (got, list, answers) = take_all(&s, |_| None).await;
    assert_eq!(got.iter().map(|(r, _)| *r).collect::<Vec<_>>(), rows);
    let mut first = got[0].1.clone();
    first.sort();
    assert_eq!(first, vs[..2].to_vec());
    assert_eq!(got[1].1, vec![Arc::clone(&vs[2])]);
    assert!(answers > 8, "60 KB do not fit fewer answers: {answers}");
    // What was taken is current: the same empty answer as for nothing owed.
    let (_, again, _) = serve(&s, Some(&person(9)), &ask(list, None)).await;
    assert_eq!(again, empty_answer());
    // A voice more, and it is not.
    s.put(voice("DEVROW-4", "b", 10), None).await.unwrap();
    assert!(!answered(&s, &ask(list, None)).await.pieces.is_empty());
}

/// Catches a row put together from two versions of itself: the row being sent
/// gains a voice between two of its pieces, and arrives whole in its new form;
/// the hash the list was begun under is current no more.
#[tokio::test]
async fn a_device_list_that_changes_midway_still_arrives_whole() {
    let vs = [voice("DEVROW-1", "a", 10), voice("DEVROW-2", "a", 30_000)];
    let (s, rows) = node_of_one(&vs).await;
    let late = voice("DEVROW-2", "b", 500);
    let (got, list, _) = take_all(&s, |n| (n == 3).then(|| Arc::clone(&late))).await;
    let (row, voices) = got.last().unwrap();
    assert_eq!(*row, rows[1]);
    let mut voices = voices.clone();
    voices.sort();
    let mut want = vec![Arc::clone(&vs[1]), late];
    want.sort();
    assert_eq!(voices, want);
    assert!(!answered(&s, &ask(list, None)).await.pieces.is_empty());
}

/// Catches an asker sent into the void by a row that left the list: it is
/// answered from the start, and told so by the list's hash.
#[tokio::test]
async fn going_on_from_a_row_no_longer_listed_starts_again() {
    let (s, rows) = node_of_one(&[voice("DEVROW-1", "a", 10)]).await;
    let gone = After {
        row: RowId([7; 32]),
        offset: 12,
    };
    let a = answered(&s, &ask(None, Some(gone))).await;
    assert!(a.list.is_some());
    assert_eq!(a.pieces[0].row, rows[0]);
}

/// Catches an answer that tells "not this node's person", "unknown person",
/// "nothing owed" and "another key signed it" apart, or that reads the store
/// differently for them.
#[tokio::test]
async fn whoever_is_not_owed_a_device_list_gets_the_same_bytes() {
    let (s, _) = node_of_one(&[voice("DEVROW-1", "a", 10)]).await;
    // Person 2's list is owed to peer 9 and held here, but this is no node of
    // person 2.
    s.set_device_list(&person(2), vec![s.ids_for(b"DEVROW-1").unwrap().1]);
    s.owe_device_list(&person(2), &person(9));
    let payload = |p: u8| {
        encode_ask(&Ask {
            person: person(p),
            seen: None,
            after: None,
        })
    };
    let mut reads = s.device_reads();
    for (peer, p) in [(9, 2), (9, 3), (8, 1), (8, 3)] {
        let (status, body, _) = serve(&s, Some(&person(peer)), &payload(p)).await;
        assert_eq!((status, body), (Status::Ok, empty_answer()), "{peer} {p}");
        let now = s.device_reads();
        assert_eq!((now.own - reads.own, now.owed - reads.owed), (1, 1));
        reads = now;
    }
    let (status, body, _) = serve(&s, None, &payload(1)).await;
    assert_eq!((status, body), (Status::Ok, empty_answer()));
    // A removed node belongs to nobody, and serves nobody.
    s.set_own_person(None);
    let (_, body, _) = serve(&s, Some(&person(9)), &payload(1)).await;
    assert_eq!(body, empty_answer());
    // A store that cannot answer is busy for any person.
    s.device_lists_unavailable(true);
    for p in [1, 3] {
        assert_eq!(
            serve(&s, Some(&person(9)), &payload(p)).await.0,
            Status::Busy
        );
    }
    let (status, _, _) = serve(&s, Some(&person(9)), b"\x01").await;
    assert_eq!(status, Status::Refused(REFUSED_MALFORMED.to_owned()));
}
