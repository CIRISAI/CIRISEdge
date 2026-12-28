//! PERSON_ROWS: the wire, the page rules and the handler, against a store
//! that pages the way the engine does.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;

use super::*;
use crate::mesh::frame::{Frame, MAX_OPAQUE_PAYLOAD};
use crate::store_port::{PersonWork, StorePort};

const OWNER_FAMILY: &str = "ownership:responsible_party:node:v1";
const OCCURRENCE_FAMILY: &str = "identity:occurrence";
const KEY_FAMILY: &str = "key:record";

fn ident(n: u8) -> String {
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([n; 32])
    )
}

fn sid(n: u16) -> StatementId {
    let mut b = [0u8; 32];
    b[..2].copy_from_slice(&n.to_be_bytes());
    StatementId(b)
}

fn row(n: u8, family: &str, class: u8, ids: &[u16]) -> PersonRowOut {
    PersonRowOut {
        row: RowId([n; 32]),
        family: Arc::from(family),
        statements: ids.iter().map(|i| sid(*i)).collect(),
        class,
    }
}

/// A store that pages as the engine does: `limit` counts statement ids, a page
/// is cut on a row boundary, a lone row over the limit comes back alone, and
/// `next` is the last row of a full page.
struct Fake {
    rows: Mutex<Vec<PersonRowOut>>,
    asked: Mutex<Vec<(u32, Option<RowId>)>>,
    reads: AtomicU64,
}

impl Fake {
    fn new(rows: Vec<PersonRowOut>) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(rows),
            asked: Mutex::new(Vec::new()),
            reads: AtomicU64::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl StorePort for Fake {
    async fn person_rows(
        &self,
        _identity: &str,
        _peer: &PeerRef,
        limit: u32,
        cursor: Option<&RowId>,
    ) -> Result<PersonPage, PortError> {
        self.asked.lock().unwrap().push((limit, cursor.copied()));
        let limit = limit as usize;
        let mut all = self.rows.lock().unwrap().clone();
        all.sort_by_key(|r| r.row);
        let mut out: Vec<PersonRowOut> = Vec::new();
        let mut total = 0usize;
        let mut cut = false;
        for r in all
            .into_iter()
            .filter(|r| cursor.is_none_or(|c| r.row > *c))
        {
            if !out.is_empty() && total + r.statements.len() > limit {
                cut = true;
                break;
            }
            total += r.statements.len();
            out.push(r);
            if total >= limit {
                cut = true;
                break;
            }
        }
        let next = if cut { out.last().map(|r| r.row) } else { None };
        let reads = 1 + u32::try_from(out.len()).unwrap();
        self.reads.fetch_add(u64::from(reads), Ordering::Relaxed);
        Ok(PersonPage {
            rows: out,
            next,
            work: PersonWork {
                store_reads: reads,
                candidates: 0,
            },
        })
    }
}

fn counted() -> (CountFn, Arc<Mutex<Vec<&'static str>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&log);
    (Arc::new(move |t| l.lock().unwrap().push(t)), log)
}

fn peer() -> PeerRef {
    PeerRef::new(&ident(9))
}

/// A reachable person: an owner binding, an occurrence, and the key record.
fn reachable_rows() -> Vec<PersonRowOut> {
    vec![
        row(1, KEY_FAMILY, 0, &[1]),
        row(2, OWNER_FAMILY, 0, &[2]),
        row(3, OCCURRENCE_FAMILY, 0, &[3]),
    ]
}

async fn ask(h: &PersonRowsHandler, identity: &str, cursor: Option<&WireCursor>) -> Answer {
    let (st, body) = h.serve(&peer(), &encode_request(identity, cursor)).await;
    assert_eq!(st, Status::Ok);
    decode_answer(&body).expect("an answer")
}

#[test]
fn the_person_rows_request_is_the_cde_of_identity_and_cursor() {
    let c = WireCursor {
        row: Some([7; 32]),
        last_sid: Some([8; 32]),
    };
    let bytes = encode_request(&ident(1), Some(&c));
    let want = cde::encode(&Value::Array(vec![
        Value::Text(ident(1)),
        Value::Array(vec![Value::Bytes(vec![7; 32]), Value::Bytes(vec![8; 32])]),
    ]));
    assert_eq!(bytes, want);
    assert_eq!(decode_request(&bytes), Some((ident(1), Some(c))));
    // A cursor with a null row and a last id is a cursor (a lone oversize row
    // that is the very first).
    let c2 = WireCursor {
        row: None,
        last_sid: Some([8; 32]),
    };
    assert_eq!(
        decode_request(&encode_request(&ident(1), Some(&c2))),
        Some((ident(1), Some(c2)))
    );
}

#[test]
fn the_first_page_request_carries_a_null_cursor() {
    let bytes = encode_request(&ident(1), None);
    assert_eq!(
        bytes,
        cde::encode(&Value::Array(vec![Value::Text(ident(1)), Value::Null]))
    );
    assert_eq!(decode_request(&bytes), Some((ident(1), None)));
}

#[tokio::test]
async fn a_malformed_person_rows_request_is_refused_by_name() {
    let fake = Fake::new(reachable_rows());
    let (count, log) = counted();
    let h = PersonRowsHandler::new(fake.clone(), count);
    let bad = [
        // not an identity reference
        encode_request("alice", None),
        // a wrong shape
        cde::encode(&Value::Array(vec![Value::Text(ident(1))])),
        cde::encode(&Value::Text(ident(1))),
        // a cursor of the wrong shape
        cde::encode(&Value::Array(vec![
            Value::Text(ident(1)),
            Value::Array(vec![Value::Bytes(vec![1; 31]), Value::Null]),
        ])),
        cde::encode(&Value::Array(vec![Value::Text(ident(1)), Value::Uint(4)])),
        b"not cde".to_vec(),
    ];
    for p in bad {
        let (st, body) = h.serve(&peer(), &p).await;
        assert_eq!(st, Status::Refused(REFUSED_MALFORMED.to_owned()));
        assert!(body.is_empty());
    }
    assert_eq!(log.lock().unwrap().len(), 6);
    assert!(log.lock().unwrap().iter().all(|t| *t == TOKEN_MALFORMED));
    assert_eq!(fake.calls(), 0, "the store is not asked");
}

/// The largest entry count whose answer the frame encoder takes.
fn largest_answer() -> usize {
    let fits = |n: usize| {
        let a = Answer {
            entries: (0..n)
                .map(|i| (sid(u16::try_from(i).unwrap()), 2))
                .collect(),
            next: Some(WireCursor {
                row: Some([0xff; 32]),
                last_sid: Some([0xff; 32]),
            }),
        };
        Frame::Response {
            request_id: [0; 16],
            status: Status::Ok,
            payload: encode_answer(&a),
        }
        .encode()
        .is_ok()
    };
    let mut n = 1;
    while fits(n + 1) {
        n += 1;
    }
    n
}

#[test]
fn a_page_of_192_entries_and_a_row_id_cursor_fits_the_opaque_payload_cap() {
    let max = largest_answer();
    assert_eq!(
        max, 225,
        "the computed limit under the {MAX_OPAQUE_PAYLOAD}-byte cap"
    );
    assert!(
        PERSON_ROWS_PAGE + 33 <= max,
        "192 leaves 33 entries of margin"
    );
    // One more breaks the frame encoder.
    let over = Answer {
        entries: (0..=max)
            .map(|i| (sid(u16::try_from(i).unwrap()), 2))
            .collect(),
        next: Some(WireCursor {
            row: Some([0xff; 32]),
            last_sid: Some([0xff; 32]),
        }),
    };
    assert!(Frame::Response {
        request_id: [0; 16],
        status: Status::Ok,
        payload: encode_answer(&over),
    }
    .encode()
    .is_err());
}

#[test]
fn entries_are_flattened_from_each_rows_statement_ids_with_its_class() {
    let page = PersonPage {
        rows: vec![
            row(1, KEY_FAMILY, 0, &[1, 2]),
            row(2, OWNER_FAMILY, 1, &[3]),
        ],
        next: None,
        work: PersonWork::default(),
    };
    let a = answer_of(&page, None);
    assert_eq!(
        a.entries,
        vec![(sid(1), 0), (sid(2), 0), (sid(3), 1)],
        "a row with several voices gives several entries"
    );
}

fn big_row(n: u8, count: u16) -> PersonRowOut {
    row(n, OWNER_FAMILY, 0, &(1..=count).collect::<Vec<_>>())
}

#[test]
fn the_wire_cursor_is_the_row_cursor_and_the_last_statement_id_sent() {
    let page = PersonPage {
        rows: vec![big_row(5, 500)],
        next: Some(RowId([5; 32])),
        work: PersonWork::default(),
    };
    let asked = WireCursor {
        row: Some([4; 32]),
        last_sid: None,
    };
    let a = answer_of(&page, Some(&asked));
    assert_eq!(a.entries.len(), PERSON_ROWS_PAGE);
    assert_eq!(
        a.next,
        Some(WireCursor {
            row: Some([4; 32]),
            last_sid: Some(sid(192).0),
        }),
        "the same row cursor, so the store is asked for the same row again"
    );
}

#[test]
fn an_ordinary_page_passes_persists_cursor_with_a_null_last_sid() {
    let page = PersonPage {
        rows: vec![row(1, KEY_FAMILY, 0, &[1]), row(2, OWNER_FAMILY, 0, &[2])],
        next: Some(RowId([2; 32])),
        work: PersonWork::default(),
    };
    let a = answer_of(&page, None);
    assert_eq!(
        a.next,
        Some(WireCursor {
            row: Some([2; 32]),
            last_sid: None
        })
    );
    let done = PersonPage { next: None, ..page };
    assert_eq!(answer_of(&done, None).next, None);
}

#[test]
fn a_last_sid_at_the_rows_end_moves_to_the_next_row() {
    // The row's greatest id is 116; the fetch has sent everything.
    let page = PersonPage {
        rows: vec![big_row(5, 116)],
        next: Some(RowId([5; 32])),
        work: PersonWork::default(),
    };
    let asked = WireCursor {
        row: Some([4; 32]),
        last_sid: Some(sid(116).0),
    };
    let a = answer_of(&page, Some(&asked));
    assert!(a.entries.is_empty());
    assert_eq!(
        a.next,
        Some(WireCursor {
            row: Some([5; 32]),
            last_sid: None
        }),
        "the next request starts after the row"
    );
}

#[test]
fn a_row_that_shrinks_under_the_cap_mid_fetch_sends_only_ids_after_last_sid() {
    // 500 ids when the fetch began; now 100 plus a later row.
    let page = PersonPage {
        rows: vec![big_row(5, 100), row(6, KEY_FAMILY, 0, &[900])],
        next: None,
        work: PersonWork::default(),
    };
    let asked = WireCursor {
        row: Some([4; 32]),
        last_sid: Some(sid(60).0),
    };
    let a = answer_of(&page, Some(&asked));
    let ids: Vec<u16> = a
        .entries
        .iter()
        .map(|(i, _)| u16::from_be_bytes([i.0[0], i.0[1]]))
        .collect();
    let mut want: Vec<u16> = (61..=100).collect();
    want.push(900);
    assert_eq!(
        ids, want,
        "ids after the last one, then every later row whole"
    );
    assert_eq!(a.next, None);
}

#[tokio::test]
async fn the_handler_clamps_a_larger_asked_limit_to_the_page() {
    // The wire has no limit member; whatever the asker puts in the payload
    // beyond the two members is refused, and every store call carries 192.
    let fake = Fake::new(reachable_rows());
    let (count, _) = counted();
    let h = PersonRowsHandler::new(fake.clone(), count);
    let _ = ask(&h, &ident(1), None).await;
    let extra = cde::encode(&Value::Array(vec![
        Value::Text(ident(1)),
        Value::Null,
        Value::Uint(10_000),
    ]));
    let (st, _) = h.serve(&peer(), &extra).await;
    assert_eq!(st, Status::Refused(REFUSED_MALFORMED.to_owned()));
    for (limit, _) in fake.asked.lock().unwrap().iter() {
        assert_eq!(*limit, 192);
    }
}

#[tokio::test]
async fn the_answer_carries_ids_and_classes_and_no_row_bytes() {
    let fake = Fake::new(reachable_rows());
    let (count, log) = counted();
    let h = PersonRowsHandler::new(fake, count);
    let (st, body) = h.serve(&peer(), &encode_request(&ident(1), None)).await;
    assert_eq!(st, Status::Ok);
    // Exactly [entries, next]: three 36-byte entries and a null.
    let Value::Array(a) = cde::decode(&body).unwrap() else {
        panic!("an array")
    };
    assert_eq!(a.len(), 2);
    let Value::Array(es) = &a[0] else {
        panic!("entries")
    };
    assert_eq!(es.len(), 3);
    for e in es {
        let Value::Array(p) = e else {
            panic!("an entry")
        };
        assert!(matches!(p.as_slice(), [Value::Bytes(b), Value::Uint(_)] if b.len() == 32));
    }
    assert_eq!(a[1], Value::Null);
    assert_eq!(*log.lock().unwrap(), vec![TOKEN_SERVED]);
}

#[tokio::test]
async fn a_first_page_without_an_owner_binding_and_a_route_answers_empty() {
    // A key record alone is never paged to a requester who cannot reach the
    // person.
    for rows in [
        vec![row(1, KEY_FAMILY, 0, &[1])],
        vec![row(1, KEY_FAMILY, 0, &[1]), row(2, OWNER_FAMILY, 0, &[2])],
        vec![
            row(1, KEY_FAMILY, 0, &[1]),
            row(3, OCCURRENCE_FAMILY, 0, &[3]),
        ],
    ] {
        let fake = Fake::new(rows);
        let (count, _) = counted();
        let h = PersonRowsHandler::new(fake, count);
        let a = ask(&h, &ident(1), None).await;
        assert!(a.entries.is_empty() && a.next.is_none());
    }
}

#[tokio::test]
async fn a_self_only_person_and_a_nonexistent_identity_cannot_be_told_apart() {
    // For a stranger the store hands back no row of a self-only identity, so
    // both stores answer a page with no rows. One handler serves both.
    let unknown = Fake::new(Vec::new());
    let self_only = Fake::new(Vec::new());
    let (count_a, log_a) = counted();
    let (count_b, log_b) = counted();
    let ha = PersonRowsHandler::new(unknown.clone(), count_a);
    let hb = PersonRowsHandler::new(self_only.clone(), count_b);
    let pa = encode_request(&ident(1), None);
    let pb = encode_request(&ident(2), None);
    let ra = ha.serve(&peer(), &pa).await;
    let rb = hb.serve(&peer(), &pb).await;
    assert_eq!(ra, rb, "byte-identical responses");
    assert_eq!(
        *log_a.lock().unwrap(),
        *log_b.lock().unwrap(),
        "same token deltas"
    );
    assert_eq!(
        unknown.reads.load(Ordering::Relaxed),
        self_only.reads.load(Ordering::Relaxed),
        "equal store reads: the handler adds no branch that costs one more"
    );
    assert_eq!(unknown.calls(), self_only.calls());
    assert_eq!(unknown.calls(), 1, "one store call each");
}

/// Take every answer of a fetch the way an asker does, calling `between`
/// after each answer with its number.
async fn drain(
    h: &PersonRowsHandler,
    identity: &str,
    mut between: impl FnMut(usize),
) -> Vec<Answer> {
    let mut out = Vec::new();
    let mut cursor: Option<WireCursor> = None;
    for n in 0..40 {
        let a = ask(h, identity, cursor.as_ref()).await;
        let next = a.next;
        out.push(a);
        between(n);
        match next {
            None => return out,
            Some(c) => cursor = Some(c),
        }
    }
    panic!("a fetch that never ends");
}

fn ids_of(a: &Answer) -> Vec<u16> {
    a.entries
        .iter()
        .map(|(i, _)| u16::from_be_bytes([i.0[0], i.0[1]]))
        .collect()
}

fn person_with_big_row(count: u16) -> Vec<PersonRowOut> {
    vec![
        row(1, KEY_FAMILY, 0, &[2000]),
        row(2, OCCURRENCE_FAMILY, 0, &[2001]),
        big_row(3, count),
        row(4, OWNER_FAMILY, 0, &[2002]),
    ]
}

#[tokio::test]
async fn a_500_signer_row_arrives_whole_over_three_answers() {
    let fake = Fake::new(person_with_big_row(500));
    let (count, _) = counted();
    let h = PersonRowsHandler::new(fake.clone(), count);
    let answers = drain(&h, &ident(1), |_| {}).await;
    // The big row's chunks are the 192 + 192 + 116 answers.
    let chunks: Vec<Vec<u16>> = answers
        .iter()
        .map(ids_of)
        .filter(|v| v.iter().any(|i| *i <= 500))
        .collect();
    assert_eq!(
        chunks.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![192, 192, 116]
    );
    // Ascending, each strictly after the one before, nothing twice, nothing
    // lost.
    let flat: Vec<u16> = chunks.concat();
    assert_eq!(flat, (1..=500).collect::<Vec<_>>());
    let all: Vec<u16> = answers.iter().flat_map(ids_of).collect();
    let mut sorted = all.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "no id twice");
    assert_eq!(all.len(), 503);
    // The store was asked for the same row again for each chunk after the
    // first: the cursor repeats while the last id moves.
    let cursors: Vec<Option<RowId>> = fake.asked.lock().unwrap().iter().map(|(_, c)| *c).collect();
    assert!(cursors.windows(2).any(|w| w[0] == w[1]));
}

#[tokio::test]
async fn a_cosigner_admitted_mid_fetch_is_neither_skipped_nor_repeated_above_the_last_id() {
    let fake = Fake::new(person_with_big_row(500));
    let (count, _) = counted();
    let h = PersonRowsHandler::new(fake.clone(), count);
    // After the first chunk (ids 1..=192) a cosigner with id 300 is admitted:
    // above the last id sent, so a later answer carries it, once.
    let f = fake.clone();
    let answers = drain(&h, &ident(1), move |n| {
        if n == 1 {
            let mut rows = f.rows.lock().unwrap();
            let big = rows.iter_mut().find(|r| r.row == RowId([3; 32])).unwrap();
            big.statements.push(StatementId({
                let mut b = [0u8; 32];
                b[..2].copy_from_slice(&300u16.to_be_bytes());
                b[2] = 1;
                b
            }));
            big.statements.sort();
        }
    })
    .await;
    let all: Vec<StatementId> = answers
        .iter()
        .flat_map(|a| a.entries.iter().map(|(i, _)| *i))
        .collect();
    let late = {
        let mut b = [0u8; 32];
        b[..2].copy_from_slice(&300u16.to_be_bytes());
        b[2] = 1;
        StatementId(b)
    };
    assert_eq!(all.iter().filter(|i| **i == late).count(), 1, "sent once");
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "no id twice");
}

#[tokio::test]
async fn a_cosigner_admitted_below_the_last_id_is_not_in_a_later_answer() {
    let fake = Fake::new(person_with_big_row(500));
    let (count, _) = counted();
    let h = PersonRowsHandler::new(fake.clone(), count);
    // After the second chunk (last id 384) an id 10 (+1 in the last byte, so
    // it sorts just after sid(10)) is admitted: below the last id, so this
    // fetch has passed its place. It reaches the asker by ordinary
    // replication.
    let low = {
        let mut b = [0u8; 32];
        b[..2].copy_from_slice(&10u16.to_be_bytes());
        b[2] = 1;
        StatementId(b)
    };
    let f = fake.clone();
    let answers = drain(&h, &ident(1), move |n| {
        if n == 2 {
            let mut rows = f.rows.lock().unwrap();
            let big = rows.iter_mut().find(|r| r.row == RowId([3; 32])).unwrap();
            big.statements.push(low);
            big.statements.sort();
        }
    })
    .await;
    let all: Vec<StatementId> = answers
        .iter()
        .flat_map(|a| a.entries.iter().map(|(i, _)| *i))
        .collect();
    assert!(!all.contains(&low), "not carried by this fetch");
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "no id twice");
}

#[test]
fn offers_wait_for_a_session_and_expire_after_a_minute() {
    let book = OfferBook::new();
    let p = PeerRef::new(&ident(3));
    assert!(!book.has_session(&p));
    assert_eq!(book.offer(&p, &[(sid(1), 0), (sid(2), 1)], 1_000), 2);
    // A session that starts a little later is given what waited.
    let _rx = book.session_up(&p);
    assert!(book.has_session(&p));
    assert_eq!(book.take(&p, 30_000), vec![(sid(1), 0), (sid(2), 1)]);
    assert!(book.take(&p, 30_000).is_empty());
    book.session_down(&p);
    assert!(!book.has_session(&p));
    // Ids that waited past the minute are dropped.
    assert_eq!(book.offer(&p, &[(sid(3), 0)], 1_000), 1);
    assert!(book.take(&p, 1_000 + OFFER_OWED_MS + 1).is_empty());
}

#[test]
fn the_offer_book_is_bounded() {
    let book = OfferBook::new();
    let p = PeerRef::new(&ident(3));
    let many: Vec<(StatementId, u8)> = (0..u16::try_from(OFFER_QUEUE_MAX + 10).unwrap())
        .map(|i| (sid(i), 2))
        .collect();
    assert_eq!(book.offer(&p, &many, 0), OFFER_QUEUE_MAX);
}

/// Would catch a fetch that offers ids to nobody, or throws away ids for a
/// session that is about to start: with no session and no keyed link there is
/// nowhere to offer (the fetch ends `NoSession`); a keyed link that is not
/// yet attributed keeps them; a running session takes them now.
#[test]
fn a_fetch_with_no_session_and_no_link_ends_no_session_and_an_unattributed_link_keeps_the_ids() {
    assert_eq!(offerable(false, false), Offerable::Nowhere);
    assert_eq!(offerable(false, true), Offerable::Owed);
    assert_eq!(offerable(true, false), Offerable::Running);
    assert_eq!(offerable(true, true), Offerable::Running);
}

/// What a node asked for is remembered for as long as it runs, bounded,
/// oldest out: the ids its fetches offered (whether or not a session took
/// them) and the identities it fetched.
#[test]
fn the_book_remembers_what_the_node_asked_for_bounded_oldest_out() {
    let book = OfferBook::new();
    let peer = PeerRef::new(&ident(1));
    assert!(!book.was_offered(&sid(1)));
    assert!(!book.asked_about(&ident(2)));
    book.offer(&peer, &[(sid(1), 0)], 0);
    book.ask_about(&ident(2));
    book.ask_about("");
    assert!(!book.asked_about(""));
    // Taken by a session, or past its owed time: still asked for.
    assert_eq!(book.take(&peer, OFFER_OWED_MS + 1).len(), 0);
    assert!(book.was_offered(&sid(1)));
    assert!(book.asked_about(&ident(2)));
    let many: Vec<(StatementId, u8)> = (0..ASKED_IDS_MAX)
        .map(|n| {
            let mut b = [0xffu8; 32];
            b[..8].copy_from_slice(&(n as u64).to_be_bytes());
            (StatementId(b), 0)
        })
        .collect();
    book.offer(&peer, &many, 0);
    assert!(!book.was_offered(&sid(1)), "the oldest id is forgotten");
    assert!(book.was_offered(&many[ASKED_IDS_MAX - 1].0));
    for n in 0..ASKED_PEOPLE_MAX {
        book.ask_about(&format!("urn:asked{n}"));
    }
    assert!(
        !book.asked_about(&ident(2)),
        "the oldest identity is forgotten"
    );
    assert!(book.asked_about(&format!("urn:asked{}", ASKED_PEOPLE_MAX - 1)));
}
