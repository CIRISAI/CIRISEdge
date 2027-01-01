//! Tests of link bring-up.
//!
//! Each test is named as a sentence and says in its doc line what it would
//! catch. Run them with `cargo test --lib -- mesh::peer`.

#![allow(clippy::many_single_char_names)] // two or three nodes named a, b, c

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::*;

/// A real wall instant (POSIX ms) the store queries decide at.
const NOW_MS: i64 = 1_700_000_000_000;
use crate::mesh::handshake::SoftStatic;
use crate::mesh::link::mem::MemNet;
use crate::mesh::link::Destination;
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::NodeRoute;

const PART: usize = 402;

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn soft(label: &str) -> Arc<SoftStatic> {
    Arc::new(SoftStatic::from_seed(&sha(label.as_bytes())))
}

/// One test node: identity, store and the route others would hold for it.
struct Tn {
    name: String,
    me: PeerRef,
    dest: [u8; 16],
    store: Arc<MemStore>,
    ident: Arc<NodeIdentity>,
    route: NodeRoute,
}

fn tn(name: &str, dest_byte: u8) -> Tn {
    tn_with_hello(
        name,
        dest_byte,
        &[format!("key:{name}"), format!("route:{name}")],
    )
}

fn tn_with_hello(name: &str, dest_byte: u8, hello: &[String]) -> Tn {
    let stat = soft(&format!("static-{name}"));
    let dest = [dest_byte; 16];
    let me = PeerRef::new(&format!("urn:test:{name}"));
    let hello: Vec<(RowId, Arc<[u8]>)> = hello
        .iter()
        .map(|s| (RowId(sha(s.as_bytes())), Arc::from(s.as_bytes())))
        .collect();
    let route = NodeRoute {
        reticulum_x25519_pubkey: [0; 32],
        reticulum_ed25519_pubkey: [0; 32],
        destination_hash: dest,
        app_name: "test".to_owned(),
        aspects: vec![],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId([0; 32]),
        statements: vec![],
    };
    let ident = Arc::new(NodeIdentity {
        me: me.clone(),
        destination: dest,
        static_key: stat,
        hello,
        announced: Announced::new(true),
    });
    Tn {
        name: name.to_owned(),
        me,
        dest,
        store: Arc::new(MemStore::new(IdRule::Sha256)),
        ident,
        route,
    }
}

/// `at` already holds the route of `of`.
fn know(at: &Tn, of: &Tn) {
    at.store.set_node_route(of.me.clone(), of.route.clone());
}

/// `at` learns the route of `of` when it applies of's route row.
fn learn(at: &Tn, of: &Tn) {
    at.store.route_on_apply(
        format!("route:{}", of.name).as_bytes(),
        of.me.clone(),
        of.route.clone(),
    );
}

fn session(t: &Tn, seed: u64) -> LinkSession {
    LinkSession::new(
        t.ident.clone(),
        SessionConfig::default(),
        StdRng::seed_from_u64(seed),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    A,
    B,
}

/// Two sessions wired by hand, with real stores answering their questions.
struct Pair {
    a: LinkSession,
    b: LinkSession,
    sa: Arc<MemStore>,
    sb: Arc<MemStore>,
    to_a: VecDeque<Vec<u8>>,
    to_b: VecDeque<Vec<u8>>,
    seen_a: Vec<SessionAction>,
    seen_b: Vec<SessionAction>,
    /// Every raw message the dialled end sent, in order.
    raw_b: Vec<Vec<u8>>,
    b_dest: [u8; 16],
}

impl Pair {
    fn new(a: &Tn, b: &Tn) -> Self {
        Self {
            a: session(a, 1),
            b: session(b, 2),
            sa: a.store.clone(),
            sb: b.store.clone(),
            to_a: VecDeque::new(),
            to_b: VecDeque::new(),
            seen_a: vec![],
            seen_b: vec![],
            raw_b: vec![],
            b_dest: b.dest,
        }
    }

    async fn feed(&mut self, side: Side, ev: SessionEvent<'_>) {
        let first = match side {
            Side::A => self.a.on(ev),
            Side::B => self.b.on(ev),
        };
        let mut work = VecDeque::from([first]);
        while let Some(batch) = work.pop_front() {
            for act in batch {
                match act {
                    SessionAction::SendRaw(m) => match side {
                        Side::A => self.to_b.push_back(m),
                        Side::B => {
                            self.raw_b.push(m.clone());
                            self.to_a.push_back(m);
                        }
                    },
                    SessionAction::AskStore(q) => {
                        let store = if side == Side::A { &self.sa } else { &self.sb };
                        let (ans, extra) = answer_query(store.as_ref(), q, NOW_MS, None).await;
                        let mut more: Vec<SessionAction> = extra
                            .into_iter()
                            .map(|t| SessionAction::Count { token: t })
                            .collect();
                        let s = if side == Side::A {
                            &mut self.a
                        } else {
                            &mut self.b
                        };
                        more.extend(s.on(SessionEvent::Store(ans)));
                        work.push_back(more);
                    }
                    other => match side {
                        Side::A => self.seen_a.push(other),
                        Side::B => self.seen_b.push(other),
                    },
                }
            }
        }
    }

    /// Up at both ends. B, the dialled end, learns the dialler from `CLNK`.
    async fn up(&mut self) {
        let bd = self.b_dest;
        self.feed(
            Side::B,
            SessionEvent::Up {
                initiator: false,
                peer_destination: None,
                part_size: PART,
                now_ms: 0,
            },
        )
        .await;
        self.feed(
            Side::A,
            SessionEvent::Up {
                initiator: true,
                peer_destination: Some(bd),
                part_size: PART,
                now_ms: 0,
            },
        )
        .await;
    }

    async fn settle(&mut self) {
        loop {
            if let Some(m) = self.to_b.pop_front() {
                self.feed(Side::B, SessionEvent::Message(&m)).await;
            } else if let Some(m) = self.to_a.pop_front() {
                self.feed(Side::A, SessionEvent::Message(&m)).await;
            } else {
                break;
            }
        }
    }

    fn seen(&self, side: Side) -> &[SessionAction] {
        if side == Side::A {
            &self.seen_a
        } else {
            &self.seen_b
        }
    }

    fn counted(&self, side: Side, token: &str) -> usize {
        self.seen(side)
            .iter()
            .filter(|a| {
                matches!(a, SessionAction::Count { token: t } | SessionAction::Refused { token: t } if *t == token)
            })
            .count()
    }
}

fn closed_with(s: &LinkSession) -> Option<&'static str> {
    match s.state() {
        LinkState::Closed { token } => Some(token),
        _ => None,
    }
}

fn have() -> Frame {
    Frame::Have {
        entries: vec![crate::mesh::frame::HaveEntry {
            id: crate::mesh::frame::StatementId([9; 32]),
            class: 2,
        }],
    }
}

fn request() -> Frame {
    Frame::Request {
        request_id: [3; 16],
        kind: 7,
        key_record: Arc::from(&b"kr"[..]),
        payload: vec![1, 2],
        proof: vec![5],
    }
}

fn delivered(p: &Pair, side: Side) -> Vec<(Option<PeerRef>, Frame)> {
    p.seen(side)
        .iter()
        .filter_map(|a| match a {
            SessionAction::Deliver { peer, frame } => Some((peer.clone(), frame.clone())),
            _ => None,
        })
        .collect()
}

/// A first-contact pair that has finished: A dialled B, both learn by Hello.
async fn first_contact() -> (Tn, Tn, Pair) {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    (a, b, p)
}

// ------------------------------------------------------------ the frame

/// Would catch a changed link-open layout: the bytes are fixed.
#[test]
fn peer_link_open_frame_has_golden_bytes_and_strict_decoding() {
    let bytes = encode_link_open(&[0x11; 16], &[0x22; 16]);
    let mut want = b"CLNK\x01".to_vec();
    want.extend_from_slice(&[0x11; 16]);
    want.extend_from_slice(&[0x22; 16]);
    assert_eq!(bytes.to_vec(), want);
    assert_eq!(decode_link_open(&bytes), Ok(([0x11; 16], [0x22; 16])));
    // Strict: short, long, wrong magic, wrong version.
    assert!(decode_link_open(&bytes[..36]).is_err());
    let mut long = bytes.to_vec();
    long.push(0);
    assert!(decode_link_open(&long).is_err());
    let mut magic = bytes;
    magic[0] ^= 1;
    assert!(decode_link_open(&magic).is_err());
    let mut ver = bytes;
    ver[4] = 2;
    assert!(decode_link_open(&ver).is_err());
}

/// Would catch a link id that is not the stated labelled hash, or that
/// ignores one of its three inputs or their order. The known answer is the
/// one minted independently for nonce 0x00.., dialler 0x10.., dialled 0x20..
#[test]
fn peer_link_id_is_the_labelled_cde_hash_with_its_known_answer() {
    let seq = |from: u8| -> [u8; 16] {
        let mut a = [0u8; 16];
        for (i, b) in a.iter_mut().enumerate() {
            *b = from + u8::try_from(i).unwrap();
        }
        a
    };
    let (n, d, e) = (seq(0x00), seq(0x10), seq(0x20));
    let id = link_id(&n, &d, &e);
    let hex = id.0.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    assert_eq!(hex, "d0032d64aff484a46b44c5a223fd2b96");
    assert_ne!(link_id(&n, &e, &d), id);
    assert_ne!(link_id(&d, &n, &e), id);
    assert_ne!(link_id(&[4; 16], &d, &e), id);
    assert_ne!(link_id(&n, &d, &[5; 16]), id);
}

// ------------------------------------------------------- bring-up, pairs

/// Would catch a first-contact link that stays unattributed at either end, a
/// promotion not counted, or frames that do not reach the other end.
#[tokio::test]
async fn peer_first_contact_attributes_both_ends_and_frames_cross() {
    let (a, b, mut p) = first_contact().await;
    assert_eq!(p.a.state(), &LinkState::Attributed { peer: b.me.clone() });
    assert_eq!(p.b.state(), &LinkState::Attributed { peer: a.me.clone() });
    assert_eq!(p.counted(Side::A, "mesh_peer_promoted"), 1);
    assert_eq!(p.counted(Side::B, "mesh_peer_promoted"), 1);
    // B was keyed unattributed first, then attributed.
    assert!(matches!(
        p.seen_b
            .iter()
            .find(|x| matches!(x, SessionAction::Ready { .. })),
        Some(SessionAction::Ready { peer: None })
    ));
    let m = p.a.seal_frame(&have()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    let m = p.b.seal_frame(&have()).unwrap();
    p.feed(Side::A, SessionEvent::Message(&m)).await;
    let m = p.b.seal_frame(&request()).unwrap();
    p.feed(Side::A, SessionEvent::Message(&m)).await;
    // Nothing was dropped as unattributed at either end.
    assert_eq!(p.counted(Side::A, "mesh_peer_unattributed_frame"), 0);
    assert_eq!(p.counted(Side::B, "mesh_peer_unattributed_frame"), 0);
    assert_eq!(delivered(&p, Side::B), vec![(Some(a.me.clone()), have())]);
    assert_eq!(
        delivered(&p, Side::A),
        vec![
            (Some(b.me.clone()), have()),
            (Some(b.me.clone()), request())
        ]
    );
}

/// A shaped link carries only cells. Once shaping is on, a bare sealed mesh
/// frame (a frame the link task queued or paced before the switch and sealed
/// after it) is refused by name, never put on the wire as a non-cell message.
/// Would catch a send path that seals a frame past the shaping task.
#[tokio::test]
async fn peer_a_shaped_session_never_seals_a_bare_frame() {
    let (_a, _b, mut p) = first_contact().await;
    assert!(p.a.seal_frame(&have()).is_ok(), "before shaping it seals");
    p.a.set_shaped(true);
    let e =
        p.a.seal_frame(&have())
            .expect_err("a shaped link seals no bare frame");
    assert_eq!(e.token(), "mesh_peer_uncelled_on_shaped");
    // The paced path's seal of a unit released after the switch is the same door.
    let e = p.a.seal_paced(&[0u8; 8]).expect_err("nor a paced unit");
    assert_eq!(e.token(), "mesh_peer_uncelled_on_shaped");
    // A cell (what the shaping task hands the link) still seals.
    assert!(p.a.seal_plain(&[0u8; 8]).is_ok());
}

/// Would catch a mutual link that promotes anyway, or one that is attributed
/// late.
#[tokio::test]
async fn peer_mutual_attributes_without_promotion() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.a.state(), &LinkState::Attributed { peer: b.me.clone() });
    assert_eq!(p.b.state(), &LinkState::Attributed { peer: a.me.clone() });
    assert_eq!(p.counted(Side::A, "mesh_peer_promoted"), 0);
    assert_eq!(p.counted(Side::B, "mesh_peer_promoted"), 0);
    // B was attributed the moment the confirmation verified.
    assert!(matches!(
        p.seen_b.iter().find(|x| matches!(x, SessionAction::Ready { .. })),
        Some(SessionAction::Ready { peer: Some(x) }) if *x == a.me
    ));
}

/// Would catch a dialler that uses a route for some other node because its
/// Hello was valid: the Hello's route is for C, not the dialled destination.
#[tokio::test]
async fn peer_a_hello_with_another_nodes_route_does_not_key_the_link() {
    let c = tn("c", 0xc3);
    let b = tn_with_hello("b", 0xb2, &["route:c".to_owned()]);
    let a = tn("a", 0xa1);
    learn(&a, &c);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(closed_with(&p.a), Some("mesh_peer_no_route_after_hello"));
    assert!(!p
        .seen_a
        .iter()
        .any(|x| matches!(x, SessionAction::Ready { .. })));
    // A held C's route, applied from the Hello, but never used it.
    assert!(matches!(
        a.store.node_route(&c.me, NOW_MS).await.unwrap(),
        crate::store_port::RouteAnswer::Usable { .. }
    ));
    // Nothing but the link-open frame ever left A.
    assert!(p.counted(Side::A, "mesh_peer_apply_admitted") >= 1);
}

/// Would catch a session that trusts the store's answer without checking the
/// route's destination hash against the dialled one.
#[tokio::test]
async fn peer_a_route_for_another_destination_is_refused_even_from_the_store() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    let mut s = session(&a, 1);
    let acts = s.on(SessionEvent::Up {
        initiator: true,
        peer_destination: Some(b.dest),
        part_size: PART,
        now_ms: 0,
    });
    assert!(matches!(acts.last(), Some(SessionAction::AskStore(_))));
    let mut wrong = b.route.clone();
    wrong.destination_hash = [0x77; 16];
    let acts = s.on(SessionEvent::Store(StoreAnswer::Resolved(Some(
        ResolvedRoute {
            peer: b.me.clone(),
            destination_hash: wrong.destination_hash,
            transit: wrong.transit_xwing_pubkey,
            stored: true,
        },
    ))));
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_route_destination_mismatch"
        }]
    ));
}

/// Would catch a stale or wrong transit key being used without notice: A
/// holds a wrong key for B, so B's answer cannot be had and nothing is
/// attributed.
#[tokio::test]
async fn peer_a_wrong_transit_key_in_the_hello_never_attributes_anything() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    let mut wrong = b.route.clone();
    wrong.transit_xwing_pubkey = Box::new(soft("some-other-key").public());
    a.store.route_on_apply(b"route:b", b.me.clone(), wrong);
    learn(&b, &a);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    let token = closed_with(&p.b).unwrap_or("");
    assert!(token.starts_with("link_hs_"), "got {token:?}");
    assert!(!p
        .seen_b
        .iter()
        .any(|x| matches!(x, SessionAction::Ready { .. })));
    assert!(!matches!(p.a.state(), LinkState::KeyedUnattributed));
    assert!(!matches!(p.b.state(), LinkState::Attributed { .. }));
}

/// Would catch a link that serves frames before it is keyed.
#[tokio::test]
async fn peer_a_frame_injected_before_keying_closes_the_link() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    // Dialled end, before the link-open frame.
    let mut p = Pair::new(&a, &b);
    p.up().await;
    let req = request().encode().unwrap();
    p.feed(Side::B, SessionEvent::Message(&req)).await;
    assert_eq!(closed_with(&p.b), Some("mesh_peer_unexpected_before_keyed"));
    // Dialling end, while it waits for the Hello.
    let mut q = Pair::new(&a, &b);
    q.feed(
        Side::A,
        SessionEvent::Up {
            initiator: true,
            peer_destination: Some(b.dest),
            part_size: PART,
            now_ms: 0,
        },
    )
    .await;
    q.feed(Side::A, SessionEvent::Message(&req)).await;
    assert_eq!(closed_with(&q.a), Some("mesh_peer_unexpected_before_keyed"));
    // A handshake part before the link-open frame.
    let mut r = Pair::new(&a, &b);
    r.up().await;
    r.feed(Side::B, SessionEvent::Message(b"CTKX\x02\x00"))
        .await;
    assert_eq!(closed_with(&r.b), Some("mesh_peer_unexpected_before_keyed"));
}

/// Would catch a keyed link that still takes plain messages.
#[tokio::test]
async fn peer_a_plain_message_after_keying_closes_the_link() {
    for plain in [
        request().encode().unwrap(),
        b"CTKX\x02\x01xx".to_vec(),
        encode_link_open(&[0; 16], &[0; 16]).to_vec(),
    ] {
        let (_a, _b, mut p) = first_contact().await;
        p.feed(Side::B, SessionEvent::Message(&plain)).await;
        assert_eq!(closed_with(&p.b), Some("mesh_peer_plain_after_keyed"));
        p.feed(Side::A, SessionEvent::Message(&plain)).await;
        assert_eq!(closed_with(&p.a), Some("mesh_peer_plain_after_keyed"));
    }
}

/// Would catch a Hello accepted at the dialled end, or twice at the
/// dialling end.
#[tokio::test]
async fn peer_a_second_plain_hello_or_one_at_the_dialled_end_closes_the_link() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    let hello = Frame::Hello {
        statements: vec![HelloStatement {
            row_id: FrameRowId(sha(b"x")),
            statement: Arc::from(&b"x"[..]),
        }],
    }
    .encode()
    .unwrap();
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.feed(Side::B, SessionEvent::Message(&hello)).await;
    assert_eq!(closed_with(&p.b), Some("mesh_peer_hello_at_dialled_end"));

    // Dialling end: the first Hello is fine, the second is not. Drive it by
    // hand so the second arrives while the first one's answer is pending
    // work done.
    let mut s = session(&a, 1);
    let _ = s.on(SessionEvent::Up {
        initiator: true,
        peer_destination: Some(b.dest),
        part_size: PART,
        now_ms: 0,
    });
    let _ = s.on(SessionEvent::Store(StoreAnswer::Resolved(None)));
    let acts = s.on(SessionEvent::Message(&hello));
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::AskStore(StoreQuery::Apply { .. })]
    ));
    let acts = s.on(SessionEvent::Store(StoreAnswer::Applied {
        tokens: vec!["mesh_peer_apply_admitted"],
    }));
    assert!(matches!(
        acts.last(),
        Some(SessionAction::AskStore(StoreQuery::Resolve { .. }))
    ));
    let acts = s.on(SessionEvent::Store(StoreAnswer::Resolved(Some(
        ResolvedRoute {
            peer: b.me.clone(),
            destination_hash: b.dest,
            transit: b.route.transit_xwing_pubkey.clone(),
            stored: true,
        },
    ))));
    assert!(acts.iter().any(|x| matches!(x, SessionAction::SendRaw(_))));
    assert_eq!(s.state(), &LinkState::Handshaking);
    let acts = s.on(SessionEvent::Message(&hello));
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_second_hello"
        }]
    ));
}

/// Would catch a dialled end that accepts a link-open frame naming a
/// destination other than the one the link layer reported.
#[tokio::test]
async fn peer_a_link_open_naming_another_dialler_closes_the_link() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    let mut s = session(&b, 2);
    let _ = s.on(SessionEvent::Up {
        initiator: false,
        peer_destination: Some(a.dest),
        part_size: PART,
        now_ms: 0,
    });
    let acts = s.on(SessionEvent::Message(&encode_link_open(
        &[1; 16],
        &[0x99; 16],
    )));
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_link_open_mismatch"
        }]
    ));
    // A malformed one is its own refusal.
    let mut s = session(&b, 2);
    let _ = s.on(SessionEvent::Up {
        initiator: false,
        peer_destination: None,
        part_size: PART,
        now_ms: 0,
    });
    let acts = s.on(SessionEvent::Message(b"CLNK\x01short"));
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_link_open_malformed"
        }]
    ));
}

/// Would catch a stranger's Have being delivered or killing the link, and a
/// stranger's one Request not being delivered, marked unattributed.
#[tokio::test]
async fn peer_unattributed_link_refuses_have_and_delivers_request_marked() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    // B never learns A's route: the link stays keyed but unattributed at B.
    learn(&a, &b);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.b.state(), &LinkState::KeyedUnattributed);
    assert_eq!(p.a.state(), &LinkState::KeyedUnattributed);
    // A hostile dialler seals a Have by hand; a real one cannot (see the
    // not-yet-attributed test).
    let m = p.a.seal_bytes(&have().encode().unwrap()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(p.counted(Side::B, "mesh_peer_unattributed_frame"), 1);
    assert!(delivered(&p, Side::B).is_empty());
    assert_eq!(p.b.state(), &LinkState::KeyedUnattributed);
    let m = p.a.seal_frame(&request()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B), vec![(None, request())]);
    // The stranger's side may answer, and may not send replication frames.
    assert_eq!(p.b.seal_frame(&have()), Err(PeerError::UnattributedFrame));
    assert!(p.b.seal_frame(&request()).is_ok());
}

/// Would catch a tampered frame that is dropped quietly instead of closing.
#[tokio::test]
async fn peer_a_tampered_sealed_frame_closes_the_link() {
    let (_a, _b, mut p) = first_contact().await;
    let mut m = p.a.seal_frame(&have()).unwrap();
    let last = m.len() - 1;
    m[last] ^= 1;
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(closed_with(&p.b), Some("seal_open_failed"));
    assert!(delivered(&p, Side::B).is_empty());
}

/// Would catch a replayed frame being delivered twice, or closing the link.
#[tokio::test]
async fn peer_a_replayed_sealed_frame_is_dropped_and_the_link_survives() {
    let (a, _b, mut p) = first_contact().await;
    let m = p.a.seal_frame(&have()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B).len(), 1);
    assert_eq!(p.counted(Side::B, "seal_replayed"), 1);
    assert_eq!(p.b.state(), &LinkState::Attributed { peer: a.me.clone() });
    let m2 = p.a.seal_frame(&have()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m2)).await;
    assert_eq!(delivered(&p, Side::B).len(), 2);
}

/// Would catch a missing deadline, or one that fires early or never fires on
/// a dialled end that hears nothing.
#[tokio::test]
async fn peer_the_handshake_deadline_closes_a_silent_link() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    for initiator in [true, false] {
        let mut s = session(if initiator { &a } else { &b }, 1);
        let _ = s.on(SessionEvent::Up {
            initiator,
            peer_destination: Some(if initiator { b.dest } else { a.dest }),
            part_size: PART,
            now_ms: 1_000,
        });
        if initiator {
            let _ = s.on(SessionEvent::Store(StoreAnswer::Resolved(None)));
        }
        assert!(s.on(SessionEvent::Tick { now_ms: 15_999 }).is_empty());
        assert_eq!(
            s.state(),
            &if initiator {
                LinkState::AwaitingHello
            } else {
                LinkState::Handshaking
            }
        );
        let acts = s.on(SessionEvent::Tick { now_ms: 16_000 });
        assert!(matches!(
            acts.as_slice(),
            [SessionAction::Close {
                token: "mesh_peer_handshake_timeout"
            }]
        ));
        assert_eq!(closed_with(&s), Some("mesh_peer_handshake_timeout"));
    }
    // A configured deadline is honoured, and a keyed link has none.
    let (_a, _b, mut p) = first_contact().await;
    assert!(p.a.on(SessionEvent::Tick { now_ms: 10_000_000 }).is_empty());
    assert!(!matches!(p.a.state(), LinkState::Closed { .. }));
}

/// Would catch Hello statements applied out of order, or outcomes lost.
#[tokio::test]
async fn peer_hello_statements_are_applied_in_order_and_each_outcome_counted() {
    let s = MemStore::new(IdRule::Sha256);
    let rows: Vec<(RowId, Arc<[u8]>)> = [&b"one"[..], b"two", b"three", b"one"]
        .iter()
        .map(|b| (RowId(sha(b)), Arc::from(*b)))
        .collect();
    let (ans, _) = answer_query(
        &s,
        StoreQuery::Apply {
            from: PeerRef::new(UNATTRIBUTED_PEER),
            rows,
        },
        NOW_MS,
        None,
    )
    .await;
    assert_eq!(
        ans,
        StoreAnswer::Applied {
            tokens: vec![
                "mesh_peer_apply_admitted",
                "mesh_peer_apply_admitted",
                "mesh_peer_apply_admitted",
                "mesh_peer_apply_already_held",
            ]
        }
    );
    let page = s.since(None, 10).await.unwrap();
    let order: Vec<_> = page.items.iter().map(|i| i.statement_id.0).collect();
    assert_eq!(order, vec![sha(b"one"), sha(b"two"), sha(b"three")]);
}

// ------------------------------------------------- bring-up, the driver

struct Dn {
    layer: Arc<crate::mesh::link::mem::MemLink>,
    stats: Arc<PeerStats>,
    ups: mpsc::Receiver<LinkUp>,
}

fn spawn_node(net: &MemNet, t: &Tn) -> Dn {
    spawn_node_with(net, t, t.store.clone(), SessionConfig::default())
}

fn spawn_node_with(net: &MemNet, t: &Tn, store: Arc<dyn StorePort>, cfg: SessionConfig) -> Dn {
    let layer = net.node(t.dest);
    let (tx, ups) = mpsc::channel(8);
    let stats = Arc::new(PeerStats::default());
    let l: Arc<dyn LinkLayer> = layer.clone();
    tokio::spawn(run_links_with(
        t.ident.clone(),
        l,
        store,
        tx,
        cfg,
        stats.clone(),
        Arc::new(crate::mesh::driver::ManualClock::with_wall(0, NOW_MS)),
    ));
    Dn { layer, stats, ups }
}

async fn next_up(d: &mut Dn) -> LinkUp {
    tokio::time::timeout(Duration::from_secs(30), d.ups.recv())
        .await
        .expect("a link was handed up in time")
        .expect("the driver is running")
}

async fn attributed(u: &mut LinkUp) -> PeerRef {
    let s = tokio::time::timeout(
        Duration::from_secs(30),
        u.state
            .wait_for(|s| matches!(s, LinkState::Attributed { .. })),
    )
    .await
    .expect("attributed in time")
    .expect("state channel open")
    .clone();
    match s {
        LinkState::Attributed { peer } => peer,
        _ => unreachable!("waited for attributed"),
    }
}

async fn recv_frame(u: &mut LinkUp) -> Inbound {
    tokio::time::timeout(Duration::from_secs(30), u.frames_in.recv())
        .await
        .expect("a frame arrived in time")
        .expect("link open")
}

async fn quiet(d: &mut Dn) -> bool {
    tokio::time::timeout(Duration::from_millis(1500), d.ups.recv())
        .await
        .is_err()
}

/// Would catch a driver that does not compose the parts: first contact over a
/// real link layer and store, frames crossing both ways.
#[tokio::test]
async fn peer_driver_first_contact_both_ways_over_the_link_layer() {
    let net = MemNet::new(1);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let (a_me, b_me, b_dest) = (a.me.clone(), b.me.clone(), b.dest);
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    assert_eq!(ua.peer, None);
    assert_eq!(attributed(&mut ua).await, b_me);
    assert_eq!(attributed(&mut ub).await, a_me);
    ua.frames_out.send(have()).await.unwrap();
    ub.frames_out.send(have()).await.unwrap();
    let got_b = recv_frame(&mut ub).await;
    let got_a = recv_frame(&mut ua).await;
    assert_eq!(
        got_b,
        Inbound {
            peer: Some(a_me),
            frame: have()
        }
    );
    assert_eq!(
        got_a,
        Inbound {
            peer: Some(b_me),
            frame: have()
        }
    );
}

/// Would catch a promotion on a link that was already mutual.
#[tokio::test]
async fn peer_driver_mutual_is_attributed_without_promotion() {
    let net = MemNet::new(2);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let (a_me, b_me, b_dest) = (a.me.clone(), b.me.clone(), b.dest);
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    assert_eq!(ua.peer, Some(b_me.clone()));
    assert_eq!(ub.peer, Some(a_me.clone()));
    assert_eq!(attributed(&mut ua).await, b_me);
    assert_eq!(attributed(&mut ub).await, a_me);
    assert_eq!(da.stats.get("mesh_peer_promoted"), 0);
    assert_eq!(db.stats.get("mesh_peer_promoted"), 0);
}

/// Would catch a driver that keys a link to a node the Hello merely carried a
/// valid route for.
#[tokio::test]
async fn peer_driver_a_hello_with_another_nodes_route_closes_the_link() {
    let net = MemNet::new(3);
    let c = tn("c", 0xc3);
    let b = tn_with_hello("b", 0xb2, &["route:c".to_owned()]);
    let a = tn("a", 0xa1);
    learn(&a, &c);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    for _ in 0..200 {
        if da.stats.get("mesh_peer_no_route_after_hello") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(da.stats.get("mesh_peer_no_route_after_hello"), 1);
    assert!(quiet(&mut da).await);
    assert!(quiet(&mut db).await);
    drop(c);
}

/// Would catch a link that attributes anyone when the dialled end's transit
/// key in its Hello is not the key it holds.
#[tokio::test]
async fn peer_driver_a_wrong_transit_key_in_the_hello_attributes_nothing() {
    let net = MemNet::new(4);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    let mut wrong = b.route.clone();
    wrong.transit_xwing_pubkey = Box::new(soft("some-other-key").public());
    a.store.route_on_apply(b"route:b", b.me.clone(), wrong);
    learn(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    for _ in 0..200 {
        if db
            .stats
            .snapshot()
            .iter()
            .any(|(k, _)| k.starts_with("link_hs_"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(db
        .stats
        .snapshot()
        .iter()
        .any(|(k, _)| k.starts_with("link_hs_")));
    assert!(quiet(&mut da).await);
    assert!(quiet(&mut db).await);
}

/// Would catch cross-talk or a mixed-up peer when one node holds two links
/// brought up at once: A and C both dial B.
#[tokio::test]
async fn peer_driver_three_nodes_two_links_each_attributed_to_the_right_peer() {
    let net = MemNet::new(5);
    let (a, b, c) = (tn("a", 0xa1), tn("b", 0xb2), tn("c", 0xc3));
    learn(&a, &b);
    learn(&c, &b);
    learn(&b, &a);
    learn(&b, &c);
    let (a_me, b_me, c_me, b_dest) = (a.me.clone(), b.me.clone(), c.me.clone(), b.dest);
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    let mut dc = spawn_node(&net, &c);
    let to_b = Destination { hash: b_dest };
    let (r1, r2) = tokio::join!(da.layer.dial(&to_b), dc.layer.dial(&to_b));
    r1.unwrap();
    r2.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut uc = next_up(&mut dc).await;
    let mut ub1 = next_up(&mut db).await;
    let mut ub2 = next_up(&mut db).await;
    assert_eq!(attributed(&mut ua).await, b_me);
    assert_eq!(attributed(&mut uc).await, b_me);
    let p1 = attributed(&mut ub1).await;
    let p2 = attributed(&mut ub2).await;
    assert_ne!(p1, p2);
    let (mut for_a, mut for_c) = if p1 == a_me { (ub1, ub2) } else { (ub2, ub1) };
    assert_eq!(attributed(&mut for_a).await, a_me);
    assert_eq!(attributed(&mut for_c).await, c_me);
    // Each end sends one frame; each lands only on its own link.
    ua.frames_out.send(have()).await.unwrap();
    uc.frames_out.send(request()).await.unwrap();
    for_a.frames_out.send(request()).await.unwrap();
    for_c.frames_out.send(have()).await.unwrap();
    assert_eq!(
        recv_frame(&mut for_a).await,
        Inbound {
            peer: Some(a_me),
            frame: have()
        }
    );
    assert_eq!(
        recv_frame(&mut for_c).await,
        Inbound {
            peer: Some(c_me),
            frame: request()
        }
    );
    assert_eq!(recv_frame(&mut ua).await.frame, request());
    assert_eq!(recv_frame(&mut uc).await.frame, have());
    assert!(for_a.frames_in.try_recv().is_err());
    assert!(for_c.frames_in.try_recv().is_err());
}

/// Would catch a dialler that lets row frames be sealed before the far end can
/// accept them, and one that waits forever for a promotion that never comes.
#[tokio::test]
async fn peer_dialler_cannot_send_rows_until_promoted_and_times_out_if_never() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    // B cannot admit A's route, so it never promotes.
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.a.state(), &LinkState::KeyedUnattributed);
    assert_eq!(p.a.seal_frame(&have()), Err(PeerError::NotYetAttributed));
    assert_eq!(
        PeerError::NotYetAttributed.token(),
        "mesh_peer_not_yet_attributed"
    );
    assert!(p.a.seal_frame(&request()).is_ok());
    assert!(p.a.on(SessionEvent::Tick { now_ms: 14_999 }).is_empty());
    let acts = p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_promotion_timeout"
        }]
    ));
    // And on the happy path the same frame seals once promoted.
    let (_a, _b, mut q) = first_contact().await;
    assert!(q.a.seal_frame(&have()).is_ok());
}

/// The same node, unannounced: it sends no plain Hello.
fn unannounced(mut t: Tn) -> Tn {
    let mut id = (*t.ident).clone();
    id.announced = Announced::new(false);
    t.ident = Arc::new(id);
    t
}

/// Would catch an unannounced node that hands its rows to a dialler before
/// the link is keyed, or one that can no longer be keyed by a dialler that
/// holds its route.
#[tokio::test]
async fn peer_an_unannounced_node_sends_no_row_before_keying_and_still_keys_a_dialler_with_its_route(
) {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    know(&a, &b);
    know(&b, &a);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    // Up at the dialled end sent nothing at all.
    assert!(p.raw_b.is_empty());
    p.settle().await;
    assert_eq!(p.a.state(), &LinkState::Attributed { peer: b.me.clone() });
    assert_eq!(p.b.state(), &LinkState::Attributed { peer: a.me.clone() });
    // No raw message of B's carries a plain Hello or a row's bytes. The
    // sealed Hello after attribution is the last message and is sealed.
    for m in &p.raw_b {
        assert!(!m.starts_with(b"CMHL"), "plain hello");
        assert!(!m.windows(5).any(|w| w == b"key:b" || w == b"route"));
    }
    // The sealed Hello reached A's store.
    let applied = ["mesh_peer_apply_admitted", "mesh_peer_apply_already_held"]
        .iter()
        .map(|t| p.counted(Side::A, t))
        .sum::<usize>();
    assert_eq!(applied, 2, "A applied B's two rows from the sealed Hello");
}

/// Would catch a dialler with no route being handed one: it learns nothing
/// and closes at the handshake deadline.
#[tokio::test]
async fn peer_a_dialler_without_the_route_gets_nothing_from_an_unannounced_node() {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    learn(&a, &b);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert!(p.raw_b.is_empty());
    assert_eq!(p.a.state(), &LinkState::AwaitingHello);
    let acts = p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    assert!(matches!(
        acts.as_slice(),
        [SessionAction::Close {
            token: "mesh_peer_handshake_timeout"
        }]
    ));
}

/// A store whose `apply` of one row never returns.
struct Gate {
    inner: Arc<MemStore>,
    stuck_prefix: &'static [u8],
}

#[async_trait::async_trait]
impl StorePort for Gate {
    async fn put(&self, s: Arc<[u8]>, o: Option<RowId>) -> Result<PutOutcome, PortError> {
        self.inner.put(s, o).await
    }
    async fn apply(&self, from: &PeerRef, s: Arc<[u8]>, o: RowId) -> Result<PutOutcome, PortError> {
        if s.starts_with(self.stuck_prefix) {
            std::future::pending::<()>().await;
        }
        self.inner.apply(from, s, o).await
    }
    async fn get(
        &self,
        id: &crate::store_port::StatementId,
    ) -> Result<Option<crate::store_port::Statement>, PortError> {
        self.inner.get(id).await
    }
    async fn has(&self, id: &crate::store_port::StatementId) -> Result<bool, PortError> {
        self.inner.has(id).await
    }
    async fn statements_of(
        &self,
        row: &RowId,
    ) -> Result<Vec<crate::store_port::StatementId>, PortError> {
        self.inner.statements_of(row).await
    }
    async fn since(
        &self,
        c: Option<crate::store_port::Cursor>,
        l: usize,
    ) -> Result<crate::store_port::Page, PortError> {
        self.inner.since(c, l).await
    }
    async fn held_reason(
        &self,
        row: &RowId,
    ) -> Result<Option<crate::store_port::WaitKind>, PortError> {
        self.inner.held_reason(row).await
    }
    async fn may_receive(
        &self,
        p: &PeerRef,
        id: &crate::store_port::StatementId,
    ) -> Result<crate::store_port::MayReceive, PortError> {
        self.inner.may_receive(p, id).await
    }
    async fn audience(
        &self,
        id: &crate::store_port::StatementId,
    ) -> Result<Option<crate::store_port::Audience>, PortError> {
        self.inner.audience(id).await
    }
    async fn id_of(
        &self,
        b: &[u8],
    ) -> Result<Option<(crate::store_port::StatementId, RowId)>, PortError> {
        self.inner.id_of(b).await
    }
    async fn node_route(
        &self,
        n: &PeerRef,
        at_ms: i64,
    ) -> Result<crate::store_port::RouteAnswer, PortError> {
        self.inner.node_route(n, at_ms).await
    }
    async fn transit_key(
        &self,
        n: &PeerRef,
        route: &RowId,
    ) -> Result<crate::store_port::TransitKey, PortError> {
        self.inner.transit_key(n, route).await
    }
    async fn may_show_address(
        &self,
        peer: &PeerRef,
    ) -> Result<crate::store_port::MayShow, PortError> {
        self.inner.may_show_address(peer).await
    }
    async fn blob_plan(&self, row: &RowId) -> Result<crate::store_port::PlanStep, PortError> {
        self.inner.blob_plan(row).await
    }
    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<crate::store_port::ChunkEntry>, PortError> {
        self.inner.plan_chunks(row, from_seq, limit).await
    }
    async fn holders_of(&self, row: &RowId) -> Result<crate::store_port::Holders, PortError> {
        self.inner.holders_of(row).await
    }
    async fn has_blobs(
        &self,
        row: &RowId,
        ids: &[crate::store_port::BlobId],
    ) -> Result<Vec<bool>, PortError> {
        self.inner.has_blobs(row, ids).await
    }
    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &crate::store_port::BlobId,
    ) -> Result<crate::store_port::MayServe, PortError> {
        self.inner.may_serve_blob(peer, row, id).await
    }
    async fn get_blob(
        &self,
        id: &crate::store_port::BlobId,
    ) -> Result<Option<Arc<[u8]>>, PortError> {
        self.inner.get_blob(id).await
    }
    async fn adopt_blobs(
        &self,
        row: &RowId,
        items: &[crate::store_port::AdoptItem],
    ) -> Result<Vec<crate::store_port::AdoptOutcome>, PortError> {
        self.inner.adopt_blobs(row, items).await
    }
    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        self.inner.owed_blobs(after, limit, max_size).await
    }
    async fn read_plain(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<crate::store_port::ReadAnswer, PortError> {
        self.inner.read_plain(row, viewer, offset, len).await
    }
    async fn begin_blob(
        &self,
        ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<crate::store_port::BlobWriter, crate::store_port::RefusalName>, PortError>
    {
        self.inner.begin_blob(ctx, declared_len).await
    }
    async fn write_part(
        &self,
        w: crate::store_port::BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<crate::store_port::WriteOutcome, PortError> {
        self.inner.write_part(w, seq, plaintext).await
    }
    async fn finish_blob(
        &self,
        w: crate::store_port::BlobWriter,
    ) -> Result<Result<crate::store_port::Published, crate::store_port::RefusalName>, PortError>
    {
        self.inner.finish_blob(w).await
    }
    async fn abort_blob(&self, w: crate::store_port::BlobWriter) -> Result<(), PortError> {
        self.inner.abort_blob(w).await
    }
    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.inner.received_by(row).await
    }
    async fn node_at(
        &self,
        d: &[u8; 16],
        at_ms: i64,
    ) -> Result<crate::store_port::NodeAtAnswer, PortError> {
        self.inner.node_at(d, at_ms).await
    }
    async fn routes_changed_since(
        &self,
        c: Option<crate::store_port::Cursor>,
        l: usize,
    ) -> Result<(Vec<PeerRef>, Option<crate::store_port::Cursor>), PortError> {
        self.inner.routes_changed_since(c, l).await
    }
}

/// Would catch an event loop that waits on one link: B's task for A is stuck
/// in the store, A floods it until its queue is full and B closes that link,
/// and C's link to B comes up and carries a frame all the while.
#[tokio::test]
async fn peer_driver_a_stuck_link_does_not_delay_another_and_a_full_queue_closes_it() {
    let net = MemNet::new(9);
    let (a, b, c) = (tn("a", 0xa1), tn("b", 0xb2), tn("c", 0xc3));
    know(&a, &b);
    know(&b, &a);
    know(&c, &b);
    know(&b, &c);
    let gate: Arc<dyn StorePort> = Arc::new(Gate {
        inner: b.store.clone(),
        stuck_prefix: b"key:a",
    });
    let cfg = SessionConfig {
        link_queue: 16,
        ..SessionConfig::default()
    };
    let b_dest = b.dest;
    let (a_me, c_me) = (a.me.clone(), c.me.clone());
    let mut db = spawn_node_with(&net, &b, gate, cfg);
    let mut da = spawn_node(&net, &a);
    let mut dc = spawn_node(&net, &c);
    let to_b = Destination { hash: b_dest };
    da.layer.dial(&to_b).await.unwrap();
    let ua = next_up(&mut da).await;
    // B's task for A is now stuck applying A's sealed Hello. Flood it.
    for _ in 0..40 {
        let _ = ua.frames_out.send(have()).await;
    }
    dc.layer.dial(&to_b).await.unwrap();
    let mut uc = next_up(&mut dc).await;
    let mut ub_c = loop {
        let u = next_up(&mut db).await;
        if u.destination == Some(dc.layer.own_destination()) {
            break u;
        }
    };
    assert_eq!(attributed(&mut uc).await.to_string(), b.me.to_string());
    assert_eq!(attributed(&mut ub_c).await, c_me);
    uc.frames_out.send(have()).await.unwrap();
    assert_eq!(recv_frame(&mut ub_c).await.peer, Some(c_me));
    for _ in 0..200 {
        if db.stats.get("mesh_peer_link_backlogged") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(db.stats.get("mesh_peer_link_backlogged"), 1);
    let _ = a_me;
}

/// Would catch a Hello that grew: it is exactly the node's hello set, and the
/// accord rows are not in it.
#[tokio::test]
async fn peer_the_hello_is_exactly_the_hello_set_and_carries_no_accord_row() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    b.store.set_accord(&[b"accord:halt", b"accord:notify"]);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    let expect = Frame::Hello {
        statements: b
            .ident
            .hello
            .iter()
            .map(|(r, s)| HelloStatement {
                row_id: FrameRowId(r.0),
                statement: s.clone(),
            })
            .collect(),
    }
    .encode()
    .unwrap();
    assert_eq!(p.raw_b, vec![expect]);
}

fn accord_row(n: u8) -> Frame {
    Frame::Row {
        row_id: crate::mesh::frame::RowId([n; 32]),
        statement_id: crate::mesh::frame::StatementId([n; 32]),
        statement: Arc::from(vec![n; 4]),
    }
}

/// Would catch an unattributed link that cannot carry accord rows, one that
/// lets a Have through, or one that carries an unbounded number: rows go
/// both ways, bounded, and only until the first Have.
#[tokio::test]
async fn peer_an_unattributed_link_carries_accord_rows_both_ways_bounded() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    // B never learned A: B is keyed unattributed, and A waits on promotion.
    assert_eq!(p.b.state(), &LinkState::KeyedUnattributed);
    let m = p.a.seal_frame(&accord_row(1)).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B), vec![(None, accord_row(1))]);
    let m = p.b.seal_frame(&accord_row(2)).unwrap();
    p.feed(Side::A, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::A), vec![(None, accord_row(2))]);
    // A Have closes the window: later rows are dropped and counted.
    let hv = p.a.seal_bytes(&have().encode().unwrap()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&hv)).await;
    let m = p.a.seal_frame(&accord_row(3)).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B).len(), 1);
    assert!(p.counted(Side::B, "mesh_peer_unattributed_frame") >= 2);
    // The bound: past the cap an unattributed end refuses to seal more rows.
    let (c, d) = (tn("c", 0xc1), tn("d", 0xd2));
    learn(&c, &d);
    let mut q = Pair::new(&c, &d);
    q.up().await;
    q.settle().await;
    let mut sealed = 0;
    for n in 0..80u8 {
        if q.b.seal_frame(&accord_row(n)).is_ok() {
            sealed += 1;
        }
    }
    assert_eq!(sealed, crate::mesh::accord::MAX_ACCORD_STATEMENTS);
}

/// Would catch an accord set that goes on the link's stream while the first
/// Have goes on the Channel: the Have passes it, the far end's window for the
/// set is closed by then, and the set is dropped there though the sender takes
/// it for handed over. The reader of the streams is not run here, so what goes
/// on one is seen not to come. Rows behind the first Have go on the stream.
#[tokio::test]
async fn peer_the_accord_set_goes_before_the_first_have_and_on_no_stream() {
    use crate::mesh::streams::frames::TOKEN_FRAME_OUT;
    let net = MemNet::new(83);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    // The peer has said that it reads streams, as it has by the time the
    // second link of a crossing is kept and handed its set.
    let port = ua
        .streams
        .as_ref()
        .expect("the layer carries streams")
        .port
        .clone();
    port.set_peer_reads();
    assert!(port.may_open(), "a stream could be opened now");

    for f in [accord_row(1), accord_object(2), have(), accord_row(3)] {
        ua.frames_out.send(f).await.unwrap();
    }
    for want in [accord_row(1), accord_object(2), have()] {
        assert_eq!(recv_frame(&mut ub).await.frame, want);
    }
    assert!(wait_count(&da, TOKEN_FRAME_OUT, 1).await);
    assert_eq!(da.stats.get(TOKEN_FRAME_OUT), 1, "the row behind the Have");
}

async fn media_in(u: &mut LinkUp) -> Vec<u8> {
    let m = u.media.as_mut().expect("the layer carries datagrams");
    tokio::time::timeout(Duration::from_secs(10), m.inbound.recv())
        .await
        .expect("a datagram arrived in time")
        .expect("the queue is open")
        .bytes
}

/// Would catch a media gate that opens before attribution, stays shut after
/// a promotion, or a datagram that does not cross: first contact is shut
/// until the promotion, then datagrams flow both ways on the shared seal.
#[tokio::test]
async fn peer_media_gate_is_shut_until_the_promotion_then_datagrams_cross() {
    use crate::mesh::media::MediaSendError;
    let net = MemNet::new(21);
    // Each hop takes a while, so the promotion round trip is not over when
    // the keyed link is handed up.
    net.delay_ms(40..=40);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    // First contact: keyed and not attributed, so the gate is shut.
    assert_eq!(ua.peer, None);
    assert_eq!(
        ua.media.as_ref().unwrap().port.try_send(b"early"),
        Err(MediaSendError::NotReady)
    );
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    // Promoted: open at both ends, on the re-keyed shared seal.
    ua.media.as_ref().unwrap().port.try_send(b"from-a").unwrap();
    ub.media.as_ref().unwrap().port.try_send(b"from-b").unwrap();
    assert_eq!(media_in(&mut ub).await, b"from-a");
    assert_eq!(media_in(&mut ua).await, b"from-b");
}

/// Would catch a promoted link that forgets the transcript it had before
/// (#1175: a request the far end signed just before it read the promotion
/// message carries that one), one that keeps a transcript before it was
/// keyed, and two ends that disagree on either.
#[tokio::test]
async fn peer_a_promoted_link_keeps_the_transcript_it_had_before_at_both_ends() {
    let net = MemNet::new(23);
    net.delay_ms(40..=40);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    // First contact, keyed: a transcript, and none before it yet.
    let first = (*ua.transcript.borrow()).expect("keyed");
    assert_eq!(*ua.earlier_transcript.borrow(), None);
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    for u in [&mut ua, &mut ub] {
        for _ in 0..200 {
            if u.earlier_transcript.borrow().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let now_a = (*ua.transcript.borrow()).expect("keyed");
    let now_b = (*ub.transcript.borrow()).expect("keyed");
    assert_ne!(now_a, first, "the promotion rewrote the transcript");
    assert_eq!(now_a, now_b, "both ends agree on the promoted one");
    assert_eq!(*ua.earlier_transcript.borrow(), Some(first));
    assert_eq!(*ub.earlier_transcript.borrow(), Some(first));
}

/// Would catch a mutual link whose gate is not opened at attribution, and a
/// closed link whose port still sends.
#[tokio::test]
async fn peer_media_gate_opens_at_mutual_attribution_and_shuts_at_close() {
    use crate::mesh::media::{GateState, MediaSendError};
    let net = MemNet::new(22);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    let port = ua.media.as_ref().unwrap().port.clone();
    assert_eq!(port.gate().state(), GateState::Open);
    port.try_send(b"one").unwrap();
    assert_eq!(media_in(&mut ub).await, b"one");
    da.layer.close(ua.link).await;
    for _ in 0..200 {
        if port.gate().state() == GateState::Closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(port.gate().state(), GateState::Closed);
    assert!(matches!(
        port.try_send(b"late"),
        Err(MediaSendError::NotReady | MediaSendError::Closed)
    ));
}

fn spawn_node_admit(net: &MemNet, t: &Tn, admit: crate::mesh::admit::AdmitConfig) -> Dn {
    let layer = net.node(t.dest);
    let (tx, ups) = mpsc::channel(8);
    let stats = Arc::new(PeerStats::default());
    let l: Arc<dyn LinkLayer> = layer.clone();
    let st: Arc<dyn StorePort> = t.store.clone();
    tokio::spawn(run_links_full(
        t.ident.clone(),
        l,
        st,
        tx,
        SessionConfig::default(),
        stats.clone(),
        RunOptions {
            wall: Arc::new(crate::mesh::driver::ManualClock::with_wall(0, NOW_MS)),
            notes: None,
            shutdown: None,
            events: None,
            datagrams: None,
            streams: None,
            admit: Some(admit),
            direct: None,
            anchors: None,
            pacing: None,
            shape: None,
            planes: None,
            onion: None,
            quiet: None,
            strangers: None,
        },
    ));
    Dn { layer, stats, ups }
}

async fn counted(d: &Dn, token: &str) -> bool {
    for _ in 0..120 {
        if d.stats.get(token) > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// Would catch a raw-link table with no cap: past `max_raw_links` the oldest
/// raw link is closed and counted.
#[tokio::test]
async fn peer_admission_closes_the_oldest_raw_link_past_the_cap() {
    use crate::mesh::admit::{AdmitConfig, TOKEN_RAW_FULL};
    let net = MemNet::new(31);
    let b = tn("b", 0xb2);
    let db = spawn_node_admit(
        &net,
        &b,
        AdmitConfig {
            max_raw_links: 2,
            ..AdmitConfig::default()
        },
    );
    let mut bare = vec![];
    for i in 0..3u8 {
        let x = net.node([0x40 + i; 16]);
        x.dial(&Destination { hash: b.dest }).await.unwrap();
        bare.push(x);
    }
    assert!(counted(&db, TOKEN_RAW_FULL).await);
    assert_eq!(db.stats.get(TOKEN_RAW_FULL), 1);
}

/// Would catch a keyed but unattributed link that lives for ever: it closes
/// at its lifetime, by name.
#[tokio::test]
async fn peer_admission_closes_an_unattributed_link_at_its_lifetime() {
    use crate::mesh::admit::{AdmitConfig, TOKEN_UNATTRIBUTED_TTL};
    let net = MemNet::new(32);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    // B never learns A: the link stays keyed and unattributed at B.
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let db = spawn_node_admit(
        &net,
        &b,
        AdmitConfig {
            unattributed_ttl_ms: 600,
            ..AdmitConfig::default()
        },
    );
    da.layer.dial(&Destination { hash: b_dest }).await.unwrap();
    let ua = next_up(&mut da).await;
    assert!(counted(&db, TOKEN_UNATTRIBUTED_TTL).await);
    // The dialler sees its link go.
    let mut ua = ua;
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        while ua.frames_in.recv().await.is_some() {}
    })
    .await;
    assert!(closed.is_ok());
}

/// Would catch a proven key that is never charged: with one handshake per
/// window allowed, the second is closed by name after it verifies.
#[tokio::test]
async fn peer_admission_charges_the_proven_key_not_the_claimed_one() {
    use crate::mesh::admit::{AdmitConfig, TOKEN_KEY_WINDOW};
    let net = MemNet::new(33);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let b_dest = b.dest;
    let mut da = spawn_node(&net, &a);
    let db = spawn_node_admit(
        &net,
        &b,
        AdmitConfig {
            per_stranger_key: 1,
            per_standing_key: 1,
            window_ms: 600_000,
            ..AdmitConfig::default()
        },
    );
    let to_b = Destination { hash: b_dest };
    let l1 = da.layer.dial(&to_b).await.unwrap();
    let mut u1 = next_up(&mut da).await;
    attributed(&mut u1).await;
    da.layer.close(l1).await;
    da.layer.dial(&to_b).await.unwrap();
    assert!(counted(&db, TOKEN_KEY_WINDOW).await);
    assert_eq!(db.stats.get(TOKEN_KEY_WINDOW), 1);
}

// ------------------------------------------------ a layer with a test seam

use std::sync::atomic::{AtomicUsize, Ordering as AtOrd};
use std::sync::Mutex as StdMutex;

use crate::mesh::link::mem::MemLink;
use crate::mesh::link::{Datagram, DatagramError};

/// A link layer over a [`MemLink`] with a seam: scripted send errors, a part
/// size the test sets, the length of every message sent, injected events and
/// datagrams, and a record of the direct answers.
struct Seam {
    inner: Arc<MemLink>,
    errors: StdMutex<VecDeque<LinkError>>,
    skip_sends: AtomicUsize,
    part: AtomicUsize,
    sent_lens: StdMutex<Vec<usize>>,
    answers: StdMutex<Vec<(LinkHandle, bool)>>,
    inject: mpsc::Sender<LinkEvent>,
    inject_rx: StdMutex<Option<mpsc::Receiver<LinkEvent>>>,
    inject_dg: mpsc::Sender<Datagram>,
    inject_dg_rx: StdMutex<Option<mpsc::Receiver<Datagram>>>,
}

impl Seam {
    fn new(inner: Arc<MemLink>) -> Arc<Self> {
        let (inject, inject_rx) = mpsc::channel(64);
        let (inject_dg, inject_dg_rx) = mpsc::channel(64);
        Arc::new(Self {
            inner,
            errors: StdMutex::new(VecDeque::new()),
            skip_sends: AtomicUsize::new(0),
            part: AtomicUsize::new(0),
            sent_lens: StdMutex::new(Vec::new()),
            answers: StdMutex::new(Vec::new()),
            inject,
            inject_rx: StdMutex::new(Some(inject_rx)),
            inject_dg,
            inject_dg_rx: StdMutex::new(Some(inject_dg_rx)),
        })
    }

    /// Fail the next sends with these errors, after `skip` sends have gone.
    fn script(&self, skip: usize, errs: Vec<LinkError>) {
        self.skip_sends.store(skip, AtOrd::SeqCst);
        *self.errors.lock().unwrap() = errs.into();
    }

    fn sent(&self) -> Vec<usize> {
        self.sent_lens.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl LinkLayer for Seam {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        let skip = self.skip_sends.load(AtOrd::SeqCst);
        if skip > 0 {
            self.skip_sends.store(skip - 1, AtOrd::SeqCst);
        } else if let Some(e) = self.errors.lock().unwrap().pop_front() {
            return Err(e);
        }
        self.sent_lens.lock().unwrap().push(bytes.len());
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        match self.part.load(AtOrd::SeqCst) {
            0 => self.inner.part_size(link),
            n => n,
        }
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        let mut inner = self.inner.take_events()?;
        let (tx, rx) = mpsc::channel(4096);
        let mut injected = self.inject_rx.lock().unwrap().take()?;
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    e = inner.recv() => e,
                    e = injected.recv() => e,
                };
                match ev {
                    Some(e) => {
                        if tx.send(e).await.is_err() {
                            return;
                        }
                    }
                    None => return,
                }
            }
        });
        Some(rx)
    }
    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> {
        self.inner.datagram_mtu(link)
    }
    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        self.inner.try_send_datagram(link, bytes)
    }
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        let mut inner = self.inner.take_datagrams()?;
        let (tx, rx) = mpsc::channel(4096);
        let mut injected = self.inject_dg_rx.lock().unwrap().take()?;
        tokio::spawn(async move {
            loop {
                let d = tokio::select! {
                    d = inner.recv() => d,
                    d = injected.recv() => d,
                };
                match d {
                    Some(d) => {
                        if tx.send(d).await.is_err() {
                            return;
                        }
                    }
                    None => return,
                }
            }
        });
        Some(rx)
    }
    async fn answer_direct(
        &self,
        link: LinkHandle,
        accept: crate::mesh::link::DirectAnswer,
    ) -> Result<(), LinkError> {
        let accept = accept == crate::mesh::link::DirectAnswer::Accept;
        self.answers.lock().unwrap().push((link, accept));
        Ok(())
    }
}

fn spawn_on(layer: &Arc<Seam>, t: &Tn) -> Dn {
    spawn_counted(layer, t, PeerStats::default())
}

fn spawn_counted(layer: &Arc<Seam>, t: &Tn, stats: PeerStats) -> Dn {
    let (tx, ups) = mpsc::channel(8);
    let stats = Arc::new(stats);
    let l: Arc<dyn LinkLayer> = layer.clone();
    let st: Arc<dyn StorePort> = t.store.clone();
    tokio::spawn(run_links_with(
        t.ident.clone(),
        l,
        st,
        tx,
        SessionConfig::default(),
        stats.clone(),
        Arc::new(crate::mesh::driver::ManualClock::with_wall(0, NOW_MS)),
    ));
    Dn {
        layer: layer.inner.clone(),
        stats,
        ups,
    }
}

async fn wait_count(d: &Dn, token: &str, at_least: u64) -> bool {
    for _ in 0..200 {
        if d.stats.get(token) >= at_least {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// Would catch a send that treats a path change like a closed link: the
/// first two sends of A fail with `PathChanged`, are sent again whole, and
/// the link still comes up attributed.
#[tokio::test]
async fn peer_a_path_changed_send_is_sent_again_and_the_link_comes_up() {
    let net = MemNet::new(61);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let sa = Seam::new(net.node(a.dest));
    sa.script(0, vec![LinkError::PathChanged, LinkError::PathChanged]);
    let mut da = spawn_on(&sa, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    assert_eq!(da.stats.get("link_path_changed"), 2);
    assert_eq!(da.stats.get("mesh_peer_path_changed_exhausted"), 0);
}

/// Would catch a path that never settles being resent for ever: past the
/// limit the link is closed, counted.
#[tokio::test]
async fn peer_a_path_that_keeps_changing_closes_the_link_after_the_resends() {
    let net = MemNet::new(62);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let sa = Seam::new(net.node(a.dest));
    sa.script(0, vec![LinkError::PathChanged; 20]);
    let da = spawn_on(&sa, &a);
    let _db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    assert!(wait_count(&da, "mesh_peer_path_changed_exhausted", 1).await);
    assert_eq!(da.stats.get("link_path_changed"), u64::from(MAX_RESENDS));
}

/// Would catch a stalled send that ends the link: the stall guard decides,
/// so the link stays attributed and the next frame still crosses.
#[tokio::test]
async fn peer_a_stalled_send_is_counted_and_the_link_lives() {
    let net = MemNet::new(63);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let sa = Seam::new(net.node(a.dest));
    let mut da = spawn_on(&sa, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    sa.script(0, vec![LinkError::SendStalled]);
    ua.frames_out.send(have()).await.unwrap();
    assert!(wait_count(&da, "link_send_stalled", 1).await);
    assert!(matches!(
        ua.state.borrow().clone(),
        LinkState::Attributed { .. }
    ));
    ua.frames_out.send(have()).await.unwrap();
    assert_eq!(recv_frame(&mut ub).await.frame, have());
}

/// A frame goes out in the moment in which the node is suspended. Would catch a link that
/// books that as a refusal, which the host is shown as one, though nobody refused anything;
/// and one that stays up.
#[tokio::test]
async fn peer_a_send_while_suspended_ends_the_link_and_is_no_refusal() {
    let net = MemNet::new(1132);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let clock = crate::mesh::driver::ManualClock::with_wall(0, NOW_MS);
    let rec = Arc::new(crate::mesh::metrics::Recorder::new(Arc::new(clock)));
    let sa = Seam::new(net.node(a.dest));
    let mut da = spawn_counted(&sa, &a, PeerStats::with_recorder(Arc::clone(&rec)));
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    sa.script(0, vec![LinkError::Suspended]);
    ua.frames_out.send(have()).await.unwrap();
    // The far end sees the link close.
    let closed = async { while ub.frames_in.recv().await.is_some() {} };
    let closed = tokio::time::timeout(Duration::from_secs(10), closed).await;
    assert!(closed.is_ok());
    assert_eq!(da.stats.get("link_suspended"), 1);
    assert!(
        rec.refusal_totals().is_empty(),
        "{:?}",
        rec.refusal_totals()
    );
}

/// Would catch a closed link left half open, and an unknown failure that
/// leaves the link up: `Closed` ends the task; any other error closes the
/// link, counted by its token.
#[tokio::test]
async fn peer_a_layer_failure_closes_the_link_and_is_counted() {
    let net = MemNet::new(64);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let sa = Seam::new(net.node(a.dest));
    let mut da = spawn_on(&sa, &a);
    let mut db = spawn_node(&net, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    sa.script(0, vec![LinkError::Layer("boom".to_owned())]);
    ua.frames_out.send(have()).await.unwrap();
    assert!(wait_count(&da, "link_layer_failure", 1).await);
    // The far end sees the link close.
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        while ub.frames_in.recv().await.is_some() {}
    })
    .await;
    assert!(closed.is_ok());
}

/// Would catch a proposal left to time out, a datagram or data for an
/// unknown link dropped without a count.
#[tokio::test]
async fn peer_unknown_links_and_direct_proposals_are_answered_and_counted() {
    let net = MemNet::new(65);
    let a = tn("a", 0xa1);
    let sa = Seam::new(net.node(a.dest));
    let da = spawn_on(&sa, &a);
    sa.inject
        .send(LinkEvent::Data {
            link: LinkHandle(999),
            bytes: vec![1, 2, 3],
        })
        .await
        .unwrap();
    sa.inject_dg
        .send(Datagram {
            link: LinkHandle(998),
            seq: 1,
            bytes: vec![9],
        })
        .await
        .unwrap();
    sa.inject
        .send(LinkEvent::DirectRequested {
            link: LinkHandle(997),
        })
        .await
        .unwrap();
    assert!(wait_count(&da, "mesh_peer_data_unknown_link", 1).await);
    assert!(wait_count(&da, "mesh_peer_datagram_unknown_link", 1).await);
    assert!(wait_count(&da, "mesh_peer_direct_declined", 1).await);
    assert_eq!(*sa.answers.lock().unwrap(), vec![(LinkHandle(997), false)]);
}

/// Would catch a part size read once at `Up`: the dialled end's layer drops
/// its part size after the link is keyed, and the promotion message it sends
/// after that is cut to the new size.
#[tokio::test]
async fn peer_the_part_size_is_read_afresh_so_a_promotion_follows_a_drop() {
    let net = MemNet::new(66);
    net.delay_ms(40..=40);
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let sb = Seam::new(net.node(b.dest));
    let mut da = spawn_node(&net, &a);
    let mut db = spawn_on(&sb, &b);
    da.layer.dial(&Destination { hash: b.dest }).await.unwrap();
    let mut ua = next_up(&mut da).await;
    // The dialler is keyed and the promotion is still in flight.
    let before = sb.sent().len();
    sb.part.store(150, AtOrd::SeqCst);
    let mut ub = next_up(&mut db).await;
    attributed(&mut ua).await;
    attributed(&mut ub).await;
    let after: Vec<usize> = sb.sent()[before..].to_vec();
    assert!(!after.is_empty(), "the promotion went out after the drop");
    // A sealed part is the part plus the seal's overhead.
    let cap = 150 + crate::mesh::seal::SEAL_FRAME_OVERHEAD;
    assert!(after.iter().all(|n| *n <= cap), "{after:?} over {cap}");
}

fn accord_object(n: u8) -> Frame {
    Frame::Object {
        object_id: crate::mesh::frame::ObjectId([n; 32]),
        statements: vec![Arc::from(vec![n; 4])],
    }
}

/// Would catch a stranger who can make an unattributed end take more than the
/// window's bound of objects, or one that lets an object through after the
/// window closed: eight objects pass, the ninth is dropped and counted, and a
/// Have closes the window for objects too.
#[tokio::test]
async fn peer_an_unattributed_link_takes_at_most_eight_accord_objects_and_only_in_the_window() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.b.state(), &LinkState::KeyedUnattributed);
    let mut sent = 0;
    for n in 0..12u8 {
        if let Ok(m) = p.a.seal_frame(&accord_object(n)) {
            sent += 1;
            p.feed(Side::B, SessionEvent::Message(&m)).await;
        }
    }
    // The sender refuses past the bound, and the receiver would too.
    assert_eq!(sent, MAX_ACCORD_OBJECTS);
    assert_eq!(delivered(&p, Side::B).len(), MAX_ACCORD_OBJECTS);
    // Forge a ninth past the sender's own bound: the receiver drops it.
    let ninth = p.a.seal_bytes(&accord_object(9).encode().unwrap()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&ninth)).await;
    assert_eq!(delivered(&p, Side::B).len(), MAX_ACCORD_OBJECTS);
    assert!(p.counted(Side::B, "mesh_peer_unattributed_frame") >= 1);
    // After the first Have, no object passes.
    let hv = p.a.seal_bytes(&have().encode().unwrap()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&hv)).await;
    let late =
        p.a.seal_bytes(&accord_object(10).encode().unwrap())
            .unwrap();
    p.feed(Side::B, SessionEvent::Message(&late)).await;
    assert_eq!(delivered(&p, Side::B).len(), MAX_ACCORD_OBJECTS);
}

/// Known answer of the shaping link-open: v1's fields, version 2, one plane
/// byte. v1's own vector is unchanged.
#[test]
fn peer_link_open_v2_has_a_plane_byte_and_v1_is_unchanged() {
    let v2 = encode_link_open_v2(&[0x11; 16], &[0x22; 16], PLANE_IDENTITY);
    let mut want = Vec::new();
    want.extend_from_slice(b"CLNK");
    want.push(0x02);
    want.extend_from_slice(&[0x11; 16]);
    want.extend_from_slice(&[0x22; 16]);
    want.push(0x00);
    assert_eq!(v2.to_vec(), want);
    assert_eq!(v2.len(), 38);
    assert_eq!(
        decode_link_open_any(&v2),
        Ok(([0x11; 16], [0x22; 16], Some(0)))
    );
    let v1 = encode_link_open(&[0x11; 16], &[0x22; 16]);
    assert_eq!(v1.len(), 37);
    assert_eq!(v1[4], 0x01);
    assert_eq!(
        decode_link_open_any(&v1),
        Ok(([0x11; 16], [0x22; 16], None))
    );
    // v1's strict decoder still refuses a v2 frame, and v2 refuses bad shapes.
    assert!(decode_link_open(&v2).is_err());
    assert!(decode_link_open_any(&v2[..37]).is_err());
    let mut bad = v2;
    bad[4] = 0x03;
    assert!(decode_link_open_any(&bad).is_err());
}

/// Would catch a media-plane link that carries a frame it should not: the
/// plane is the dialler's choice and both ends read it. It carries call frames
/// and the four replication frames (the node sends those only after the far end
/// said it carries them); any other frame is refused on send and refused
/// (counted, link kept) on receive.
#[tokio::test]
async fn peer_a_media_plane_link_carries_call_frames_only() {
    let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let mut p = Pair::new(&a, &b);
    p.a.set_plane(PLANE_MEDIA);
    p.up().await;
    p.settle().await;
    assert_eq!(p.a.plane(), PLANE_MEDIA);
    assert_eq!(p.b.plane(), PLANE_MEDIA);
    assert_eq!(p.b.peer_plane(), Some(PLANE_MEDIA));
    assert_eq!(p.a.state(), &LinkState::Attributed { peer: b.me.clone() });
    // Sending: a call frame goes, anything else is refused by name.
    let call = Frame::Call {
        bytes: vec![1, 2, 3],
    };
    let m = p.a.seal_frame(&call).unwrap();
    let object = Frame::Object {
        object_id: crate::mesh::frame::ObjectId([3; 32]),
        statements: vec![Arc::from(vec![1u8])],
    };
    assert_eq!(
        p.a.seal_frame(&object).unwrap_err().token(),
        TOKEN_MEDIA_PLANE_FRAME
    );
    assert!(p.a.seal_frame(&have()).is_ok(), "a replication frame goes");
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B), vec![(Some(a.me.clone()), call)]);
    // Receiving: a frame the sender should not have sent is refused, counted,
    // and the link lives.
    let rogue = p.a.seal_plain(&object.encode().unwrap()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&rogue)).await;
    assert_eq!(p.counted(Side::B, TOKEN_MEDIA_PLANE_FRAME), 1);
    assert_eq!(p.b.state(), &LinkState::Attributed { peer: a.me.clone() });
    assert_eq!(delivered(&p, Side::B).len(), 1);
}

/// Would catch an identity link read as a media link: a v1 link-open (no
/// plane byte) is the identity plane at the dialled end.
#[tokio::test]
async fn peer_a_v1_link_open_is_the_identity_plane() {
    let (a, b, p) = first_contact().await;
    let _ = (a, b);
    assert_eq!(p.a.plane(), PLANE_IDENTITY);
    assert_eq!(p.b.plane(), PLANE_IDENTITY);
    assert_eq!(p.b.peer_plane(), None);
}

/// Would catch a bare onion frame that closes the link: on a link that is not
/// shaped the session hands it to the onion wire (which refuses it by name)
/// and the link stays up and still carries frames.
#[tokio::test]
async fn peer_a_bare_onion_frame_is_handed_to_the_onion_wire_and_the_link_stays_up() {
    let (a, _b, mut p) = first_contact().await;
    let mut bare = b"CONP".to_vec();
    bare.extend_from_slice(&[7u8; 64]);
    let m = p.a.seal_plain(&bare).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert!(p
        .seen(Side::B)
        .iter()
        .any(|x| matches!(x, SessionAction::Onion(b) if *b == bare)));
    assert!(matches!(p.b.state(), LinkState::Attributed { .. }));
    // The link still carries a frame.
    let m = p.a.seal_frame(&have()).unwrap();
    p.feed(Side::B, SessionEvent::Message(&m)).await;
    assert_eq!(delivered(&p, Side::B), vec![(Some(a.me.clone()), have())]);
}

/// Would catch a media dial that closes before keying telling the dial policy
/// its identity dial is over: the dialled destination is claimed for the media
/// plane, the raw link closes at once, and no `RawClosed` note is sent; the
/// same close of an identity dial does send one.
#[tokio::test]
async fn peer_only_an_identity_dial_that_closes_before_keying_sends_raw_closed() {
    for (media, expect_note) in [(true, false), (false, true)] {
        let net = MemNet::new(77);
        let (a, b) = (tn("a", 0xa1), tn("b", 0xb2));
        learn(&a, &b);
        learn(&b, &a);
        let layer = net.node(a.dest);
        let _other = net.node(b.dest);
        let (tx, _ups) = mpsc::channel(8);
        let (note_tx, mut notes) = mpsc::channel(8);
        let claims: PlaneClaims = Arc::default();
        if media {
            claims.lock().unwrap().insert(b.dest, PLANE_MEDIA);
        }
        let l: Arc<dyn LinkLayer> = layer.clone();
        let st: Arc<dyn StorePort> = a.store.clone();
        tokio::spawn(run_links_full(
            a.ident.clone(),
            l,
            st,
            tx,
            SessionConfig::default(),
            Arc::new(PeerStats::default()),
            RunOptions {
                wall: Arc::new(crate::mesh::driver::ManualClock::with_wall(0, NOW_MS)),
                notes: Some(note_tx),
                shutdown: None,
                events: None,
                datagrams: None,
                streams: None,
                admit: None,
                direct: None,
                anchors: None,
                pacing: None,
                shape: None,
                planes: Some(claims),
                onion: None,
                quiet: None,
                strangers: None,
            },
        ));
        let link = layer
            .dial(&Destination { hash: b.dest })
            .await
            .expect("dialled");
        layer.close(link).await;
        let got = tokio::time::timeout(Duration::from_millis(600), async {
            loop {
                if let Some(LinkNote::RawClosed { .. }) = notes.recv().await {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert_eq!(got, expect_note, "media dial: {media}");
    }
}

/// Would catch a silent handshake deadline: with an unannounced dialled end
/// and a dialler holding no route, the dialler names "no route" and the
/// dialled end names "dialler silent" (it saw the link-open, no part came).
#[tokio::test]
async fn peer_a_handshake_timeout_between_unannounced_strangers_names_its_cause_at_each_end() {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.a.state(), &LinkState::AwaitingHello);
    assert_eq!(p.a.close_cause(), None);
    p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    p.b.on(SessionEvent::Tick { now_ms: 15_000 });
    assert_eq!(p.a.close_cause(), Some(TOKEN_TIMEOUT_NO_ROUTE));
    assert_eq!(p.b.close_cause(), Some(TOKEN_TIMEOUT_DIALLER_SILENT));
    assert_eq!(closed_with(&p.a), Some("mesh_peer_handshake_timeout"));
    assert_eq!(closed_with(&p.b), Some("mesh_peer_handshake_timeout"));
}

/// Catches a "no route" claim made while the route question is still out: a
/// slow store proves nothing, so no cause is named.
#[tokio::test]
async fn peer_a_handshake_timeout_with_the_route_question_unanswered_names_no_cause() {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    let mut p = Pair::new(&a, &b);
    let bd = p.b_dest;
    // Up at the dialler, with its store question left unanswered.
    let acts = p.a.on(SessionEvent::Up {
        initiator: true,
        peer_destination: Some(bd),
        part_size: PART,
        now_ms: 0,
    });
    assert!(acts.iter().any(|x| matches!(x, SessionAction::AskStore(_))));
    p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    assert_eq!(closed_with(&p.a), Some("mesh_peer_handshake_timeout"));
    assert_eq!(p.a.close_cause(), None);
}

/// The case behind the bounded hold: an ANNOUNCED dialled end whose hello set
/// does not encode (here: past the frame's statement limit) sends nothing at
/// first dial, and the dialler, which holds no route and was handed no Hello,
/// ends with the proven no-route cause. A hold that only a store change could
/// end would wedge an announced peer, so the hold is bounded (dialler rule 9).
#[tokio::test]
async fn peer_an_announced_dialled_end_with_an_unencodable_hello_leaves_the_dialler_with_no_route()
{
    let names: Vec<String> = (0..40).map(|n| format!("row:{n}")).collect();
    let (a, b) = (tn("a", 0xa1), tn_with_hello("b", 0xb2, &names));
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.counted(Side::B, "mesh_peer_hello_unencodable"), 1);
    assert!(
        p.raw_b.is_empty(),
        "nothing was sent although B is announced"
    );
    p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    assert_eq!(p.a.close_cause(), Some(TOKEN_TIMEOUT_NO_ROUTE));
}

/// An announced dialled end with an EMPTY hello set (a Hello frame carries
/// one to 32 statements) is in the same case: it sends nothing, counts
/// `mesh_peer_hello_unencodable`, and its dialler ends with the no-route cause.
#[tokio::test]
async fn peer_an_announced_dialled_end_with_an_empty_hello_set_is_silent_the_same_way() {
    let (a, b) = (tn("a", 0xa1), tn_with_hello("b", 0xb2, &[]));
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    assert_eq!(p.counted(Side::B, "mesh_peer_hello_unencodable"), 1);
    p.a.on(SessionEvent::Tick { now_ms: 15_000 });
    assert_eq!(p.a.close_cause(), Some(TOKEN_TIMEOUT_NO_ROUTE));
}

/// Catches a cause that depends on which end's deadline fires first: when the
/// far end closes the link first, the dialler's state still says why it could
/// not start, and the dialled end's says its dialler never did. No tick has
/// reached either end since Up (the closer was faster than the tick), so the
/// time of the close must come with the close.
#[tokio::test]
async fn peer_the_cause_is_named_at_both_ends_when_the_far_end_closes_first() {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    p.a.on(SessionEvent::Closed { now_ms: 9_000 });
    p.b.on(SessionEvent::Closed { now_ms: 9_000 });
    assert_eq!(p.a.close_cause(), Some(TOKEN_TIMEOUT_NO_ROUTE));
    assert_eq!(p.b.close_cause(), Some(TOKEN_TIMEOUT_DIALLER_SILENT));
}

/// Catches a cause claimed on an early close: a far end that goes away after
/// a moment proves nothing about its Hello.
#[tokio::test]
async fn peer_an_early_close_of_an_unkeyed_link_names_no_cause() {
    let (a, b) = (tn("a", 0xa1), unannounced(tn("b", 0xb2)));
    let mut p = Pair::new(&a, &b);
    p.up().await;
    p.settle().await;
    p.a.on(SessionEvent::Closed { now_ms: 1_000 });
    p.b.on(SessionEvent::Closed { now_ms: 1_000 });
    assert_eq!(p.a.close_cause(), None);
    assert_eq!(p.b.close_cause(), None);
}
