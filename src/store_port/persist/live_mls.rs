//! The MLS verbs against a REAL engine on a temporary SQLite file. The room
//! is the one the engine founds (`founded_room`); its only member is the node,
//! whose key is therefore the node key: the place to prove that edge refuses
//! to sign with it. The second half of the file (`World`) is a room of two
//! member keys that are not the store's node key, over which Commits stand,
//! fork, spend KeyPackages and head two groups.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]

use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_verify_core::cde::{self, Value};

use super::live_tests::{founded_room, now_ms, Live};
use super::*;
use crate::rooms::mls::rows::{LocalMlsSigner, MlsRowError, MlsRowSigner as _, MlsRows};
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, CommitRow, KeyPackageDraft, LeafVouchDraft, MlsDraft,
    MlsGroupSel, MlsPage, MlsPen, MlsRead, MlsRoomKind, MlsRoomRef, MlsState, MlsTrees, MlsVoice,
    MlsVouchPlacement, WelcomeDraft, MLS_KEY_PACKAGE_NOT_SERVABLE, MLS_SIGNER_IS_NODE_KEY,
    MLS_VOUCH_OUT_OF_BOUNDS,
};

#[path = "live_mls_ends.rs"]
mod ends;

struct Fx {
    live: Live,
    signer: Arc<ciris_persist::signing::LocalSigner>,
    pen: MlsPen,
    room: MlsRoomRef,
    head: RowId,
}

async fn fx(seed: u8) -> Fx {
    let (live, signer, group, founding) = founded_room(seed).await;
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    Fx {
        live,
        signer,
        pen: MlsPen {
            kid,
            iss: iss.clone(),
            device: iss,
        },
        room: MlsRoomRef {
            kind: MlsRoomKind::Community,
            group,
        },
        head: RowId(founding.0),
    }
}

fn decode(d: &MlsDraft) -> Value {
    cde::decode(&d.payload).expect("a payload decodes")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

impl Fx {
    /// A second adapter over the same engine, for the rows' own port.
    fn store(&self) -> Arc<PersistStore> {
        Arc::new(PersistStore::new(Arc::clone(&self.live.store.engine)))
    }

    /// The node signs a draft the way the engine does, for tests only: the
    /// production path never signs with the node key.
    async fn node_sign(&self, d: &MlsDraft) -> Vec<u8> {
        self.live
            .store
            .engine
            .sign_draft(&Draft {
                protected: d.protected.clone(),
                payload: d.payload.clone(),
                sig_structure: d.sig_structure.clone(),
            })
            .await
            .expect("signed")
    }

    async fn put(&self, statement: Vec<u8>) -> (RowId, PutOutcome) {
        let (_, row) = self
            .live
            .store
            .id_of(&statement)
            .await
            .unwrap()
            .expect("a row");
        let out = self
            .live
            .store
            .put(Arc::from(&statement[..]), None)
            .await
            .expect("put");
        (row, out)
    }

    fn kp(&self, message: &[u8]) -> KeyPackageDraft {
        KeyPackageDraft {
            room: self.room.clone(),
            message: message.to_vec(),
            voice: MlsVoice::Public,
            kem_xwing_pubkey: Some(vec![5; 1216]),
            cites_commit: None,
            asserted_at_ms: now_ms(),
        }
    }

    fn commit(&self, group: [u8; 32], spends: Vec<RowId>) -> CommitDraft {
        CommitDraft {
            room: self.room.clone(),
            message: vec![0xC0; 8],
            head: self.head,
            further_heads: Vec::new(),
            prev: None,
            further_prev: Vec::new(),
            spends,
            follows: Vec::new(),
            group,
            call: None,
            voice: MlsVoice::Public,
            asserted_at_ms: now_ms(),
        }
    }
}

#[tokio::test]
async fn persist_adapter_a_key_package_row_round_trips_its_message() {
    let f = fx(0xb1).await;
    let d = f
        .live
        .store
        .mls_draft_key_package(&f.pen, &f.kp(b"the key package"))
        .await
        .unwrap();
    let p = decode(&d);
    assert_eq!(
        p.get_text("message").and_then(Value::as_bytes),
        Some(&b"the key package"[..])
    );
    assert_eq!(
        p.get_text("kem_xwing_pubkey")
            .and_then(Value::as_bytes)
            .map(<[u8]>::len),
        Some(1216),
        "a public room's Welcome key rides the row"
    );
    let st = f.node_sign(&d).await;
    let (row, out) = f.put(st.clone()).await;
    assert_eq!(out, PutOutcome::Admitted);
    let (sid, _) = f.live.store.id_of(&st).await.unwrap().unwrap();
    let held = f.live.store.get(&sid).await.unwrap().expect("held");
    assert_eq!(&held.bytes[..], &st[..]);
    // An unspent package is servable once the node states its MLS state.
    let state = MlsState::default();
    let r = f
        .live
        .store
        .mls_key_package_servable(&row, MlsTrees::Stated(&state))
        .await
        .unwrap();
    assert_eq!(r, MlsRead::Answer(true));
}

#[tokio::test]
async fn persist_adapter_a_commit_states_its_mls_and_cites_only_the_spent_key_packages() {
    let f = fx(0xb2).await;
    let kp = f
        .live
        .store
        .mls_draft_key_package(&f.pen, &f.kp(b"kp"))
        .await
        .unwrap();
    let (kp_row, _) = f.put(f.node_sign(&kp).await).await;
    let group = [0x42; 32];
    let d = f
        .live
        .store
        .mls_draft_commit(&f.pen, &f.commit(group, vec![kp_row]))
        .await
        .unwrap();
    let p = decode(&d);
    assert!(
        p.get_text("group").is_none(),
        "no group member: the id is derived from the room and mls.gen"
    );
    assert!(
        p.get_text("mls").is_some(),
        "the mls member (gen and suite) is stated"
    );
    assert!(p.get_text("refs").is_some());
    assert!(contains(&d.payload, &f.head.0), "it names the roster head");
    assert!(
        contains(&d.payload, &kp_row.0),
        "it cites the spent package"
    );
    // A Commit states no leaf set and cites nothing else.
    assert!(p.get_text("leaves").is_none());
    assert!(p.get_text("vouches").is_none());
}

#[tokio::test]
async fn persist_adapter_a_welcome_is_placed_at_self_for_the_joiner_with_no_for_key_id() {
    let f = fx(0xb3).await;
    let d = f
        .live
        .store
        .mls_draft_welcome(
            &f.pen,
            &WelcomeDraft {
                joiner: "urn:ietf:params:oauth:ckt:sha-256:joiner".into(),
                message: vec![9; 40],
                commit: f.head,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .unwrap();
    let p = decode(&d);
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("self")
    );
    assert!(p.get_text("for_key_id").is_none());
    assert!(contains(&d.payload, &f.head.0), "it cites the Commit");
}

#[tokio::test]
async fn persist_adapter_a_leaf_vouch_presents_exactly_one_rooms_disclosure() {
    let f = fx(0xb4).await;
    let other = "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
    let day = 24 * 60 * 60 * 1000;
    let req = LeafVouchDraft {
        rooms: vec![([1; 32], f.room.group.clone()), ([2; 32], other.clone())],
        valid_from_ms: now_ms(),
        valid_until_ms: now_ms() + day,
        placement: MlsVouchPlacement::SelfCollective,
        voice: MlsVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let b = f
        .live
        .store
        .mls_draft_leaf_vouch(&f.pen, &req)
        .await
        .unwrap();
    let rooms: Vec<String> = b
        .disclosures
        .iter()
        .filter_map(|d| match cde::decode(d) {
            Ok(Value::Array(a)) => a
                .get(1)
                .and_then(ciris_verify_core::edition2::leaf_vouch::read_leaf_vouch_entry)
                .map(|e| e.room.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        rooms.iter().filter(|r| **r == f.room.group).count(),
        1,
        "exactly one disclosure names the room: {rooms:?}"
    );
    assert_eq!(rooms.iter().filter(|r| **r == other).count(), 1);
    // The vouch is self-placed (several rooms) and blind: no room in the clear.
    let p = decode(&b.draft);
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("self")
    );
    assert!(!contains(&b.draft.payload, f.room.group.as_bytes()));
}

#[tokio::test]
async fn persist_adapter_a_vouch_over_32_rooms_or_30_days_is_not_drafted() {
    let f = fx(0xb5).await;
    let day = 24 * 60 * 60 * 1000u64;
    let mk = |n: usize, term: u64| LeafVouchDraft {
        rooms: (0..n)
            .map(|i| ([u8::try_from(i).unwrap(); 32], format!("group-{i:043}")))
            .collect(),
        valid_from_ms: 1_000,
        valid_until_ms: 1_000 + term,
        placement: MlsVouchPlacement::SelfCollective,
        voice: MlsVoice::Public,
        asserted_at_ms: now_ms(),
    };
    for bad in [mk(33, day), mk(1, 31 * day)] {
        let e = f
            .live
            .store
            .mls_draft_leaf_vouch(&f.pen, &bad)
            .await
            .unwrap_err();
        assert_eq!(
            e,
            PortError::Unavailable(MLS_VOUCH_OUT_OF_BOUNDS.to_owned())
        );
    }
}

#[tokio::test]
async fn persist_adapter_a_commit_over_a_tree_with_no_presented_vouch_does_not_stand() {
    let f = fx(0xb6).await;
    let group = [0x42; 32];
    let d = f
        .live
        .store
        .mls_draft_commit(&f.pen, &f.commit(group, Vec::new()))
        .await
        .unwrap();
    let (row, out) = f.put(f.node_sign(&d).await).await;
    assert_eq!(out, PutOutcome::Admitted, "the door admits it");
    // Even with a tree stated for it, a node-signed Commit is no head.
    let mut state = MlsState::default();
    state.trees.insert(row, vec![f.pen.iss.clone()]);
    for trees in [MlsTrees::Unstated, MlsTrees::Stated(&state)] {
        let h = f
            .live
            .store
            .mls_commit_head(&f.room.group, MlsGroupSel::Of(group), trees)
            .await
            .unwrap();
        assert!(
            matches!(h, CommitHeadAnswer::Empty | CommitHeadAnswer::Waits(_)),
            "never a head: {h:?}"
        );
        let s = f
            .live
            .store
            .mls_branch_standing(&f.room.group, &row, trees)
            .await
            .unwrap();
        assert!(
            matches!(s, MlsRead::Answer(false) | MlsRead::Waits(_)),
            "never stands: {s:?}"
        );
    }
}

#[tokio::test]
async fn persist_adapter_with_trees_unstated_no_commit_stands() {
    let f = fx(0xb7).await;
    let d = f
        .live
        .store
        .mls_draft_commit(&f.pen, &f.commit([7; 32], Vec::new()))
        .await
        .unwrap();
    let (row, _) = f.put(f.node_sign(&d).await).await;
    let h = f
        .live
        .store
        .mls_commit_head(&f.room.group, MlsGroupSel::Of([7; 32]), MlsTrees::Unstated)
        .await
        .unwrap();
    assert!(!matches!(
        h,
        CommitHeadAnswer::One(_) | CommitHeadAnswer::Fork(_)
    ));
    let s = f
        .live
        .store
        .mls_branch_standing(&f.room.group, &row, MlsTrees::Unstated)
        .await
        .unwrap();
    assert!(!matches!(s, MlsRead::Answer(true)));
    // A node with no state serves no package even if unspent.
    let kp = f
        .live
        .store
        .mls_draft_key_package(&f.pen, &f.kp(b"kp"))
        .await
        .unwrap();
    let (kp_row, _) = f.put(f.node_sign(&kp).await).await;
    let rows = MlsRows::new(f.store(), Arc::new(|_: &'static str| {}));
    assert!(!rows
        .may_serve_key_package(&kp_row, MlsTrees::Unstated)
        .await
        .unwrap());
}

#[tokio::test]
async fn edge_refuses_to_sign_an_mls_draft_with_the_node_key_on_the_real_store() {
    let f = fx(0xb8).await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let s2 = Arc::clone(&seen);
    let rows = MlsRows::new(f.store(), Arc::new(move |t| s2.lock().unwrap().push(t)));
    let signer = LocalMlsSigner::new(Arc::clone(&f.signer)).await.unwrap();
    let e = rows
        .put_key_package(&signer, &f.kp(b"kp"))
        .await
        .unwrap_err();
    assert_eq!(e, MlsRowError::Refused(MLS_SIGNER_IS_NODE_KEY));
    assert_eq!(*seen.lock().unwrap(), vec![MLS_SIGNER_IS_NODE_KEY]);
    assert_eq!(f.pen.kid, f.live.store.mls_node_kid().await.unwrap());
}

// ---- a room of two member keys that are not the node key ---------------

use ciris_persist::ask::produce::{found_room, further_voice, Founder, Founding, GroupKind, Pen};
use ciris_persist::federation::edition2::names::RowId as EngineRow;

use super::live_tests::{real_node, real_node_as, RealNode};
use crate::call::types::CallId;
use crate::rooms::mls::group::StandingAnswer;
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::rows::PortStanding;
use crate::rooms::mls::test_support::{t_create_ref, t_mint};
use crate::store_port::mls::MlsDelta;

const DAY: u64 = 86_400_000;

/// `p` is the store under test (a node that is no member). `a` and `c` are the
/// room's founders, `b` the invitee: three keys, none the node key.
struct World {
    p: RealNode,
    a: RealNode,
    c: RealNode,
    b: RealNode,
    text: String,
    head: RowId,
    rows: MlsRows,
    seen: Arc<std::sync::Mutex<Vec<&'static str>>>,
    sa: LocalMlsSigner,
    sc: LocalMlsSigner,
    vouches: Vec<RowId>,
}

fn pen_of(n: &RealNode) -> Pen {
    Pen {
        kid: n.kid,
        iss: n.key.clone(),
    }
}

/// [`world_inner`], boxed: its future is large.
async fn world(seed: u8) -> World {
    Box::pin(world_inner(seed)).await
}

async fn world_inner(seed: u8) -> World {
    let p = real_node(seed).await;
    let a = real_node_as(seed + 1, "user").await;
    let c = real_node_as(seed + 2, "user").await;
    let b = real_node_as(seed + 3, "user").await;
    for n in [&a, &b, &c] {
        p.store
            .put(Arc::from(&n.record[..]), None)
            .await
            .expect("a key record is held");
    }
    let founders = [
        Founder {
            key: a.key.clone(),
            role: None,
        },
        Founder {
            key: c.key.clone(),
            role: None,
        },
    ];
    let nonce = [seed; 32];
    let founded = found_room(
        &pen_of(&a),
        &Founding {
            kind: GroupKind::Community,
            name: "mls room",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: now_ms(),
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a
        .store
        .engine
        .sign_draft(&founded.draft)
        .await
        .expect("a signs");
    let fc = c
        .store
        .engine
        .sign_draft(&further_voice(&fa, &pen_of(&c)).expect("voice"))
        .await
        .expect("c signs");
    let head = RowId(EngineRow::of_statement(&fa).expect("a row").0);
    for st in [&fa, &fc] {
        p.store
            .put(Arc::from(&st[..]), None)
            .await
            .expect("founding");
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let s2 = Arc::clone(&seen);
    let rows = MlsRows::new(
        Arc::new(PersistStore::new(Arc::clone(&p.store.engine))),
        Arc::new(move |t| s2.lock().unwrap().push(t)),
    );
    let sa = LocalMlsSigner::new(Arc::clone(&a.signer)).await.unwrap();
    let sc = LocalMlsSigner::new(Arc::clone(&c.signer)).await.unwrap();
    let mut w = World {
        p,
        a,
        c,
        b,
        text: founded.group,
        head,
        rows,
        seen,
        sa,
        sc,
        vouches: Vec::new(),
    };
    // Each member vouches its leaf for the room.
    for (who, leaf) in [(0u8, [0x22u8; 32]), (1, [0x33; 32])] {
        let signer = if who == 0 { &w.sa } else { &w.sc };
        let t0 = now_ms();
        let put = w
            .rows
            .put_leaf_vouch(
                signer,
                &LeafVouchDraft {
                    rooms: vec![(leaf, w.text.clone())],
                    valid_from_ms: t0 - 60_000,
                    valid_until_ms: t0 - 60_000 + 10 * DAY,
                    placement: MlsVouchPlacement::SelfCollective,
                    voice: MlsVoice::Public,
                    asserted_at_ms: t0,
                },
            )
            .await
            .expect("a vouch");
        assert_eq!(put.outcome, PutOutcome::Admitted, "the vouch is admitted");
        let (_, row) = w.p.store.id_of(&put.statement).await.unwrap().unwrap();
        w.vouches.push(row);
    }
    w
}

impl World {
    fn room(&self) -> MlsRoomRef {
        MlsRoomRef {
            kind: MlsRoomKind::Community,
            group: self.text.clone(),
        }
    }

    fn chat(&self) -> GroupRef {
        GroupRef::Chat {
            room: self.text.clone(),
        }
    }

    fn call(&self) -> GroupRef {
        GroupRef::Call {
            room: self.text.clone(),
            call: CallId([0x7a; 32]),
        }
    }

    /// A KeyPackage row by `signer`'s member.
    async fn key_package(&self, signer: &LocalMlsSigner, msg: &[u8]) -> RowId {
        let put = self
            .rows
            .put_key_package(
                signer,
                &KeyPackageDraft {
                    room: self.room(),
                    message: msg.to_vec(),
                    voice: MlsVoice::Public,
                    kem_xwing_pubkey: Some(vec![5; 1216]),
                    cites_commit: None,
                    asserted_at_ms: now_ms(),
                },
            )
            .await
            .expect("a key package");
        assert_eq!(put.outcome, PutOutcome::Admitted);
        self.p.store.id_of(&put.statement).await.unwrap().unwrap().1
    }

    /// A Commit row of `gref` with real MLS bytes, put by `signer`'s member.
    async fn commit(
        &self,
        signer: &LocalMlsSigner,
        gref: &GroupRef,
        message: &[u8],
        prev: Option<RowId>,
        further: Vec<RowId>,
        spends: Vec<RowId>,
    ) -> RowId {
        let put = self
            .rows
            .put_commit(
                signer,
                &CommitDraft {
                    room: self.room(),
                    message: message.to_vec(),
                    head: self.head,
                    further_heads: Vec::new(),
                    prev,
                    further_prev: further,
                    spends,
                    follows: Vec::new(),
                    group: gref.group_id().unwrap(),
                    call: gref.call_id(),
                    voice: MlsVoice::Public,
                    asserted_at_ms: now_ms(),
                },
            )
            .await
            .expect("a commit");
        assert_eq!(put.outcome, PutOutcome::Admitted, "the commit is admitted");
        self.p.store.id_of(&put.statement).await.unwrap().unwrap().1
    }
}

/// Real MLS Commit bytes of `gref`, one per added member.
async fn mls_commits(gref: &GroupRef, n: usize) -> Vec<Vec<u8>> {
    let g = t_create_ref(gref, "founder", 16).await.unwrap();
    let mut out = Vec::new();
    for i in 0..n {
        let (_, kp) = t_mint(&format!("joiner-{i}")).unwrap();
        let add = g.add_member(&format!("joiner-{i}"), kp).await.unwrap();
        out.push(add.commit().to_vec());
    }
    out
}

fn state(trees: &[(RowId, Vec<String>)], vouches: &[RowId]) -> MlsState {
    MlsState {
        trees: trees.iter().cloned().collect(),
        vouches: vouches.iter().copied().collect(),
        me: None,
    }
}

#[tokio::test]
async fn persist_adapter_a_commit_stands_on_vouches_presented_with_the_tree_that_it_does_not_name()
{
    let w = world(0x40).await;
    let m = mls_commits(&w.chat(), 1).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let store = &w.p.store;
    let both = vec![w.a.key.clone(), w.c.key.clone()];
    // The tree names both members and the reader presents both vouches.
    let st = state(&[(c1, both.clone())], &w.vouches);
    assert_eq!(
        store
            .mls_branch_standing(&w.text, &c1, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        MlsRead::Answer(true)
    );
    assert_eq!(
        store
            .mls_commit_head(&w.text, MlsGroupSel::Chat, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        CommitHeadAnswer::One(c1)
    );
    let d = store
        .mls_commit_delta(&w.text, &c1, MlsTrees::Stated(&st))
        .await
        .unwrap();
    assert_eq!(
        d,
        MlsRead::Answer(MlsDelta {
            adds: both.iter().cloned().collect(),
            removes: std::collections::BTreeSet::default(),
        })
    );
    // The same tree with no vouch presented: no leaf is vouched, no stand.
    let bare = state(&[(c1, both)], &[]);
    assert_eq!(
        store
            .mls_branch_standing(&w.text, &c1, MlsTrees::Stated(&bare))
            .await
            .unwrap(),
        MlsRead::Answer(false)
    );
    // A tree holding a stranger (b has no vouch) does not stand either.
    let stranger = state(&[(c1, vec![w.a.key.clone(), w.b.key.clone()])], &w.vouches);
    assert_eq!(
        store
            .mls_branch_standing(&w.text, &c1, MlsTrees::Stated(&stranger))
            .await
            .unwrap(),
        MlsRead::Answer(false)
    );
    // No state, no tree: nothing stands.
    assert_eq!(
        store
            .mls_branch_standing(&w.text, &c1, MlsTrees::Unstated)
            .await
            .unwrap(),
        MlsRead::Answer(false)
    );
    // Standing, read ahead for J8's trait.
    let ps = PortStanding::new();
    let a = ps
        .refresh_branch(&**store, &w.chat(), &c1.0, MlsTrees::Stated(&st))
        .await
        .unwrap();
    assert_eq!(a, StandingAnswer::Stands);
}

#[tokio::test]
async fn persist_adapter_two_commits_on_one_prev_are_a_fork_until_named() {
    let w = world(0x50).await;
    let m = mls_commits(&w.chat(), 4).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let c2a = w
        .commit(&w.sa, &w.chat(), &m[1], Some(c1), vec![], vec![])
        .await;
    let c2b = w
        .commit(&w.sc, &w.chat(), &m[2], Some(c1), vec![], vec![])
        .await;
    let mut st = state(&[(c1, vec![]), (c2a, vec![]), (c2b, vec![])], &[]);
    let store = &w.p.store;
    assert_eq!(
        store
            .mls_commit_head(&w.text, MlsGroupSel::Chat, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        CommitHeadAnswer::Fork([c2a, c2b].into()),
        "two Commits on one predecessor are two heads"
    );
    // The next Commit names both branches: it decides the fork.
    let c3 = w
        .commit(&w.sa, &w.chat(), &m[3], Some(c2a), vec![c2b], vec![])
        .await;
    st.trees.insert(c3, vec![]);
    assert_eq!(
        store
            .mls_commit_head(&w.text, MlsGroupSel::Chat, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        CommitHeadAnswer::One(c3),
        "a Commit naming both branches decides the fork"
    );
}

#[tokio::test]
async fn persist_adapter_a_spent_key_package_is_not_served() {
    let w = world(0x60).await;
    let m = mls_commits(&w.chat(), 1).await;
    let kp = w.key_package(&w.sc, b"kp-of-c").await;
    let other = w.key_package(&w.sc, b"kp-2-of-c").await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![kp])
        .await;
    let store = &w.p.store;
    // With no MLS state nothing is spent: the accepted cost is that a keyless
    // node could serve a used package. Edge therefore serves none then.
    assert_eq!(
        store
            .mls_key_package_servable(&kp, MlsTrees::Unstated)
            .await
            .unwrap(),
        MlsRead::Answer(true)
    );
    assert!(!w
        .rows
        .may_serve_key_package(&kp, MlsTrees::Unstated)
        .await
        .unwrap());
    // Over a stated tree the standing Commit spends the package.
    let st = state(&[(c1, vec![])], &[]);
    let t = MlsTrees::Stated(&st);
    assert_eq!(
        store
            .mls_key_package_spent_by(&w.text, &kp, t)
            .await
            .unwrap(),
        MlsRead::Answer([c1].into())
    );
    assert!(!w.rows.may_serve_key_package(&kp, t).await.unwrap());
    assert!(w
        .seen
        .lock()
        .unwrap()
        .contains(&MLS_KEY_PACKAGE_NOT_SERVABLE));
    // A package no Commit cites is served under the same state.
    assert!(w.rows.may_serve_key_package(&other, t).await.unwrap());
    assert_eq!(
        store
            .mls_key_package_spent_by(&w.text, &other, t)
            .await
            .unwrap(),
        MlsRead::Answer(std::collections::BTreeSet::default())
    );
}

#[tokio::test]
async fn persist_adapter_a_call_groups_first_commit_does_not_fork_the_chat_head() {
    let w = world(0x70).await;
    let chat = mls_commits(&w.chat(), 1).await;
    let call = mls_commits(&w.call(), 1).await;
    let kp = w.key_package(&w.sc, b"kp-of-c").await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &chat[0], None, vec![], vec![kp])
        .await;
    let cc = w
        .commit(&w.sa, &w.call(), &call[0], None, vec![], vec![kp])
        .await;
    let st = state(&[(c1, vec![]), (cc, vec![])], &[]);
    let t = MlsTrees::Stated(&st);
    let store = &w.p.store;
    let call_id = w.call().group_id().unwrap();
    let chat_id = w.chat().group_id().unwrap();
    let head = |g: MlsGroupSel| store.mls_commit_head(&w.text, g, t);
    assert_eq!(
        head(MlsGroupSel::Chat).await.unwrap(),
        CommitHeadAnswer::One(c1),
        "the chat head is not disturbed by a call group's Commit"
    );
    assert_eq!(
        head(MlsGroupSel::from(w.call().persist_selector().unwrap()))
            .await
            .unwrap(),
        CommitHeadAnswer::One(cc)
    );
    assert_eq!(
        head(MlsGroupSel::Of(call_id)).await.unwrap(),
        CommitHeadAnswer::One(cc)
    );
    assert_eq!(
        head(MlsGroupSel::Of(chat_id)).await.unwrap(),
        CommitHeadAnswer::One(c1),
        "the chat group named by its id is the chat group"
    );
    assert_eq!(
        head(MlsGroupSel::Of([0x11; 32])).await.unwrap(),
        CommitHeadAnswer::Empty
    );
    // A Commit with no stated group is the chat group's: read both ways.
    assert_eq!(
        store.mls_branch_standing(&w.text, &cc, t).await.unwrap(),
        MlsRead::Answer(true)
    );
    // The package is spent by a standing Commit of any group of its room.
    assert_eq!(
        store
            .mls_key_package_spent_by(&w.text, &kp, t)
            .await
            .unwrap(),
        MlsRead::Answer([c1, cc].into()),
        "key_package_spent_by spans every group of the room"
    );
}

/// Would catch: the interim reads (until persist 62.1) listing a group's
/// Commits under the room's own id instead of the chat group's MLS id, or
/// mixing a call group's Commits into the chat group's; or a spent package
/// listed as unspent over the trees that make its Commit stand.
#[tokio::test]
async fn persist_adapter_the_interim_reads_list_by_group_and_by_spend() {
    let w = world(0x71).await;
    let chat = mls_commits(&w.chat(), 1).await;
    let call = mls_commits(&w.call(), 1).await;
    let kp = w.key_package(&w.sc, b"kp-of-c").await;
    let other = w.key_package(&w.sc, b"kp-of-c-2").await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &chat[0], None, vec![], vec![kp])
        .await;
    let cc = w
        .commit(&w.sa, &w.call(), &call[0], None, vec![], vec![])
        .await;
    let store = &w.p.store;
    let rows = |p: MlsPage<CommitRow>| p.items.iter().map(|c| c.row).collect::<Vec<_>>();
    let listed = store
        .mls_commits_after(&w.text, MlsGroupSel::Chat, None)
        .await
        .unwrap();
    assert_eq!(rows(listed.clone()), vec![c1], "the chat group's Commits");
    assert_eq!(listed.items[0].spends, vec![kp]);
    assert_eq!(listed.items[0].prev, None);
    assert_eq!(
        rows(
            store
                .mls_commits_after(
                    &w.text,
                    MlsGroupSel::from(w.call().persist_selector().unwrap()),
                    None
                )
                .await
                .unwrap()
        ),
        vec![cc],
        "the call group's Commits"
    );
    let st = state(&[(c1, vec![])], &[]);
    let member = w.c.key.clone();
    let unspent = |t| store.mls_unspent_key_packages(&w.text, &member, t);
    let MlsRead::Answer(stated) = unspent(MlsTrees::Stated(&st)).await.unwrap() else {
        panic!("an answer")
    };
    assert_eq!(
        stated.iter().map(|k| k.row).collect::<Vec<_>>(),
        vec![other]
    );
}

/// Which packages of a device are unspent is a question to the engine only where a
/// Commit cites each of them: one no Commit cites is unspent, whatever the calls
/// before it used up.
///
/// Would catch: a question per package of every call a room has had; a cited package
/// offered beside a free one, or one a standing Commit spent offered at all.
#[tokio::test]
async fn persist_adapter_a_free_package_is_found_without_asking_what_is_spent() {
    let w = world(0x7c).await;
    let (store, member) = (&w.p.store, w.c.key.clone());
    let both = vec![w.a.key.clone(), w.c.key.clone()];
    let (mut used, mut trees) = (Vec::new(), Vec::new());
    for n in 1..=3u8 {
        let kp = w.key_package(&w.sc, &[n]).await;
        let call = GroupRef::Call {
            room: w.text.clone(),
            call: CallId([n; 32]),
        };
        let m = mls_commits(&call, 1).await;
        let c = w.commit(&w.sa, &call, &m[0], None, vec![], vec![kp]).await;
        used.push(kp);
        trees.push((c, both.clone()));
    }
    let unspent = |trees: &[(RowId, Vec<String>)]| {
        let (st, member, text) = (state(trees, &w.vouches), member.clone(), w.text.clone());
        async move {
            store.mls_asked.lock().unwrap().clear();
            let read = store
                .mls_unspent_key_packages(&text, &member, MlsTrees::Stated(&st))
                .await;
            let MlsRead::Answer(v) = read.unwrap() else {
                panic!("an answer")
            };
            let asked: u64 = store.mls_asked.lock().unwrap().values().sum();
            let rows: Vec<_> = v.iter().map(|k| (k.row, k.cited)).collect();
            (rows, asked)
        }
    };
    // Every one is cited: the engine says which of those Commits stand.
    assert_eq!(unspent(&trees).await, (vec![], 3));
    // The last call is not this node's: its Commit is not known to stand.
    assert_eq!(unspent(&trees[..2]).await, (vec![(used[2], true)], 3));
    let free = w.key_package(&w.sc, b"free").await;
    for known in [&trees[..], &trees[..2]] {
        assert_eq!(unspent(known).await, (vec![(free, false)], 0));
    }
}

/// Calls that are over cost a read of a running call's group nothing: once their
/// rows were seen, only the group's own Commit is loaded, after one finished call
/// and after five.
///
/// Would catch: a call that gets slower with every call its room has had.
#[tokio::test]
async fn persist_adapter_finished_calls_are_not_loaded_again_for_a_running_one() {
    use std::sync::atomic::Ordering::Relaxed;
    let w = world(0x7a).await;
    let call = |n: u8| GroupRef::Call {
        room: w.text.clone(),
        call: CallId([n; 32]),
    };
    let (store, text) = (&w.p.store, w.text.as_str());
    let loads = |g: GroupRef| async move {
        let before = store.commit_groups.loaded.load(Relaxed);
        let page = store
            .mls_commits_after(text, MlsGroupSel::from(g.persist_selector().unwrap()), None)
            .await
            .unwrap();
        (
            page.items.len(),
            store.commit_groups.loaded.load(Relaxed) - before,
        )
    };
    let running = mls_commits(&call(0), 1).await;
    w.commit(&w.sa, &call(0), &running[0], None, vec![], vec![])
        .await;
    let mut finished = 0;
    for upto in [1u8, 5] {
        while finished < upto {
            finished += 1;
            let m = mls_commits(&call(finished), 1).await;
            w.commit(&w.sa, &call(finished), &m[0], None, vec![], vec![])
                .await;
        }
        assert_eq!(loads(call(0)).await.0, 1);
        assert_eq!(loads(call(0)).await, (1, 1), "{finished} finished calls");
    }
    assert_eq!(
        loads(call(3)).await,
        (1, 1),
        "a finished call is still read"
    );
}

/// Would catch (CC M12): a last-resort package read as spent by the Commit
/// that used it, or dropped from the device's unspent list. Persist 62.0.5
/// never spends one, so it stays listed, alone and beside an ordinary
/// package (the adder's order prefers the ordinary one).
#[tokio::test]
async fn persist_adapter_a_used_last_resort_package_is_never_spent_and_stays_listed() {
    let w = world(0x72).await;
    let chat = mls_commits(&w.chat(), 1).await;
    let (signer, pres) = crate::rooms::mls::test_support::leaf("c");
    let (_material, lr) = crate::rooms::mls::mint_key_package(&pres, signer, true).unwrap();
    let lr = w
        .key_package(&w.sc, &crate::rooms::mls::key_package_to_bytes(lr).unwrap())
        .await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &chat[0], None, vec![], vec![lr])
        .await;
    let st = state(&[(c1, vec![])], &[]);
    let store = &w.p.store;
    let member = w.c.key.clone();
    assert_eq!(
        store
            .mls_key_package_spent_by(&w.text, &lr, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        MlsRead::Answer(std::collections::BTreeSet::new()),
        "persist never spends a last resort"
    );
    let MlsRead::Answer(alone) = store
        .mls_unspent_key_packages(&w.text, &member, MlsTrees::Stated(&st))
        .await
        .unwrap()
    else {
        panic!("an answer")
    };
    assert_eq!(alone.iter().map(|k| k.row).collect::<Vec<_>>(), vec![lr]);
    let other = w.key_package(&w.sc, b"kp-of-c").await;
    let MlsRead::Answer(beside) = store
        .mls_unspent_key_packages(&w.text, &member, MlsTrees::Stated(&st))
        .await
        .unwrap()
    else {
        panic!("an answer")
    };
    assert_eq!(
        beside
            .iter()
            .map(|k| k.row)
            .collect::<std::collections::BTreeSet<_>>(),
        [lr, other].into_iter().collect()
    );
}

#[tokio::test]
async fn persist_adapter_a_welcome_reaches_the_joiner_and_no_other_member() {
    let w = world(0x80).await;
    let m = mls_commits(&w.chat(), 1).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let message = ciris_verify_core::cde::encode(&Value::Array(vec![
        Value::Bytes(vec![7; 1120]),
        Value::Bytes(vec![9; 48]),
    ]));
    let message_sent = message.clone();
    let put = w
        .rows
        .put_welcome(
            &w.sa,
            &WelcomeDraft {
                joiner: w.b.key.clone(),
                message,
                commit: c1,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a welcome");
    assert_eq!(put.outcome, PutOutcome::Admitted);
    let (sid, row) = w.p.store.id_of(&put.statement).await.unwrap().unwrap();
    // The interim read lists it for its joiner, as the runtime reads it, and
    // for no one else.
    let listed = w.p.store.mls_welcomes_for(&w.b.key, None).await.unwrap();
    assert_eq!(listed.items.len(), 1, "{listed:?}");
    let got = &listed.items[0];
    assert_eq!(got.row, row);
    assert_eq!(got.joiner, w.b.key);
    assert_eq!(got.device, w.a.key);
    assert_eq!(got.commit, c1);
    assert_eq!(got.message, message_sent);
    assert!(w
        .p
        .store
        .mls_welcomes_for(&w.c.key, None)
        .await
        .unwrap()
        .items
        .is_empty());
    let may = |who: &RealNode| {
        let peer = PeerRef::new(&who.key);
        let store = &w.p.store;
        async move { store.may_receive(&peer, &sid).await.unwrap() }
    };
    assert_eq!(
        may(&w.b).await,
        crate::store_port::MayReceive::Yes,
        "the joiner receives its Welcome"
    );
    let c = may(&w.c).await;
    assert!(
        !matches!(c, crate::store_port::MayReceive::Yes),
        "a member of the room that is not the joiner does not: {c:?}"
    );
}

#[tokio::test]
async fn persist_adapter_a_row_drafted_for_a_member_but_signed_by_the_node_key_does_not_stand() {
    let w = world(0x90).await;
    let m = mls_commits(&w.chat(), 1).await;
    // The draft is a's (kid and author are a's); the node's key signs it, as
    // `Engine::sign_draft` would. The store admits or holds it, and it is no
    // head, whatever the tree says.
    let draft =
        w.p.store
            .mls_draft_commit(
                &MlsPen {
                    kid: w.a.kid,
                    iss: w.a.key.clone(),
                    device: w.a.key.clone(),
                },
                &CommitDraft {
                    room: w.room(),
                    message: m[0].clone(),
                    head: w.head,
                    further_heads: Vec::new(),
                    prev: None,
                    further_prev: Vec::new(),
                    spends: Vec::new(),
                    follows: Vec::new(),
                    group: w.chat().group_id().unwrap(),
                    call: None,
                    voice: MlsVoice::Public,
                    asserted_at_ms: now_ms(),
                },
            )
            .await
            .unwrap();
    let wrong =
        w.p.store
            .engine
            .sign_draft(&Draft {
                protected: draft.protected.clone(),
                payload: draft.payload.clone(),
                sig_structure: draft.sig_structure.clone(),
            })
            .await
            .unwrap();
    let outcome = w.p.store.put(Arc::from(&wrong[..]), None).await;
    let (_, row) = w.p.store.id_of(&wrong).await.unwrap().unwrap();
    let st = state(&[(row, vec![])], &[]);
    let h =
        w.p.store
            .mls_commit_head(&w.text, MlsGroupSel::Chat, MlsTrees::Stated(&st))
            .await
            .unwrap();
    assert!(
        !matches!(h, CommitHeadAnswer::One(_) | CommitHeadAnswer::Fork(_)),
        "a node-signed Commit is no head (put answered {outcome:?}): {h:?}"
    );
}

// ---- the production leaf door over the real store (W1) ---------------------

/// The production door over `w`'s store, at a fixed clock.
fn door_at(w: &World, clock: u64) -> crate::rooms::mls::store_door::StoreDoor {
    crate::rooms::mls::store_door::StoreDoor::new(
        Arc::new(PersistStore::new(Arc::clone(&w.p.store.engine))),
        Arc::new(move || clock),
        Arc::new(|_| {}),
    )
}

/// One door read through the sync seam: a miss, a prime, the answer.
async fn read_at(
    d: &crate::rooms::mls::store_door::StoreDoor,
    p: &[u8],
    at: crate::rooms::mls::leaf::DoorAt,
) -> Result<
    (
        ciris_verify_core::edition2::VerifiedRow,
        crate::rooms::mls::leaf::VouchEnd,
        crate::rooms::mls::leaf::VouchSigner,
    ),
    crate::rooms::mls::leaf::DoorRead,
> {
    use crate::rooms::mls::leaf::{DoorRead, LeafDoorPort};
    match d.verified(p, at) {
        Err(DoorRead::Waiting) => {}
        other => return other,
    }
    d.prime().await;
    d.verified(p, at)
}

/// A leaf vouch by `signer` for `leaf` in the room, its term
/// `[from, until)`; its presentation (the statement with its one
/// disclosure) and row.
async fn vouch(
    w: &World,
    signer: &LocalMlsSigner,
    leaf: [u8; 32],
    from: u64,
    until: u64,
) -> (Vec<u8>, RowId) {
    let put = w
        .rows
        .put_leaf_vouch(
            signer,
            &LeafVouchDraft {
                rooms: vec![(leaf, w.text.clone())],
                valid_from_ms: from,
                valid_until_ms: until,
                placement: MlsVouchPlacement::Room(w.room()),
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a vouch");
    assert_eq!(put.outcome, PutOutcome::Admitted, "the vouch is admitted");
    let (_, row) = w.p.store.id_of(&put.statement).await.unwrap().unwrap();
    (put.statement.to_vec(), row)
}

/// `check_leaf` at the door for `leaf` in the chat group, member `member`.
fn door_check(
    w: &World,
    d: &crate::rooms::mls::store_door::StoreDoor,
    p: &[u8],
    leaf: &[u8],
    member: &str,
    at: crate::rooms::mls::leaf::DoorAt,
) -> Result<crate::rooms::mls::LeafWho, crate::rooms::mls::RoomGroupError> {
    use crate::rooms::mls::leaf::{check_leaf, DoorGroup, LeafPresentation, CLASSICAL_STOP_MS};
    let gid = w.chat().group_id().unwrap();
    check_leaf(
        d,
        &DoorGroup {
            room: &w.text,
            call: None,
            group_id: &gid,
            suite: w.chat().suite(),
            classical_stop_ms: CLASSICAL_STOP_MS,
        },
        Some(&LeafPresentation::new(p.to_vec())),
        leaf,
        Some(member),
        at,
    )
}

/// W1: a person's vouch read by edge's own door over persist and Verify:
/// the row, its signer's key, and no end; the door admits the leaf for its
/// member and refuses it for another. Would catch: a door that needs a host
/// to verify a presentation, or reads the signer's key from anywhere but the
/// directory the statement verified under.
#[tokio::test]
async fn store_door_reads_a_persons_vouch_through_persist_and_verify() {
    use crate::rooms::mls::leaf::DoorAt;
    use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
    let w = world(0x50).await;
    let t = now_ms();
    let leaf = [0x61u8; 32];
    let (p, row) = vouch(&w, &w.sa, leaf, t - 1_000, t + DAY).await;
    let d = door_at(&w, t);
    let (r, end, signer) = read_at(&d, &p, DoorAt::Now).await.expect("read");
    assert_eq!(r.row_id, row.0);
    assert_eq!(r.iss, w.a.key);
    assert!(!end.ended);
    assert_eq!(end.at_ms, t);
    assert!(!signer.room_key);
    assert_eq!(ciris_verify_core::edition2::thumbprint(&signer.key), r.kid);
    assert_eq!(
        door_check(&w, &d, &p, &leaf, &w.a.key, DoorAt::Now).unwrap(),
        crate::rooms::mls::LeafWho {
            device: w.a.key.clone(),
            member: w.a.key.clone(),
        }
    );
    assert!(matches!(
        door_check(&w, &d, &p, &leaf, &w.c.key, DoorAt::Now),
        Err(crate::rooms::mls::RoomGroupError::LeafRefused(
            LeafVouchRefusal::NotByMember
        ))
    ));
    // Read once: a second ask is answered from what was read.
    assert_eq!(d.unread(), 0);
}

/// W1: a vouch whose term has not begun is `leaf_vouch_absent`, never ended.
#[tokio::test]
async fn store_door_a_vouch_before_its_valid_from_is_absent() {
    use crate::rooms::mls::leaf::DoorAt;
    use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
    let w = world(0x51).await;
    let t = now_ms();
    let leaf = [0x62u8; 32];
    let (p, _) = vouch(&w, &w.sa, leaf, t + 60_000, t + DAY).await;
    let d = door_at(&w, t);
    read_at(&d, &p, DoorAt::Now).await.expect("read");
    assert!(matches!(
        door_check(&w, &d, &p, &leaf, &w.a.key, DoorAt::Now),
        Err(crate::rooms::mls::RoomGroupError::LeafRefused(
            LeafVouchRefusal::Absent
        ))
    ));
}

/// The device's withdrawal of its vouch, signed and returned unplaced.
async fn withdrawal(w: &World, vouch_statement: &[u8], signer: &RealNode) -> Vec<u8> {
    let draft =
        w.p.store
            .engine
            .mls_leaf_vouch_withdrawal(
                &pen_of(signer),
                vouch_statement,
                ciris_persist::ask::produce::mls::MlsRoom {
                    kind: GroupKind::Community,
                    group: &w.text,
                },
                now_ms(),
            )
            .await
            .expect("a withdrawal draft");
    signer
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("signed")
}

/// A Commit row of the chat group that follows `follows`, by `a`.
async fn commit_following(w: &World, follows: Vec<RowId>) -> (RowId, PutOutcome) {
    let m = mls_commits(&w.chat(), 1).await;
    let put = w
        .rows
        .put_commit(
            &w.sa,
            &CommitDraft {
                room: w.room(),
                message: m[0].clone(),
                head: w.head,
                further_heads: Vec::new(),
                prev: None,
                further_prev: Vec::new(),
                spends: Vec::new(),
                follows,
                group: w.chat().group_id().unwrap(),
                call: None,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a commit");
    let row = w.p.store.id_of(&put.statement).await.unwrap().unwrap().1;
    (row, put.outcome)
}

/// W1 (CC M11″): at a Commit with no withdrawal in its past the vouch is in
/// force (read and kept for good: that Commit's past does not change); once
/// the withdrawal is held, now reads it ended, and a Commit that follows it
/// never reads the vouch as in force. Would catch: a door that reads no
/// withdrawal, or reads an earlier Commit differently once one arrives.
///
/// Persist 63.0 cuts the vouch row when its withdrawal is admitted, so
/// `mls_vouch_ends` at a Commit after it answers "the vouch row is not held"
/// (a wait here) instead of `Withdrawn`; the plan's report asks persist to
/// read a withdrawn vouch at an anchor. Until then the later Commit waits.
#[tokio::test]
async fn store_door_a_withdrawal_ends_the_vouch_now_and_never_reads_as_in_force_after_it() {
    use crate::rooms::mls::leaf::{DoorAt, DoorRead};
    use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
    let w = world(0x52).await;
    let t = now_ms();
    let leaf = [0x63u8; 32];
    let (p, _) = vouch(&w, &w.sa, leaf, t - 1_000, t + DAY).await;
    let (before, out) = commit_following(&w, Vec::new()).await;
    assert_eq!(out, PutOutcome::Admitted);
    let d = door_at(&w, t);
    let (_, end, _) = read_at(&d, &p, DoorAt::Commit(before.0)).await.unwrap();
    assert!(!end.ended, "no withdrawal in the earlier Commit's past");
    door_check(&w, &d, &p, &leaf, &w.a.key, DoorAt::Commit(before.0)).unwrap();
    let wd = withdrawal(&w, &p, &w.a).await;
    w.p.store
        .put(Arc::from(&wd[..]), None)
        .await
        .expect("the withdrawal is put");
    let (_, wrow) = w.p.store.id_of(&wd).await.unwrap().unwrap();
    let (after, out) = commit_following(&w, vec![wrow]).await;
    assert_eq!(out, PutOutcome::Admitted);
    // The earlier Commit's answer stands.
    door_check(&w, &d, &p, &leaf, &w.a.key, DoorAt::Commit(before.0)).unwrap();
    // Now, a fresh door: the held withdrawal ends it.
    let d = door_at(&w, t);
    let (_, end, _) = read_at(&d, &p, DoorAt::Now).await.unwrap();
    assert!(end.ended, "now, the held withdrawal ends it");
    assert!(matches!(
        door_check(&w, &d, &p, &leaf, &w.a.key, DoorAt::Now),
        Err(crate::rooms::mls::RoomGroupError::LeafRefused(
            LeafVouchRefusal::Ended
        ))
    ));
    // At the Commit that follows it, the vouch is never in force.
    match read_at(&d, &p, DoorAt::Commit(after.0)).await {
        Ok((_, end, _)) => assert!(end.ended, "the withdrawal is in its past"),
        Err(e) => assert_eq!(e, DoorRead::Waiting),
    }
}

/// W1: a Commit whose past names a withdrawal this node does not hold reads
/// as a wait at the door, never as "no end". Would catch: an unheld
/// withdrawal read as a vouch in force.
#[tokio::test]
async fn store_door_an_unheld_withdrawal_in_a_commits_past_is_a_wait() {
    use crate::rooms::mls::leaf::{DoorAt, DoorRead, LeafDoorPort};
    let w = world(0x53).await;
    let t = now_ms();
    let leaf = [0x64u8; 32];
    let (p, _) = vouch(&w, &w.sa, leaf, t - 1_000, t + DAY).await;
    // The withdrawal is signed but never reaches this store.
    let wd = withdrawal(&w, &p, &w.a).await;
    let wrow = RowId(EngineRow::of_statement(&wd).expect("a row").0);
    let (after, _) = commit_following(&w, vec![wrow]).await;
    let d = door_at(&w, t);
    assert_eq!(
        read_at(&d, &p, DoorAt::Commit(after.0)).await.unwrap_err(),
        DoorRead::Waiting
    );
    // And asked again it still waits: a wait is never kept as an answer.
    assert_eq!(
        d.verified(&p, DoorAt::Commit(after.0)).unwrap_err(),
        DoorRead::Waiting
    );
    assert_eq!(d.unread(), 1);
}

/// W1 (formal leaf_vouch `NODE`): a vouch the node key signed is no
/// member's, whatever it names: `leaf_vouch_not_by_member`. Would catch: a
/// door that takes a node-signed vouch for a leaf.
#[tokio::test]
async fn store_door_a_node_key_signed_vouch_is_refused() {
    use crate::rooms::mls::leaf::{DoorAt, DoorRead};
    use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
    let w = world(0x54).await;
    let t = now_ms();
    let req = LeafVouchDraft {
        rooms: vec![([0x65; 32], w.text.clone())],
        valid_from_ms: t - 1_000,
        valid_until_ms: t + DAY,
        placement: MlsVouchPlacement::Room(w.room()),
        voice: MlsVoice::Public,
        asserted_at_ms: t,
    };
    // Drafted and signed past edge's own refusal (`mls_signer_is_node_key`,
    // which refuses only this node's own key), as a peer's node might: the
    // rows are drafted over a's store, where p's key is not the node's.
    let rows_at_a = MlsRows::new(
        Arc::new(PersistStore::new(Arc::clone(&w.a.store.engine))),
        Arc::new(|_| {}),
    );
    let node_signer = LocalMlsSigner::new(Arc::clone(&w.p.signer)).await.unwrap();
    let put = rows_at_a
        .put_leaf_vouch(&node_signer, &req)
        .await
        .expect("drafted at a peer");
    let presentation = put.statement.to_vec();
    w.p.store
        .put(Arc::from(&presentation[..]), None)
        .await
        .expect("offered to p");
    let d = door_at(&w, t);
    assert_eq!(
        read_at(&d, &presentation, DoorAt::Now).await.unwrap_err(),
        DoorRead::Refused(LeafVouchRefusal::NotByMember)
    );
}

// ---- who an `mls:*` row speaks for (W2, CC 5.1 P5:93, CC M10) -------------

/// A second device of `a`'s person: its key record issued by the person, its
/// occurrence voiced by both, all held at `p`. Its signer, and the occurrence.
/// [`second_device_inner`], boxed: its future is large.
async fn second_device(w: &World, seed: u8) -> (RealNode, LocalMlsSigner, RowId) {
    Box::pin(second_device_inner(w, seed)).await
}

async fn second_device_inner(w: &World, seed: u8) -> (RealNode, LocalMlsSigner, RowId) {
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let d = real_node_as(seed, "user").await;
    let base = now_ms();
    let key = composite_public_key(&d.signer).await.expect("key");
    let rec = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: base,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.a.key),
    })
    .expect("a device record");
    let rec = d.store.engine.sign_draft(&rec).await.expect("signed");
    let rec_row = EngineRow::of_statement(&rec).expect("a row");
    let head = EngineRow::of_statement(&w.a.record).expect("a's record");
    let occ = occurrence(
        &pen_of(&w.a),
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.a.key,
            occurrence_key_id: &d.key,
            device_class: "phone",
            asserted_at_ms: base,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("an occurrence");
    let by_a = w.a.store.engine.sign_draft(&occ).await.expect("a signs");
    let by_d = d
        .store
        .engine
        .sign_draft(&further_voice(&by_a, &pen_of(&d)).expect("voice"))
        .await
        .expect("d signs");
    for st in [&rec, &by_a, &by_d] {
        let out = w.p.store.put(Arc::from(&st[..]), None).await.expect("put");
        assert!(
            !matches!(out, PutOutcome::Refused { .. }),
            "p keeps the device's rows: {out:?}"
        );
    }
    let signer = LocalMlsSigner::seated(Arc::clone(&d.signer), w.p.store.as_ref())
        .await
        .expect("a seated signer");
    (
        d,
        signer,
        RowId(EngineRow::of_statement(&by_a).expect("a row").0),
    )
}

/// The row id `statement` is held at in `p`.
async fn row_in_p(w: &World, statement: &[u8]) -> RowId {
    w.p.store.id_of(statement).await.unwrap().unwrap().1
}

/// The one head a row names under `refs.also.voice`, read from the store.
async fn voice_of(w: &World, row: RowId) -> Vec<RowId> {
    use ciris_persist::ask::rows::{load_row, Loaded};
    let Loaded::Row(p) = load_row(w.p.store.dir().as_ref(), &EngineRowId(row.0))
        .await
        .expect("load")
    else {
        panic!("the row is presented");
    };
    p.refs
        .iter()
        .filter(|n| n.role == "also:voice")
        .map(|n| RowId(n.row.0))
        .collect()
}

/// One row of each of the four families, signed by `signer`.
async fn one_of_each(w: &World, signer: &LocalMlsSigner) -> [RowId; 4] {
    let t = now_ms();
    let (_, v) = vouch(w, signer, [0x71; 32], t - 1_000, t + DAY).await;
    let k = w.key_package(signer, b"a key package").await;
    let m = mls_commits(&w.chat(), 1).await;
    let c = w
        .commit(signer, &w.chat(), &m[0], None, vec![], vec![k])
        .await;
    let put = w
        .rows
        .put_welcome(
            signer,
            &WelcomeDraft {
                joiner: w.c.key.clone(),
                message: cde::encode(&Value::Array(vec![
                    Value::Bytes(vec![7; 1120]),
                    Value::Bytes(vec![9; 48]),
                ])),
                commit: c,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a welcome");
    [v, k, c, row_in_p(w, &put.statement).await]
}

/// W2 (R23, M10): every `mls:*` row a person's roster key signs names the
/// newest head of that person's key roster that seats it, and persist reads
/// each as the person's: her first key's and her second device's alike. The
/// second device is told apart from the person: it signs as her and stays its
/// own device. Would catch: a family drafted with no voice, or a device that
/// signs under its own reference.
#[tokio::test]
async fn mls_rows_a_persons_keys_name_their_roster_head_and_speak_for_the_person() {
    let w = world(0x60).await;
    let first_head = RowId(EngineRow::of_statement(&w.a.record).unwrap().0);
    for row in one_of_each(&w, &w.sa).await {
        assert_eq!(voice_of(&w, row).await, vec![first_head]);
        assert_eq!(
            w.p.store.mls_row_voice(&row).await.unwrap(),
            MlsRead::Answer(Some(w.a.key.clone()))
        );
    }
    let (d, sd, occ) = second_device(&w, 0x6a).await;
    assert_eq!(sd.pen().iss, w.a.key, "signs as the person");
    assert_eq!(sd.pen().device, d.key, "and is its own device");
    for row in one_of_each(&w, &sd).await {
        assert_eq!(voice_of(&w, row).await, vec![occ]);
        assert_eq!(
            w.p.store.mls_row_voice(&row).await.unwrap(),
            MlsRead::Answer(Some(w.a.key.clone()))
        );
    }
    // The door reads the second device's leaf as the person's, by device.
    let t = now_ms();
    let leaf = [0x72u8; 32];
    let (p, _) = vouch(&w, &sd, leaf, t - 1_000, t + DAY).await;
    let door = door_at(&w, t);
    let at = crate::rooms::mls::leaf::DoorAt::Now;
    read_at(&door, &p, at).await.expect("read");
    assert_eq!(
        door_check(&w, &door, &p, &leaf, &w.a.key, at).unwrap(),
        crate::rooms::mls::LeafWho {
            device: d.key.clone(),
            member: w.a.key.clone(),
        }
    );
}

/// W2, the plant: the second device's rows with the voice omitted. Persist
/// reads each as its person's: a key on a list speaks only as that person
/// (persist 63.1), so its vouch reads at the door. Would catch: a reader that
/// takes the `iss` a row states for who it speaks for.
#[tokio::test]
async fn mls_rows_a_roster_keys_row_with_no_voice_speaks_for_its_person() {
    use crate::rooms::mls::leaf::DoorAt;
    use ciris_persist::federation::erasable::{BlindDraft, DisclosureSet};
    let w = world(0x64).await;
    let (_, sd, _) = second_device(&w, 0x6e).await;
    let t = now_ms();
    let draft =
        w.p.store
            .mls_draft_leaf_vouch(
                &sd.pen(),
                &LeafVouchDraft {
                    rooms: vec![([0x73; 32], w.text.clone())],
                    valid_from_ms: t - 1_000,
                    valid_until_ms: t + DAY,
                    placement: MlsVouchPlacement::Room(w.room()),
                    voice: MlsVoice::Public,
                    asserted_at_ms: t,
                },
            )
            .await
            .expect("drafted");
    let sig = sd
        .sign_composite(&draft.draft.sig_structure)
        .await
        .expect("signed");
    let st = BlindDraft {
        draft: Draft {
            protected: draft.draft.protected,
            payload: draft.draft.payload,
            sig_structure: draft.draft.sig_structure,
        },
        disclosures: DisclosureSet {
            disclosures: draft.disclosures,
        },
    }
    .assemble(sig);
    w.p.store.put(Arc::from(&st[..]), None).await.expect("put");
    let row = row_in_p(&w, &st).await;
    assert!(voice_of(&w, row).await.is_empty());
    // Since persist 63.1 a key on a person's list speaks only as that person:
    // a row that names no voice is still the person's.
    let spoke = w.p.store.mls_row_voice(&row).await.unwrap();
    assert_eq!(spoke, MlsRead::Answer(Some(w.a.key.clone())), "{spoke:?}");
    // So its vouch is the person's and in force.
    let door = door_at(&w, t);
    read_at(&door, &st, DoorAt::Now)
        .await
        .expect("the person's vouch reads");
}

/// W2 (formal `leaf_vouch`, an agent's leaf): an agent key is in no roster:
/// its rows name no voice, speak for the agent itself, and its vouch is in
/// force at the door as the agent's. Would catch: a reading of an unseated key
/// as speaking for no party, which would keep every agent out of every group.
#[tokio::test]
async fn mls_rows_an_agent_key_names_no_voice_and_speaks_for_itself() {
    use crate::rooms::mls::leaf::DoorAt;
    let w = world(0x68).await;
    let agent = real_node_as(0x6c, "agent").await;
    w.p.store
        .put(Arc::from(&agent.record[..]), None)
        .await
        .expect("the agent's record");
    let s = LocalMlsSigner::seated(Arc::clone(&agent.signer), w.p.store.as_ref())
        .await
        .expect("a signer");
    for row in one_of_each(&w, &s).await {
        assert!(voice_of(&w, row).await.is_empty());
        assert_eq!(
            w.p.store.mls_row_voice(&row).await.unwrap(),
            MlsRead::Answer(Some(agent.key.clone()))
        );
    }
    let t = now_ms();
    let leaf = [0x74u8; 32];
    let (p, _) = vouch(&w, &s, leaf, t - 1_000, t + DAY).await;
    let door = door_at(&w, t);
    read_at(&door, &p, DoorAt::Now).await.expect("read");
    assert_eq!(
        door_check(&w, &door, &p, &leaf, &agent.key, DoorAt::Now)
            .unwrap()
            .member,
        agent.key
    );
}

/// One Commit by `a` that adds `joiner`'s leaf, the tree it leaves, and the
/// Welcome to that device: whether the Commit stands, the Welcome counts, and it
/// gives that device a start, read through the Kernel.
async fn add_and_welcome(
    w: &World,
    signer: &LocalMlsSigner,
    device: &str,
) -> (MlsRead<bool>, MlsRead<bool>, MlsRead<bool>) {
    let member = signer.pen().iss;
    let t = now_ms();
    let (_, v) = vouch(w, signer, [0x75; 32], t - 1_000, t + DAY).await;
    let k = w.key_package(signer, b"the joiner's package").await;
    let m = mls_commits(&w.chat(), 1).await;
    let c = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![k])
        .await;
    let put = w
        .rows
        .put_welcome(
            &w.sa,
            &WelcomeDraft {
                joiner: member.clone(),
                message: cde::encode(&Value::Array(vec![
                    Value::Bytes(vec![7; 1120]),
                    Value::Bytes(vec![9; 48]),
                ])),
                commit: c,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a welcome");
    let row = row_in_p(w, &put.statement).await;
    let mut vouches = w.vouches.clone();
    vouches.push(v);
    let st = state(&[(c, vec![w.a.key.clone(), device.to_owned()])], &vouches);
    let trees = MlsTrees::Stated(&st);
    let stands =
        w.p.store
            .mls_branch_standing(&w.text, &c, trees)
            .await
            .expect("standing");
    let listed = w.p.store.mls_welcomes_for(&member, None).await.unwrap();
    let welcome = listed
        .items
        .into_iter()
        .find(|x| x.row == row)
        .expect("listed for the joining member");
    let counts =
        w.p.store
            .mls_welcome_counts(&welcome, trees)
            .await
            .expect("counts");
    let mut reader = state(&[(c, vec![w.a.key.clone(), device.to_owned()])], &vouches);
    reader.me = Some(device.to_owned());
    let starts =
        w.p.store
            .mls_welcome_starts(
                &w.text,
                crate::store_port::mls::MlsGroupSel::Chat,
                &welcome,
                MlsTrees::Stated(&reader),
            )
            .await
            .expect("starts");
    (stands, counts, starts)
}

/// W2: a tree states devices: the Kernel reads a Commit whose tree holds a
/// person's second device as standing, under that device's own vouch. Would
/// catch: a tree stated by member, whose leaves no vouch is signed by.
#[tokio::test]
async fn mls_rows_a_commit_stands_over_a_tree_with_a_persons_second_device() {
    let w = world(0x70).await;
    // The control: c's one key is its person's first, the joining device.
    let (stands, counts, starts) = add_and_welcome(&w, &w.sc, &w.c.key).await;
    assert_eq!(starts, MlsRead::Answer(true));
    assert_eq!(stands, MlsRead::Answer(true));
    assert_eq!(counts, MlsRead::Answer(true));
    let w = world(0x74).await;
    let (d, sd, _) = second_device(&w, 0x7e).await;
    let (stands, _, _) = add_and_welcome(&w, &sd, &d.key).await;
    assert_eq!(stands, MlsRead::Answer(true), "its leaf is its person's");
}

/// W2: the Welcome to a person's second device counts (CC 5.1: "its joiner is
/// seated at the roster head", "that Commit names the joiner's KeyPackage").
///
/// Waits on the Kernel: `mls::welcome_counts` (0.7.2) compares `sub`, the
/// member, with the key that signed the spent KeyPackage, which is a device, and
/// `mls::welcome_starts` compares it with the reader's device keys.
#[tokio::test]
#[ignore = "waits on Kernel 0.7.4 mls::welcome_counts and mls::welcome_starts"]
async fn mls_rows_a_welcome_to_a_persons_second_device_counts() {
    let w = world(0x78).await;
    let (d, sd, _) = second_device(&w, 0x7f).await;
    let (_, counts, starts) = add_and_welcome(&w, &sd, &d.key).await;
    assert_eq!(counts, MlsRead::Answer(true));
    assert_eq!(starts, MlsRead::Answer(true));
}
