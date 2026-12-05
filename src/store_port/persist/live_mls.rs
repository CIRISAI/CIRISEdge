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
use crate::rooms::mls::rows::{LocalMlsSigner, MlsRowError, MlsRows};
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, CommitRow, KeyPackageDraft, LeafVouchDraft, MlsDraft,
    MlsGroupSel, MlsPage, MlsPen, MlsRead, MlsRoomKind, MlsRoomRef, MlsState, MlsTrees, MlsVoice,
    MlsVouchPlacement, WelcomeDraft, MLS_KEY_PACKAGE_NOT_SERVABLE, MLS_SIGNER_IS_NODE_KEY,
    MLS_VOUCH_OUT_OF_BOUNDS,
};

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
        pen: MlsPen { kid, iss },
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
            prev: None,
            further_prev: Vec::new(),
            spends,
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
async fn persist_adapter_a_commit_states_its_group_and_cites_only_the_spent_key_packages() {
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
    assert_eq!(
        p.get_text("group").and_then(Value::as_bytes),
        Some(&group[..]),
        "the group is always stated"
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

async fn world(seed: u8) -> World {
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
                    prev,
                    further_prev: further,
                    spends,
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

/// Would catch (CC M12, interim): a last-resort package dropped from the
/// unspent list because a standing Commit cites it. Persist reads it spent
/// (it cannot see the extension inside `message`); edge lists it while no
/// other package of the device is unspent, and not once one is.
#[tokio::test]
async fn persist_adapter_a_used_last_resort_package_is_listed_only_while_no_other_is_unspent() {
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
        MlsRead::Answer([c1].into_iter().collect()),
        "persist reads the used last resort as spent"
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
        beside.iter().map(|k| k.row).collect::<Vec<_>>(),
        vec![other]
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
    assert_eq!(got.committer, w.a.key);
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
                },
                &CommitDraft {
                    room: w.room(),
                    message: m[0].clone(),
                    head: w.head,
                    prev: None,
                    further_prev: Vec::new(),
                    spends: Vec::new(),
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

// ---- Scratch probes (persist 62.0.5 mls-step head; never merged) ---------

fn me_state(trees: &[(RowId, Vec<String>)], vouches: &[RowId], me: &str) -> MlsState {
    MlsState {
        me: Some(me.to_owned()),
        ..state(trees, vouches)
    }
}

async fn probe_welcome(w: &World, commit: RowId, joiner: &str) -> RowId {
    let message = ciris_verify_core::cde::encode(&Value::Array(vec![
        Value::Bytes(vec![7; 1120]),
        Value::Bytes(vec![9; 48]),
    ]));
    let put = w
        .rows
        .put_welcome(
            &w.sa,
            &WelcomeDraft {
                joiner: joiner.to_owned(),
                message,
                commit,
                voice: MlsVoice::Public,
                asserted_at_ms: now_ms(),
            },
        )
        .await
        .expect("a welcome");
    assert_eq!(put.outcome, PutOutcome::Admitted, "the welcome is admitted");
    w.p.store.id_of(&put.statement).await.unwrap().unwrap().1
}

/// Probe P1: the join row. A KeyPackage citing a held Commit is drafted with
/// exactly one `refs.also.cites` and admitted; one citing an unheld row is
/// held as a wait, not refused.
#[tokio::test]
async fn scratch_probe_p1_join_row_cite() {
    let w = world(0x90).await;
    let m = mls_commits(&w.chat(), 1).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let req = |cite: RowId, msg: &[u8]| KeyPackageDraft {
        room: w.room(),
        message: msg.to_vec(),
        voice: MlsVoice::Public,
        kem_xwing_pubkey: Some(vec![5; 1216]),
        cites_commit: Some(cite),
        asserted_at_ms: now_ms(),
    };
    let d =
        w.p.store
            .mls_draft_key_package(
                &MlsPen {
                    kid: w.c.kid,
                    iss: w.c.key.clone(),
                },
                &req(c1, b"kp-join"),
            )
            .await
            .expect("drafted");
    let p = decode(&d);
    let refs = p.get_text("refs").expect("refs");
    let cites = refs
        .get_text("also")
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .map(<[Value]>::len);
    assert_eq!(cites, Some(1), "exactly one also.cites: {refs:?}");
    let put = w
        .rows
        .put_key_package(&w.sc, &req(c1, b"kp-join"))
        .await
        .expect("put");
    assert_eq!(put.outcome, PutOutcome::Admitted, "held cite: admitted");
    let put = w
        .rows
        .put_key_package(&w.sc, &req(RowId([0xAB; 32]), b"kp-join-2"))
        .await
        .expect("put");
    eprintln!("P1 unheld cite outcome: {:?}", put.outcome);
    assert!(
        !matches!(put.outcome, PutOutcome::Refused { .. }),
        "an unheld cite waits, it is not refused: {:?}",
        put.outcome
    );
}

/// Probe P2: the Joiner start (Kernel M13' arm (a)). b, who signed no Commit
/// of the group, holds a Welcome citing c2 (c2 extends c1). b states a tree
/// for c2 only. With `me` = b, c2 stands and is the head; without `me` it
/// does not. Its delta is read and printed (persist announced: a start whose
/// prev IS held reads the plain delta).
#[tokio::test]
async fn scratch_probe_p2_joiner_start_reads_with_me() {
    let w = world(0x94).await;
    let m = mls_commits(&w.chat(), 2).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let kp_c = w.key_package(&w.sc, b"kp-of-c-join").await;
    let c2 = w
        .commit(&w.sa, &w.chat(), &m[1], Some(c1), vec![], vec![kp_c])
        .await;
    // c: seated at the head, vouched, signed no Commit of the group.
    let welcome = probe_welcome(&w, c2, &w.c.key).await;
    let store = &w.p.store;
    let tree = vec![w.a.key.clone(), w.c.key.clone()];
    let with_me = me_state(&[(c2, tree.clone())], &w.vouches, &w.c.key);
    let without = state(&[(c2, tree)], &w.vouches);
    let s_me = store
        .mls_branch_standing(&w.text, &c2, MlsTrees::Stated(&with_me))
        .await
        .unwrap();
    let s_no = store
        .mls_branch_standing(&w.text, &c2, MlsTrees::Stated(&without))
        .await
        .unwrap();
    let h_me = store
        .mls_commit_head(&w.text, MlsGroupSel::Chat, MlsTrees::Stated(&with_me))
        .await
        .unwrap();
    let d_me = store
        .mls_commit_delta(&w.text, &c2, MlsTrees::Stated(&with_me))
        .await;
    let starts = store
        .mls_welcome_starts(
            &w.text,
            MlsGroupSel::Chat,
            &crate::store_port::mls::WelcomeRow {
                row: welcome,
                committer: w.a.key.clone(),
                joiner: w.c.key.clone(),
                commit: c2,
                message: Vec::new(),
            },
            MlsTrees::Stated(&with_me),
        )
        .await;
    eprintln!(
        "P2 standing(me)={s_me:?} standing(no me)={s_no:?} head(me)={h_me:?} delta(me)={d_me:?} edge interim welcome_starts={starts:?}"
    );
    assert_eq!(s_me, MlsRead::Answer(true), "a start stands for its joiner");
    assert_eq!(
        h_me,
        CommitHeadAnswer::One(c2),
        "the start is the joiner's head"
    );
    assert_ne!(
        s_no,
        MlsRead::Answer(true),
        "without me c2 has no tree for c1"
    );
}

/// Probe P3: persist's `mls_welcome_counts` on a Welcome whose Commit is held,
/// and the same read never answers for a Welcome not held.
#[tokio::test]
async fn scratch_probe_p3_welcome_counts() {
    let w = world(0x98).await;
    let m = mls_commits(&w.chat(), 1).await;
    let kp_c = w.key_package(&w.sc, b"kp-of-c-join").await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![kp_c])
        .await;
    let welcome = probe_welcome(&w, c1, &w.c.key).await;
    // The same Commit's Welcome to b (not seated, no KeyPackage cited).
    let welcome_b = probe_welcome(&w, c1, &w.b.key).await;
    let st = me_state(
        &[(c1, vec![w.a.key.clone(), w.c.key.clone()])],
        &w.vouches,
        &w.c.key,
    );
    let engine = &w.p.store.engine;
    let to_engine = |s: &MlsState| ciris_persist::ask::mls::MlsState {
        trees: s
            .trees
            .iter()
            .map(|(r, k)| (EngineRow(r.0), k.clone()))
            .collect(),
        vouches: s.vouches.iter().map(|r| EngineRow(r.0)).collect(),
    };
    let es = to_engine(&st);
    let counts = engine
        .mls_welcome_counts(
            &EngineRow(welcome.0),
            ciris_persist::ask::mls::Trees::Stated(&es),
        )
        .await;
    let unstated = engine
        .mls_welcome_counts(
            &EngineRow(welcome.0),
            ciris_persist::ask::mls::Trees::Unstated,
        )
        .await;
    let missing = engine
        .mls_welcome_counts(
            &EngineRow([0xCD; 32]),
            ciris_persist::ask::mls::Trees::Stated(&es),
        )
        .await;
    let counts_b = engine
        .mls_welcome_counts(
            &EngineRow(welcome_b.0),
            ciris_persist::ask::mls::Trees::Stated(&es),
        )
        .await;
    let interim_b =
        w.p.store
            .mls_welcome_starts(
                &w.text,
                MlsGroupSel::Chat,
                &crate::store_port::mls::WelcomeRow {
                    row: welcome_b,
                    committer: w.a.key.clone(),
                    joiner: w.b.key.clone(),
                    commit: c1,
                    message: Vec::new(),
                },
                MlsTrees::Stated(&me_state(&[], &[], &w.b.key)),
            )
            .await;
    eprintln!("P3 welcome to b: persist counts={counts_b:?} edge interim start={interim_b:?}");
    eprintln!(
        "P3 counts(stated)={counts:?} counts(unstated)={unstated:?} counts(unheld)={missing:?}"
    );
    assert!(matches!(counts, Ok(true)), "{counts:?}");
    assert!(
        matches!(missing, Err(ciris_persist::ask::mls::MlsError::Waiting(_))),
        "an unheld Welcome waits: {missing:?}"
    );
}

/// Probe P4: a member who is not a joiner. a signed c1; a Welcome for a's
/// key citing c2 must make no start (arm (a) fails: a signed a Commit of the
/// group). With a tree for c2 only, c2 is read by the full reading.
#[tokio::test]
async fn scratch_probe_p4_a_member_is_not_a_joiner() {
    let w = world(0x9c).await;
    let m = mls_commits(&w.chat(), 2).await;
    let c1 = w
        .commit(&w.sa, &w.chat(), &m[0], None, vec![], vec![])
        .await;
    let c2 = w
        .commit(&w.sc, &w.chat(), &m[1], Some(c1), vec![], vec![])
        .await;
    let _welcome = probe_welcome(&w, c2, &w.a.key).await;
    let tree = vec![w.a.key.clone(), w.c.key.clone()];
    let with_me = me_state(&[(c2, tree)], &w.vouches, &w.a.key);
    let s =
        w.p.store
            .mls_branch_standing(&w.text, &c2, MlsTrees::Stated(&with_me))
            .await
            .unwrap();
    eprintln!("P4 standing(me=a, tree for c2 only)={s:?}");
    assert_ne!(s, MlsRead::Answer(true), "a is no joiner: c2 is no start");
}
