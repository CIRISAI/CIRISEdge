//! The MLS verbs against a REAL engine on a temporary SQLite file. The room
//! is the one the engine founds (`founded_room`); its only member is the node,
//! whose key is therefore the node key, which makes this the place to prove
//! that a node-signed row is admitted and never stands, and that edge refuses
//! to sign with it. A second member key (needed for a Commit that stands) is
//! not in this fixture.

use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_verify_core::cde::{self, Value};

use super::live_tests::{founded_room, now_ms, Live};
use super::*;
use crate::rooms::mls::rows::{LocalMlsSigner, MlsRowError, MlsRows};
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, KeyPackageDraft, LeafVouchDraft, MlsDraft, MlsGroupSel, MlsPen,
    MlsRead, MlsRoomKind, MlsRoomRef, MlsState, MlsTrees, MlsVoice, MlsVouchPlacement,
    WelcomeDraft, MLS_SIGNER_IS_NODE_KEY, MLS_VOUCH_OUT_OF_BOUNDS,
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
async fn persist_adapter_a_commit_signed_by_a_node_key_is_admitted_but_never_stands() {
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
