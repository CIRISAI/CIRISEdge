//! PERSON_ROWS against the REAL persist adapter: a serving store that holds a
//! person's key record, owner bindings and a node's key record and route,
//! asked through `StorePort::person_rows` and the handler by a stranger.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;

use base64::Engine as _;
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::edition2::receipts::statement_id_of;

use super::live_tests::{now_ms, real_node, real_node_as, RealNode};
use crate::mesh::frame::Status;
use crate::mesh::person_rows::{decode_answer, encode_request, PersonRowsHandler};
use crate::store_port::{AnchorOutcome, MayReceive, PeerRef, PersonPage, StatementId, StorePort};

/// A key that is nobody's: a stranger to every person here.
fn stranger() -> PeerRef {
    PeerRef::new(&format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x99u8; 32])
    ))
}

fn sid(bytes: &[u8]) -> StatementId {
    StatementId(statement_id_of(bytes).expect("a statement id"))
}

fn ids(page: &PersonPage) -> Vec<StatementId> {
    page.rows
        .iter()
        .flat_map(|r| r.statements.iter().copied())
        .collect()
}

fn node_code_of(kid: [u8; 32], seed: u8) -> crate::store_port::ContactCode {
    use ciris_verify_core::edition2::fedcode::{Endpoint, FedCodeE2};
    let mut id = [0u8; 64];
    id[..32].copy_from_slice(&[seed; 32]);
    id[32..].copy_from_slice(&[seed.wrapping_add(1); 32]);
    let code = FedCodeE2::node(
        kid,
        Endpoint {
            transport_identity: id,
            hints: vec![],
        },
    );
    crate::store_port::ContactCode::new(code.encode().expect("a code").as_bytes())
}

/// The serving store S holds node C (its key record and route, through the
/// dialled hello) and user U's key record and owner binding of C (through the
/// owner rows). Returns S, U, C and the binding's two voices.
async fn serving() -> (RealNode, RealNode, RealNode, Vec<u8>, Vec<u8>) {
    use ciris_verify_core::edition2::fedcode::{EmbeddedNode, Endpoint, FedCodeE2};
    let (s, u, c) = (
        real_node(0xd0).await,
        real_node_as(0xd1, "user").await,
        real_node(0xd2).await,
    );
    let hello: Vec<(crate::store_port::RowId, Arc<[u8]>)> = vec![
        (crate::store_port::RowId([1; 32]), Arc::from(&c.record[..])),
        (crate::store_port::RowId([2; 32]), Arc::from(&c.route[..])),
    ];
    let got = s
        .store
        .admit_dialled_hello(&node_code_of(c.kid, 0xd2), &hello)
        .await
        .unwrap();
    assert!(matches!(got, AnchorOutcome::Anchored { .. }), "{got:?}");
    let (kid_u, iss_u) = signer_identity(&u.signer).await.expect("identity");
    let (kid_c, iss_c) = signer_identity(&c.signer).await.expect("identity");
    let (pen_u, pen_c) = (
        Pen {
            kid: kid_u,
            iss: iss_u,
        },
        Pen {
            kid: kid_c,
            iss: iss_c,
        },
    );
    let draft = owner_binding(
        &pen_u,
        &c.key,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        now_ms(),
    )
    .expect("a binding");
    let by_owner = u
        .store
        .engine
        .sign_draft(&draft)
        .await
        .expect("owner voice");
    let by_node = c
        .store
        .engine
        .sign_draft(&further_voice(&by_owner, &pen_c).expect("node voice draft"))
        .await
        .expect("node voice");
    let code = FedCodeE2::user(
        u.kid,
        vec![EmbeddedNode {
            kid: c.kid,
            endpoint: Endpoint {
                transport_identity: [0xd2; 64],
                hints: vec![],
            },
        }],
    );
    let code = crate::store_port::ContactCode::new(code.encode().unwrap().as_bytes());
    let out = s
        .store
        .admit_contact_owner(
            &code,
            &u.record,
            &[Arc::from(&by_owner[..]), Arc::from(&by_node[..])],
        )
        .await
        .unwrap();
    assert_eq!(
        out,
        crate::store_port::OwnerOutcome::Admitted { resolved: true }
    );
    (s, u, c, by_owner, by_node)
}

/// Would catch a person fetch that leaves the contact request nothing to send
/// to: a user code's one fetch, for the owner's identity, brings the owner's
/// key record and the owner bindings, AND the owned node's federation rows
/// (its key record and its route). Persist 62.3.2 pages the owned node's rows
/// with the person's: a contact added through a forwarder has no dial to learn
/// them from, and a reach needs the node's occurrence (CIRISServer#949). Before
/// 62.3.2 the node's rows were left out, and the fetch answered a stranger
/// nothing.
#[tokio::test]
async fn persist_adapter_a_user_code_fetch_brings_the_owner_rows_and_the_owned_nodes_key_record_and_route(
) {
    let (s, u, c, by_owner, by_node) = Box::pin(serving()).await;
    let page = s
        .store
        .person_rows(&u.key, &stranger(), 192, None)
        .await
        .unwrap();
    let got = ids(&page);
    for (what, bytes) in [
        ("the owner's key record", &u.record),
        ("the owner's binding voice", &by_owner),
        ("the node's binding voice", &by_node),
        ("the owned node's key record", &c.record),
        ("the owned node's route", &c.route),
    ] {
        assert!(got.contains(&sid(bytes)), "{what} is listed: {page:?}");
    }
    // Ascending by row id, and a row's statements ascend.
    assert!(page.rows.windows(2).all(|w| w[0].row < w[1].row));
    for r in &page.rows {
        assert!(r.statements.windows(2).all(|w| w[0] < w[1]));
    }
    // Through the handler, the answer is the ids and classes of the same page.
    let h = PersonRowsHandler::new(s.store.clone(), Arc::new(|_| {}));
    let (st, body) = h.serve(&stranger(), &encode_request(&u.key, None)).await;
    assert_eq!(st, Status::Ok);
    let answer = decode_answer(&body).unwrap();
    // The owned node's route is an occurrence in the page, so the handler's
    // reachability rule (an ownership row AND an occurrence) holds: a stranger
    // is told the page, and can reach the person through its node. Before
    // persist 62.3.2 the page had no occurrence and this answered empty.
    let told: Vec<StatementId> = answer.entries.iter().map(|(i, _)| *i).collect();
    for (what, bytes) in [
        ("the owner's key record", &u.record),
        ("the owner's binding voice", &by_owner),
        ("the owned node's key record", &c.record),
        ("the owned node's route", &c.route),
    ] {
        assert!(told.contains(&sid(bytes)), "{what} is told: {answer:?}");
    }
    assert!(answer.next.is_none(), "{answer:?}");
}

/// Would catch a recipient claim the real store cannot check (CIRISEdge#1089):
/// a node answers for its own key and for the key of the person whose live
/// owner binding binds it, and for no other key; and a node that person does
/// not own does not answer for the person.
#[tokio::test]
async fn persist_adapter_a_node_answers_for_its_owner_and_for_no_one_else() {
    use crate::store_port::AnswersFor;
    let (s, u, c, _, _) = Box::pin(serving()).await;
    let st = &s.store;
    assert_eq!(
        st.node_answers_for(&c.kid, &c.kid).await.unwrap(),
        AnswersFor::Yes,
        "its own key"
    );
    assert_eq!(
        st.node_answers_for(&c.kid, &u.kid).await.unwrap(),
        AnswersFor::Yes,
        "the key of the person who owns it"
    );
    assert_eq!(
        st.node_answers_for(&s.kid, &u.kid).await.unwrap(),
        AnswersFor::No,
        "a node the person does not own"
    );
    assert_eq!(
        st.node_answers_for(&c.kid, &s.kid).await.unwrap(),
        AnswersFor::No,
        "a key that is not its owner's"
    );
}

/// Would catch mail held at a seat for a person who does not announce and
/// never handed over: the seat holds the person's key record and the node's,
/// and NOT the owner binding (it is placed at `self` and never reaches a
/// seat). The store then knows no node of that person, which is "cannot
/// say", not "no": the node's claim to the person's recipient id must not be
/// refused. A node key is still answered for by that node alone.
#[tokio::test]
async fn persist_adapter_a_person_whose_nodes_the_store_does_not_know_is_not_answered_no() {
    use crate::store_port::AnswersFor;
    let (s, u, c) = (
        real_node(0xe0).await,
        real_node_as(0xe1, "user").await,
        real_node(0xe2).await,
    );
    let hello: Vec<(crate::store_port::RowId, Arc<[u8]>)> = vec![
        (crate::store_port::RowId([1; 32]), Arc::from(&c.record[..])),
        (crate::store_port::RowId([2; 32]), Arc::from(&c.route[..])),
    ];
    let got = s
        .store
        .admit_dialled_hello(&node_code_of(c.kid, 0xe2), &hello)
        .await
        .unwrap();
    assert!(matches!(got, AnchorOutcome::Anchored { .. }), "{got:?}");
    // The person's key record alone, as a link's first frames bring it: no
    // binding voice ever reaches this store.
    let out = s
        .store
        .put(Arc::from(&u.record[..]), None)
        .await
        .expect("the person's key record");
    // The store places the person's key (so the answer below is not the
    // "no record of the key" one).
    let dir = s.store.dir();
    let placed =
        ciris_persist::ask::admit::identity_types_of(dir.as_ref(), &super::thumbprint_ref(&u.kid))
            .await
            .unwrap();
    assert!(placed.is_some(), "the person's key record is held: {out:?}");
    let st = &s.store;
    assert_eq!(
        st.node_answers_for(&c.kid, &u.kid).await.unwrap(),
        AnswersFor::UnknownKey,
        "the store knows no node of this person: it cannot say"
    );
    // A node key is that node's alone, whatever else is unknown.
    assert_eq!(
        st.node_answers_for(&c.kid, &s.kid).await.unwrap(),
        AnswersFor::No,
        "another node's key"
    );
}

/// Put one statement into a store as it stands (no admission door).
async fn keep(store: &crate::store_port::persist::PersistStore, statement: &[u8]) {
    store
        .engine
        .put_edition2_statement(statement, None)
        .await
        .expect("kept");
}

/// `owner` binds `node` at `scope` (the node voices it too), kept in `store`.
/// Returns the owner's voice.
async fn bind_at(
    store: &crate::store_port::persist::PersistStore,
    owner: &RealNode,
    node: &RealNode,
    scope: &BindingScope<'_>,
) -> Vec<u8> {
    bind_key_at(store, owner, &node.key, &node.store.engine, scope).await
}

/// `owner` binds `key` at `scope`, which `signs_as_key` signs as.
async fn bind_key_at(
    store: &crate::store_port::persist::PersistStore,
    owner: &RealNode,
    key: &str,
    signs_as_key: &ciris_persist::Engine,
    scope: &BindingScope<'_>,
) -> Vec<u8> {
    let draft = owner_binding(
        &pen_of(&owner.key),
        key,
        &["infra:serve".to_owned()],
        scope,
        now_ms(),
    )
    .expect("a binding");
    let by_owner = owner.store.engine.sign_draft(&draft).await.expect("owner");
    let voice = further_voice(&by_owner, &pen_of(key)).expect("the key's voice, drafted");
    let by_key = signs_as_key.sign_draft(&voice).await.expect("the key");
    keep(store, &by_owner).await;
    keep(store, &by_key).await;
    by_owner
}

/// The pen of a key that signs as itself.
fn pen_of(key: &str) -> Pen {
    Pen {
        kid: ciris_verify_core::edition2::identity_ref_thumbprint(key).expect("an identity"),
        iss: key.to_owned(),
    }
}

/// `owner` addresses a binding of its node `node` to `contact` (at `self`,
/// the node voices it): what a person writes when it adds or accepts a
/// contact. Kept in `store`.
async fn address_to(
    store: &crate::store_port::persist::PersistStore,
    owner: &RealNode,
    node: &RealNode,
    contact: &str,
) {
    use ciris_persist::ask::produce::{owner_binding_for, Addressed};
    let (kid_o, iss_o) = signer_identity(&owner.signer).await.expect("identity");
    let (kid_n, iss_n) = signer_identity(&node.signer).await.expect("identity");
    let draft = owner_binding_for(
        &Pen {
            kid: kid_o,
            iss: iss_o,
        },
        &node.key,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact,
            contact_code: Some("CIRIS-V4-ADDRESS"),
        }),
        now_ms(),
    )
    .expect("an addressed binding");
    let by_owner = owner.store.engine.sign_draft(&draft).await.expect("owner");
    let voice = further_voice(
        &by_owner,
        &Pen {
            kid: kid_n,
            iss: iss_n,
        },
    )
    .expect("node voice draft");
    let by_node = node.store.engine.sign_draft(&voice).await.expect("node");
    keep(store, &by_owner).await;
    keep(store, &by_node).await;
}

/// Would catch a node that shows its address before its person said yes
/// (CIRISEdge#1100): an ANNOUNCED node's route row is anyone's, and the
/// direct-link predicate once read that audience, so a node behind NAT
/// accepted a direct link, and with it showed its public address, to anyone
/// who held its code. On P's announced node NB, the question "may this link
/// go direct" is:
///
/// - No for a stranger's node, and still No after that stranger ADDED P (what
///   the other side addressed opens nothing here);
/// - Yes once P accepted (P's own binding addressed to A), for A's node and
///   for no other person's;
/// - Yes for P's own second node, with no contact row at all.
#[tokio::test]
async fn persist_adapter_a_link_goes_direct_only_with_whom_the_nodes_person_chose() {
    use crate::store_port::MayShow;
    let p = real_node_as(0xa0, "user").await;
    let nb = real_node(0xa1).await;
    let nd = real_node(0xa2).await;
    let a = real_node_as(0xa3, "user").await;
    let na = real_node(0xa4).await;
    let nc = real_node(0xa5).await;
    let store = &nb.store;
    for x in [&p, &nd, &a, &na, &nc] {
        keep(store, &x.record).await;
    }
    bind_at(store, &p, &nb, &BindingScope::Federation).await;
    bind_at(store, &p, &nd, &BindingScope::Federation).await;
    bind_at(store, &a, &na, &BindingScope::Federation).await;
    let (me, second, contact, other) = (
        PeerRef::new(&nb.key),
        PeerRef::new(&nd.key),
        PeerRef::new(&na.key),
        PeerRef::new(&nc.key),
    );
    assert_eq!(
        store.may_go_direct(&me, &contact).await.unwrap(),
        MayShow::No,
        "an announced node goes direct with no stranger's node"
    );
    assert_eq!(
        store.may_go_direct(&me, &stranger()).await.unwrap(),
        MayShow::No,
        "nor with a key the store has never heard of"
    );
    // A adds P: A's binding of NA, addressed to P, lands on P's node.
    address_to(store, &a, &na, &p.key).await;
    assert_eq!(
        store.may_go_direct(&me, &contact).await.unwrap(),
        MayShow::No,
        "the other side adding this person opens nothing here"
    );
    // P accepts: P's own binding of NB, addressed to A.
    address_to(store, &p, &nb, &a.key).await;
    assert_eq!(
        store.may_go_direct(&me, &contact).await.unwrap(),
        MayShow::Yes,
        "after this node's person accepted"
    );
    assert_eq!(
        store.may_go_direct(&me, &other).await.unwrap(),
        MayShow::No,
        "another person's node is still a stranger"
    );
    assert_eq!(
        store.may_go_direct(&me, &second).await.unwrap(),
        MayShow::Yes,
        "the person's own second node, with no contact row"
    );
    // The call plane's question has no persist read: it stays a wait.
    assert!(matches!(
        store.may_show_address(&contact).await,
        Err(crate::store_port::PortError::Unavailable(_))
    ));
}

/// Would catch the day-one flow of two people who do NOT announce: A's node
/// NA is bound at `self`, so P's node holds A's ownership of NA only through
/// the binding A addressed to P. The punch's peer is a NODE key and the
/// contact is a PERSON key, so the read has to walk NA to A through that one
/// addressed binding. Before P accepts it is not Yes; after, it is.
#[tokio::test]
async fn persist_adapter_an_unannounced_contacts_node_goes_direct_after_acceptance() {
    use crate::store_port::MayShow;
    let p = real_node_as(0xb0, "user").await;
    let nb = real_node(0xb1).await;
    let a = real_node_as(0xb2, "user").await;
    let na = real_node(0xb3).await;
    let store = &nb.store;
    for x in [&p, &a, &na] {
        keep(store, &x.record).await;
    }
    // P's node is unannounced too: bound at `self`.
    bind_at(store, &p, &nb, &BindingScope::SelfScope).await;
    let (me, contact) = (PeerRef::new(&nb.key), PeerRef::new(&na.key));
    // A adds P. That addressed binding is all P's node holds of who owns NA.
    address_to(store, &a, &na, &p.key).await;
    let before = store.may_go_direct(&me, &contact).await;
    assert!(
        !matches!(before, Ok(MayShow::Yes)),
        "not before this node's person accepted: {before:?}"
    );
    // P accepts: P's binding of NB addressed to A's PERSON key.
    address_to(store, &p, &nb, &a.key).await;
    assert_eq!(
        store.may_go_direct(&me, &contact).await.unwrap(),
        MayShow::Yes,
        "after acceptance, the contact's node is reached through its person"
    );
}

/// Would catch a node code that needs more than its node's rows: one fetch for
/// the node key brings the node's key record (and its route).
#[tokio::test]
async fn persist_adapter_a_node_code_fetch_brings_the_node_key_record() {
    let (s, _u, c, _, _) = Box::pin(serving()).await;
    let page = s
        .store
        .person_rows(&c.key, &stranger(), 192, None)
        .await
        .unwrap();
    let got = ids(&page);
    assert!(got.contains(&sid(&c.record)), "{page:?}");
    assert!(got.contains(&sid(&c.route)), "{page:?}");
}

/// Would catch a stranger being listed an id the want path would refuse it:
/// every id of its page is `may_receive` Yes for it, and rows the person holds
/// at `self` are listed to the person's own key and not to a stranger.
#[tokio::test]
async fn persist_adapter_a_stranger_is_sent_only_ids_the_want_path_would_let_it_have() {
    let (s, u, _c, _, _) = Box::pin(serving()).await;
    // A binding U states at `self` of a DIFFERENT node (a row of its own: a
    // second statement over the same owner/node pair is the same row, not a
    // second one, so the owner binding of `c` cannot carry this): for U alone.
    let other = real_node_as(0xd5, "node").await;
    // The bound node's own key record is held where its binding is: the
    // node's voice of the binding is proven only by it (persist 62.8), as a
    // store holding an owned node's binding holds that node's rows.
    let kept = s
        .store
        .put(Arc::from(&other.record[..]), None)
        .await
        .unwrap();
    assert_eq!(
        kept,
        crate::store_port::PutOutcome::Admitted,
        "the node's key record"
    );
    let (kid_u, iss_u) = signer_identity(&u.signer).await.expect("identity");
    let pen_u = Pen {
        kid: kid_u,
        iss: iss_u,
    };
    let draft = owner_binding(
        &pen_u,
        &other.key,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        now_ms() + 1,
    )
    .expect("a self binding");
    let own_only = u.store.engine.sign_draft(&draft).await.expect("signed");
    let put = s.store.put(Arc::from(&own_only[..]), None).await.unwrap();
    println!("store_port_live_person self binding put -> {put:?}");
    // The node's own voice makes the binding whole (a half is not yet one).
    let (kid_o, iss_o) = signer_identity(&other.signer).await.expect("identity");
    let pen_o = Pen {
        kid: kid_o,
        iss: iss_o,
    };
    let node_voice = other
        .store
        .engine
        .sign_draft(&further_voice(&own_only, &pen_o).expect("node voice draft"))
        .await
        .expect("node voice");
    let put = s.store.put(Arc::from(&node_voice[..]), None).await.unwrap();
    println!("store_port_live_person self binding node voice put -> {put:?}");
    let stranger_page = s
        .store
        .person_rows(&u.key, &stranger(), 192, None)
        .await
        .unwrap();
    for id in ids(&stranger_page) {
        let ans = s.store.may_receive(&stranger(), &id).await.unwrap();
        assert!(
            matches!(ans, MayReceive::Yes),
            "listed {id:?} but the want path says {ans:?}"
        );
    }
    assert!(
        !ids(&stranger_page).contains(&sid(&own_only)),
        "a self-placed row is not listed to a stranger"
    );
    // The node the binding names is the person's own node: persist's own
    // witness (`person_rows_own_path_and_announced_identity`) asserts the
    // self-placed binding reaches it, and that is the rule asserted here.
    let own_page = s
        .store
        .person_rows(&u.key, &PeerRef::new(&other.key), 192, None)
        .await
        .unwrap();
    assert!(
        ids(&own_page).contains(&sid(&own_only)),
        "the bound node is listed the self-placed binding: {own_page:?}"
    );
    // Evidence for persist, not asserted: the identity's OWN key as the peer.
    let by_identity = s
        .store
        .person_rows(&u.key, &PeerRef::new(&u.key), 192, None)
        .await
        .unwrap();
    println!(
        "store_port_live_person identity-as-peer lists the self binding: {}",
        ids(&by_identity).contains(&sid(&own_only))
    );
    assert!(ids(&own_page).len() > ids(&stranger_page).len());
}

/// Would catch the answer, or its cost, telling a self-only person from an
/// identity that was never held (Eric's ruling, pinned against the release):
/// the same outcome, byte-identical answers, the same token counts, and equal
/// `PersonWork` from persist for both.
#[tokio::test]
async fn node_a_self_only_person_and_a_nonexistent_identity_cannot_be_told_apart() {
    let (s, u, c, _, _) = Box::pin(serving()).await;
    // P holds one row, at `self`: a binding P states of a node, for P alone.
    let p = real_node_as(0xd3, "user").await;
    let (kid_p, iss_p) = signer_identity(&p.signer).await.expect("identity");
    let pen_p = Pen {
        kid: kid_p,
        iss: iss_p,
    };
    let draft = owner_binding(
        &pen_p,
        &c.key,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        now_ms(),
    )
    .expect("a binding");
    let signed = p.store.engine.sign_draft(&draft).await.expect("signed");
    s.store.put(Arc::from(&signed[..]), None).await.unwrap();
    // An identity nobody ever held.
    let nobody = real_node_as(0xd4, "user").await;
    let _ = &u;
    let counts =
        |sink: Arc<std::sync::Mutex<Vec<&'static str>>>| -> crate::mesh::person_rows::CountFn {
            Arc::new(move |t| sink.lock().unwrap().push(t))
        };
    let (log_a, log_b) = (
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(std::sync::Mutex::new(Vec::new())),
    );
    let (ha, hb) = (
        PersonRowsHandler::new(s.store.clone(), counts(log_a.clone())),
        PersonRowsHandler::new(s.store.clone(), counts(log_b.clone())),
    );
    let page_self = s
        .store
        .person_rows(&p.key, &stranger(), 192, None)
        .await
        .unwrap();
    let page_none = s
        .store
        .person_rows(&nobody.key, &stranger(), 192, None)
        .await
        .unwrap();
    assert!(page_self.rows.is_empty() && page_none.rows.is_empty());
    assert_eq!(
        page_self.work, page_none.work,
        "equal PersonWork: persist does constant work for a stranger"
    );
    let ra = ha.serve(&stranger(), &encode_request(&p.key, None)).await;
    let rb = hb
        .serve(&stranger(), &encode_request(&nobody.key, None))
        .await;
    assert_eq!(ra, rb, "byte-identical answers");
    assert_eq!(*log_a.lock().unwrap(), *log_b.lock().unwrap());
}

/// Would catch a node that cannot serve its own owner rows (#1104): an
/// unannounced node, whose owner binding sits at `self`, still reads its own
/// person's key record and the binding of itself, both voices.
#[tokio::test]
async fn persist_adapter_an_unannounced_node_serves_its_own_owner_rows() {
    let p = real_node_as(0xc0, "user").await;
    let nb = real_node(0xc1).await;
    keep(&nb.store, &p.record).await;
    bind_at(&nb.store, &p, &nb, &BindingScope::SelfScope).await;
    let rows = nb
        .store
        .own_owner_rows()
        .await
        .expect("the node's own rows are readable to it")
        .expect("an owned node has owner rows");
    assert_eq!(
        &*rows.key_record,
        p.record.as_slice(),
        "the person's key record"
    );
    assert_eq!(rows.binding.len(), 2, "the owner's voice and the node's");
}

/// The witness proof, taken as the identity that the key record names.
struct ByRecord;

impl crate::mesh::request::ProofVerifier for ByRecord {
    fn verify(&self, record: &[u8], preimage: &[u8], proof: &[u8]) -> Result<String, &'static str> {
        super::live_call::WitnessVerifier.verify(record, preimage, proof)?;
        let kid = ciris_persist::federation::edition2::ingest::statement_kid(record);
        let kid = kid.ok_or("no record")?;
        Ok(ciris_verify_core::edition2::identity_ref(&kid))
    }
}

/// `n` on `net`, announced or not, whose requests are signed.
async fn on_the_net(
    net: &crate::mesh::link::mem::MemNet,
    n: &RealNode,
    announced: bool,
    first: Vec<[u8; 16]>,
) -> crate::mesh::node::MeshHandle {
    use super::live_tests::{layer_of, mesh_config};
    let mut cfg = mesh_config(n, layer_of(net, n), first);
    cfg.signer = Arc::new(super::live_call::WitnessSigner(n.record.clone()));
    cfg.verifier = Arc::new(ByRecord);
    cfg.announced = announced;
    let started = crate::mesh::node::Mesh::start(cfg).await;
    started.unwrap_or_else(|e| panic!("a start refused: {}", e.token()))
}

async fn within(secs: u64, so: impl AsyncFn() -> bool) -> bool {
    for _ in 0..secs * 20 {
        if so().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// What a stranger learns of the person behind an announced node whose owner binding sits
/// at `self`: B holds nothing of the person, knows the node's address, dials it and asks.
/// Would catch a door that names the owner to whoever dials, one that tells them that
/// there is something to know, one that stays shut for who knows the person already or was
/// accepted by them, and a node that anybody can still open a link to after its owner
/// said that it is announced no more.
#[tokio::test]
async fn persist_adapter_a_stranger_who_dials_learns_no_private_owner() {
    use crate::mesh::owner_rows::{encode_ask, Ask, Knows, OWNER_ROWS_KIND, REFUSED_NONE};
    use crate::mesh::person_rows::PERSON_ROWS_KIND;
    use std::time::Duration;
    let net = crate::mesh::link::mem::MemNet::new(0x5e1f);
    let (p, u) = (
        real_node_as(0x90, "user").await,
        real_node_as(0x97, "user").await,
    );
    let (a, b, late) = (
        real_node(0x91).await,
        real_node(0x93).await,
        real_node(0x95).await,
    );
    keep(&a.store, &p.record).await;
    bind_at(&a.store, &p, &a, &BindingScope::SelfScope).await;
    let ma = on_the_net(&net, &a, true, vec![]).await;
    ma.on_request(PERSON_ROWS_KIND, ma.person_rows_handler());
    let mb = on_the_net(&net, &b, true, vec![a.dest]).await;
    let ka = PeerRef::new(&a.key);
    assert!(within(30, async || mb.knows_peer(&ka)).await, "anybody can");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let dir = b.store.engine.federation_directory();
    let family = ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
    let person = dir.edition2_statements_about(family, &p.key).await.unwrap();
    let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &a.key).await;
    let bound = heads.unwrap().head.is_some();
    assert!(person.is_empty() && !bound, "nothing by itself");

    let ask = async |kind: u32, payload: Vec<u8>| {
        let wait = Duration::from_secs(10);
        mb.request(a.dest, &a.kid, kind, payload, wait)
            .await
            .expect("an answer")
    };
    let (_, rows) = ask(PERSON_ROWS_KIND, encode_request(&p.key, None)).await;
    let rows = decode_answer(&rows).expect("an answer");
    assert!(rows.entries.is_empty(), "nor by the person's identity");
    let whose = async |knows| {
        ask(OWNER_ROWS_KIND, encode_ask(&Ask::Get(0, knows)))
            .await
            .0
    };
    let nobody = Status::Refused(REFUSED_NONE.to_owned());
    let of = |who: &RealNode| Some(Knows::of([7; 16], &b.kid, &a.kid, &who.kid));
    assert_eq!(whose(None).await, nobody, "as of a node without an owner");
    assert_eq!(whose(of(&u)).await, nobody, "nor for a guess");
    assert_eq!(
        whose(of(&p)).await,
        Status::Ok,
        "who has the code knows them"
    );

    // P accepts U, whose node B is.
    keep(&a.store, &u.record).await;
    keep(&a.store, &b.record).await;
    bind_at(&a.store, &u, &b, &BindingScope::Federation).await;
    assert_eq!(whose(None).await, nobody, "one who only asked");
    address_to(&a.store, &p, &a, &u.key).await;
    assert_eq!(whose(None).await, Status::Ok, "a contact");

    ma.set_announced(false);
    // It is not announced either, or A would dial it by itself.
    let ml = on_the_net(&net, &late, false, vec![a.dest]).await;
    let linked = within(5, async || ml.knows_peer(&ka)).await;
    assert!(!linked, "no more strangers");
}

/// The contact code of `p`, whose node is `a`.
fn user_code_of(p: &RealNode, a: &RealNode) -> crate::store_port::ContactCode {
    use ciris_verify_core::edition2::fedcode::{EmbeddedNode, Endpoint, FedCodeE2};
    let mut transport_identity = [0u8; 64];
    transport_identity[..32].copy_from_slice(&a.seed);
    transport_identity[32..].copy_from_slice(&[a.seed[0].wrapping_add(1); 32]);
    let endpoint = Endpoint {
        transport_identity,
        hints: vec![],
    };
    let node = EmbeddedNode {
        kid: a.kid,
        endpoint,
    };
    let code = FedCodeE2::user(p.kid, vec![node]).encode().unwrap();
    crate::store_port::ContactCode::new(code.as_bytes())
}

/// Four private people add each other in the same moment, and the app dials each code twice.
/// Would catch: two exchanges with one node that refuse each other's parts, begin anew each
/// time until the budget of a minute is spent, and then give up for good; whoever added was
/// told that it is done, and the other never sees it (#1275).
#[tokio::test]
async fn persist_adapter_four_private_people_who_add_each_other_at_once_all_find_each_other() {
    let net = crate::mesh::link::mem::MemNet::new(0x5e3f);
    let mut all = Vec::new();
    for n in 0..4u8 {
        let p = real_node_as(0xa0 + 4 * n, "user").await;
        let a = real_node(0xa2 + 4 * n).await;
        keep(&a.store, &p.record).await;
        bind_at(&a.store, &p, &a, &BindingScope::SelfScope).await;
        let mesh = on_the_net(&net, &a, true, vec![]).await;
        all.push((p, a, mesh));
    }
    for _ in 0..2 {
        for (i, (_, _, mesh)) in all.iter().enumerate() {
            for (_, (p, a, _)) in all.iter().enumerate().filter(|(j, _)| *j != i) {
                mesh.dial_contact_code(&user_code_of(p, a))
                    .await
                    .expect("dialled");
            }
        }
    }
    let knows = async |at: &RealNode, node: &RealNode| {
        let dir = at.store.engine.federation_directory();
        let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &node.key).await;
        heads.is_ok_and(|h| h.head.is_some())
    };
    let began = std::time::Instant::now();
    let found = async || {
        let mut n = 0;
        for (_, at, _) in &all {
            for (_, node, _) in all.iter().filter(|(_, a, _)| a.key != at.key) {
                n += usize::from(knows(at, node).await);
            }
        }
        n
    };
    let every = within(60, async || found().await == 12).await;
    let counts: Vec<_> = all
        .iter()
        .map(|(_, _, m)| {
            let mut c = m.metrics_totals();
            c.retain(|k, _| k.contains("owner_rows"));
            c
        })
        .collect();
    println!(
        "{} of 12 after {:?}: {counts:?}",
        found().await,
        began.elapsed()
    );
    assert!(every, "{} of 12: {counts:?}", found().await);
    // Each node had refused 8 to 24 parts by then, where the dials got in each other's way.
    for c in &counts {
        for refused in [
            crate::mesh::request::TOKEN_OWNER_ROWS_KEY_PENDING,
            crate::mesh::request::TOKEN_OWNER_ROWS_RATE_KEY,
        ] {
            assert!(!c.contains_key(refused), "{counts:?}");
        }
    }
}

/// Somebody has P's contact code, and P's node is announced, its binding private. Would
/// catch a node that keeps the rows from who holds the code: without them the request to
/// the person can't be sealed, and nobody could add them. And a code dial that forgets to
/// ask where both nodes dialled at once and the other link stays, as in one run of eight.
#[tokio::test]
async fn persist_adapter_the_code_of_a_person_brings_their_rows_from_an_announced_node() {
    let net = crate::mesh::link::mem::MemNet::new(0x5e2f);
    let p = real_node_as(0x98, "user").await;
    let (a, b) = (real_node(0x99).await, real_node(0x9b).await);
    keep(&a.store, &p.record).await;
    bind_at(&a.store, &p, &a, &BindingScope::SelfScope).await;
    let ma = on_the_net(&net, &a, true, vec![]).await;
    let mb = on_the_net(&net, &b, false, vec![]).await;
    let code = user_code_of(&p, &a);
    mb.dial_contact_code(&code).await.expect("dialled");
    let dir = b.store.engine.federation_directory();
    let bound = async || {
        let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &a.key).await;
        heads.unwrap().head.is_some()
    };
    let came = within(30, bound).await;
    assert!(came, "{:?} {:?}", mb.metrics_totals(), ma.metrics_totals());
    let withheld = ma.metrics_totals();
    let withheld = withheld.get("mesh_owner_rows_withheld");
    assert_eq!(withheld, None, "asked without the proof");
}

/// P has a contact already, and somebody else adds P by code. Would catch: own rows that are
/// of no use to who asks as soon as the person has a contact, so that nobody can add a private
/// person who has added somebody.
#[tokio::test]
async fn persist_adapter_a_person_with_a_contact_can_be_added_by_another() {
    let net = crate::mesh::link::mem::MemNet::new(0x5e60);
    let (p, u, other) = (
        real_node_as(0xd0, "user").await,
        real_node_as(0xd1, "user").await,
        real_node_as(0xd2, "user").await,
    );
    let (a, b) = (real_node(0xd4).await, real_node(0xd5).await);
    for (of, at) in [(&p, &a), (&u, &b)] {
        keep(&at.store, &of.record).await;
        bind_at(&at.store, of, at, &BindingScope::SelfScope).await;
        // Each of them has somebody else for a contact.
        keep(&at.store, &other.record).await;
        address_to(&at.store, of, at, &other.key).await;
        let own = at.store.own_owner_rows().await.unwrap().expect("its rows");
        for row in own.binding.iter().chain(&own.occurrences) {
            let row = ciris_persist::ask::rows::decode_statement(row).unwrap();
            assert!(row.payload.get_text("for_key_id").is_none());
        }
    }
    let ma = on_the_net(&net, &a, true, vec![]).await;
    let mb = on_the_net(&net, &b, true, vec![]).await;
    mb.dial_contact_code(&user_code_of(&p, &a))
        .await
        .expect("dialled");
    let knows = async |at: &RealNode, node: &RealNode| {
        let dir = at.store.engine.federation_directory();
        let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &node.key).await;
        heads.is_ok_and(|h| h.head.is_some())
    };
    let both = within(30, async || knows(&b, &a).await && knows(&a, &b).await).await;
    assert!(both, "{:?} {:?}", ma.metrics_totals(), mb.metrics_totals());
}

/// The host asks for a link to a node while a contact code of its person is being dialled, at
/// one moment or another, and again and again. Would catch: a second link that is kept in
/// place of the first, with which the exchange of owner rows ends: whoever added was told that
/// it is done, and the other never sees it (#1277).
#[tokio::test]
async fn persist_adapter_a_link_asked_for_during_a_code_dial_does_not_end_it() {
    let one = async |n: u8, after_ms: u64| {
        let net = crate::mesh::link::mem::MemNet::new(0x5e40 + u64::from(n));
        let p = real_node_as(0xb0 + 4 * n, "user").await;
        let u = real_node_as(0xb1 + 4 * n, "user").await;
        let (a, b) = (real_node(0xb2 + 4 * n).await, real_node(0xb3 + 4 * n).await);
        for (of, at) in [(&p, &a), (&u, &b)] {
            keep(&at.store, &of.record).await;
            bind_at(&at.store, of, at, &BindingScope::SelfScope).await;
        }
        let ma = on_the_net(&net, &a, true, vec![]).await;
        let mb = on_the_net(&net, &b, true, vec![]).await;
        mb.dial_contact_code(&user_code_of(&p, &a))
            .await
            .expect("dialled");
        tokio::time::sleep(std::time::Duration::from_millis(after_ms)).await;
        let ka = PeerRef::new(&a.key);
        let knows = async |at: &RealNode, node: &RealNode| {
            let dir = at.store.engine.federation_directory();
            let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &node.key).await;
            heads.is_ok_and(|h| h.head.is_some())
        };
        let both = within(20, async || {
            let _ = mb.want_peer(&ka).await;
            knows(&b, &a).await && knows(&a, &b).await
        });
        let both = both.await;
        let counts = [&ma, &mb].map(|m| {
            let mut totals = m.metrics_totals();
            totals.retain(|k, _| k.contains("owner_rows") || k.contains("supersed"));
            totals
        });
        println!("WANTED after {after_ms} ms: {both}; {counts:?}");
        both
    };
    let mut missed = Vec::new();
    for (n, after_ms) in [0, 30, 80, 150, 300, 600, 1_200, 2_500]
        .into_iter()
        .enumerate()
    {
        if !Box::pin(one(u8::try_from(n).unwrap(), after_ms)).await {
            missed.push(after_ms);
        }
    }
    assert!(missed.is_empty(), "after {missed:?} ms");
}

/// The link of a code dial closes before its handshake is through: another to that node stands
/// already, or comes up a moment later.
///
/// Would catch: a code dial that goes on only where its own link was keyed and another stood
/// the moment it closed. So it was on a slow device that dialled in the same moment as the far
/// end: the far end closed one of the two links, nobody asked for the person any more, and the
/// two never found each other (#1281).
#[tokio::test]
async fn persist_adapter_a_code_dial_that_loses_its_link_goes_on_over_the_one_that_stays() {
    for (n, stands) in [(0u8, true), (1, false)] {
        let net = crate::mesh::link::mem::MemNet::new(0x5e60 + u64::from(n));
        let p = real_node_as(0xd8 + 4 * n, "user").await;
        let u = real_node_as(0xd9 + 4 * n, "user").await;
        let (a, b) = (real_node(0xda + 4 * n).await, real_node(0xdb + 4 * n).await);
        for (of, at) in [(&p, &a), (&u, &b)] {
            keep(&at.store, &of.record).await;
            bind_at(&at.store, of, at, &BindingScope::SelfScope).await;
        }
        let ma = on_the_net(&net, &a, true, vec![]).await;
        let first = if stands { vec![a.dest] } else { vec![] };
        let mb = on_the_net(&net, &b, true, first).await;
        let ka = PeerRef::new(&a.key);
        if stands {
            assert!(within(30, async || mb.knows_peer(&ka)).await, "linked");
        }
        let knows = async |at: &RealNode, node: &RealNode| {
            let dir = at.store.engine.federation_directory();
            let heads = ciris_persist::ask::seats::owner_heads(dir.as_ref(), &node.key).await;
            heads.is_ok_and(|h| h.head.is_some())
        };
        let code = user_code_of(&p, &a);
        mb.dial_contact_code(&code).await.expect("dialled");
        net.close_newest(b.dest, a.dest);
        let both = within(30, async || {
            let _ = mb.want_peer(&ka).await;
            knows(&b, &a).await && knows(&a, &b).await
        });
        let both = both.await;
        let counts = mb.metrics_totals();
        assert!(
            both,
            "stands {stands}: {:?} {counts:?}",
            ma.metrics_totals()
        );
        let over = counts.contains_key("mesh_code_dial_taken_over");
        assert!(over, "stands {stands}: {counts:?}");
    }
}

/// Would catch a one-sided add the dialled node cannot place (#1104): the
/// owner rows a dialling, unannounced node sends of itself are kept on the
/// dialled node for THAT node only, so its person answers for it there; the
/// same rows presented for any other node are refused and nothing is kept.
///
/// Taken as production takes them (`owner_rows::take_from_dialler`): the
/// dialler's own key record, which its request carried, goes in first. The
/// test puts no record of the dialler itself. Without that record the node's
/// voice of the binding is unproven (persist 62.8, CC 2.6.1.8 step 8): on a
/// second dialled node the rows offered alone wait, and the binding's node
/// voice waits on the dialler's key.
#[tokio::test]
async fn persist_adapter_a_dialled_node_takes_its_dialler_owner_rows_for_that_node_only() {
    use crate::mesh::owner_rows::{encode, take_from_dialler, TOKEN_TAKEN, TOKEN_TAKEN_REFUSED};
    use crate::store_port::{OwnerOutcome, WaitKind};
    use ciris_persist::ask::admit::VoiceReading;
    let a = real_node_as(0xd0, "user").await;
    let na = real_node(0xd1).await;
    let nb = real_node(0xd2).await;
    let other = real_node(0xd3).await;
    let nc = real_node(0xd4).await;
    keep(&na.store, &a.record).await;
    bind_at(&na.store, &a, &na, &BindingScope::SelfScope).await;
    let rows = na
        .store
        .own_owner_rows()
        .await
        .expect("readable")
        .expect("owned");
    let enc = encode(&rows.key_record, &rows.binding, &rows.occurrences);
    let record_of = |n: &RealNode| -> Arc<[u8]> { Arc::from(&n.record[..]) };

    // Presented by another node (with that node's own record): refused.
    let wrong = take_from_dialler(
        nb.store.as_ref(),
        &PeerRef::new(&other.key),
        &record_of(&other),
        &enc,
        None,
    )
    .await;
    assert!(
        wrong.tokens.contains(&TOKEN_TAKEN_REFUSED) && wrong.occurrences.is_none(),
        "rows of another node: {wrong:?}"
    );
    // By the dialler itself: admitted, and its node answers for its person.
    let ok = take_from_dialler(
        nb.store.as_ref(),
        &PeerRef::new(&na.key),
        &record_of(&na),
        &enc,
        None,
    )
    .await;
    assert_eq!(ok.tokens, vec![TOKEN_TAKEN], "{ok:?}");
    assert!(ok.occurrences.is_some(), "{ok:?}");
    assert_eq!(
        nb.store.node_answers_for(&na.kid, &a.kid).await.unwrap(),
        crate::store_port::AnswersFor::Yes,
        "the dialler's node answers for its person here now"
    );

    // Why the record goes first: offered alone, the rows wait, and the
    // binding's node voice waits on the dialler's key.
    // So also when it is asked again with the rows held by then: a contact code's owner
    // check asks until the record is there, and "no owner" would end it.
    let alone = async || {
        nc.store
            .admit_peer_owner(&PeerRef::new(&na.key), &rows.key_record, &rows.binding)
            .await
            .expect("answered")
    };
    for asked in ["first", "again"] {
        let o = alone().await;
        assert!(
            matches!(o, OwnerOutcome::Waiting(WaitKind::Other(ref w)) if &**w == "owner_binding_incomplete"),
            "{asked}, without the dialler's record: {o:?}"
        );
    }
    let binding_row =
        ciris_persist::federation::edition2::names::RowId::of_statement(&rows.binding[0]).unwrap();
    let why = nc
        .store
        .engine
        .voice_readings(&binding_row.0)
        .await
        .unwrap();
    println!("store_port_live_person binding without the dialler's record: {why:?}");
    assert!(
        why.iter().any(|(_, r)| matches!(r, VoiceReading::Waiting(on) if on.iter().any(|w| w.contains(&na.key)))),
        "the node's voice waits on the dialler's key: {why:?}"
    );
    // With the record it is an answer.
    keep(&nc.store, &na.record).await;
    assert_eq!(alone().await, OwnerOutcome::Admitted { resolved: true });
}

// ---- v62.8: a row reads only from statements of its issuer -----------------

/// The statement id the store keys `bytes` under, checked to be stored.
async fn assert_stored(store: &crate::store_port::persist::PersistStore, what: &str, bytes: &[u8]) {
    assert!(store.has(&sid(bytes)).await.unwrap(), "{what} is stored");
}

/// Put through the door: kept (admitted, or held waiting), never refused.
async fn put_kept(
    store: &crate::store_port::persist::PersistStore,
    what: &str,
    bytes: &[u8],
) -> crate::store_port::PutOutcome {
    use crate::store_port::PutOutcome;
    let o = store.put(Arc::from(bytes), None).await.expect("put");
    assert!(
        matches!(o, PutOutcome::Admitted | PutOutcome::Held { .. }),
        "{what} is kept: {o:?}"
    );
    assert_stored(store, what, bytes).await;
    o
}

/// U's person rows, to a stranger and to `n`, carry none of `forbidden`
/// and still list U's key record. Wherever the binding row `binding` is
/// listed, every statement it carries is proven at the serving store: a row
/// may be carried on its real voices, never on a statement that is no voice
/// of its issuer.
async fn rows_of_u_carry_none_of(
    s: &RealNode,
    u: &RealNode,
    n: &RealNode,
    binding: &ciris_persist::federation::edition2::names::RowId,
    forbidden: &[(&str, &[u8])],
) {
    use ciris_persist::ask::admit::VoiceReading;
    let readings = s.store.engine.voice_readings(&binding.0).await.unwrap();
    for (who, peer) in [("a stranger", stranger()), ("N", PeerRef::new(&n.key))] {
        let page = s.store.person_rows(&u.key, &peer, 192, None).await.unwrap();
        let got = ids(&page);
        for (what, bytes) in forbidden {
            assert!(
                !got.contains(&sid(bytes)),
                "U's rows to {who} do not carry {what}: {page:?}"
            );
        }
        for r in page.rows.iter().filter(|r| r.row.0 == binding.0) {
            println!(
                "store_port_live_person U's rows to {who} carry the binding on {:?}",
                r.statements
            );
            for st in &r.statements {
                assert!(
                    readings
                        .iter()
                        .any(|(id, v)| *id == st.0 && matches!(v, VoiceReading::Proven)),
                    "every statement the binding is carried on to {who} is proven: \
                     {st:?} in {readings:?}"
                );
            }
        }
        assert!(
            got.contains(&sid(&u.record)),
            "U's rows to {who} still list U's key record: {page:?}"
        );
    }
}

/// Would catch a forged issuer being read as the person (persist 62.8, CC
/// 2.6.1.7): an owner binding of node N whose `iss` is the victim U, signed
/// by another key X (its own record held, so the signature checks). The door
/// keeps it, it is no voice of U, U's person rows carry it neither to a
/// stranger nor to N, and N does not answer for U (the store knows U's one
/// node, C, so the answer before is No). Then N voices the same binding
/// with its own key: U's voice of it is still unproven, so N still does not
/// answer for U. U's rows may now list the row, carried on N's own proven
/// statement alone (a one-voice binding that never concludes for U, persist
/// 9f556a4b), but never on the statement X signed as U.
#[tokio::test]
async fn persist_adapter_a_statement_naming_a_person_but_signed_by_another_key_is_not_theirs() {
    use crate::store_port::AnswersFor;
    let (s, u, _c, _, _) = Box::pin(serving()).await;
    let x = real_node_as(0xd6, "user").await;
    let n = real_node(0xd7).await;
    for (what, rec) in [("X's key record", &x.record), ("N's key record", &n.record)] {
        put_kept(&s.store, what, rec).await;
    }
    assert_eq!(
        s.store.node_answers_for(&n.kid, &u.kid).await.unwrap(),
        AnswersFor::No,
        "before: N is not U's"
    );
    let (kid_x, _) = signer_identity(&x.signer).await.expect("identity");
    let (_, iss_u) = signer_identity(&u.signer).await.expect("identity");
    let (kid_n, iss_n) = signer_identity(&n.signer).await.expect("identity");
    let draft = owner_binding(
        &Pen {
            kid: kid_x,
            iss: iss_u,
        },
        &n.key,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        now_ms(),
    )
    .expect("a binding draft");
    let forged = x.store.engine.sign_draft(&draft).await.expect("X signs");
    let out = put_kept(&s.store, "the forged binding", &forged).await;
    println!("store_port_live_person forged binding put -> {out:?}");
    let row = ciris_persist::federation::edition2::names::RowId::of_statement(&forged).unwrap();
    let why = s.store.engine.voice_readings(&row.0).await.unwrap();
    let forged_id = statement_id_of(&forged).unwrap();
    assert!(
        why.iter().any(|(id, r)| *id == forged_id
            && !matches!(r, ciris_persist::ask::admit::VoiceReading::Proven)),
        "the forged statement is no voice of U: {why:?}"
    );
    assert_eq!(
        s.store.node_answers_for(&n.kid, &u.kid).await.unwrap(),
        AnswersFor::No,
        "a binding U never signed does not make N answer for U"
    );
    rows_of_u_carry_none_of(
        &s,
        &u,
        &n,
        &row,
        &[("the statement X signed as U", &forged)],
    )
    .await;

    // N voices the same binding: half of it is N's, and U's half is X's.
    let by_node = n
        .store
        .engine
        .sign_draft(
            &further_voice(
                &forged,
                &Pen {
                    kid: kid_n,
                    iss: iss_n,
                },
            )
            .expect("node voice draft"),
        )
        .await
        .expect("N signs");
    let out_n = put_kept(&s.store, "N's voice of it", &by_node).await;
    let dir = s.store.dir();
    println!(
        "store_port_live_person N's voice put -> {out_n:?}; the row loads as {:?}",
        ciris_persist::ask::rows::load_row(dir.as_ref(), &row).await
    );
    let answer = s.store.node_answers_for(&n.kid, &u.kid).await.unwrap();
    println!("store_port_live_person N answers for U, N's voice held -> {answer:?}");
    assert_ne!(
        answer,
        AnswersFor::Yes,
        "with N's own voice, U's half is still not U's"
    );
    rows_of_u_carry_none_of(
        &s,
        &u,
        &n,
        &row,
        &[("the statement X signed as U", &forged)],
    )
    .await;
}

/// A standalone composite key: its pen, its public key and a signer.
struct Signer {
    composite: ciris_persist::signing::LocalSigner,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
    _dir: tempfile::TempDir,
}

async fn signer_of(seed: u8) -> Signer {
    use ciris_persist::federation::edition2::produce::composite_public_key;
    use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
    let dir = tempfile::tempdir().expect("temp dir");
    let (sk, pq) = (dir.path().join("s.bin"), dir.path().join("q.bin"));
    std::fs::write(&sk, [seed; 32]).unwrap();
    std::fs::write(&pq, [seed.wrapping_add(100); 32]).unwrap();
    let signer = LocalSigner::from_config(&LocalSignerConfig {
        key_id: format!("person-{seed}"),
        key_path: sk,
        pqc_key_id: Some(format!("person-pqc-{seed}")),
        pqc_key_path: Some(pq),
    })
    .expect("signer");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Signer {
        composite: signer,
        pen: Pen { kid, iss },
        key,
        _dir: dir,
    }
}

impl Signer {
    async fn sign(&self, d: &ciris_persist::federation::edition2::emit::Draft) -> Vec<u8> {
        d.assemble(
            self.composite
                .sign_composite(&d.sig_structure)
                .await
                .unwrap(),
        )
    }
    async fn sign_blind(&self, d: &ciris_persist::federation::erasable::BlindDraft) -> Vec<u8> {
        d.assemble(
            self.composite
                .sign_composite(d.sig_structure())
                .await
                .unwrap(),
        )
    }
}

/// Would catch a person's second device whose posts no co-member reads, or
/// reads without the proof (persist 62.8, CC 2.6.1.8 step 8): C founds a
/// public community and counts P in; P's second device D2 (a key record
/// issued by P) posts in it, its post signed by D2 under P's `iss`.
///
/// - (a) On store M1, P's `identity:occurrence` of D2 placed at the community
///   is held before the post: the post reads, from D2's voice.
/// - (b) On store M2, the post arrives first: it is stored and does not read,
///   and `voice_readings` names D2's proof as what it waits on. Once the
///   occurrence lands, the next read presents it.
#[tokio::test]
async fn persist_adapter_a_second_devices_post_reads_once_its_occurrence_is_held() {
    use ciris_persist::ask::admit::VoiceReading;
    use ciris_persist::ask::produce::{
        accept_invitation, content_row, counted_widening, found_room, key_record, occurrence,
        propose_member, Change, ContentFacts, Founder, Founding, GroupKind, KeyRecord, Occurrence,
        OccurrenceKind, Proposal, RoomVoice,
    };
    use ciris_persist::ask::rows::{load_row, Loaded};
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::names::RowId as EngineRow;
    use ciris_verify_core::cde::Value;
    let m1 = real_node(0xf0).await;
    let m2 = real_node(0xf1).await;
    let c = signer_of(0xf2).await;
    let p = signer_of(0xf3).await;
    let d2 = signer_of(0xf4).await;
    let row = |st: &[u8]| EngineRow::of_statement(st).expect("a row");
    let base = now_ms() - 600_000;
    let rec_c = c
        .sign(&key_record_draft(&c.key, &["user"], base, None, None).unwrap())
        .await;
    let rec_p = p
        .sign(&key_record_draft(&p.key, &["user"], base, None, None).unwrap())
        .await;
    let rec_d2 = d2
        .sign(
            &key_record(&KeyRecord {
                key: &d2.key,
                identity_types: &["user"],
                asserted_at_ms: base,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&p.pen.iss),
            })
            .expect("device record"),
        )
        .await;
    // The community: C founds it, P is proposed, accepts, is counted in.
    let nonce = [0x6b; 32];
    let founders = [Founder {
        key: c.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [c.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("founding", &holders), ("moderate", &holders)];
    let founded = found_room(
        &c.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a public room",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: base + 100,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("founding");
    let group = founded.group.clone();
    let founding = c.sign(&founded.draft).await;
    let prop = c
        .sign(
            &propose_member(
                &c.pen,
                &p.pen.iss,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &row(&founding).0,
                    role: None,
                    asserted_at_ms: base + 200,
                    expires_at_ms: base + 9_000_000,
                    voice: RoomVoice::Public,
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                },
            )
            .expect("proposal"),
        )
        .await;
    let acc = p
        .sign(
            &accept_invitation(
                &p.pen,
                GroupKind::Community,
                &group,
                &row(&prop).0,
                None,
                &RoomVoice::Public,
                &[row(&rec_p).0],
                base + 300,
            )
            .expect("acceptance"),
        )
        .await;
    let wid = c
        .sign(
            &counted_widening(
                &c.pen,
                &Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &p.pen.iss,
                    head: &row(&founding).0,
                    further_heads: &[],
                    effective_at_ms: base + 400,
                    asserted_at_ms: base + 400,
                    voice: RoomVoice::Public,
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                },
                &row(&acc).0,
                None,
                base + 400,
            )
            .expect("widening"),
        )
        .await;
    // P places D2 in its voice, at the community (D2 cosigns).
    let occ = p
        .sign(
            &occurrence(
                &p.pen,
                &Occurrence {
                    kind: OccurrenceKind::DeviceUnderPerson {
                        bound_key_types: &["user"],
                    },
                    identity_key_id: &p.pen.iss,
                    occurrence_key_id: &d2.pen.iss,
                    device_class: "phone",
                    asserted_at_ms: base + 1_000,
                    valid_until_ms: None,
                    hardware_attestation: None,
                    encryption_pubkeys: None,
                    transport: None,
                    dial_hints: &[],
                    head: &row(&rec_p).0,
                    further_heads: &[],
                    cites: &[row(&rec_d2).0],
                    room_binding_xwing_pubkey: None,
                    for_key_id: None,
                    at: BindingScope::Community(&group),
                },
            )
            .expect("the device's occurrence"),
        )
        .await;
    let occ_d2 = d2.sign(&further_voice(&occ, &d2.pen).unwrap()).await;
    // The post: D2 signs under P's iss.
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("from P's second device".into()),
    )]);
    let post = d2
        .sign_blind(
            &content_row(
                &Pen {
                    kid: d2.pen.kid,
                    iss: p.pen.iss.clone(),
                },
                "chat:message:v1",
                &body,
                &ContentFacts {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &row(&wid).0,
                    prev: None,
                    further_prev: &[],
                    answers: None,
                    voice: RoomVoice::Public,
                    asserted_at_ms: base + 2_000,
                },
            )
            .expect("a post"),
        )
        .await;
    let post_row = row(&post);
    let reads = |m: &RealNode| {
        let dir = m.store.dir();
        async move { load_row(dir.as_ref(), &post_row).await.expect("load") }
    };
    let background = [&rec_c, &rec_p, &rec_d2, &founding, &prop, &acc, &wid];
    for m in [&m1, &m2] {
        for (i, st) in background.iter().enumerate() {
            put_kept(&m.store, &format!("background [{i}]"), st).await;
        }
    }

    // (a) M1: the occurrence first, then the post. It reads, from D2.
    put_kept(&m1.store, "the occurrence", &occ).await;
    put_kept(&m1.store, "D2's voice of it", &occ_d2).await;
    put_kept(&m1.store, "the post", &post).await;
    match reads(&m1).await {
        Loaded::Row(r) => assert!(
            !r.voices.is_empty() && r.voices.iter().all(|v| v.key == d2.pen.iss),
            "presented from D2's voice: {:?}",
            r.voices
        ),
        other => panic!("M1 reads the post: {other:?}"),
    }

    // (b) M2: the post first. Stored, not read, and waiting on D2's proof.
    let out = put_kept(&m2.store, "the post before its proof", &post).await;
    println!("store_port_live_person post before its proof -> {out:?}");
    let before = reads(&m2).await;
    assert!(
        matches!(before, Loaded::Unproven { .. }),
        "M2 does not read the post yet: {before:?}"
    );
    let why = m2.store.engine.voice_readings(&post_row.0).await.unwrap();
    println!("store_port_live_person post waits on: {why:?}");
    let post_id = statement_id_of(&post).unwrap();
    assert!(
        why.iter().any(|(id, r)| *id == post_id
            && matches!(r, VoiceReading::Waiting(on) if on.iter().any(|w| w.contains(&d2.pen.iss)))),
        "the reading names D2's proof as what it waits on: {why:?}"
    );
    put_kept(&m2.store, "the occurrence", &occ).await;
    put_kept(&m2.store, "D2's voice of it", &occ_d2).await;
    match reads(&m2).await {
        Loaded::Row(r) => assert!(
            r.voices.iter().all(|v| v.key == d2.pen.iss),
            "presented from D2's voice: {:?}",
            r.voices
        ),
        other => panic!("M2 reads the post once its occurrence is held: {other:?}"),
    }
}

/// Would catch a first contact from memory that stores something, or that
/// takes a hello the store's own door would refuse: the node's own pair
/// passes and nothing is held after it; a changed route, another node's route
/// and a route this store holds already do not.
#[tokio::test]
async fn persist_adapter_checks_a_hello_and_stores_nothing() {
    use crate::store_port::RowId;
    let (s, c, other) = (
        real_node(0xe0).await,
        real_node(0xe1).await,
        real_node(0xe2).await,
    );
    let at = i64::try_from(now_ms()).unwrap();
    let set = |route: &[u8]| -> Vec<(RowId, Arc<[u8]>)> {
        vec![
            (RowId([1; 32]), Arc::from(&c.record[..])),
            (RowId([2; 32]), Arc::from(route)),
        ]
    };
    let got = s
        .store
        .check_hello(&set(&c.route), at)
        .await
        .unwrap()
        .expect("the node's own pair");
    assert_eq!(
        (&*got.node.0, got.destination_hash),
        (c.key.as_str(), c.dest)
    );
    assert!(!s.store.has(&sid(&c.record)).await.unwrap());
    assert!(!s.store.has(&sid(&c.route)).await.unwrap());
    let mut changed = c.route.clone();
    *changed.last_mut().unwrap() ^= 1;
    for route in [&changed, &other.route] {
        let got = s.store.check_hello(&set(route), at).await.unwrap();
        assert!(got.is_none(), "{got:?}");
    }
    keep(&s.store, &c.record).await;
    keep(&s.store, &c.route).await;
    let got = s.store.check_hello(&set(&c.route), at).await.unwrap();
    assert!(got.is_none(), "held: the store's own answer counts");
}

#[path = "live_agent.rs"]
mod live_agent;

#[path = "live_strangers.rs"]
mod live_strangers;

#[path = "live_refusals.rs"]
mod live_refusals;
