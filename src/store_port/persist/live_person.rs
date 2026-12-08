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
    let (s, u, c, by_owner, by_node) = serving().await;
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
    let (s, u, c, _, _) = serving().await;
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
async fn bind_at(
    store: &crate::store_port::persist::PersistStore,
    owner: &RealNode,
    node: &RealNode,
    scope: &BindingScope<'_>,
) {
    let (kid_o, iss_o) = signer_identity(&owner.signer).await.expect("identity");
    let (kid_n, iss_n) = signer_identity(&node.signer).await.expect("identity");
    let draft = owner_binding(
        &Pen {
            kid: kid_o,
            iss: iss_o,
        },
        &node.key,
        &["infra:serve".to_owned()],
        scope,
        now_ms(),
    )
    .expect("a binding");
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
    let (s, _u, c, _, _) = serving().await;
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
    let (s, u, _c, _, _) = serving().await;
    // A binding U states at `self` of a DIFFERENT node (a row of its own: a
    // second statement over the same owner/node pair is the same row, not a
    // second one, so the owner binding of `c` cannot carry this): for U alone.
    let other = real_node_as(0xd5, "node").await;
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
    let (s, u, c, _, _) = serving().await;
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

/// Would catch a one-sided add the dialled node cannot place (#1104): the
/// owner rows a dialling, unannounced node sends of itself are kept on the
/// dialled node for THAT node only, so its person answers for it there; the
/// same rows presented for any other node are refused and nothing is kept.
#[tokio::test]
async fn persist_adapter_a_dialled_node_takes_its_dialler_owner_rows_for_that_node_only() {
    use crate::store_port::OwnerOutcome;
    let a = real_node_as(0xd0, "user").await;
    let na = real_node(0xd1).await;
    let nb = real_node(0xd2).await;
    let other = real_node(0xd3).await;
    keep(&na.store, &a.record).await;
    bind_at(&na.store, &a, &na, &BindingScope::SelfScope).await;
    let rows = na
        .store
        .own_owner_rows()
        .await
        .expect("readable")
        .expect("owned");
    let wrong = nb
        .store
        .admit_peer_owner(&PeerRef::new(&other.key), &rows.key_record, &rows.binding)
        .await
        .expect("answered");
    assert!(
        matches!(wrong, OwnerOutcome::Refused { .. }),
        "rows of another node: {wrong:?}"
    );
    let ok = nb
        .store
        .admit_peer_owner(&PeerRef::new(&na.key), &rows.key_record, &rows.binding)
        .await
        .expect("answered");
    assert!(matches!(ok, OwnerOutcome::Admitted { .. }), "{ok:?}");
    assert_eq!(
        nb.store.node_answers_for(&na.kid, &a.kid).await.unwrap(),
        crate::store_port::AnswersFor::Yes,
        "the dialler's node answers for its person here now"
    );
}
