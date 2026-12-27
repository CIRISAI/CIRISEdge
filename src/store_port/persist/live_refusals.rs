//! A person's block (CC 3.4, CC 5.4.6) through the REAL persist adapter: whom
//! `StorePort::refuses` names, and what a running node then does with a
//! request of theirs. A child of `live_person`; uses its keys.

use std::time::Duration;

use ciris_persist::ask::moderation::{refuse_peer, RefusedPeer};
use ciris_persist::ask::produce::claim_withdraw;

use super::super::live_tests::{layer_of, mesh_config};
use super::*;
use crate::mesh::link::mem::MemNet;
use crate::mesh::node::{IncomingRequest, Mesh, MeshHandle, RequestHandler, RequestSigner};
use crate::mesh::request::ProofVerifier;
use crate::store_port::{MayShow, Refuses};

/// Requests here are signed by nobody and taken as the sender's whose key
/// record they carry: what is tested is what comes after that.
struct Unsigned;

impl RequestSigner for Unsigned {
    fn sign(&self, _preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        Ok(vec![1])
    }
}

struct TakenAs(Vec<u8>, String);

impl ProofVerifier for TakenAs {
    fn verify(&self, record: &[u8], _pre: &[u8], _proof: &[u8]) -> Result<String, &'static str> {
        (record == self.0).then(|| self.1.clone()).ok_or("unknown")
    }
}

struct Pong;

#[async_trait::async_trait]
impl RequestHandler for Pong {
    async fn handle(&self, _req: IncomingRequest) -> (Status, Vec<u8>) {
        (Status::Ok, b"pong".to_vec())
    }
}

/// What `n` answers a request that `from` sends it.
async fn asked(from: &MeshHandle, n: &RealNode, wait: Duration) -> Result<Status, String> {
    let got = from.request(n.dest, &n.kid, 9, b"ping".to_vec(), wait);
    got.await.map(|(s, _)| s).map_err(|e| format!("{e:?}"))
}

/// Would catch a block that names a person and leaves their devices alone, one
/// that reaches anybody else, one that the running node does not honour, and
/// one that outlives its withdrawal. The block names the person, as a user
/// blocks a person; the request comes from the node that person owns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persist_adapter_a_blocked_persons_node_gets_no_answer_until_the_block_is_withdrawn() {
    // This is about the block. How many requests a key may make is another matter, and one
    // that is asked again on a second link counts again.
    Box::pin(a_block_and_its_end(1_000, false, |after| {
        assert_eq!(after, Ok(Status::Ok), "the block is withdrawn");
    }))
    .await;
}

/// Would catch a person whose block was taken back and who still hears nothing: what they
/// asked for meanwhile used up what their key may ask, and the door turned them away
/// without a word, as if they were blocked (#1269).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persist_adapter_after_a_block_the_door_says_that_it_was_too_much() {
    Box::pin(a_block_and_its_end(8, true, |after| {
        assert!(after.is_ok() && after != Ok(Status::Ok), "{after:?}");
    }))
    .await;
}

/// The node takes `per_window` requests of one key in a window, and with `all` as many are
/// made while the block holds. `then` sees what a request gets once it is withdrawn.
async fn a_block_and_its_end(per_window: u32, all: bool, then: impl Fn(Result<Status, String>)) {
    let n = real_node(0x51).await;
    let (u, a, other) = (
        real_node_as(0x53, "user").await,
        real_node(0x55).await,
        real_node(0x57).await,
    );
    for x in [&u, &a, &other] {
        keep(&n.store, &x.record).await;
    }
    bind_at(&n.store, &u, &a, &BindingScope::Federation).await;
    let me = PeerRef::new(&n.key);
    let refused = |k: &str| {
        let (store, me, k) = (n.store.clone(), me.clone(), PeerRef::new(k));
        async move { store.refuses(&me, &k).await.expect("an answer") }
    };
    for x in [&u, &a, &other] {
        assert_eq!(refused(&x.key).await, Refuses::No);
    }

    let net = MemNet::new(41);
    let mut cn = mesh_config(&n, layer_of(&net, &n), vec![]);
    cn.verifier = Arc::new(TakenAs(a.record.clone(), a.key.clone()));
    cn.request_door.per_key_per_window = per_window;
    cn.request_door.per_link_per_window = 1_000;
    let mut ca = mesh_config(&a, layer_of(&net, &a), vec![n.dest]);
    ca.signer = Arc::new(Unsigned);
    let mn = Mesh::start(cn)
        .await
        .unwrap_or_else(|e| panic!("n: {}", e.token()));
    let ma = Mesh::start(ca)
        .await
        .unwrap_or_else(|e| panic!("a: {}", e.token()));
    mn.on_request(9, Arc::new(Pong));
    let before = asked(&ma, &n, Duration::from_secs(20)).await;
    assert_eq!(before, Ok(Status::Ok), "before the block");

    let (kid, iss) = signer_identity(&n.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let at = now_ms();
    let block = refuse_peer(
        &pen,
        &RefusedPeer {
            node: &n.key,
            peer: &u.key,
            head: None,
            asserted_at_ms: at,
        },
    );
    let block = n.store.engine.sign_draft(&block.unwrap()).await.unwrap();
    keep(&n.store, &block).await;
    assert_eq!(refused(&u.key).await, Refuses::Yes, "the person");
    assert_eq!(refused(&a.key).await, Refuses::Yes, "the node they own");
    assert_eq!(refused(&other.key).await, Refuses::No);
    let nobody = stranger();
    assert_eq!(refused(&nobody.0).await, Refuses::No);
    // What an open direct link is asked every five seconds.
    let direct = n.store.may_go_direct(&me, &PeerRef::new(&a.key)).await;
    assert_eq!(direct.expect("an answer"), MayShow::No);
    let during = asked(&ma, &n, Duration::from_secs(2)).await;
    assert!(during.is_err(), "blocked, and answered: {during:?}");
    let dropped = || {
        let of = mn.metrics_totals();
        of.contains_key("mesh_request_refused_peer")
    };
    // On a busy machine the first may not have come when the asker gives up.
    for _ in 0..10 {
        if dropped() {
            break;
        }
        let more = asked(&ma, &n, Duration::from_secs(2)).await;
        assert!(more.is_err(), "blocked, and answered: {more:?}");
    }
    assert!(dropped());
    let turned_away = || mn.metrics_totals().contains_key("mesh_request_rate_key");
    for _ in 0..if all { 50 } else { 0 } {
        if turned_away() {
            break;
        }
        let more = asked(&ma, &n, Duration::from_millis(300)).await;
        assert!(more.is_err(), "blocked, and answered: {more:?}");
    }
    assert_eq!(turned_away(), all);

    let lift = claim_withdraw(&pen, &block, None, at + 1).unwrap();
    let lift = n.store.engine.sign_draft(&lift).await.unwrap();
    keep(&n.store, &lift).await;
    assert_eq!(refused(&a.key).await, Refuses::No);
    let after = asked(&ma, &n, Duration::from_secs(20)).await;
    then(after);
    ma.shutdown(Duration::from_secs(2)).await;
    mn.shutdown(Duration::from_secs(2)).await;
}

/// Two who have added each other, and then one blocks the other. Would catch a block
/// that leaves the direct path open: with it goes this node's address, to a person its
/// owner wants nothing more to do with (CIRISEdge#1181). Persist reads the refusal ahead
/// of every ground. They are contacts here, for between strangers the answer is No
/// without any block.
#[tokio::test]
async fn persist_adapter_a_blocked_contact_is_shown_no_address_until_the_block_is_withdrawn() {
    let p = real_node_as(0x61, "user").await;
    let n = real_node(0x62).await;
    let u = real_node_as(0x63, "user").await;
    let a = real_node(0x64).await;
    for x in [&p, &u, &a] {
        keep(&n.store, &x.record).await;
    }
    bind_at(&n.store, &p, &n, &BindingScope::Federation).await;
    bind_at(&n.store, &u, &a, &BindingScope::Federation).await;
    address_to(&n.store, &u, &a, &p.key).await;
    address_to(&n.store, &p, &n, &u.key).await;
    let (me, them) = (PeerRef::new(&n.key), PeerRef::new(&a.key));
    let direct = || async { n.store.may_go_direct(&me, &them).await.expect("an answer") };
    assert_eq!(direct().await, MayShow::Yes, "contacts");

    let (kid, iss) = signer_identity(&n.signer).await.expect("identity");
    let pen = Pen { kid, iss };
    let at = now_ms();
    let block = refuse_peer(
        &pen,
        &RefusedPeer {
            node: &n.key,
            peer: &u.key,
            head: None,
            asserted_at_ms: at,
        },
    );
    let block = n.store.engine.sign_draft(&block.unwrap()).await.unwrap();
    keep(&n.store, &block).await;
    assert_eq!(n.store.refuses(&me, &them).await.unwrap(), Refuses::Yes);
    assert_eq!(direct().await, MayShow::No, "blocked");

    let lift = claim_withdraw(&pen, &block, None, at + 1).unwrap();
    let lift = n.store.engine.sign_draft(&lift).await.unwrap();
    keep(&n.store, &lift).await;
    assert_eq!(direct().await, MayShow::Yes, "the block is withdrawn");
}
