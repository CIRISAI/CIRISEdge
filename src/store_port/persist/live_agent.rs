//! An agent that runs in two places (CC 3.3.6), over the mesh and on real
//! stores: what it keeps at `self` is in both, as a person's own rows are on
//! their devices. P owns the nodes of both places and the agent. The agent's
//! first key runs on the first node, and a key of its own runs on the second,
//! which P adds there. A child of `live_person`; uses its helpers.
//!
//! Edge has no rule of its own for an agent. What it has to get right is the
//! key plane: a node takes a key record placed for everyone only where a row
//! it was sent names that key (`mesh::required`), so the record of the added
//! key has to follow from the row that adds it.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use ciris_persist::ask::agent_keys::{add, content_keys_of_agent, end, NewAgentKey};
use ciris_persist::ask::agent_records::Standing;
use ciris_persist::ask::content_grants::CONTENT_GRANT_DIMENSION;
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::BlobStorage as _;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;

use super::super::live_tests::{
    layer_of, mesh_config, real_node_with_an_agent, whole_feed, RealNode as Node,
};
use super::*;
use crate::mesh::link::mem::MemNet;
use crate::mesh::node::{Mesh, MeshHandle};

/// A place the agent runs in: a node of P's, and the agent's engine over that
/// node's store.
struct Place {
    node: Node,
    agent: Arc<Engine>,
    /// The agent's key here.
    key: String,
    /// The node's mesh, once it runs.
    mesh: OnceLock<MeshHandle>,
}

impl Place {
    /// As a home of P's is once P has its node: it holds P's key record and
    /// P's binding of the node, placed at `at`.
    async fn new(agent_byte: u8, node_byte: u8, p: &Node, at: &BindingScope<'_>) -> Self {
        let (node, agent) = real_node_with_an_agent(agent_byte, node_byte).await;
        let key = agent.local_derived_key_id().await.expect("the agent's key");
        keep(&node.store, &p.record).await;
        bind_at(&node.store, p, &node, at).await;
        Self {
            node,
            agent,
            key,
            mesh: OnceLock::new(),
        }
    }

    /// The node on the network, dialling `first`.
    async fn starts(&self, net: &MemNet, first: &[&Node]) {
        let mesh = starts(net, &self.node, true, first).await;
        assert!(self.mesh.set(mesh).is_ok(), "started once");
    }

    /// What a host does after each row it writes straight to the store. Without
    /// it the row waits for the next repeating pass, and those grow apart.
    fn tells(&self) {
        if let Some(mesh) = self.mesh.get() {
            mesh.store_changed();
        }
    }

    /// The content keys of the store here: `(x25519, ml_kem_768)`.
    async fn content_keys(&self) -> (Vec<u8>, Vec<u8>) {
        let store = self.agent.sqlite_backend().expect("a sqlite store");
        let keys = store.load_or_init_content_kem_identity().await;
        let keys = keys.expect("content keys");
        let bytes = |b64: &str| STANDARD.decode(b64).expect("base64");
        (
            bytes(&keys.x25519_pubkey_b64),
            bytes(&keys.ml_kem_768_pubkey_b64),
        )
    }

    /// P states the key here as a key of `agent`, over what is held here.
    async fn is_added_to(&self, agent: &str, p: &Node) {
        let (x25519, ml_kem) = self.content_keys().await;
        let dir = self.agent.federation_directory();
        let row = NewAgentKey {
            agent,
            key: &self.key,
            at: &OwedScope::SelfScope,
            asserted_at_ms: now_ms(),
            valid_until_ms: None,
            encryption_pubkeys: Some((&x25519, &ml_kem)),
        };
        let draft = add(dir.as_ref(), &pen_of(&p.key), &row).await;
        let draft = draft.expect("the owner may add it");
        let by_owner = p.store.engine.sign_draft(&draft).await.expect("P signs");
        let voice = further_voice(&by_owner, &pen_of(&self.key)).expect("the key's voice");
        let by_key = self.agent.sign_draft(&voice).await.expect("the key signs");
        keep(&self.node.store, &by_key).await;
        keep(&self.node.store, &by_owner).await;
        self.tells();
    }

    /// The keys of `agent` that count and are given what it keeps, as this
    /// place reads them: one for each place it runs in. None while that cannot
    /// be told here yet.
    async fn keys_of(&self, agent: &str) -> Vec<String> {
        let (dir, agent) = (self.agent.federation_directory(), agent.to_owned());
        let keys = content_keys_of_agent(dir.as_ref(), &agent, now_ms()).await;
        let keys = keys.map(|k| k.keys).unwrap_or_default();
        keys.into_iter().map(|k| k.key).collect()
    }

    /// What the host does when rows came.
    async fn syncs(&self) {
        let done = self.agent.agent_graph_sync(false).await.expect("a sync");
        assert_eq!(done.failed, 0, "{done:?}");
        if done.given > 0 {
            self.tells();
        }
    }

    /// What the agent reads of a record here.
    async fn reads(&self, name: &str) -> (Standing, Vec<Vec<u8>>) {
        let v = self.agent.agent_record_read(name).await.expect("a read");
        let content = v.heads.into_iter().map(|h| h.content).collect();
        (v.standing, content)
    }

    /// How many wraps the node here holds that give `key` something the agent keeps.
    async fn given_to(&self, key: &str) -> usize {
        let mut out = 0;
        for item in whole_feed(&self.node.store, 1000).await {
            let held = self.node.store.get(&item.statement_id).await;
            let held = held.expect("a read").expect("in the feed, so held");
            let Ok(row) = decode_statement(&held.bytes) else {
                continue;
            };
            let is = |field: &str, what: &str| {
                row.payload.get_text(field).and_then(Value::as_text) == Some(what)
            };
            out +=
                usize::from(is("dimension", CONTENT_GRANT_DIMENSION) && is("recipient_key", key));
        }
        out
    }

    /// Write a record over the versions read here.
    async fn writes(&self, name: &str, content: &[u8]) {
        let read = self.agent.agent_record_read(name).await.expect("a read");
        let over = read.head_ids();
        let put = self.agent.agent_record_put(name, content, &over).await;
        put.expect("the record is written");
        self.tells();
    }
}

/// Wait, bounded, until `so`. Bound: 60 s; what crosses is a few dozen rows, a
/// debug build proves each one's two signatures in some 20 ms, and the nodes
/// offer what is new every 200 ms.
async fn until(what: &str, mut so: impl AsyncFnMut() -> bool) {
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_mins(1) {
        if so().await {
            println!("live_agent {what}: after {:?}", started.elapsed());
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not within 60 s: {what}");
}

/// The statements `at` holds of rows placed at `self`.
async fn at_self(at: &Node) -> Vec<StatementId> {
    let mut out = Vec::new();
    for item in whole_feed(&at.store, 1000).await {
        let held = at.store.get(&item.statement_id).await.expect("a read");
        let Ok(row) = decode_statement(&held.expect("in the feed, so held").bytes) else {
            continue;
        };
        let scope = row
            .payload
            .get_text("cohort_scope")
            .and_then(Value::as_text);
        if scope == Some("self") {
            out.push(item.statement_id);
        }
    }
    out
}

/// `n` on the network, dialling `first`.
async fn starts(net: &MemNet, n: &Node, owned: bool, first: &[&Node]) -> MeshHandle {
    let prefer = first.iter().map(|o| o.dest).collect();
    let mut cfg = mesh_config(n, layer_of(net, n), prefer);
    cfg.owned = owned;
    let started = Mesh::start(cfg).await;
    started.unwrap_or_else(|e| panic!("the node does not start: {}", e.token()))
}

/// Would catch an agent whose second place never comes to what the first keeps,
/// or that keeps something the other never hears of, or that is still given what the agent
/// keeps after its key there has ended: P's binding of the agent
/// and the row that adds the second key cross between P's own nodes, the added
/// key's record is taken because that row names it, and then what either place
/// writes or forgets is so in the other. And it would catch any of it going to
/// a stranger's node, which is linked to both the whole time.
#[tokio::test]
async fn node_an_agent_keeps_the_same_in_both_places_it_runs_in() {
    // Neither node was told of the other. A node P adds later is bound for
    // everyone, so P's first node learns from the mesh whose it is; the first
    // node's own binding is for P's nodes alone, and goes to the second after
    // that.
    let own = &BindingScope::SelfScope;
    let p = real_node_as(0x41, "user").await;
    let one = Place::new(0x43, 0x45, &p, own).await;
    let two = Place::new(0x47, 0x49, &p, &BindingScope::Federation).await;
    let stranger = real_node(0x4b).await;
    let agent = one.key.as_str();
    let (diary, plan) = ("notes/diary", "notes/plan");

    // P owns the agent, which keeps something before it has a second place.
    let binding = bind_key_at(&one.node.store, &p, agent, &one.agent, own).await;
    one.is_added_to(agent, &p).await;
    one.writes(diary, b"the first day").await;
    let early = two.agent.agent_record_put(diary, b"mine", &[]).await;
    let early = early.expect_err("the second key is nobody's yet");
    let why = early.to_string();
    assert!(why.starts_with("agent_without_owner"), "{why}");

    let net = MemNet::new(0xa9e7);
    one.starts(&net, &[]).await;
    two.starts(&net, &[&one.node]).await;
    let third = starts(&net, &stranger, false, &[&one.node, &two.node]).await;
    let has_it = async || two.node.store.has(&sid(&binding)).await.unwrap();
    until("the second node holds P's binding of the agent", has_it).await;

    // P adds the key of the second place there. The first place hears of it
    // over the mesh alone: it never saw a row that names the key.
    let the_first = async |at: &Place| at.keys_of(agent).await == [agent];
    until("the second node reads P as the agent's owner", async || {
        the_first(&two).await
    })
    .await;
    two.is_added_to(agent, &p).await;
    until("the first place knows both keys", async || {
        let mut keys = one.keys_of(agent).await;
        keys.sort();
        let mut both = [agent, two.key.as_str()];
        both.sort_unstable();
        keys == both
    })
    .await;

    // What was kept before is read in the second place, and what each writes
    // from now on in the other.
    let reads = async |at: &Place, name: &str, content: &[u8]| {
        one.syncs().await;
        two.syncs().await;
        at.reads(name).await == (Standing::Counts, vec![content.to_vec()])
    };
    until("the second place reads the diary", async || {
        reads(&two, diary, b"the first day").await
    })
    .await;
    two.writes(diary, b"the second day").await;
    two.writes(plan, b"rest").await;
    until("the first place reads what the second wrote", async || {
        reads(&one, diary, b"the second day").await && reads(&one, plan, b"rest").await
    })
    .await;
    assert!(one.agent.agent_record_forget(plan).await.expect("forgets"));
    one.tells();
    until("the second place has forgotten the plan", async || {
        two.syncs().await;
        two.reads(plan).await == (Standing::Forgotten, vec![])
    })
    .await;

    // P ends the second key at the first node, and the second hears of it.
    let (dir, pen) = (one.agent.federation_directory(), pen_of(&p.key));
    let ends = end(dir.as_ref(), &pen, agent, &two.key, None, now_ms());
    for draft in ends.await.expect("the owner may end it") {
        let by_owner = p.store.engine.sign_draft(&draft).await.expect("P signs");
        keep(&one.node.store, &by_owner).await;
    }
    one.tells();
    until(
        "the second node knows its agent's key has ended",
        async || the_first(&two).await,
    )
    .await;

    // What the first place keeps from here on is wrapped for that key no more. The row goes
    // to the second node all the same, which is P's.
    let (diary_was, carried) = (two.given_to(&two.key).await, at_self(&two.node).await.len());
    assert!(diary_was > 0, "the key was given what was kept before");
    one.writes("notes/after", b"not for the second place").await;
    until("the second node carries what was kept after", async || {
        one.syncs().await;
        at_self(&two.node).await.len() > carried
    })
    .await;
    one.syncs().await;
    assert_eq!(one.given_to(&two.key).await, diary_was);
    assert_eq!(two.given_to(&two.key).await, diary_was);
    let read = two.agent.agent_record_read("notes/after").await;
    let read = read.map_or(0, |v| v.heads.len());
    assert_eq!(read, 0, "a key that has ended opens what came after");

    // The stranger's node was linked to both, and has nothing of it.
    let met = [&one.node, &two.node].map(|n| PeerRef::new(&n.key));
    until("the stranger's node is linked to both", async || {
        met.iter().all(|n| third.knows_peer(n))
    })
    .await;
    let mut kept: Vec<StatementId> = at_self(&one.node).await;
    kept.extend(at_self(&two.node).await);
    kept.sort_unstable();
    kept.dedup();
    assert!(kept.contains(&sid(&binding)));
    assert!(kept.len() > 12, "{} rows at `self`", kept.len());
    for id in &kept {
        assert!(!stranger.store.has(id).await.unwrap(), "{id:?}");
    }
    third.shutdown(Duration::from_secs(2)).await;
    for at in [one, two] {
        let mesh = at.mesh.into_inner().expect("it ran");
        mesh.shutdown(Duration::from_secs(2)).await;
    }
}
