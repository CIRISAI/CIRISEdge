//! CIRISEdge#805 items 5–6 — the host call API over REAL loopback Reticulum
//! (`FSD/AV_CALL_API.md` §9).
//!
//! Three edge nodes in a TCP full mesh (every pair one hop, so every call
//! address is dialable), each holding the others' hybrid-signed routes (and
//! so their transit KEX pairs). A room's MLS group spans the three; each node
//! joins the room's call. Every leg is a per-link transit KEX: a node DIALS
//! every other member's call address (initiator) and ACCEPTS the others'
//! dials (responder, after the claim check).
//!
//! - **A8** (`a_three_member_room_call_over_keyed_links`): every frame of every
//!   other publisher arrives byte-identical and in chunk order; C relays with
//!   a capped layer policy for B, A's direct leg to B loses every third chunk
//!   and C's relay leg is delayed, and B's `frames()` is still strictly
//!   increasing with nothing skipped; only base-layer chunks are relayed. With
//!   ALM stage 2, C forwards only to the members that subscribed to it over
//!   C3: B and A each take C as the warm standby for the other's stream.
//! - **A3** (`a_removed_member_hears_nothing_after_the_roll`): the room
//!   removes C; A's stream rolls; B hears the post-roll chunks, C hears none.
//! - **A4 / A7 / A12** (`budget_keep_refused_and_no_key_door`): a Kept stream
//!   is refused by name and the call lives on unkept; the budget refuses one
//!   byte over BEFORE the seal; across a room roll the keep door is never
//!   touched.
//! - **A2** (`joining_is_membership_by_name`): a key outside the room's group
//!   is `NotARoomMember`; one in the group with no active roster membership
//!   is `ConsentMissing`.
//! - **44.1 person leaves** (`a_room_of_person_leaves_is_called_through_their_nodes`,
//!   `a_removed_person_s_node_hears_nothing_after_the_roll`): the room's MLS
//!   leaves are PERSONS (the server mints room keys as the owner) and each
//!   node acts for its owner by persist's owner binding. Both nodes join,
//!   publish and hear each other; a node whose owner is not a leaf, or that
//!   names an owner it is not bound to, is refused; a node that lies about
//!   its owner to itself is refused by every other member; removing a person
//!   ends their node's part at the next epoch.
//!
//! Requires `transport-reticulum`:
//! `cargo test --features "transport-http transport-reticulum" --test av_call_805`

#![cfg(feature = "transport-reticulum")]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciris_edge::identity::{sign_bound_hybrid, LocalSigner};
use ciris_edge::mls::cohort_group::mint_cohort_key_material;
use ciris_edge::mls::{CohortGroup, ScopeStateProvider};
use ciris_edge::replication::attestation_bind::{bind_attestation_envelope, AttestationColumns};
use ciris_edge::scope_addressing::{ScopeAddressTable, ScopePrivacyDeriver};
use ciris_edge::scope_lifecycle::{ScopeLifecycle, ScopedDestinationSink};
use ciris_edge::transport::av_call::{
    Call, CallAttendance, CallDeps, CallError, CallEvent, CallOptions, CallOwners, CallRecord,
    CallState, Frame, LegOutcome, ReceivedFrame, RoomRoster,
};
use ciris_edge::transport::av_call_key::CallId;
use ciris_edge::transport::av_chunk_auth::StreamKeyVerifier;
use ciris_edge::transport::av_keep::{AvKeep, AvKeepTarget, StreamDekRegistrar};
use ciris_edge::transport::realtime_av::{
    ChunkLayer, ChunkSeq, ReceiverLayerPolicy, CODEC_AV1_SVC, CODEC_OPAQUE,
};
use ciris_edge::transport::realtime_av_alm::controller::wire::CAP_RECV;
use ciris_edge::transport::reticulum::{
    ReticulumAuth, ReticulumTransport, ReticulumTransportConfig,
};
use ciris_edge::transport::{InboundFrame, Transport as _};
use ciris_edge::verify::RootingDirectory;
use ciris_edge::EdgeMetrics;
use ciris_keyring::{Ed25519SoftwareSigner, HardwareSigner, MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::encrypted_kv::XChaChaKvStore;
use ciris_persist::federation::{Attestation, BlobError, FederationDirectory, SignedAttestation};
use ciris_persist::store::sqlite::SqliteBackend;
use common::directory_with;
use sha2::Digest as _;
use tokio::sync::mpsc;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
        .port()
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,ciris_edge=info".into()),
        )
        .with_test_writer()
        .try_init();
}

async fn wait_until<F, Fut>(budget: Duration, mut done: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if done().await {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A production-shaped identity (as `direct_links_805`).
struct Ident {
    key_id: String,
    ed: Arc<Ed25519SoftwareSigner>,
    pqc: Arc<MlDsa65SoftwareSigner>,
    ed_pub: Vec<u8>,
    pqc_pub_b64: String,
}

impl Ident {
    async fn new(alias: &str, seed: u8) -> Self {
        let mut ed = Ed25519SoftwareSigner::new(alias);
        ed.import_key(&[seed; 32]).expect("import ed key");
        let pqc =
            MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x55; 32], format!("{alias}-pqc"))
                .expect("ml-dsa from seed");
        let ed_pub = ed.public_key().await.expect("ed pubkey");
        let pqc_pub_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            pqc.public_key().await.expect("pqc pubkey"),
        );
        let key_id = ciris_verify_core::fedcode::derive_key_id(ed.current_alias(), &ed_pub);
        Self {
            key_id,
            ed: Arc::new(ed),
            pqc: Arc::new(pqc),
            ed_pub,
            pqc_pub_b64,
        }
    }
    fn signer(&self) -> Arc<LocalSigner> {
        let classical: Arc<dyn HardwareSigner> = Arc::clone(&self.ed) as Arc<dyn HardwareSigner>;
        let pqc: Arc<dyn PqcSigner> = Arc::clone(&self.pqc) as Arc<dyn PqcSigner>;
        Arc::new(LocalSigner::new(self.key_id.clone(), classical, Some(pqc)))
    }
    async fn record(&self) -> ciris_persist::federation::KeyRecord {
        self.record_as("node").await
    }
    async fn record_as(&self, identity_type: &str) -> ciris_persist::federation::KeyRecord {
        let ed_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &self.ed_pub);
        let mut envelope = serde_json::json!({});
        ciris_persist::federation::admission::bind_subject_into_envelope(
            &mut envelope,
            &self.key_id,
            identity_type,
            &ed_b64,
            Some(&self.pqc_pub_b64),
            None,
        )
        .expect("bind subject");
        let canonical = ciris_persist::prelude::ceg_produce_canonicalize(&envelope).expect("canon");
        let digest = sha2::Sha256::digest(&canonical);
        let (sig_classical, sig_pqc) =
            sign_bound_hybrid(&self.signer(), &canonical, "self registration")
                .await
                .expect("hybrid self-scrub");
        let now = ciris_edge::replication::attestation_bind::truncate_to_substrate_resolution(
            chrono::Utc::now(),
        );
        ciris_persist::federation::KeyRecord {
            key_id: self.key_id.clone(),
            pubkey_ed25519_base64: ed_b64,
            pubkey_ml_dsa_65_base64: Some(self.pqc_pub_b64.clone()),
            algorithm: "hybrid".to_string(),
            identity_type: identity_type.to_string(),
            identity_ref: self.key_id.clone(),
            valid_from: now,
            valid_until: None,
            registration_envelope: envelope,
            original_content_hash: hex::encode(digest),
            scrub_signature_classical: sig_classical,
            scrub_signature_pqc: sig_pqc,
            scrub_key_id: self.key_id.clone(),
            scrub_timestamp: now,
            pqc_completed_at: Some(now),
            persist_row_hash: String::new(),
            capability_roles: Vec::new(),
            attestation_evidence: Some(
                ciris_persist::federation::hardware_attestation::test_support::fresh_accord_holder_evidence(),
            ),
            consent_role: None,
            additional_scrubs: Vec::new(),
        }
    }
}

/// The owner binding `delegates_to(owner → node)` as
/// `attestation_bind::owner_binding_attestation` mints it (a federation-tier
/// row, signed by the owner): what persist's `owner_of(node)` answers from.
async fn owner_binding(owner: &Ident, node: &str) -> Attestation {
    let asserted_at = ciris_edge::replication::attestation_bind::truncate_to_substrate_resolution(
        chrono::Utc::now(),
    );
    let attestation_id = format!("owner-binding-{node}");
    let subjects = vec![node.to_owned()];
    let mut envelope =
        ciris_persist::federation::self_at_login::owner_binding_delegates_to_envelope(
            node,
            &["infra:network_presence".to_string()],
        );
    bind_attestation_envelope(
        &mut envelope,
        asserted_at,
        &AttestationColumns {
            attestation_id: &attestation_id,
            attesting_key_id: &owner.key_id,
            attestation_type: "delegates_to",
            attested_key_id: node,
            subject_key_ids: &subjects,
            cohort_scope: "federation",
            weight: None,
        },
    );
    let canonical = ciris_persist::prelude::ceg_produce_canonicalize(&envelope).expect("canon");
    let digest = sha2::Sha256::digest(&canonical);
    let (sig_classical, sig_pqc) = sign_bound_hybrid(&owner.signer(), &canonical, "owner binding")
        .await
        .expect("hybrid sign");
    Attestation {
        attestation_id,
        attesting_key_id: owner.key_id.clone(),
        attested_key_id: node.to_owned(),
        attestation_type: "delegates_to".to_owned(),
        weight: None,
        asserted_at,
        expires_at: None,
        attestation_envelope: envelope,
        original_content_hash: hex::encode(digest),
        scrub_signature_classical: sig_classical,
        scrub_signature_pqc: sig_pqc,
        scrub_key_id: owner.key_id.clone(),
        scrub_timestamp: asserted_at,
        pqc_completed_at: None,
        persist_row_hash: String::new(),
        subject_key_ids: subjects,
        withdraws_admission_rule: None,
        cohort_scope: "federation".to_owned(),
        tier: "federation".to_owned(),
        promoted_at: None,
        additional_scrubs: Vec::new(),
    }
}

/// One edge node: its transport (listener running), metrics, table and
/// lifecycle.
struct Node {
    key: Ident,
    port: u16,
    dir: Arc<SqliteBackend>,
    transport: Arc<ReticulumTransport>,
    metrics: EdgeMetrics,
    lifecycle: Arc<ScopeLifecycle>,
    _edge: ciris_edge::Edge,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn node(key: Ident, dir: Arc<SqliteBackend>, base: &std::path::Path, peers: &[u16]) -> Node {
    node_on(key, dir, base, peers, false).await
}

/// [`node`], forwarding for the nodes that connect to it when `forwards`.
async fn node_on(
    key: Ident,
    dir: Arc<SqliteBackend>,
    base: &std::path::Path,
    peers: &[u16],
    forwards: bool,
) -> Node {
    let mut transport = None;
    let mut port = 0;
    for _ in 0..16 {
        let mut c = ReticulumTransportConfig::new(base.join("transport.id"), &key.key_id);
        port = free_port();
        c.listen_addr = format!("127.0.0.1:{port}").parse().unwrap();
        c.announce_interval = Duration::from_secs(3);
        c.enable_transport = forwards;
        c.bootstrap_peers = peers
            .iter()
            .map(|p| format!("127.0.0.1:{p}").parse().unwrap())
            .collect();
        let auth = ReticulumAuth {
            signer: Some(key.signer()),
            rooting: Some(Arc::clone(&dir) as Arc<dyn RootingDirectory>),
            resolver: None,
            hybrid_policy: ciris_edge::HybridPolicy::Strict,
            blackhole_rules: Some(
                Arc::clone(&dir) as Arc<dyn ciris_persist::federation::BlackholeRules>
            ),
            ..ReticulumAuth::default()
        };
        match ReticulumTransport::new(c, auth).await {
            Ok(t) => {
                transport = Some(Arc::new(t));
                break;
            }
            Err(e)
                if e.to_string().contains("Address already in use")
                    || e.to_string().contains("os error 98") => {}
            Err(e) => panic!("build reticulum transport: {e:?}"),
        }
    }
    let transport = transport.expect("bind retries exhausted");
    let edge = ciris_edge::Edge::builder()
        .directory(Arc::clone(&dir) as Arc<dyn ciris_edge::verify::VerifyDirectory>)
        .federation_directory(Arc::clone(&dir) as Arc<dyn FederationDirectory>)
        .queue(Arc::clone(&dir) as Arc<dyn ciris_edge::outbound::OutboundHandle>)
        .signer(key.signer())
        .transport(Arc::clone(&transport) as Arc<dyn ciris_edge::transport::Transport>)
        .config(ciris_edge::EdgeConfig {
            hybrid_policy: ciris_edge::HybridPolicy::Strict,
            ..ciris_edge::EdgeConfig::default()
        })
        .build()
        .expect("build the edge");
    let metrics = edge.metrics();
    let table = Arc::new(ScopeAddressTable::new(Arc::new(ScopePrivacyDeriver)));
    transport
        .install_scope_address_table(Arc::clone(&table))
        .expect("install the table");
    let lifecycle = Arc::new(ScopeLifecycle::new(
        Arc::clone(&table),
        Arc::clone(&transport) as Arc<dyn ScopedDestinationSink>,
        key.key_id.clone(),
        Duration::from_mins(5),
    ));
    let (tx, mut rx) = mpsc::channel::<InboundFrame>(256);
    let listener = Arc::clone(&transport);
    let tasks = vec![
        tokio::spawn(async move {
            let _ = listener.listen(tx).await;
        }),
        tokio::spawn(async move { while rx.recv().await.is_some() {} }),
    ];
    Node {
        key,
        port,
        dir,
        transport,
        metrics,
        lifecycle,
        _edge: edge,
        _tasks: tasks,
    }
}

/// A roster that answers as told (persist's active roster, stubbed: the
/// community rows are not what these witnesses are about).
struct Roster(bool);

#[async_trait::async_trait]
impl RoomRoster for Roster {
    async fn is_active_member(&self, _room: &str, _key_id: &str) -> Result<bool, String> {
        Ok(self.0)
    }
}

/// A keep door that counts every call (A4).
#[derive(Default)]
struct CountingRegistrar(AtomicU64);

#[async_trait::async_trait]
impl StreamDekRegistrar for CountingRegistrar {
    async fn register_stream_epoch_dek(
        &self,
        _target: &AvKeepTarget,
        _stream_id: &str,
        _epoch: u64,
        _dek: &[u8; 32],
    ) -> Result<(), BlobError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn store(tag: &str) -> ScopeStateProvider {
    ScopeStateProvider::new(Arc::new(
        XChaChaKvStore::open_in_memory(tag.as_bytes()).expect("in-memory scope state"),
    ))
}

/// `n` nodes in a TCP full mesh, each holding every other's signed route,
/// each knowing every other; plus the room's MLS group over all of them.
async fn mesh(tag: &str, n: usize) -> (Vec<Node>, Vec<CohortGroup>, tempfile::TempDir) {
    mesh_with(tag, n, false).await
}

/// How a room's MLS leaves are minted.
#[derive(Clone, Copy)]
enum Leaves {
    /// Every node is its own leaf (edge mints room keys as the node).
    Nodes,
    /// Every node has an owner (a person, bound by a signed owner binding in
    /// every node's directory) and the first `n` OWNERS are the room's leaves
    /// (the server mints room keys as the person): node `i < n` holds its
    /// owner's leaf; the others hold none.
    Persons(usize),
}

/// [`mesh`], with the room's leaves minted as `leaves` says. Returns the
/// leaf key ids (node `i`'s leaf at `i`) and, under [`Leaves::Persons`],
/// every node's owner.
async fn mesh_leaves(
    tag: &str,
    n: usize,
    leaves: Leaves,
) -> (
    Vec<Node>,
    Vec<CohortGroup>,
    Vec<String>,
    Vec<Ident>,
    tempfile::TempDir,
) {
    mesh_inner(tag, n, false, leaves).await
}

/// [`mesh`]. With `late`, node 0 stops announcing before the last node exists,
/// and the last node connects only to node 1, which forwards. A direct
/// neighbour would hear node 0 anyway (leviculum re-announces on interface-up),
/// so behind the hop it has heard nothing and holds only the signed route.
async fn mesh_with(
    tag: &str,
    n: usize,
    late: bool,
) -> (Vec<Node>, Vec<CohortGroup>, tempfile::TempDir) {
    let (nodes, groups, _, _, tmp) = mesh_inner(tag, n, late, Leaves::Nodes).await;
    (nodes, groups, tmp)
}

#[allow(clippy::too_many_lines)] // the mesh, the routes, the room, in one sequence
async fn mesh_inner(
    tag: &str,
    n: usize,
    late: bool,
    leaves: Leaves,
) -> (
    Vec<Node>,
    Vec<CohortGroup>,
    Vec<String>,
    Vec<Ident>,
    tempfile::TempDir,
) {
    init_tracing();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut keys = Vec::new();
    for i in 0..n {
        keys.push(
            Ident::new(
                &format!("node-{i}-call-{tag}"),
                sha2::Sha256::digest(tag.as_bytes())[0].wrapping_add(u8::try_from(i).unwrap()),
            )
            .await,
        );
    }
    let mut records = Vec::new();
    for k in &keys {
        records.push(k.record().await);
    }
    let mut owners: Vec<Ident> = Vec::new();
    let mut bindings = Vec::new();
    if let Leaves::Persons(_) = leaves {
        for (i, k) in keys.iter().enumerate() {
            let owner = Ident::new(
                &format!("person-{i}-call-{tag}"),
                sha2::Sha256::digest(tag.as_bytes())[1]
                    .wrapping_add(0x80)
                    .wrapping_add(u8::try_from(i).unwrap()),
            )
            .await;
            records.push(owner.record_as("user").await);
            bindings.push(owner_binding(&owner, &k.key_id).await);
            owners.push(owner);
        }
    }
    let mut nodes: Vec<Node> = Vec::new();
    for (i, key) in keys.into_iter().enumerate() {
        let dir = directory_with(records.clone()).await;
        for b in &bindings {
            dir.put_attestation(SignedAttestation {
                attestation: b.clone(),
            })
            .await
            .expect("the owner binding");
        }
        let mut peers: Vec<u16> = nodes.iter().map(|n| n.port).collect();
        if late && i == n - 1 {
            nodes[0].transport.set_unannounced_for_test(true);
            peers = vec![nodes[1].port];
            // The forwarder's own retry of A's last announce fires 5 to 5.5 s
            // later (leviculum `PATHFINDER_G_MS` + `PATHFINDER_RW_MS`, one
            // retry), and a joiner inside that window hears it: this witness
            // passed with the ask disabled. A node that joins late joins after.
            tokio::time::sleep(Duration::from_secs(7)).await;
        }
        let forwards = late && i == 1;
        nodes.push(
            node_on(
                key,
                dir,
                &tmp.path().join(format!("n{i}")),
                &peers,
                forwards,
            )
            .await,
        );
    }
    for (i, from) in nodes.iter().enumerate() {
        let routes = from
            .dir
            .list_signed_transport_destinations_for(&from.key.key_id)
            .await
            .expect("list routes");
        for (j, to) in nodes.iter().enumerate() {
            if i != j {
                for r in &routes {
                    FederationDirectory::put_signed_transport_destination(&*to.dir, r)
                        .await
                        .expect("seed the route");
                }
            }
        }
    }
    let known = wait_until(Duration::from_secs(90), || async {
        for a in &nodes {
            for b in &nodes {
                let unheard = late
                    && a.key.key_id == nodes[n - 1].key.key_id
                    && b.key.key_id == nodes[0].key.key_id;
                if a.key.key_id != b.key.key_id
                    && !unheard
                    && !a.transport.knows_peer(&b.key.key_id).await
                {
                    return false;
                }
            }
        }
        true
    })
    .await;
    assert!(known, "every node learns every other");

    // The room: node 0 founds it and adds the others, each applying the
    // commits that came before its own Add.
    let leaf_ids: Vec<String> = match leaves {
        Leaves::Nodes => nodes.iter().map(|nd| nd.key.key_id.clone()).collect(),
        Leaves::Persons(k) => owners.iter().take(k).map(|o| o.key_id.clone()).collect(),
    };
    let room = format!("room-call-{tag}");
    let first = CohortGroup::create(store(&format!("{tag}-0")), &room, &leaf_ids[0], 16)
        .await
        .expect("found the room");
    let mut groups = vec![first];
    for (i, leaf) in leaf_ids.iter().enumerate().skip(1) {
        let (material, kp) = mint_cohort_key_material(leaf).expect("key material");
        let add = groups[0]
            .add_member(leaf, kp)
            .await
            .expect("add the member");
        for g in groups.iter().skip(1) {
            let _ = g
                .apply_remote_commit(add.commit())
                .await
                .expect("apply the Add");
        }
        let joined = CohortGroup::join(
            store(&format!("{tag}-{i}")),
            &room,
            material,
            add.welcome().expect("a Welcome"),
            16,
        )
        .await
        .expect("join from the Welcome");
        groups.push(joined);
    }
    (nodes, groups, leaf_ids, owners, tmp)
}

fn room_of(tag: &str) -> String {
    format!("room-call-{tag}")
}

// The options are moved into the call (here and in the two helpers below).
#[allow(clippy::large_types_passed_by_value)]
async fn join(
    node: &Node,
    group: &CohortGroup,
    tag: &str,
    opts: CallOptions,
    registrar: Arc<dyn StreamDekRegistrar>,
) -> Result<Call, CallError> {
    join_recorded(node, group, tag, opts, registrar, None).await
}

#[allow(clippy::large_types_passed_by_value)]
async fn join_recorded(
    node: &Node,
    group: &CohortGroup,
    tag: &str,
    opts: CallOptions,
    registrar: Arc<dyn StreamDekRegistrar>,
    record: Option<Arc<dyn CallRecord>>,
) -> Result<Call, CallError> {
    join_with(
        node,
        group,
        tag,
        opts,
        registrar,
        record,
        Arc::new(Roster(true)),
        Arc::clone(&node.dir) as Arc<dyn CallOwners>,
    )
    .await
}

/// [`join_recorded`] with a chosen roster and owner-binding door.
#[allow(clippy::too_many_arguments, clippy::large_types_passed_by_value)]
async fn join_with(
    node: &Node,
    group: &CohortGroup,
    tag: &str,
    opts: CallOptions,
    registrar: Arc<dyn StreamDekRegistrar>,
    record: Option<Arc<dyn CallRecord>>,
    roster: Arc<dyn RoomRoster>,
    owners: Arc<dyn CallOwners>,
) -> Result<Call, CallError> {
    Call::join(
        &room_of(tag),
        &node.key.key_id,
        CallDeps {
            room_group: group.clone(),
            roster,
            owners,
            transport: Arc::clone(&node.transport),
            lifecycle: Arc::clone(&node.lifecycle),
            registrar,
            events: None,
            metrics: Some(node.metrics.clone()),
            record,
            signer: node.key.signer(),
            verifier: Arc::clone(&node.dir) as Arc<dyn StreamKeyVerifier>,
            load: None,
        },
        opts,
    )
    .await
}

fn av(m: &EdgeMetrics, label: &str) -> u64 {
    m.av_plane().get(label).copied().unwrap_or(0)
}

fn seal(m: &EdgeMetrics, label: &str) -> u64 {
    m.link_seal().get(label).copied().unwrap_or(0)
}

fn body(who: &str, seq: u64) -> Vec<u8> {
    let mut b = format!("{who}-frame-{seq:04}-").into_bytes();
    b.resize(96, b'.');
    b
}

/// One live call at a time in this binary: these witnesses time a call's own
/// delivery (the reorder window is 400 ms at most), so a neighbouring call on
/// the same host must not be what they measure.
static ONE_CALL: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn one_call() -> tokio::sync::SemaphorePermit<'static> {
    ONE_CALL.acquire().await.expect("never closed")
}

/// Everything that says media on `nodes` really went missing, plus chunks
/// that arrived past `calls`' reorder window. A starved host loses frames and
/// something counts them: that earns a witness another call. Not `skipped`: a
/// frame gone with no trace is skipped too, and that is the bug.
fn counted_loss(nodes: &[Node], calls: &[&Call]) -> u64 {
    let planes: u64 = nodes
        .iter()
        .map(|n| {
            [
                "av_chunk_dropped_congested",
                "av_frame_expired_sender",
                "av_frame_expired_late",
                "av_frame_stale_dropped",
                "alm_shed",
            ]
            .iter()
            .map(|label| av(&n.metrics, label))
            .sum::<u64>()
        })
        .sum();
    planes + calls.iter().map(|c| c.reorder_counts().late).sum::<u64>()
}

/// Collect frames from `rx` until `want` frames of `publisher` arrived.
async fn collect_from(
    rx: &mut mpsc::Receiver<ReceivedFrame>,
    seen: &mut Vec<ReceivedFrame>,
    publisher: &str,
    want: usize,
) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while seen.iter().filter(|f| f.publisher == publisher).count() < want {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(f)) => seen.push(f),
            _ => return false,
        }
    }
    true
}

async fn wait_legs(call: &Call, n: usize) {
    assert!(
        wait_until(Duration::from_secs(30), || async { call.legs().len() >= n }).await,
        "the call's legs come up: {:?}",
        call.legs()
    );
}

/// Wait until `call` has verified `n` other publishers' stream key bindings:
/// the setup step after the legs (a hybrid verification each, once), before
/// which a receiver holds its first chunks in the link's queue.
async fn wait_bound(call: &Call, n: u64) {
    assert!(
        wait_until(Duration::from_secs(30), || async {
            call.chunk_auth_counts().bindings_installed >= n
        })
        .await,
        "the call verifies its peers' bindings: {:?}",
        call.chunk_auth_counts()
    );
}

/// **Witness (v44 LTS)** — a call to a member with no path asks for one. A is
/// silent and the late joiner has only its signed route, so nothing but the
/// call's bounded ask tells it who A is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_joiner_asks_for_a_member_it_has_never_heard() {
    let _call = one_call().await;
    let tag = "late";
    let (nodes, groups, _tmp) = mesh_with(tag, 3, true).await;
    let (a, late) = (&nodes[0], &nodes[2]);
    assert!(
        !late.transport.knows_peer(&a.key.key_id).await,
        "the late joiner has heard nothing of A"
    );
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let _call_late = join(late, &groups[2], tag, CallOptions::default(), none())
        .await
        .expect("the late joiner joins");
    assert!(
        wait_until(Duration::from_secs(10), || async {
            late.transport.knows_peer(&a.key.key_id).await
        })
        .await,
        "the call asked for A, and A is silent: no announce told it"
    );
}

/// **A8** — a three-member room call over keyed loopback links.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_three_member_room_call_over_keyed_links() {
    let _call = one_call().await;
    // Calls it may place before a host that keeps losing media fails it.
    let mut whole = false;
    for tag in ["a8", "a8b", "a8c", "a8d"] {
        whole = three_member_call(tag).await;
        if whole {
            break;
        }
    }
    assert!(whole, "every call lost media");
}

/// One call of the witness above: whether it ran whole. Media lost with
/// something counting it is `false`; lost with nothing counting it panics.
#[allow(clippy::too_many_lines)]
async fn three_member_call(tag: &str) -> bool {
    let (nodes, groups, _tmp) = mesh(tag, 3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    // v45.1 (lead's R2): CAPS without CAP_RECV, the v45.0.0 start rule. A8
    // needs B to hear A on two paths (the direct leg withholding every third
    // chunk, the relay filling it), so A must send B a copy beside the
    // relay's: the full mesh at join. It tests the reorder window across two
    // legs and the relay's layer policy, not admission; start-at-one sends
    // A's one copy to C and B hears A through C alone
    // (`every_member_hears_every_other_s_audio_at_join` covers that path).
    for nd in [a, b, c] {
        nd.transport.set_av_caps_withheld_for_test(CAP_RECV);
    }
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let call_c = join(
        c,
        &groups[2],
        tag,
        CallOptions {
            relay: true,
            ..CallOptions::default()
        },
        none(),
    )
    .await
    .expect("C joins as a relay");
    for call in [&call_a, &call_b, &call_c] {
        wait_legs(call, 2).await;
    }
    for call in [&call_a, &call_b, &call_c] {
        wait_bound(call, 2).await;
    }
    for nd in [a, b, c] {
        // CC 5.3.3.5 E1 — every link is keyed by the link layer (identity
        // links too), so the two call legs it dialled are at least two.
        assert!(
            seal(&nd.metrics, "link_seal_initiated") >= 2,
            "every leg it dialled is keyed"
        );
    }
    assert!(
        wait_until(Duration::from_secs(10), || async {
            [a, b, c]
                .iter()
                .all(|nd| seal(&nd.metrics, "link_seal_accepted") >= 2)
        })
        .await,
        "every leg dialled to a node was answered after the claim check"
    );

    // ALM stage 2: C relays only to the members that SUBSCRIBED to it (C3).
    // B and A each take C as the warm standby for the other's stream (the
    // publisher is the primary); wait for both before publishing.
    let standby_on_c = |call: &Call, stream| {
        call.alm_parents()
            .iter()
            .any(|p| p.stream == stream && p.standby.as_deref() == Some(c.key.key_id.as_str()))
    };
    assert!(
        wait_until(Duration::from_mins(1), || async {
            standby_on_c(&call_b, call_a.stream()) && standby_on_c(&call_a, call_b.stream())
        })
        .await,
        "B and A take C as standby: B {:?} A {:?}",
        call_b.alm_parents(),
        call_a.alm_parents()
    );

    // C relays to B at the base layer only; A's direct leg to B loses every
    // third chunk, and C's relay leg lags by 60 ms.
    call_c
        .set_layer_policy(&b.key.key_id, ReceiverLayerPolicy::BLINKING_DOT)
        .await
        .expect("C caps B");
    call_c.delay_relay_for_test(Duration::from_millis(60));
    call_a.withhold_from_for_test(&b.key.key_id, 3);

    let mut frames_a = call_a.frames().expect("A's frames");
    let mut frames_b = call_b.frames().expect("B's frames");
    let mut frames_c = call_c.frames().expect("C's frames");
    let enhanced = ChunkLayer {
        spatial: 1,
        temporal: 0,
        quality: 0,
    };
    let layer_of = |s: u64| {
        if s % 3 == 2 {
            enhanced
        } else {
            ChunkLayer::BASE
        }
    };
    for s in 0..30u64 {
        // The periodic re-announce lands mid-stream: about ten Channel
        // messages per leg, re-forwarded by C. It must cost no chunk.
        if s == 12 {
            call_a.reannounce_for_test().await;
        }
        let report = call_a
            .publish(Frame {
                // CC 5.3.3.2.1: a layered stream is a layered codec.
                codec_id: CODEC_AV1_SVC,
                layer: layer_of(s),
                bytes: body("a", s),
            })
            .await
            .expect("A publishes");
        assert_eq!(report.chunk_seq, ChunkSeq(s));
        assert!(report
            .legs
            .iter()
            .all(|(_, o)| matches!(o, LegOutcome::Delivered | LegOutcome::Congested)));
        if s < 10 {
            call_b
                .publish(Frame::opaque(body("b", s)))
                .await
                .expect("B publishes");
        }
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
    let (mut seen_a, mut seen_b, mut seen_c) = (Vec::new(), Vec::new(), Vec::new());
    let whole = collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 30).await
        && collect_from(&mut frames_c, &mut seen_c, &a.key.key_id, 30).await
        && collect_from(&mut frames_a, &mut seen_a, &b.key.key_id, 10).await
        && collect_from(&mut frames_c, &mut seen_c, &b.key.key_id, 10).await;
    if !whole {
        let lost = counted_loss(&nodes, &[&call_a, &call_b, &call_c]);
        let heard = |seen: &[ReceivedFrame]| {
            seen.iter()
                .map(|f| (f.publisher.len(), f.chunk_seq.0))
                .collect::<Vec<_>>()
        };
        eprintln!(
            "[A8] {tag}: counted loss {lost}: B {:?} C {:?} A {:?}, reorder {:?}; parents {:?}; plane C {:?}",
            heard(&seen_b),
            heard(&seen_c),
            heard(&seen_a),
            call_b.reorder_counts(),
            call_b.alm_parents(),
            c.metrics.av_plane()
        );
        assert!(lost > 0, "frames gone with nothing counting them");
        return false;
    }

    // Byte-identical and strictly in chunk order, per publisher.
    for (seen, from, n, who) in [
        (&seen_b, &a.key.key_id, 30u64, "a"),
        (&seen_c, &a.key.key_id, 30, "a"),
        (&seen_a, &b.key.key_id, 10, "b"),
        (&seen_c, &b.key.key_id, 10, "b"),
    ] {
        let got: Vec<&ReceivedFrame> = seen.iter().filter(|f| f.publisher == *from).collect();
        let seqs: Vec<u64> = got.iter().map(|f| f.chunk_seq.0).collect();
        assert_eq!(
            seqs,
            (0..n).collect::<Vec<_>>(),
            "in order, every chunk once"
        );
        for f in &got {
            assert_eq!(f.bytes, body(who, f.chunk_seq.0), "byte-identical");
        }
    }
    // B heard A's withheld chunks only through C's lagging relay leg: the
    // window held the direct copies until they came, skipping nothing.
    let rb = call_b.reorder_counts();
    assert_eq!(rb.skipped, 0, "{rb:?}");
    assert!(rb.duplicates > 0, "the two legs overlapped: {rb:?}");
    // C relayed only what each member's policy admits: A's base chunks to B
    // (20 of 30) and B's 10 base chunks to A — never the enhanced layer to B.
    let relayed = av(&c.metrics, "av_call_relayed");
    assert!(
        (20..=30).contains(&relayed),
        "C relays base-layer chunks only (at most 20 + 10; a congested relay send is \
         dropped, never queued): {:?}",
        c.metrics.av_plane()
    );
    // Every chunk heard was its publisher's: each binding (direct, and
    // forwarded by C) arrived before the chunks it keys.
    for call in [&call_a, &call_b, &call_c] {
        let auth = call.chunk_auth_counts();
        assert_eq!((auth.forged, auth.unbound), (0, 0), "{auth:?}");
        assert!(
            auth.verified > 0 && auth.bindings_installed >= 2,
            "{auth:?}"
        );
    }
    assert_eq!(call_a.state(), CallState::Live);
    let summary = call_a.leave().await.expect("A leaves");
    assert_eq!(summary.frames_published, 30);
    true
}

/// One member of the R3 witness: when each publisher's binding was
/// installed here, and every frame it handed up, with when.
#[derive(Default)]
struct JoinLog {
    bound: std::collections::BTreeMap<String, std::time::Instant>,
    /// When this member first held a parent for each publisher's stream,
    /// and which.
    parent: std::collections::BTreeMap<String, (std::time::Instant, String)>,
    /// (when, publisher, audio, the publisher's packet index for audio).
    frames: Vec<(std::time::Instant, String, bool, Option<usize>)>,
    /// The most standby cells this member's own stream ever held at once.
    own_cells: usize,
    /// When this member put out each of its own audio packets: its real
    /// packet time is the longest gap between two.
    own_audio: Vec<std::time::Instant>,
}

/// **R3 (lead's ruling, 2026-11-11): audio through the tree; video
/// waits.** Three members join one after another, each publishing from its
/// join: audio (`CODEC_OPAQUE`) every 20 ms and a base-layer video frame
/// every third tick. Every leg reports (this build's `CAPS`), so each
/// publisher's uplink starts at one child (`45.1-admission-uplink.md` §2.0)
/// and a waiter hears it through that child's audio-ahead cell. Asserted:
/// every member hears every other's audio within one RTT plus one packet
/// time (20 ms) plus one forwarding hop of being admitted for that stream
/// (the first instant it holds a parent for it); no publisher ever holds
/// more than one standby cell on its own stream (a trial's: an unmeasured
/// publisher admits no audio-ahead cell). Printed: per pair, the seconds
/// from installing the publisher's binding to first audio and to first
/// video, and the parent it came through.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn every_member_hears_every_other_s_audio_at_join() {
    let _call = one_call().await;
    audio_at_join("r3", 3, true, false).await;
}

/// **R4 (lead, 2026-11-11): a room where nobody forwards is never worse
/// than v45.0.0.** Relay off on every member (today's server default),
/// three members: start-at-one applies only while some member offers to
/// forward, so here each publisher keeps v45.0.0's start rule and every
/// member hears every other's audio within one RTT plus one packet time of
/// installing its binding. Red on the start-at-one-everywhere code (the
/// members past the first heard nothing until trials).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn with_nobody_forwarding_three_members_hear_each_other_at_join() {
    let _call = one_call().await;
    audio_at_join("r4-3", 3, false, true).await;
}

/// R4, five members, nobody forwarding.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn with_nobody_forwarding_five_members_hear_each_other_at_join() {
    let _call = one_call().await;
    audio_at_join("r4-5", 5, false, true).await;
}

/// R13 — a dial is not on the media path: while two members join, the
/// first publisher's own packet gap and the first joiner's audio from it
/// stay within two packet times (plus the link's RTT at the receiver). Red
/// when a dial sends its new leg's bindings under the publisher lock (every
/// publish waited out the fresh link's Channel window, ~0.2–0.9 s per dial).
///
/// Absolute packet-time bounds: run optimized (`--release`). A debug build
/// spends ~9 ms signing one frame and ~19 ms verifying one hybrid binding,
/// which is CPU, not a stall (the stall profile shows no lock wait).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(
    debug_assertions,
    ignore = "R13: absolute packet-time bounds; runs in the call-witness-release lane"
)]
async fn two_members_joining_never_stall_a_publisher_or_its_listener() {
    let _call = one_call().await;
    joins_never_stall("r13-dial", false).await;
}

/// R13 — the same in a RELAY room (every member forwards): a relay's
/// pump takes each new binding (verify, install, forward) in under one
/// packet time while two members join, and the publisher's gap and its
/// listener's stay within two packet times. Red when the relay forwarded a
/// binding on its pump by waiting out each congested child leg (55–73 ms).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(
    debug_assertions,
    ignore = "R13: absolute packet-time bounds; runs in the call-witness-release lane"
)]
async fn in_a_relay_room_two_members_joining_never_stall_a_pump() {
    let _call = one_call().await;
    joins_never_stall("r13-relay", true).await;
}

/// R13/R14 — **a congested leg gets every binding before any chunk it keys,
/// and costs no other leg anything, across a make-before-break roll.** P publishes audio to A and B; P's leg
/// to B is forced congested while a member joins, the room rolls, and P's
/// held in-epoch upgrade to manifest mode goes out. Then B's leg clears.
/// B never meets a chunk ahead of its key (`av_call_frame_unbound` 0) and
/// hears P after the roll; A's gaps from P and P's own packet gaps stay
/// within two packet times throughout. Red when a binding to a congested
/// leg was waited out under the publisher lock (every leg stalled) or given
/// up (B never keyed).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(
    debug_assertions,
    ignore = "R13: absolute packet-time bounds; runs in the call-witness-release lane"
)]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one witness: a steady room, three events on a congested leg
async fn a_congested_leg_gets_its_binding_before_any_chunk_it_keys() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let _call = one_call().await;
    let tag = "r13-owed";
    let (nodes, groups, _tmp) = mesh(tag, 4).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let opts = || CallOptions {
        relay: false,
        ..CallOptions::default()
    };
    let p = join(&nodes[0], &groups[0], tag, opts(), none())
        .await
        .expect("P joins");
    p.hold_upgrade_for_test(true);
    let a = join(&nodes[1], &groups[1], tag, opts(), none())
        .await
        .expect("A joins");
    let b = join(&nodes[2], &groups[2], tag, opts(), none())
        .await
        .expect("B joins");
    let p_id = nodes[0].key.key_id.clone();
    let b_id = nodes[2].key.key_id.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let sent: Arc<Mutex<Vec<std::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let to_a: Arc<Mutex<Vec<(std::time::Instant, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let a_id = nodes[1].key.key_id.clone();
    let publisher = {
        let (c, st, sent) = (p.clone(), Arc::clone(&stop), Arc::clone(&sent));
        let (to_a, a_id) = (Arc::clone(&to_a), a_id.clone());
        tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let r = c.publish(Frame::opaque(body("p", k))).await;
                let o = match r {
                    Ok(r) => r
                        .legs
                        .iter()
                        .find(|(m, _)| *m == a_id)
                        .map_or_else(|| "absent".to_owned(), |(_, o)| format!("{o:?}")),
                    Err(e) => format!("err {e}"),
                };
                to_a.lock()
                    .expect("to_a")
                    .push((std::time::Instant::now(), o));
                sent.lock().expect("sent").push(std::time::Instant::now());
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    // Arrivals of P's audio at A and at B, with each frame's epoch.
    let listen = |c: &Call| {
        let mut rx = c.frames().expect("frames");
        let log: Arc<Mutex<Vec<(std::time::Instant, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let (l, from) = (Arc::clone(&log), p_id.clone());
        let task = tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if f.publisher == from {
                    l.lock()
                        .expect("log")
                        .push((std::time::Instant::now(), f.epoch.0));
                }
            }
        });
        (log, task)
    };
    let (heard_a, task_a) = listen(&a);
    let (heard_b, task_b) = listen(&b);
    let steady = std::time::Instant::now() + Duration::from_secs(30);
    while heard_a.lock().expect("a").len() < 50 || heard_b.lock().expect("b").len() < 50 {
        assert!(
            std::time::Instant::now() < steady,
            "A and B hear P steadily"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pre_epoch = p.epoch().await.0;
    let from = std::time::Instant::now();
    p.congest_leg_for_test(&b_id, true).await;
    // A join, a roll, the upgrade, all while B's leg is congested.
    let d = join(&nodes[3], &groups[3], tag, opts(), none())
        .await
        .expect("D joins");
    let t_joined = from.elapsed();
    // A commits and P applies LAST: every receiver is at the new epoch
    // before P rolls (one behind it would drop the new epoch's chunks for
    // want of its DEK, a separate thing from what this witness reads).
    let up = groups[1].rotate().await.expect("rotate");
    for g in [&groups[2], &groups[3], &groups[0]] {
        let _ = g.apply_remote_commit(up.commit()).await.expect("applies");
    }
    let t_rolled = from.elapsed();
    let rolled_at = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(150)).await;
    p.hold_upgrade_for_test(false);
    let t_upgrade = from.elapsed();
    tokio::time::sleep(Duration::from_millis(350)).await;
    let owed = p.owed_gauge().await;
    p.congest_leg_for_test(&b_id, false).await;
    // B hears P in the new epoch.
    let after = std::time::Instant::now() + Duration::from_secs(10);
    while !heard_b
        .lock()
        .expect("b")
        .iter()
        .any(|(_, e)| *e > pre_epoch)
    {
        assert!(
            std::time::Instant::now() < after,
            "B hears P after the roll: B {:?}; P owed {:?}",
            nodes[2].metrics.av_plane(),
            owed
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let to = std::time::Instant::now();
    stop.store(true, Ordering::Relaxed);
    let _ = publisher.await;
    task_a.abort();
    task_b.abort();
    let max_gap = |ts: &[std::time::Instant]| {
        ts.windows(2)
            .filter(|w| w[1] >= from && w[0] <= to)
            .map(|w| w[1].saturating_duration_since(w[0]).as_secs_f64() * 1000.0)
            .fold(0.0_f64, f64::max)
    };
    let own_gap = max_gap(&sent.lock().expect("sent"));
    let a_times: Vec<std::time::Instant> =
        heard_a.lock().expect("a").iter().map(|(t, _)| *t).collect();
    let a_gap = max_gap(&a_times);
    let a_gap_at = a_times
        .windows(2)
        .filter(|w| w[1] >= from && w[0] <= to)
        .max_by_key(|w| w[1].saturating_duration_since(w[0]))
        .map(|w| w[0].saturating_duration_since(from));
    {
        let v = to_a.lock().expect("to_a");
        let odd: Vec<(u128, &String)> = v
            .iter()
            .filter(|(t, o)| *t >= from && o.as_str() != "Delivered")
            .map(|(t, o)| (t.saturating_duration_since(from).as_millis(), o))
            .take(40)
            .collect();
        eprintln!("[R13] P's outcomes for A that were not Delivered: {odd:?}");
    }
    let a_epochs: Vec<u64> = heard_a.lock().expect("a").iter().map(|(_, e)| *e).collect();
    eprintln!(
        "[R13] owed timeline: joined {t_joined:?}, rolled {t_rolled:?}, upgrade released {t_upgrade:?}; A's worst gap starts {a_gap_at:?}; A reorder {:?}; A profile {:?}; A epochs seen {:?}",
        a.reorder_counts(),
        a.stall_profile_for_test(),
        {
            let mut v = a_epochs.clone();
            v.dedup();
            v
        }
    );
    let rtt = a
        .leg_link_for_test(&p_id)
        .and_then(|link| nodes[1].transport.av_link_stats(&link))
        .and_then(|st| st.srtt_ms)
        .unwrap_or(0.0);
    let profile = p.stall_profile_for_test();
    eprintln!(
        "[R13] owed witness: P gap {own_gap:.1} ms, A<-P gap {a_gap:.1} ms (rtt {rtt:.1}); owed at release {owed:?}; after {:?}; A plane {:?}; B plane {:?}; P profile {profile:?}",
        p.owed_gauge().await,
        nodes[1].metrics.av_plane(),
        nodes[2].metrics.av_plane()
    );
    assert!(owed.legs >= 1, "B's leg was owed work: {owed:?}");
    // R14 — the rotation removed nobody: P kept the old epoch until B held
    // the new key, and A, already at the new epoch, kept opening it (the
    // receiver's kept previous epoch spans the publisher's switch bound).
    let old_after_move = heard_a
        .lock()
        .expect("a")
        .iter()
        .filter(|(t, e)| *t > rolled_at && *e == pre_epoch)
        .count();
    assert!(
        old_after_move >= 10,
        "A heard {old_after_move} old-epoch frames after it moved"
    );
    assert!(
        av(&nodes[0].metrics, "av_call_roll_switch_held")
            + av(&nodes[0].metrics, "av_call_roll_switch_bound")
            >= 1,
        "P's roll was make-before-break"
    );
    assert_eq!(
        av(&nodes[2].metrics, "av_call_frame_unbound"),
        0,
        "B never met a chunk ahead of its key"
    );
    let packet = 20.0;
    assert!(
        own_gap <= 2.0 * packet,
        "P's publish stalled {own_gap:.1} ms"
    );
    assert!(
        a_gap <= 2.0 * packet + rtt,
        "A heard P with a {a_gap:.1} ms gap (rtt {rtt:.1} ms)"
    );
    drop(d);
}

/// R14 — **a leg held congested past the bound does not hold the roll.**
/// P publishes to A and B; B's leg is congested through a rotation and for
/// longer than [`ROLL_SWITCH_BOUND`]: P switches to the new epoch no later
/// than the bound after it moved (plus one publish), and A's gaps stay
/// within two packet times.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(
    debug_assertions,
    ignore = "R14: absolute packet-time bounds; runs in the call-witness-release lane"
)]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one witness: a steady room, a held leg, a roll
async fn a_leg_congested_past_the_bound_does_not_hold_the_roll() {
    use ciris_edge::transport::av_call::ROLL_SWITCH_BOUND;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let _call = one_call().await;
    let tag = "r14-bound";
    let (nodes, groups, _tmp) = mesh(tag, 3).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let opts = || CallOptions {
        relay: false,
        ..CallOptions::default()
    };
    let p = join(&nodes[0], &groups[0], tag, opts(), none())
        .await
        .expect("P joins");
    let a = join(&nodes[1], &groups[1], tag, opts(), none())
        .await
        .expect("A joins");
    let b = join(&nodes[2], &groups[2], tag, opts(), none())
        .await
        .expect("B joins");
    let p_id = nodes[0].key.key_id.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let publisher = {
        let (c, st) = (p.clone(), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = c.publish(Frame::opaque(body("p", k))).await;
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let heard: Arc<Mutex<Vec<std::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = {
        let mut rx = a.frames().expect("frames");
        let (h, from) = (Arc::clone(&heard), p_id.clone());
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if f.publisher == from {
                    h.lock().expect("h").push(std::time::Instant::now());
                }
            }
        })
    };
    let steady = std::time::Instant::now() + Duration::from_secs(30);
    while heard.lock().expect("h").len() < 50 {
        assert!(std::time::Instant::now() < steady, "A hears P steadily");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pre = p.epoch().await.0;
    let from = std::time::Instant::now();
    p.congest_leg_for_test(&nodes[2].key.key_id, true).await;
    let up = groups[1].rotate().await.expect("rotate");
    for g in [&groups[2], &groups[0]] {
        let _ = g.apply_remote_commit(up.commit()).await.expect("applies");
    }
    let moved = std::time::Instant::now();
    let switched = loop {
        if p.epoch().await.0 > pre {
            break moved.elapsed();
        }
        assert!(moved.elapsed() < ROLL_SWITCH_BOUND * 2, "P never switched");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    tokio::time::sleep(
        ROLL_SWITCH_BOUND + Duration::from_millis(500) - switched.min(ROLL_SWITCH_BOUND),
    )
    .await;
    p.congest_leg_for_test(&nodes[2].key.key_id, false).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let to = std::time::Instant::now();
    stop.store(true, Ordering::Relaxed);
    let _ = publisher.await;
    listener.abort();
    let gap = heard
        .lock()
        .expect("h")
        .windows(2)
        .filter(|w| w[1] >= from && w[0] <= to)
        .map(|w| w[1].saturating_duration_since(w[0]).as_secs_f64() * 1000.0)
        .fold(0.0_f64, f64::max);
    let rtt = a
        .leg_link_for_test(&p_id)
        .and_then(|link| nodes[1].transport.av_link_stats(&link))
        .and_then(|st| st.srtt_ms)
        .unwrap_or(0.0);
    eprintln!(
        "[R14] bound witness: switched {switched:?} after the move (bound {ROLL_SWITCH_BOUND:?}); A<-P gap {gap:.1} ms (rtt {rtt:.1}); P held/bound switches {}/{}",
        av(&nodes[0].metrics, "av_call_roll_switch_held"),
        av(&nodes[0].metrics, "av_call_roll_switch_bound")
    );
    assert!(
        switched <= ROLL_SWITCH_BOUND + Duration::from_millis(40),
        "P switched {switched:?} after the move"
    );
    assert!(gap <= 40.0 + rtt, "A heard P with a {gap:.1} ms gap");
    drop(b);
}

/// R14 — **an add never stalls the other legs, and the joiner hears no
/// later than with an immediate switch.** P and A are in a call; D is added
/// to the room (the epoch moves, nobody leaves) and joins the call. A's
/// gaps from P stay within two packet times across the add; D's first audio
/// from P after its call join is measured both ways (make-before-break and
/// the host's immediate switch) and printed: the joiner must not wait
/// longer under make-before-break (lead's R14 condition 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[cfg_attr(
    debug_assertions,
    ignore = "R14: absolute packet-time bounds; runs in the call-witness-release lane"
)]
async fn an_add_never_stalls_the_other_legs_and_the_joiner_hears_at_once() {
    let _call = one_call().await;
    let (mbb_first, mbb_gap, mbb_rtt) = add_mid_call("r14-add", false).await;
    let (now_first, _, _) = add_mid_call("r14-add-now", true).await;
    eprintln!(
        "[R14] add: joiner first audio {mbb_first:.1} ms (make-before-break) vs {now_first:.1} ms (immediate); A<-P gap {mbb_gap:.1} ms (rtt {mbb_rtt:.1})"
    );
    assert!(
        mbb_gap <= 40.0 + mbb_rtt,
        "A heard P with a {mbb_gap:.1} ms gap across the add"
    );
}

/// [`an_add_never_stalls_the_other_legs_and_the_joiner_hears_at_once`]'s
/// body: D's first audio from P after its call join (ms), A's worst gap
/// from P across the add (ms), A's RTT to P.
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one room, one add, one joiner
async fn add_mid_call(tag: &str, immediate: bool) -> (f64, f64, f64) {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let (nodes, groups, _tmp) = mesh(tag, 3).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let opts = || CallOptions {
        relay: false,
        ..CallOptions::default()
    };
    // D (node 2) leaves the room before the call: it is added back mid-call.
    let d_id = nodes[2].key.key_id.clone();
    let rm = groups[0].remove_member(&d_id).await.expect("remove D");
    let _ = groups[1]
        .apply_remote_commit(rm.commit())
        .await
        .expect("A applies");
    let p = join(&nodes[0], &groups[0], tag, opts(), none())
        .await
        .expect("P joins");
    let a = join(&nodes[1], &groups[1], tag, opts(), none())
        .await
        .expect("A joins");
    let p_id = nodes[0].key.key_id.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let publisher = {
        let (c, st) = (p.clone(), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = c.publish(Frame::opaque(body("p", k))).await;
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let heard: Arc<Mutex<Vec<std::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = {
        let mut rx = a.frames().expect("frames");
        let (h, from) = (Arc::clone(&heard), p_id.clone());
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if f.publisher == from {
                    h.lock().expect("h").push(std::time::Instant::now());
                }
            }
        })
    };
    let steady = std::time::Instant::now() + Duration::from_secs(30);
    while heard.lock().expect("h").len() < 50 {
        assert!(std::time::Instant::now() < steady, "A hears P steadily");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if immediate {
        p.switch_epoch_now();
    }
    let from = std::time::Instant::now();
    let (material, kp) = mint_cohort_key_material(&d_id).expect("key material");
    let add = groups[0].add_member(&d_id, kp).await.expect("add D");
    let _ = groups[1]
        .apply_remote_commit(add.commit())
        .await
        .expect("A applies");
    let d_group = CohortGroup::join(
        store(&format!("{tag}-d2")),
        &room_of(tag),
        material,
        add.welcome().expect("a Welcome"),
        16,
    )
    .await
    .expect("D joins the room");
    let d = join(&nodes[2], &d_group, tag, opts(), none())
        .await
        .expect("D joins the call");
    let joined = std::time::Instant::now();
    let mut rx = d.frames().expect("D's frames");
    let first = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(f) = rx.recv().await {
            if f.publisher == p_id {
                return Some(std::time::Instant::now());
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
    .expect("D hears P");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let to = std::time::Instant::now();
    stop.store(true, Ordering::Relaxed);
    let _ = publisher.await;
    listener.abort();
    let gap = heard
        .lock()
        .expect("h")
        .windows(2)
        .filter(|w| w[1] >= from && w[0] <= to)
        .map(|w| w[1].saturating_duration_since(w[0]).as_secs_f64() * 1000.0)
        .fold(0.0_f64, f64::max);
    let rtt = a
        .leg_link_for_test(&p_id)
        .and_then(|link| nodes[1].transport.av_link_stats(&link))
        .and_then(|st| st.srtt_ms)
        .unwrap_or(0.0);
    let gap_at = heard
        .lock()
        .expect("h")
        .windows(2)
        .filter(|w| w[1] >= from && w[0] <= to)
        .max_by_key(|w| w[1].saturating_duration_since(w[0]))
        .map(|w| w[0].saturating_duration_since(from));
    eprintln!(
        "[R14] add {tag}: A's worst gap {gap:.1} ms starts {gap_at:?} after the add (D joined the call {:?} after it); A reorder {:?}; A plane {:?}; P profile {:?}",
        joined.saturating_duration_since(from),
        a.reorder_counts(),
        nodes[1].metrics.av_plane(),
        p.stall_profile_for_test()
    );
    (
        first.saturating_duration_since(joined).as_secs_f64() * 1000.0,
        gap,
        rtt,
    )
}

/// The join-stall witnesses' body: m0 and m1 steady, m2 and m3 join;
/// `relay` on every member or none.
#[allow(clippy::too_many_lines)] // one witness: a steady pair, two joins, two gaps
async fn joins_never_stall(tag: &str, relay: bool) {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let (nodes, groups, _tmp) = mesh(tag, 4).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let stop = Arc::new(AtomicBool::new(false));
    let opts = || CallOptions {
        relay,
        ..CallOptions::default()
    };
    let c0 = join(&nodes[0], &groups[0], tag, opts(), none())
        .await
        .expect("m0 joins");
    let c1 = join(&nodes[1], &groups[1], tag, opts(), none())
        .await
        .expect("m1 joins");
    // m0 publishes audio every 20 ms and base video every third packet; each
    // audio publish's completion is stamped.
    let sent: Arc<Mutex<Vec<std::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let publisher = {
        let (c, st, sent) = (c0.clone(), Arc::clone(&stop), Arc::clone(&sent));
        tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = c.publish(Frame::opaque(body("m0", k))).await;
                sent.lock().expect("sent").push(std::time::Instant::now());
                if k.is_multiple_of(3) {
                    let _ = c
                        .publish(Frame {
                            codec_id: CODEC_AV1_SVC,
                            layer: ChunkLayer::BASE,
                            bytes: body("m0-v", k),
                        })
                        .await;
                }
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    // m1's arrivals of m0's audio.
    let heard: Arc<Mutex<Vec<std::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = {
        let mut rx = c1.frames().expect("frames");
        let heard = Arc::clone(&heard);
        let m0 = nodes[0].key.key_id.clone();
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if f.codec_id == CODEC_OPAQUE && f.publisher == m0 {
                    heard.lock().expect("heard").push(std::time::Instant::now());
                }
            }
        })
    };
    // m1 hears m0 steadily before anyone else joins.
    let steady = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let n = heard.lock().expect("heard").len();
        if n >= 50 {
            break;
        }
        assert!(
            std::time::Instant::now() < steady,
            "m1 never heard m0 steadily ({n} packets in 30 s)"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Two members join; both dial m0 and m1, and m0 and m1 dial both.
    let from = std::time::Instant::now();
    let c2 = join(&nodes[2], &groups[2], tag, opts(), none())
        .await
        .expect("m2 joins");
    let c3 = join(&nodes[3], &groups[3], tag, opts(), none())
        .await
        .expect("m3 joins");
    // Until m0 has a leg to each joiner, and two seconds past it.
    let legs_up = std::time::Instant::now() + Duration::from_secs(30);
    while [&nodes[2], &nodes[3]]
        .iter()
        .any(|n| c0.leg_link_for_test(&n.key.key_id).is_none())
    {
        assert!(
            std::time::Instant::now() < legs_up,
            "m0 never dialled both joiners"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let to = std::time::Instant::now();
    stop.store(true, Ordering::Relaxed);
    let _ = publisher.await;
    listener.abort();
    let max_gap = |ts: &[std::time::Instant]| {
        ts.windows(2)
            .filter(|w| w[1] >= from && w[0] <= to)
            .map(|w| w[1].saturating_duration_since(w[0]).as_secs_f64() * 1000.0)
            .fold(0.0_f64, f64::max)
    };
    let own_gap = max_gap(&sent.lock().expect("sent"));
    let heard_gap = max_gap(&heard.lock().expect("heard"));
    let rtt = c1
        .leg_link_for_test(&nodes[0].key.key_id)
        .and_then(|link| nodes[1].transport.av_link_stats(&link))
        .and_then(|st| st.srtt_ms)
        .unwrap_or(0.0);
    let profile = c0.stall_profile_for_test();
    eprintln!(
        "[R13] dial witness {tag}: m0 packet gap max {own_gap:.1} ms, m1<-m0 arrival gap max {heard_gap:.1} ms (rtt {rtt:.1} ms); m0 profile {profile:?}"
    );
    let packet = 20.0;
    // A pump takes a binding (verify, install, and as a relay forward) in
    // under one packet time.
    for (i, c) in [&c0, &c1, &c2, &c3].iter().enumerate() {
        let worst = c
            .stall_profile_for_test()
            .iter()
            .find(|(k, ..)| *k == "pump.binding")
            .map_or(0, |(_, _, _, max)| *max);
        eprintln!(
            "[R13] {tag} m{i} pump.binding max {worst} us; owed {:?}",
            c.owed_gauge().await
        );
        #[allow(clippy::cast_precision_loss)]
        let worst_ms = worst as f64 / 1000.0;
        assert!(
            worst_ms < packet,
            "m{i}'s pump spent {worst_ms:.1} ms on one binding"
        );
    }
    assert!(
        own_gap <= 2.0 * packet,
        "m0's publish stalled {own_gap:.1} ms while two members joined; profile {profile:?}"
    );
    assert!(
        heard_gap <= 2.0 * packet + rtt,
        "m1 heard m0 with a {heard_gap:.1} ms gap while two members joined (rtt {rtt:.1} ms); profile {profile:?}"
    );
    drop((c2, c3));
}

/// The join witnesses' body: `n` members joining in turn, `relay` on each
/// or not; panics with the report on any late audio or missing video.
/// `from_join`: the bound runs from the binding (v45.0.0's: a member hears
/// a publisher as soon as it can open its stream), else from admission.
#[allow(clippy::too_many_lines)]
async fn audio_at_join(tag: &str, n: usize, relay: bool, from_join: bool) {
    use std::fmt::Write as _;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let (nodes, groups, _tmp) = mesh(tag, n).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let stop = Arc::new(AtomicBool::new(false));
    let mut calls: Vec<Call> = Vec::new();
    let mut logs: Vec<Arc<Mutex<JoinLog>>> = Vec::new();
    let mut tasks = Vec::new();
    for i in 0..n {
        let call = join(
            &nodes[i],
            &groups[i],
            tag,
            CallOptions {
                relay,
                ..CallOptions::default()
            },
            none(),
        )
        .await
        .expect("joins");
        let log = Arc::new(Mutex::new(JoinLog::default()));
        // Its frames, as they are handed up.
        let mut rx = call.frames().expect("frames");
        let l = Arc::clone(&log);
        tasks.push(tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                let audio = f.codec_id == CODEC_OPAQUE;
                // `body`: "<who>-frame-<k:04>-…".
                let k = audio
                    .then(|| {
                        String::from_utf8_lossy(&f.bytes)
                            .split('-')
                            .nth(2)?
                            .parse()
                            .ok()
                    })
                    .flatten();
                l.lock().expect("log").frames.push((
                    std::time::Instant::now(),
                    f.publisher,
                    audio,
                    k,
                ));
            }
        }));
        // When each publisher's binding is installed here, when this member
        // first holds a parent for its stream, and its own cells.
        let (c, l, st) = (call.clone(), Arc::clone(&log), Arc::clone(&stop));
        tasks.push(tokio::spawn(async move {
            use ciris_edge::transport::realtime_av_alm::controller::Role;
            while !st.load(Ordering::Relaxed) {
                let now = std::time::Instant::now();
                let parents = c.alm_parents();
                let own_cells = c
                    .alm_own_children()
                    .iter()
                    .filter(|(_, r)| *r == Role::Standby)
                    .count();
                {
                    let mut l = l.lock().expect("log");
                    for p in c.bound_publishers_for_test() {
                        l.bound.entry(p).or_insert(now);
                    }
                    for p in parents {
                        if let (Some(publ), Some(par)) = (p.publisher, p.primary.or(p.standby)) {
                            l.parent.entry(publ).or_insert((now, par));
                        }
                    }
                    l.own_cells = l.own_cells.max(own_cells);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
        // It publishes from its join.
        let (c, st, who, l) = (
            call.clone(),
            Arc::clone(&stop),
            format!("m{i}"),
            Arc::clone(&log),
        );
        tasks.push(tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = c.publish(Frame::opaque(body(&who, k))).await;
                l.lock()
                    .expect("log")
                    .own_audio
                    .push(std::time::Instant::now());
                if k.is_multiple_of(3) {
                    let _ = c
                        .publish(Frame {
                            codec_id: CODEC_AV1_SVC,
                            layer: ChunkLayer::BASE,
                            bytes: body(&format!("{who}-v"), k),
                        })
                        .await;
                }
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
        calls.push(call);
        logs.push(log);
    }
    let ids: Vec<String> = nodes.iter().map(|n| n.key.key_id.clone()).collect();
    // Run until every member has every other's video, or 30 s.
    let all_video = || {
        (0..n).all(|r| {
            let l = logs[r].lock().expect("log");
            (0..n)
                .filter(|p| *p != r)
                .all(|p| l.frames.iter().any(|(_, f, a, _)| *f == ids[p] && !*a))
        })
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !all_video() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let mut report = String::new();
    let mut late = Vec::new();
    for r in 0..n {
        let l = logs[r].lock().expect("log");
        for p in (0..n).filter(|p| *p != r) {
            let Some(joined) = l.bound.get(&ids[p]).copied() else {
                late.push(format!("m{r} never bound m{p}"));
                continue;
            };
            let first = |audio: bool| {
                l.frames
                    .iter()
                    .find(|(_, f, a, _)| *f == ids[p] && *a == audio)
                    .map(|(t, _, _, _)| *t)
            };
            let rtt = |m: &str| {
                calls[r]
                    .leg_link_for_test(m)
                    .and_then(|link| nodes[r].transport.av_link_stats(&link))
                    .and_then(|st| st.srtt_ms)
                    .unwrap_or(0.0)
            };
            let rtt_ms = rtt(&ids[p]);
            let since = |t: Option<std::time::Instant>| {
                t.map(|t| t.saturating_duration_since(joined).as_secs_f64())
            };
            let (audio, video) = (since(first(true)), since(first(false)));
            // A member the publisher served inside its room (a provisional,
            // §2.3) hears it with no subscription of its own: it was
            // admitted when it could first open the stream, at the binding.
            let (admitted, parent) = l
                .parent
                .get(&ids[p])
                .cloned()
                .unwrap_or_else(|| (joined, ids[p].clone()));
            let admitted = if from_join { joined } else { admitted };
            let via = ids.iter().position(|i| *i == parent).map_or(9, |i| i);
            let hop_ms = if via == p { 0.0 } else { rtt(&parent) };
            let after_admit =
                first(true).map(|t| t.saturating_duration_since(admitted).as_secs_f64());
            let _ = writeln!(
                report,
                "m{r} <- m{p} via m{via}: rtt {rtt_ms:.1} ms, from binding: audio {audio:?} s, video {video:?} s; audio {after_admit:?} s after admission"
            );
            // One packet time: the publisher's real gap (20 ms of sleep plus
            // its publishes) between the packet before the first one heard
            // after admission and that one; never less than 20 ms.
            let packet_ms = {
                let k = l
                    .frames
                    .iter()
                    .find(|(t, f, a, _)| *f == ids[p] && *a && *t >= admitted)
                    .and_then(|(_, _, _, k)| *k);
                let pl = logs[p].lock().expect("log");
                k.filter(|k| *k > 0)
                    .and_then(|k| Some((*pl.own_audio.get(k - 1)?, *pl.own_audio.get(k)?)))
                    .map_or(20.0, |(a, b)| {
                        (b.saturating_duration_since(a).as_secs_f64() * 1000.0).max(20.0)
                    })
            };
            let bound = (rtt_ms + hop_ms + packet_ms) / 1000.0;
            if after_admit.is_none_or(|a| a > bound) {
                late.push(format!(
                    "m{r} <- m{p}: audio {after_admit:?} s after admission > {bound:.3} s"
                ));
            }
            if video.is_none() {
                late.push(format!("m{r} <- m{p}: no video in 30 s"));
            }
        }
    }
    for (i, l) in logs.iter().enumerate() {
        let held = l.lock().expect("log").own_cells;
        if held > 1 {
            late.push(format!("m{i} held {held} standby cells on its own stream"));
        }
    }
    for (i, c) in calls.iter().enumerate() {
        eprintln!("[R13] {tag} m{i} profile {:?}", c.stall_profile_for_test());
        // R13 — joining costs no member its own media: nothing aged out of
        // a reorder window at any member.
        let stale = c.alm_counts().stale_dropped;
        if stale > 0 {
            late.push(format!("m{i} dropped {stale} stale chunks"));
        }
    }
    eprintln!(
        "[R3] {tag} stale_dropped per member {:?}; video waits after join:\n{report}",
        calls
            .iter()
            .map(|c| c.alm_counts().stale_dropped)
            .collect::<Vec<_>>()
    );
    for t in tasks {
        t.abort();
    }
    assert!(
        late.is_empty(),
        "{late:?}\n{report}parents {:?}\nlogs:\n{}",
        calls.iter().map(Call::alm_parents).collect::<Vec<_>>(),
        calls
            .iter()
            .enumerate()
            .map(|(i, c)| format!("m{i} counts {:?}\n{}", c.alm_counts(), c.alm_log().2))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// **A3** — the room removes C: A's stream rolls; B hears the post-roll
/// chunks and C hears none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_removed_member_hears_nothing_after_the_roll() {
    let _call = one_call().await;
    // Calls it may place before a host that keeps losing media fails it.
    let mut whole = false;
    for tag in ["a3", "a3b", "a3c", "a3d"] {
        whole = removed_member_call(tag, Leaves::Nodes).await;
        if whole {
            break;
        }
    }
    assert!(whole, "every call lost media");
}

/// One call of the witness above: whether it ran whole. Media lost with
/// something counting it is `false`; lost with nothing counting it panics.
#[allow(clippy::too_many_lines)]
async fn removed_member_call(tag: &str, leaves: Leaves) -> bool {
    let (nodes, groups, leaf_ids, _owners, _tmp) = mesh_leaves(tag, 3, leaves).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    // v45.1 (lead's R2): the v45.0.0 start rule (CAPS without CAP_RECV).
    // No member here forwards (relay off), so under start-at-one A's one
    // copy reaches one of B and C, and the other hears A only after A's
    // media has measured its uplink clean and a trial admits it; the five
    // pre-roll chunks are over by then. The witness is what a removed member
    // hears after the roll, not admission. (Under §2.0 a room where nobody
    // forwards reaches members past the first only by trials: §2.0.6 asks
    // the server for relay on as the room default.)
    for nd in [a, b, c] {
        nd.transport.set_av_caps_withheld_for_test(CAP_RECV);
    }
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A");
    let call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B");
    let call_c = join(c, &groups[2], tag, CallOptions::default(), none())
        .await
        .expect("C");
    wait_legs(&call_a, 2).await;
    for call in [&call_a, &call_b, &call_c] {
        wait_bound(call, 2).await;
    }
    let mut events_a = call_a.events().expect("A's events");
    let mut frames_b = call_b.frames().expect("B");
    let mut frames_c = call_c.frames().expect("C");
    for s in 0..5u64 {
        call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("publish");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let (mut seen_b, mut seen_c) = (Vec::new(), Vec::new());
    if !collect_from(&mut frames_c, &mut seen_c, &a.key.key_id, 5).await {
        assert!(
            counted_loss(&nodes, &[&call_b, &call_c]) > 0,
            "C lost the pre-roll stream with nothing counting it"
        );
        return false;
    }
    let pre_epoch = call_a.epoch().await;

    // The room removes C (A commits, B applies; C's state is left behind).
    // Under person leaves it is C's OWNER the room removes.
    let rm = groups[0]
        .remove_member(&leaf_ids[2])
        .await
        .expect("remove C");
    let _ = groups[1]
        .apply_remote_commit(rm.commit())
        .await
        .expect("B applies");
    for s in 0..10u64 {
        let r = call_a
            .publish(Frame::opaque(body("a-post", s)))
            .await
            .expect("publish");
        assert!(
            r.epoch > pre_epoch,
            "every post-commit chunk is in the new epoch"
        );
        if s == 0 {
            assert_eq!(r.chunk_seq, ChunkSeq(0), "the roll restarted chunk_seq");
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let rolled = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(e) = events_a.recv().await {
            if matches!(e, CallEvent::EpochRolled { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(rolled, Ok(true), "A's call rolled with the room");
    if !collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 15).await {
        let lost = counted_loss(&nodes, &[&call_b]);
        eprintln!(
            "[A3] {tag}: counted loss {lost}: B {:?}; reorder {:?}; parents {:?}; legs A {:?} B {:?}\nplane A {:?}\nplane B {:?}",
            seen_b
                .iter()
                .map(|f| (f.epoch.0, f.chunk_seq.0))
                .collect::<Vec<_>>(),
            call_b.reorder_counts(),
            call_b.alm_parents(),
            call_a.legs(),
            call_b.legs(),
            a.metrics.av_plane(),
            b.metrics.av_plane()
        );
        assert!(lost > 0, "B lost frames with nothing counting them");
        return false;
    }
    let post: Vec<&ReceivedFrame> = seen_b.iter().filter(|f| f.epoch > pre_epoch).collect();
    assert_eq!(post.len(), 10);
    // R9 — B was a member of both epochs: a chunk of the old one landing
    // after B rolled still opens (its seed was kept at the merge).
    assert_eq!(
        av(&b.metrics, "av_call_frame_no_key"),
        0,
        "B opens the epoch it just left: {:?}",
        b.metrics.av_plane()
    );
    // C: nothing from the new epoch, ever.
    let heard = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(f) = frames_c.recv().await {
            if f.epoch > pre_epoch {
                return Some(f);
            }
        }
        None
    })
    .await;
    assert!(
        !matches!(heard, Ok(Some(_))),
        "the removed member opened a post-roll chunk: {heard:?}"
    );
    assert!(
        !call_a.legs().contains(&c.key.key_id),
        "A closed its leg to C"
    );
    true
}

/// **Source authentication** — B, a room member, can derive A's stream DEK.
/// It opens its own link to C (a relay), names A's stream in the hello as if
/// it were A, and sends chunks for A's stream that are validly encrypted under
/// that DEK and signed with a chunk key of its own. C drops every one as not
/// A's and counts it; C delivers none, relays none, and A's own chunks still
/// reach B and C, directly and through C's relay.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_member_cannot_forge_another_members_stream_through_a_relay() {
    use ciris_edge::cohort_scope::CohortScope;
    use ciris_edge::transport::av_call::{call_group_id, call_id_for_room};
    use ciris_edge::transport::av_call_key::stream_epoch_dek;
    use ciris_edge::transport::av_chunk_auth::ChunkSigner;
    use ciris_edge::transport::realtime_av::{seal_av_inner, seal_av_outer};
    use ciris_edge::transport::realtime_av_dispatcher::{AvDispatcherError, AvLinkSender as _};

    const FORGED: &[u8] = b"FORGED-BY-B";
    let _call = one_call().await;
    let tag = "forge";
    let (nodes, groups, _tmp) = mesh(tag, 3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let call_c = join(
        c,
        &groups[2],
        tag,
        CallOptions {
            relay: true,
            ..CallOptions::default()
        },
        none(),
    )
    .await
    .expect("C joins as a relay");
    for call in [&call_a, &call_b, &call_c] {
        wait_legs(call, 2).await;
    }
    for call in [&call_a, &call_b, &call_c] {
        wait_bound(call, 2).await;
    }
    // ALM stage 2: C relays A's stream to B once B took it from C (C3).
    // v45.1 (admission-uplink §2.0, lead's R2): A's reporting uplink starts
    // at one copy, which the forwarder C takes, so B's parent for A's stream
    // is C as primary; under v45.0.0's full mesh it was C as standby. The
    // witness needs only that C relays A to B.
    let c_id = c.key.key_id.as_str();
    assert!(
        wait_until(Duration::from_mins(1), || async {
            call_b.alm_parents().iter().any(|p| {
                p.stream == call_a.stream()
                    && (p.standby.as_deref() == Some(c_id) || p.primary.as_deref() == Some(c_id))
            })
        })
        .await,
        "B takes A's stream from C: {:?}",
        call_b.alm_parents()
    );
    let mut frames_a = call_a.frames().expect("A's frames");
    let mut frames_b = call_b.frames().expect("B's frames");
    let mut frames_c = call_c.frames().expect("C's frames");

    // A's real stream reaches B and C: C now holds A's verified binding.
    for s in 0..5u64 {
        call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("A publishes");
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
    let (mut seen_b, mut seen_c) = (Vec::new(), Vec::new());
    assert!(collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 5).await);
    assert!(collect_from(&mut frames_c, &mut seen_c, &a.key.key_id, 5).await);
    let relayed_before = av(&c.metrics, "av_call_relayed");

    // B forges: A's stream, A's epoch, A's DEK (derived from B's own room
    // state), B's own chunk key, on a link B dials to C naming A's stream.
    let stream_a = call_a.stream();
    let epoch = call_a.epoch().await;
    let dek = stream_epoch_dek(&groups[1], stream_a, epoch)
        .await
        .expect("a member derives every stream's DEK");
    let room = room_of(tag);
    let address = b
        .lifecycle
        .table()
        .send_address(
            &CohortScope::Cohort {
                cohort_id: room.clone(),
            },
            &call_group_id(call_id_for_room(&room)),
            &c.key.key_id,
        )
        .expect("C's call address");
    let link = b
        .transport
        .open_av_link(&c.key.key_id, &address)
        .await
        .expect("B dials C");
    let send = |bytes: Vec<u8>| {
        let sender = &link.sender;
        async move {
            for _ in 0..200 {
                match sender.send(&bytes).await {
                    Ok(()) => return,
                    Err(AvDispatcherError::Congested) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(e) => panic!("forger send: {e}"),
                }
            }
            panic!("forger send stayed congested");
        }
    };
    let mut hello = b"CHLO".to_vec();
    hello.push(1);
    hello.extend_from_slice(&stream_a.0);
    send(hello).await;
    let forger = ChunkSigner::generate(stream_a, epoch).expect("B's chunk key");
    let forgeries = 10u64;
    for i in 0..forgeries {
        let inner = seal_av_inner(
            FORGED,
            &dek,
            stream_a,
            epoch,
            ChunkSeq(1000 + i),
            CODEC_OPAQUE,
            ChunkLayer::BASE,
        )
        .expect("validly encrypted");
        let signed = forger.sign(&inner).expect("signed by B");
        let wire = seal_av_outer(&signed, &link.transit.seal_key(), &link.link_id, i)
            .expect("hop seal")
            .to_bytes();
        send(wire).await;
    }
    assert!(
        wait_until(Duration::from_secs(10), || async {
            av(&c.metrics, "av_call_frame_forged") >= forgeries
        })
        .await,
        "C drops and counts every forgery: {:?}",
        c.metrics.av_plane()
    );
    assert!(call_c.chunk_auth_counts().forged >= forgeries);
    assert_eq!(
        av(&c.metrics, "av_call_relayed"),
        relayed_before,
        "C relays no forgery"
    );
    // Nothing forged is ever delivered, at C or (through C) at A.
    for (rx, who) in [(&mut frames_c, "C"), (&mut frames_a, "A")] {
        let got = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx.recv().await {
                if f.bytes == FORGED {
                    return Some(f);
                }
            }
            None
        })
        .await;
        assert!(
            !matches!(got, Ok(Some(_))),
            "{who} delivered a forged chunk: {got:?}"
        );
    }

    // A's real chunks still flow, direct and through C's relay.
    for s in 5..10u64 {
        call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("A publishes");
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
    assert!(collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 10).await);
    assert!(collect_from(&mut frames_c, &mut seen_c, &a.key.key_id, 10).await);
    for seen in [&seen_b, &seen_c] {
        let got: Vec<u64> = seen
            .iter()
            .filter(|f| f.publisher == a.key.key_id)
            .map(|f| f.chunk_seq.0)
            .collect();
        assert_eq!(got, (0..10).collect::<Vec<_>>());
    }
    assert!(
        av(&c.metrics, "av_call_relayed") > relayed_before,
        "C relays A's real chunks"
    );
    assert!(call_b.chunk_auth_counts().verified >= 10);
}

/// **A4 / A7 / A12** — a Kept stream is refused by name and the call lives
/// on; the budget refuses one byte over BEFORE the seal; across a room roll
/// the keep door is never touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn budget_keep_refused_and_no_key_door() {
    let _call = one_call().await;
    let tag = "a7";
    let (nodes, groups, _tmp) = mesh(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let registrar = Arc::new(CountingRegistrar::default());
    let call_a = join(
        a,
        &groups[0],
        tag,
        CallOptions {
            keep: AvKeep::Kept,
            ..CallOptions::default()
        },
        Arc::clone(&registrar) as Arc<dyn StreamDekRegistrar>,
    )
    .await
    .expect("A joins, kept asked");
    let call_b = join(
        b,
        &groups[1],
        tag,
        CallOptions::default(),
        Arc::clone(&registrar) as Arc<dyn StreamDekRegistrar>,
    )
    .await
    .expect("B joins");
    let mut events_a = call_a.events().expect("events");
    match tokio::time::timeout(Duration::from_secs(2), events_a.recv()).await {
        Ok(Some(CallEvent::KeepRefused { reason, .. })) => {
            assert_eq!(reason, "keep_deferred_cirispersist_1067");
        }
        other => panic!("a Kept stream is refused by name at once: {other:?}"),
    }
    assert_eq!(call_a.state(), CallState::Live, "the call goes on, unkept");

    // A7: nothing to cut to before a leg is up …
    // (legs come up asynchronously; wait, then cut to the budget)
    wait_legs(&call_a, 1).await;
    let budget = call_a
        .chunk_plaintext_budget()
        .expect("a budget once a leg is up");
    let mut frames_b = call_b.frames().expect("B");
    let at = call_a
        .publish(Frame::opaque(vec![0x5a; budget]))
        .await
        .expect("exactly the budget is delivered");
    assert_eq!(
        at.delivered(),
        1,
        "report {:?}; A's ALM {:?} children {:?} c3 {:?}; B's parents {:?}",
        at.legs,
        call_a.alm_counts(),
        call_a.alm_own_children(),
        call_a.alm_c3_peers(),
        call_b.alm_parents()
    );
    let before = call_a.next_chunk_seq_for_test().await;
    match call_a.publish(Frame::opaque(vec![0x5a; budget + 1])).await {
        Err(CallError::FrameTooLarge { bytes, budget: b }) => {
            assert_eq!((bytes, b), (budget + 1, budget));
        }
        other => panic!("one byte over is refused by name: {other:?}"),
    }
    assert_eq!(
        call_a.next_chunk_seq_for_test().await,
        before,
        "the refused frame consumed no chunk_seq, so no nonce"
    );
    let mut seen = Vec::new();
    assert!(collect_from(&mut frames_b, &mut seen, &a.key.key_id, 1).await);
    assert_eq!(seen[0].bytes.len(), budget);

    // A4: a room roll (an Update) and more frames; the door stays shut.
    let up = groups[0].rotate().await.expect("rotate");
    let _ = groups[1]
        .apply_remote_commit(up.commit())
        .await
        .expect("B applies");
    // R14 — the roll removed nobody: A keeps the old epoch until B holds
    // the new key (or the bound), then its first chunk of the new epoch is
    // chunk_seq 0. Paced as a call is (a burst into a fresh Channel window is
    // refused as Congested and dropped for that leg, #591).
    let pre_epoch = call_a.epoch().await;
    let until = std::time::Instant::now()
        + ciris_edge::transport::av_call::ROLL_SWITCH_BOUND
        + Duration::from_millis(500);
    let mut s = 0u64;
    loop {
        let r = call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("publish");
        if r.epoch > pre_epoch {
            assert_eq!(r.chunk_seq, ChunkSeq(0), "the roll restarted chunk_seq");
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "A switched within the bound"
        );
        s += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for k in 1..3u64 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = call_a
            .publish(Frame::opaque(body("a", s + k)))
            .await
            .expect("publish");
        assert_eq!(
            r.chunk_seq,
            ChunkSeq(k),
            "chunk_seq counts on in the new epoch"
        );
    }
    assert!(
        collect_from(&mut frames_b, &mut seen, &a.key.key_id, 4).await,
        "B after the roll: {} frames, reorder {:?}, B av_plane {:?}, A av_plane {:?}",
        seen.len(),
        call_b.reorder_counts(),
        b.metrics.av_plane(),
        a.metrics.av_plane()
    );
    assert_eq!(
        registrar.0.load(Ordering::SeqCst),
        0,
        "no register_stream_epoch_dek, ever"
    );
}

/// **44.1 (W4)** — the room's leaves are persons; the room removes C's OWNER:
/// A's stream rolls, B hears the post-roll chunks, C's node hears none and A
/// closes its leg to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_removed_person_s_node_hears_nothing_after_the_roll() {
    let _call = one_call().await;
    let mut whole = false;
    for tag in ["pa3", "pa3b", "pa3c", "pa3d"] {
        whole = removed_member_call(tag, Leaves::Persons(3)).await;
        if whole {
            break;
        }
    }
    assert!(whole, "every call lost media");
}

/// A roster that holds exactly `0` active (the room's persons).
struct RosterOf(Vec<String>);

#[async_trait::async_trait]
impl RoomRoster for RosterOf {
    async fn is_active_member(&self, _room: &str, key_id: &str) -> Result<bool, String> {
        Ok(self.0.iter().any(|k| k == key_id))
    }
}

/// An owner door that tells one node a lie about itself: `node` is owned by
/// `claimed`. Every other answer is the directory's.
struct LyingOwners {
    dir: Arc<SqliteBackend>,
    node: String,
    claimed: String,
}

#[async_trait::async_trait]
impl CallOwners for LyingOwners {
    async fn owner_of(&self, node: &str) -> Option<String> {
        if node == self.node {
            return Some(self.claimed.clone());
        }
        CallOwners::owner_of(&*self.dir, node).await
    }
    async fn nodes_owned_by(&self, person: &str) -> Result<Vec<String>, String> {
        let mut nodes = CallOwners::nodes_owned_by(&*self.dir, person).await?;
        if person == self.claimed {
            nodes.push(self.node.clone());
        }
        Ok(nodes)
    }
}

/// **44.1 (W1–W3)** — a room whose MLS leaves are PERSONS (the server mints
/// room keys as the owner), called through their nodes by persist's owner
/// binding. A and B (owners P0, P1: the leaves) join, publish and hear each
/// other; the roster is asked about the persons. C's owner P2 is no leaf: C
/// is refused (W2); C naming P0 as the attendee it acts for is refused (W3);
/// and a C that believes P0 owns it joins on its own say-so, yet A and B
/// never take its link, its binding or its stream (W3, the receiving side).
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_room_of_person_leaves_is_called_through_their_nodes() {
    let _call = one_call().await;
    let tag = "pl";
    let (nodes, groups, leaf_ids, owners, _tmp) = mesh_leaves(tag, 3, Leaves::Persons(2)).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    assert_eq!(
        leaf_ids,
        vec![owners[0].key_id.clone(), owners[1].key_id.clone()],
        "the leaves are the persons"
    );
    for nd in [a, b] {
        assert!(
            !groups[0].member_key_ids().await.contains(&nd.key.key_id),
            "no node is a leaf"
        );
    }
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let persons = || Arc::new(RosterOf(leaf_ids.clone())) as Arc<dyn RoomRoster>;
    let dir_of = |nd: &Node| Arc::clone(&nd.dir) as Arc<dyn CallOwners>;

    // W2 — C's owner P2 is not in the room's group.
    match join_with(
        c,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        None,
        persons(),
        dir_of(c),
    )
    .await
    {
        Err(CallError::NotARoomMember { key_id, .. }) => assert_eq!(key_id, c.key.key_id),
        other => panic!("a node whose owner is no leaf is refused: {other:?}"),
    }
    // W3 — C names P0 (a leaf) as the attendee it acts for: no binding says
    // so, and C is no member through any leaf.
    match join_with(
        c,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        Some(Arc::new(RefusingRecord(owners[0].key_id.clone())) as Arc<dyn CallRecord>),
        persons(),
        dir_of(c),
    )
    .await
    {
        Err(CallError::NotARoomMember { key_id, .. }) => assert_eq!(key_id, c.key.key_id),
        other => panic!("a node acting for an owner it is not bound to is refused: {other:?}"),
    }
    // W3 — B (a member through P1) names P0 as the attendee it acts for.
    match join_with(
        b,
        &groups[1],
        tag,
        CallOptions::default(),
        none(),
        Some(Arc::new(RefusingRecord(owners[0].key_id.clone())) as Arc<dyn CallRecord>),
        persons(),
        dir_of(b),
    )
    .await
    {
        Err(CallError::NotARoomMember { key_id, .. }) => assert_eq!(key_id, owners[0].key_id),
        other => panic!("a node acting for another member's person is refused: {other:?}"),
    }

    // The room's own addresses first, as the server's
    // `ensure_room_addresses` installs them: the person leaves mapped to
    // their nodes, at the room's epoch. The call installs beside them.
    let room_nodes = vec![a.key.key_id.clone(), b.key.key_id.clone()];
    for (nd, g) in [(a, &groups[0]), (b, &groups[1])] {
        let mut snap = ciris_edge::cohort_addressing::snapshot(g)
            .await
            .expect("the room's snapshot");
        snap.members.clone_from(&room_nodes);
        nd.lifecycle
            .install(
                &ciris_edge::cohort_addressing::scope_for(&room_of(tag)),
                &snap,
            )
            .expect("the room's addresses");
    }

    // W1 — A and B, each acting for its owner (attending as the node, and as
    // the person), the roster asked about the persons only.
    let call_a = join_with(
        a,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        None,
        persons(),
        dir_of(a),
    )
    .await
    .expect("A joins for P0");
    let call_b = join_with(
        b,
        &groups[1],
        tag,
        CallOptions::default(),
        none(),
        Some(Arc::new(RefusingRecord(owners[1].key_id.clone())) as Arc<dyn CallRecord>),
        persons(),
        dir_of(b),
    )
    .await
    .expect("B joins as P1");
    wait_legs(&call_a, 1).await;
    wait_legs(&call_b, 1).await;
    wait_bound(&call_a, 1).await;
    wait_bound(&call_b, 1).await;
    assert_eq!(
        call_a.legs(),
        vec![b.key.key_id.clone()],
        "A dials B's node"
    );
    assert_eq!(
        call_b.legs(),
        vec![a.key.key_id.clone()],
        "B dials A's node"
    );

    // W3, receiving side — C tells itself P0 owns it, and so joins.
    let call_c = join_with(
        c,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        None,
        persons(),
        Arc::new(LyingOwners {
            dir: Arc::clone(&c.dir),
            node: c.key.key_id.clone(),
            claimed: owners[0].key_id.clone(),
        }),
    )
    .await
    .expect("C joins on its own say-so");

    let mut frames_a = call_a.frames().expect("A's frames");
    let mut frames_b = call_b.frames().expect("B's frames");
    for s in 0..10u64 {
        call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("A publishes");
        call_b
            .publish(Frame::opaque(body("b", s)))
            .await
            .expect("B publishes");
        // C has no leg to publish on (no member took its link): it may be
        // refused outright, and must never be heard.
        let _ = call_c.publish(Frame::opaque(body("c", s))).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    assert!(
        collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 10).await,
        "B hears A's node: {:?}",
        b.metrics.av_plane()
    );
    assert!(
        collect_from(&mut frames_a, &mut seen_a, &b.key.key_id, 10).await,
        "A hears B's node: {:?}",
        a.metrics.av_plane()
    );
    for (seen, from, who) in [(&seen_b, &a.key.key_id, "a"), (&seen_a, &b.key.key_id, "b")] {
        let got: Vec<&ReceivedFrame> = seen.iter().filter(|f| f.publisher == *from).collect();
        assert_eq!(
            got.iter().map(|f| f.chunk_seq.0).collect::<Vec<_>>(),
            (0..10).collect::<Vec<_>>()
        );
        for f in got {
            assert_eq!(f.bytes, body(who, f.chunk_seq.0), "byte-identical");
        }
    }
    // C's dials had time; nothing of C's was taken.
    tokio::time::sleep(Duration::from_secs(2)).await;
    while let Ok(f) = frames_a.try_recv() {
        seen_a.push(f);
    }
    while let Ok(f) = frames_b.try_recv() {
        seen_b.push(f);
    }
    for (seen, call, other) in [
        (&seen_a, &call_a, &b.key.key_id),
        (&seen_b, &call_b, &a.key.key_id),
    ] {
        assert!(
            seen.iter().all(|f| f.publisher != c.key.key_id),
            "a node not bound to a leaf was heard"
        );
        assert!(!call.legs().contains(&c.key.key_id), "a leg to C");
        // Whose bindings are held: the other member's, and nothing of C's.
        assert_eq!(
            call.bound_publishers_for_test(),
            vec![other.clone()],
            "only the other member's bindings: {:?}",
            call.chunk_auth_counts()
        );
        // And how many: that member's one stream in its two encodings (v2,
        // sent first to a node that takes it, then v1). A third would be a
        // binding nobody in this call signed.
        let counts = call.chunk_auth_counts();
        assert_eq!(
            (counts.bindings_installed, counts.bindings_refused),
            (2, 0),
            "the other member's v2 and v1 bindings, no other: {counts:?}"
        );
    }
    assert_eq!(call_a.state(), CallState::Live);
    assert_eq!(call_b.state(), CallState::Live);
}

/// **A2** — joining is membership, refused by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_is_membership_by_name() {
    let _call = one_call().await;
    init_tracing();
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = Ident::new("node-x-call-a2", 0x71).await;
    let dir = directory_with(vec![key.record().await]).await;
    let x = node(key, dir, tmp.path(), &[]).await;
    let deps = |group: &CohortGroup, active: bool| CallDeps {
        room_group: group.clone(),
        roster: Arc::new(Roster(active)),
        owners: Arc::clone(&x.dir) as Arc<dyn CallOwners>,
        transport: Arc::clone(&x.transport),
        lifecycle: Arc::clone(&x.lifecycle),
        registrar: Arc::new(CountingRegistrar::default()),
        events: None,
        metrics: None,
        record: None,
        signer: x.key.signer(),
        verifier: Arc::clone(&x.dir) as Arc<dyn StreamKeyVerifier>,
        load: None,
    };
    // A room X is not in.
    let other = CohortGroup::create(store("a2-other"), "room-a2", "someone-else", 16)
        .await
        .unwrap();
    match Call::join(
        "room-a2",
        &x.key.key_id,
        deps(&other, true),
        CallOptions::default(),
    )
    .await
    {
        Err(CallError::NotARoomMember { key_id, room }) => {
            assert_eq!(
                (key_id.as_str(), room.as_str()),
                (x.key.key_id.as_str(), "room-a2")
            );
        }
        other => panic!("a non-member is refused by name: {other:?}"),
    }
    // X in the room's group, but persist holds no active membership for it.
    let own = CohortGroup::create(store("a2-own"), "room-a2b", &x.key.key_id, 16)
        .await
        .unwrap();
    match Call::join(
        "room-a2b",
        &x.key.key_id,
        deps(&own, false),
        CallOptions::default(),
    )
    .await
    {
        Err(CallError::ConsentMissing { .. }) => {}
        other => panic!("a member without consent is refused by name: {other:?}"),
    }
    assert!(
        x.lifecycle.groups().is_empty(),
        "no address was installed for a refused join"
    );
}

/// A call-row door that refuses every write (persist refusing the put).
struct RefusingRecord(String);

#[async_trait::async_trait]
impl CallRecord for RefusingRecord {
    fn attendee(&self) -> &str {
        &self.0
    }
    async fn record_join(
        &self,
        _room: &str,
        _call: CallId,
        _at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), String> {
        Err("put call row: refused by the directory double".to_owned())
    }
    async fn attendance(&self, _room: &str, _call: CallId) -> Result<CallAttendance, String> {
        Ok(CallAttendance::default())
    }
}

/// **(d)** The call row is refused: `RecordRefused` fires ONCE, the call
/// stays live, and frames still flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_refused_call_row_is_one_event_and_the_call_lives() {
    let _call = one_call().await;
    let tag = "rr";
    let (nodes, groups, _tmp) = mesh(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let call_a = join_recorded(
        a,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        Some(Arc::new(RefusingRecord(a.key.key_id.clone())) as Arc<dyn CallRecord>),
    )
    .await
    .expect("A joins though its row is refused");
    let call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let mut events = call_a.events().expect("events");
    match tokio::time::timeout(Duration::from_secs(2), events.recv()).await {
        Ok(Some(CallEvent::RecordRefused { reason })) => {
            assert!(reason.contains("refused"), "{reason}");
        }
        other => panic!("RecordRefused at once: {other:?}"),
    }
    assert_eq!(call_a.state(), CallState::Live, "the call lives");
    wait_legs(&call_a, 1).await;
    let mut frames_b = call_b.frames().expect("B");
    for s in 0..5u64 {
        call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("frames still go out");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut seen = Vec::new();
    assert!(collect_from(&mut frames_b, &mut seen, &a.key.key_id, 5).await);
    assert_eq!(av(&a.metrics, "av_call_record_refused"), 1);
    // Once: nothing more about the row on the event stream.
    while let Ok(e) = events.try_recv() {
        assert!(!matches!(e, CallEvent::RecordRefused { .. }), "fired twice");
    }
    assert_eq!(call_a.attendees().await, vec![a.key.key_id.clone()]);
}

/// v45.1 (frame-auth §12) — a manifest room for the forger witnesses: P
/// publishes framed video (its epoch upgraded to manifest mode), R relays,
/// C listens, and F, a member, dials R its own link naming P's stream and
/// sends what it likes on it, sealed under that link's key and P's DEK
/// (every member derives it) but never P's chunk key.
struct ForgeRoom {
    nodes: Vec<Node>,
    calls: Vec<Call>,
    stream: ciris_edge::transport::realtime_av::StreamId,
    epoch: ciris_edge::transport::realtime_av::Epoch,
    dek: ciris_edge::transport::realtime_av::EpochDek,
    link: ciris_edge::transport::av_sink::AvLink,
    counter: u64,
    _tmp: tempfile::TempDir,
}

impl ForgeRoom {
    async fn new(tag: &str) -> Self {
        use ciris_edge::cohort_scope::CohortScope;
        use ciris_edge::transport::av_call::{call_group_id, call_id_for_room, AuthMode};
        use ciris_edge::transport::av_call_key::stream_epoch_dek;
        use ciris_edge::transport::av_chunk_auth::{CodecMap, CodecToken};
        let (nodes, groups, tmp) = mesh(tag, 4).await;
        let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
        let mut calls = Vec::new();
        for i in 0..4 {
            let opts = CallOptions {
                codecs: (i == 0)
                    .then(|| CodecMap::new([CodecToken::Opus, CodecToken::H264]).expect("map")),
                relay: i == 1,
                ..CallOptions::default()
            };
            calls.push(
                join(&nodes[i], &groups[i], tag, opts, none())
                    .await
                    .expect("joins"),
            );
        }
        for c in &calls {
            wait_legs(c, 3).await;
        }
        let stream = calls[0].stream();
        // P's epoch is in manifest mode at R.
        assert!(
            wait_until(Duration::from_secs(30), || async {
                calls[1]
                    .stream_auth_modes()
                    .iter()
                    .any(|m| m.stream == stream && matches!(m.mode, AuthMode::Manifest { .. }))
            })
            .await,
            "R holds P's manifest binding: {:?}",
            calls[1].stream_auth_modes()
        );
        // The tree is up: R is P's child and C hears P (through R or a
        // trial at P), so a frame P publishes now reaches both.
        let r_id = nodes[1].key.key_id.clone();
        let mut k = 0u64;
        let tree = wait_until(Duration::from_mins(1), || {
            let (p, c) = (calls[0].clone(), calls[2].clone());
            let r_id = r_id.clone();
            k += 1;
            let n = k;
            async move {
                let _ = p.publish(Frame::opaque(body("p", n))).await;
                p.alm_own_children().iter().any(|(m, _)| *m == r_id)
                    && c.alm_parents()
                        .iter()
                        .any(|a| a.stream == stream && a.primary.is_some())
            }
        })
        .await;
        assert!(
            tree,
            "R is P's child and C has a parent for P: P {:?} C {:?}\nC bound {:?} auth {:?}\nC plane {:?}\nC log {}\nR log {}",
            calls[0].alm_own_children(),
            calls[2].alm_parents(),
            calls[2].bound_publishers_for_test(),
            calls[2].chunk_auth_counts(),
            nodes[2].metrics.av_plane(),
            calls[2].alm_log().2,
            calls[1].alm_log().2
        );
        let epoch = calls[0].epoch().await;
        let dek = stream_epoch_dek(&groups[3], stream, epoch)
            .await
            .expect("a member derives every stream's DEK");
        let room = room_of(tag);
        let address = nodes[3]
            .lifecycle
            .table()
            .send_address(
                &CohortScope::Cohort {
                    cohort_id: room.clone(),
                },
                &call_group_id(call_id_for_room(&room)),
                &nodes[1].key.key_id,
            )
            .expect("R's call address");
        let link = nodes[3]
            .transport
            .open_av_link(&nodes[1].key.key_id, &address)
            .await
            .expect("F dials R");
        let room = Self {
            nodes,
            calls,
            stream,
            epoch,
            dek,
            link,
            counter: 0,
            _tmp: tmp,
        };
        let mut hello = b"CHLO".to_vec();
        hello.push(1);
        hello.extend_from_slice(&stream.0);
        room.send_raw(hello).await;
        room
    }

    async fn send_raw(&self, bytes: Vec<u8>) {
        use ciris_edge::transport::realtime_av_dispatcher::{AvDispatcherError, AvLinkSender as _};
        for _ in 0..200 {
            match self.link.sender.send(&bytes).await {
                Ok(()) => return,
                Err(AvDispatcherError::Congested) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => panic!("forger send: {e}"),
            }
        }
        panic!("forger send stayed congested");
    }

    /// F sends `inner` on its link to R, at its next hop counter.
    async fn inject(&mut self, inner: &ciris_edge::transport::realtime_av::InnerSealed) {
        use ciris_edge::transport::realtime_av::seal_av_outer;
        let wire = seal_av_outer(
            inner,
            &self.link.transit.seal_key(),
            &self.link.link_id,
            self.counter,
        )
        .expect("hop seal")
        .to_bytes();
        self.counter += 1;
        self.send_raw(wire).await;
    }

    /// A covered fragment of P's stream at `seq` carrying junk: P's DEK,
    /// the manifest kind byte, no commitment P made.
    fn junk_covered(&self, seq: u64) -> ciris_edge::transport::realtime_av::InnerSealed {
        use ciris_edge::transport::realtime_av::{inner_sealed_from_parts, seal_av_inner};
        let mut pt = vec![0u8, 1, 0, 2, 0, 0, 0, 0];
        pt.extend_from_slice(b"JUNK-FROM-F");
        let inner = seal_av_inner(
            &pt,
            &self.dek,
            self.stream,
            self.epoch,
            ChunkSeq(seq),
            0x04,
            ChunkLayer::BASE,
        )
        .expect("sealed");
        let mut ct = inner.inner_ciphertext().to_vec();
        ct.push(ciris_edge::transport::av_manifest::KIND_COVERED);
        inner_sealed_from_parts(
            self.stream,
            self.epoch,
            ChunkSeq(seq),
            0x04,
            ChunkLayer::BASE,
            ct,
        )
    }

    fn av_of(&self, i: usize, label: &str) -> u64 {
        av(&self.nodes[i].metrics, label)
    }
}

/// A frame of P's framed video.
fn p_frame(tag: u64, len: usize) -> Frame {
    let mut bytes = tag.to_be_bytes().to_vec();
    bytes.extend((0..len.saturating_sub(8)).map(|i| u8::try_from(i % 251).unwrap()));
    Frame {
        codec_id: ciris_edge::transport::realtime_av::CODEC_TEMPORAL_LAYERED,
        layer: ChunkLayer::BASE,
        bytes,
    }
}

/// **A relay refuses a forged fragment before forwarding it** (frame-auth
/// §12). P → R → C, and F injects on its own link to R: a covered fragment
/// with junk in a slot of a frame R has installed (a commitment mismatch),
/// and a frame cut and signed under F's key (its head an invalid
/// manifest). R refuses and counts both and forwards nothing of them: C
/// counts no refusal of its own and hands out no junk.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_relay_refuses_a_forged_fragment_before_forwarding() {
    use ciris_edge::transport::av_chunk_auth::{seal_manifest_frame, ChunkSigner};
    use ciris_edge::transport::realtime_av::seal_av_inner;
    let _call = one_call().await;
    let mut r = ForgeRoom::new("forge-frag").await;
    let mut frames_c = r.calls[2].frames().expect("C's frames");
    let real = r.calls[0]
        .publish(p_frame(1, 2_000))
        .await
        .expect("P publishes");
    assert!(real.fragments >= 3, "a frame of several chunks");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Junk in the real frame's second slot.
    let slot = real.chunk_seq.0 + 1;
    let junk = r.junk_covered(slot);
    r.inject(&junk).await;
    // A whole frame under F's own key.
    let forger = ChunkSigner::generate(r.stream, r.epoch).expect("F's key");
    let (stream, epoch, dek) = (r.stream, r.epoch, &r.dek);
    let mut seq = real.chunk_seq.0 + 1_000;
    let forged_frame = seal_manifest_frame(
        &forger,
        |p: &[u8]| {
            let x = seal_av_inner(p, dek, stream, epoch, ChunkSeq(seq), 0x04, ChunkLayer::BASE);
            seq += 1;
            x
        },
        b"FORGED-FRAME-OF-F-..............................................",
        200,
        0,
        0,
        1_790_000_000_000,
    )
    .expect("sealed")
    .expect("fits");
    for c in &forged_frame {
        r.inject(c).await;
    }
    assert!(
        wait_until(Duration::from_secs(10), || async {
            r.av_of(1, "av_chunk_commitment_mismatch") >= 1
                && r.av_of(1, "av_chunk_manifest_invalid") >= 1
        })
        .await,
        "R refuses both: {:?}",
        r.nodes[1].metrics.av_plane()
    );
    for label in [
        "av_chunk_commitment_mismatch",
        "av_chunk_manifest_invalid",
        "av_call_frame_forged",
    ] {
        assert_eq!(r.av_of(2, label), 0, "C never saw it: {label}");
    }
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(f) = frames_c.recv().await {
            if f.bytes.windows(4).any(|w| w == b"JUNK" || w == b"FORG") {
                return Some(f);
            }
        }
        None
    })
    .await;
    assert!(!matches!(got, Ok(Some(_))), "C handed out junk: {got:?}");
}

/// **A relay checks what its PARENT hands it before forwarding**
/// (frame-auth §12). P → R → C: a covered fragment with junk in a slot of
/// a frame R has installed, and a frame signed under a key P never bound,
/// arrive on P's own link to R (what a lying parent relay would hand
/// down). R refuses and counts both and forwards nothing of them: C
/// counts no refusal and hands out no junk. Mutation (forward before the
/// check) is red here (C counts `av_chunk_manifest_invalid`); the F-link
/// witness above cannot see it, because a relay forwards only what comes
/// from its parent, and junk in a slot already forwarded is deduped.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_relay_refuses_a_forged_fragment_from_its_parent_before_forwarding() {
    use ciris_edge::transport::av_chunk_auth::{seal_manifest_frame, ChunkSigner};
    use ciris_edge::transport::realtime_av::seal_av_inner;
    let _call = one_call().await;
    let room = ForgeRoom::new("forge-parent").await;
    let (p_id, r_id) = (
        room.nodes[0].key.key_id.clone(),
        room.nodes[1].key.key_id.clone(),
    );
    // C hears P through R (start-at-one: R, the forwarder, is P's one
    // child), so whatever R forwards of P's stream reaches C.
    let mut tick = 0u64;
    let through_r = wait_until(Duration::from_mins(1), || {
        let (publisher, listener, r_id) =
            (room.calls[0].clone(), room.calls[2].clone(), r_id.clone());
        tick += 1;
        let n = tick;
        async move {
            let _ = publisher.publish(Frame::opaque(body("p", n))).await;
            listener.alm_parents().iter().any(|a| {
                a.stream == publisher.stream() && a.primary.as_deref() == Some(r_id.as_str())
            })
        }
    })
    .await;
    assert!(
        through_r,
        "C's parent for P is R: {:?}",
        room.calls[2].alm_parents()
    );
    let mut frames_c = room.calls[2].frames().expect("C's frames");
    let real = room.calls[0]
        .publish(p_frame(1, 2_000))
        .await
        .expect("P publishes");
    assert!(real.fragments >= 3, "a frame of several chunks");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Junk in a slot R already forwarded (its forward dedupe would hide a
    // forward-before-check), and a whole frame cut and signed under a key
    // P never bound, in slots nobody used.
    let junk = room.junk_covered(real.chunk_seq.0 + 1);
    let forger = ChunkSigner::generate(room.stream, room.epoch).expect("a stray key");
    let (stream, epoch, dek) = (room.stream, room.epoch, &room.dek);
    let mut seq = real.chunk_seq.0 + 1_000;
    let forged_frame = seal_manifest_frame(
        &forger,
        |p: &[u8]| {
            let x = seal_av_inner(p, dek, stream, epoch, ChunkSeq(seq), 0x04, ChunkLayer::BASE);
            seq += 1;
            x
        },
        b"FORGED-FRAME-ON-THE-PARENT-LINK...................................",
        200,
        0,
        0,
        1_790_000_000_000,
    )
    .expect("sealed")
    .expect("fits");
    for c in std::iter::once(&junk).chain(forged_frame.iter()) {
        assert!(
            room.calls[0].inject_on_leg_for_test(&r_id, c).await,
            "P's leg to R carries it"
        );
    }
    assert!(
        wait_until(Duration::from_secs(10), || async {
            room.av_of(1, "av_chunk_commitment_mismatch") >= 1
                && room.av_of(1, "av_chunk_manifest_invalid") >= 1
        })
        .await,
        "R refuses both: {:?}",
        room.nodes[1].metrics.av_plane()
    );
    // Long enough for a forwarded copy to land at C.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for label in [
        "av_chunk_commitment_mismatch",
        "av_chunk_manifest_invalid",
        "av_call_frame_forged",
    ] {
        assert_eq!(room.av_of(2, label), 0, "C never saw it: {label}");
    }
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(f) = frames_c.recv().await {
            if f.publisher == p_id && f.bytes.windows(4).any(|w| w == b"JUNK" || w == b"FORG") {
                return Some(f);
            }
        }
        None
    })
    .await;
    assert!(!matches!(got, Ok(Some(_))), "C handed out junk: {got:?}");
}

/// **Junk never takes a dedupe slot** (frame-auth §12). F races junk
/// covered fragments for P's next frame's slots to R ahead of the real
/// ones: they wait in F's link's hold (no manifest yet), the real frame
/// arrives on P's link, installs and plays whole at R and at C, and the
/// junk is dropped as missing, never deduped against the real copies.
/// Mutation: dedupe before the check, so the real fragments are dropped as
/// duplicates of the junk and the frame is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn junk_never_takes_a_dedupe_slot() {
    let _call = one_call().await;
    let mut r = ForgeRoom::new("forge-race").await;
    let mut frames_r = r.calls[1].frames().expect("R's frames");
    let mut frames_c = r.calls[2].frames().expect("C's frames");
    let next = r.calls[0].next_chunk_seq_for_test().await.0;
    for seq in next..next + 12 {
        let j = r.junk_covered(seq);
        r.inject(&j).await;
    }
    let frame = p_frame(7, 2_000);
    r.calls[0]
        .publish(frame.clone())
        .await
        .expect("P publishes");
    let p = r.nodes[0].key.key_id.clone();
    for (rx, who) in [(&mut frames_r, "R"), (&mut frames_c, "C")] {
        let whole = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(f) = rx.recv().await {
                if f.publisher == p && f.bytes == frame.bytes {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(whole, Ok(true), "{who} plays the real frame whole");
    }
    assert!(
        wait_until(Duration::from_secs(3), || async {
            r.av_of(1, "av_chunk_manifest_missing") >= 1
        })
        .await,
        "the junk expired as missing: {:?}",
        r.nodes[1].metrics.av_plane()
    );
}

/// **The hold is bounded per link** (frame-auth §6.2, §12). F sends 1,000
/// junk covered fragments for slots no manifest names: R's hold for F's
/// link never passes 256 and the node's never 1,024, and P's real frame on
/// another link still plays whole at R.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_hold_is_bounded_per_link() {
    let _call = one_call().await;
    let mut r = ForgeRoom::new("forge-hold").await;
    let mut frames_r = r.calls[1].frames().expect("R's frames");
    let far = r.calls[0].next_chunk_seq_for_test().await.0 + 100_000;
    let mut most = (0, 0);
    for i in 0..1_000u64 {
        let j = r.junk_covered(far + i);
        r.inject(&j).await;
        if i % 50 == 0 {
            let (total, per) = r.calls[1].manifest_hold_for_test();
            most = (most.0.max(total), most.1.max(per));
        }
    }
    let (total, per) = r.calls[1].manifest_hold_for_test();
    most = (most.0.max(total), most.1.max(per));
    assert!(most.1 <= 256 && most.0 <= 1_024, "hold {most:?}");
    let frame = p_frame(9, 2_000);
    r.calls[0]
        .publish(frame.clone())
        .await
        .expect("P publishes");
    let p = r.nodes[0].key.key_id.clone();
    let whole = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(f) = frames_r.recv().await {
            if f.publisher == p && f.bytes == frame.bytes {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(whole, Ok(true), "P's frame plays whole at R");
    eprintln!("[hold-bound] most held {most:?}");
}

/// **A paced link loses no periodic C3 frame** (the concurrent forger-room
/// regression). leviculum paces a link's Channel at one message per
/// `max(1 ms, rtt / window)` and refuses the next inside it as congested,
/// so a relay's per-tick burst to one member (its own `OFFER`, then its
/// relay `OFFER` for each stream it forwards, then `RECV`) loses all but the
/// first, and the same frame every tick: in debug under load, C never heard
/// R offer P's stream and never found a parent for it. Here R's C3 sends to
/// each member are held 150 ms apart (a slow link's `rtt / window`): C must
/// still find a parent for P through R, and R must lose no periodic frame.
/// Red on single-try periodic sends and on the 5 × 10 ms retry (`bf5b250`).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_paced_link_loses_no_periodic_c3_frame() {
    let _call = one_call().await;
    let tag = "paced-c3";
    let (nodes, groups, _tmp) = mesh(tag, 3).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut calls = Vec::new();
    for i in 0..3 {
        let opts = CallOptions {
            relay: i == 1,
            ..CallOptions::default()
        };
        calls.push(
            join(&nodes[i], &groups[i], tag, opts, none())
                .await
                .expect("joins"),
        );
    }
    calls[1].pace_c3_for_test(Duration::from_millis(150));
    for c in &calls {
        wait_legs(c, 2).await;
    }
    let (p, r, c) = (calls[0].clone(), calls[1].clone(), calls[2].clone());
    let stream = p.stream();
    let r_id = nodes[1].key.key_id.clone();
    let mut k = 0u64;
    let through_r = wait_until(Duration::from_secs(30), || {
        let (p, c, r_id) = (p.clone(), c.clone(), r_id.clone());
        k += 1;
        let n = k;
        async move {
            let _ = p.publish(Frame::opaque(body("p", n))).await;
            c.alm_parents()
                .iter()
                .any(|a| a.stream == stream && a.primary.as_deref() == Some(r_id.as_str()))
        }
    })
    .await;
    assert!(
        through_r,
        "C's parent for P is R: C {:?}; R lost {} periodic frames\nC log {}",
        c.alm_parents(),
        r.c3_periodic_lost(),
        c.alm_log().2
    );
    // A few more periods with the tree up: still nothing lost.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(r.c3_periodic_lost(), 0, "R lost a periodic C3 frame");
}

/// R15 — which side dials first when a member joins a running call.
#[derive(Clone, Copy, Debug)]
enum JoinOrder {
    /// Every existing member's dial to the joiner is out (its link request
    /// sent) before the joiner's call (and its address) exists.
    PublishersFirst,
    /// The existing members hold their dials (a backoff); the joiner's own
    /// dials reach them first.
    JoinerFirst,
    /// The existing members dial the instant the joiner joins.
    Simultaneous,
}

/// From its call join, the most a joiner waits for its first audio from
/// each existing publisher (R15): its own dial and the publisher's, each a
/// link establish plus the transit KEX on loopback, then the binding and
/// one packet. The v45.0.0 path waits 5 s on a link request that met no
/// address, then a 1 s backoff (6.2 s).
const JOIN_FIRST_AUDIO_BOUND: Duration = Duration::from_secs(1);

/// R15's body: three members publish audio every 20 ms, D is added to the
/// room mid-call and joins in `order`. Returns, per existing publisher, D's
/// first audio from its call join and from installing that publisher's
/// binding, and the RTT of D's leg from it.
#[allow(clippy::too_many_lines)]
async fn join_in_order(tag: &str, order: JoinOrder) -> Vec<(Duration, Duration, f64)> {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    let (nodes, groups, _tmp) = mesh(tag, 4).await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let opts = || CallOptions {
        relay: false,
        ..CallOptions::default()
    };
    let d_id = nodes[3].key.key_id.clone();
    let rm = groups[0].remove_member(&d_id).await.expect("remove D");
    for g in &groups[1..3] {
        let _ = g.apply_remote_commit(rm.commit()).await.expect("applies");
    }
    let mut calls = Vec::new();
    for i in 0..3 {
        calls.push(
            join(&nodes[i], &groups[i], tag, opts(), none())
                .await
                .expect("joins"),
        );
    }
    for c in &calls {
        wait_legs(c, 2).await;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();
    for (i, c) in calls.iter().enumerate() {
        let (c, st, who) = (c.clone(), Arc::clone(&stop), format!("m{i}"));
        tasks.push(tokio::spawn(async move {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = c.publish(Frame::opaque(body(&who, k))).await;
                k += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
    }
    if let JoinOrder::JoinerFirst = order {
        for c in &calls {
            c.hold_dial_for_test(&d_id);
        }
    }
    // Each existing member's roll, as it happens: when its addresses moved
    // and when its stream switched to the new epoch.
    let rolls: Arc<Mutex<Vec<(usize, &'static str, std::time::Instant)>>> = Arc::default();
    for (i, c) in calls.iter().enumerate() {
        let mut ev = c.events().expect("events");
        let r = Arc::clone(&rolls);
        tasks.push(tokio::spawn(async move {
            while let Some(e) = ev.recv().await {
                if matches!(e, CallEvent::EpochRolled { .. }) {
                    r.lock()
                        .expect("r")
                        .push((i, "switched", std::time::Instant::now()));
                }
            }
        }));
        let (c, r, st) = (c.clone(), Arc::clone(&rolls), Arc::clone(&stop));
        let at = c.addressed_epoch_for_test();
        tasks.push(tokio::spawn(async move {
            while !st.load(Ordering::Relaxed) {
                if c.addressed_epoch_for_test() > at {
                    r.lock()
                        .expect("r")
                        .push((i, "addressed", std::time::Instant::now()));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
    }
    let (material, kp) = mint_cohort_key_material(&d_id).expect("key material");
    let add = groups[0].add_member(&d_id, kp).await.expect("add D");
    for g in &groups[1..3] {
        let _ = g.apply_remote_commit(add.commit()).await.expect("applies");
    }
    let d_group = CohortGroup::join(
        store(&format!("{tag}-d3")),
        &room_of(tag),
        material,
        add.welcome().expect("a Welcome"),
        16,
    )
    .await
    .expect("D joins the room");
    if let JoinOrder::JoinerFirst = order {
        // Every existing member's address is live at the new epoch (its
        // roll moved it), so D's dials reach them first.
        let to = groups[0].epoch().await;
        assert!(
            wait_until(Duration::from_secs(10), || async {
                calls.iter().all(|c| c.addressed_epoch_for_test() >= to)
            })
            .await,
            "every existing member rolls its addresses"
        );
    }
    if let JoinOrder::PublishersFirst = order {
        // Each existing member rolls on the Add and dials D at once; its
        // link request is out before D's call exists.
        assert!(
            wait_until(Duration::from_secs(10), || async {
                calls.iter().all(|c| c.dial_in_flight_for_test(&d_id))
            })
            .await,
            "every existing member dials D"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let joining = std::time::Instant::now();
    let d = if let JoinOrder::Simultaneous = order {
        let d = join(&nodes[3], &d_group, tag, opts(), none());
        for c in &calls {
            c.redial_now_for_test(&d_id);
        }
        d.await
    } else {
        join(&nodes[3], &d_group, tag, opts(), none()).await
    }
    .expect("D joins the call");
    let ids: Vec<String> = nodes[..3].iter().map(|n| n.key.key_id.clone()).collect();
    let heard: Arc<Mutex<Vec<(String, std::time::Instant)>>> = Arc::new(Mutex::new(Vec::new()));
    let bound: Arc<Mutex<std::collections::BTreeMap<String, std::time::Instant>>> = Arc::default();
    {
        let mut rx = d.frames().expect("D's frames");
        let h = Arc::clone(&heard);
        tasks.push(tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if f.codec_id == CODEC_OPAQUE {
                    h.lock()
                        .expect("h")
                        .push((f.publisher, std::time::Instant::now()));
                }
            }
        }));
        let (dc, b, st) = (d.clone(), Arc::clone(&bound), Arc::clone(&stop));
        tasks.push(tokio::spawn(async move {
            while !st.load(Ordering::Relaxed) {
                let now = std::time::Instant::now();
                for p in dc.bound_publishers_for_test() {
                    b.lock().expect("b").entry(p).or_insert(now);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
    }
    let all = wait_until(Duration::from_secs(15), || async {
        let h = heard.lock().expect("h");
        ids.iter().all(|p| h.iter().any(|(f, _)| f == p))
    })
    .await;
    stop.store(true, Ordering::Relaxed);
    for t in tasks {
        t.abort();
    }
    let mut out = Vec::new();
    for (i, p) in ids.iter().enumerate() {
        let first = heard
            .lock()
            .expect("h")
            .iter()
            .find(|(f, _)| f == p)
            .map(|(_, t)| *t);
        let rtt = d
            .leg_link_for_test(p)
            .and_then(|link| nodes[3].transport.av_link_stats(&link))
            .and_then(|st| st.srtt_ms)
            .unwrap_or(0.0);
        let Some(first) = first else {
            eprintln!(
                "[R15] {tag} {order:?}: D never heard m{i} in 15 s; D plane {:?}; m{i} plane {:?}",
                nodes[3].metrics.av_plane(),
                nodes[i].metrics.av_plane()
            );
            out.push((Duration::MAX, Duration::MAX, rtt));
            continue;
        };
        let from_binding = bound
            .lock()
            .expect("b")
            .get(p)
            .map_or(Duration::MAX, |b| first.saturating_duration_since(*b));
        out.push((first.saturating_duration_since(joining), from_binding, rtt));
    }
    let rel = |t: std::time::Instant| {
        if t >= joining {
            format!("+{:.1}", t.duration_since(joining).as_secs_f64() * 1000.0)
        } else {
            format!("-{:.1}", joining.duration_since(t).as_secs_f64() * 1000.0)
        }
    };
    let roll_log: Vec<String> = rolls
        .lock()
        .expect("r")
        .iter()
        .map(|(i, what, t)| format!("m{i} {what} {} ms", rel(*t)))
        .collect();
    let bound_log: Vec<String> = bound
        .lock()
        .expect("b")
        .iter()
        .filter_map(|(p, t)| {
            let i = ids.iter().position(|x| x == p)?;
            Some(format!("m{i} bound {} ms", rel(*t)))
        })
        .collect();
    eprintln!("[R15] {tag} {order:?}: rolls (from D's join) {roll_log:?}; {bound_log:?}");
    eprintln!(
        "[R15] {tag} {order:?}: all heard {all}; per publisher (from join, from binding, rtt ms) {:?}; superseded dials {:?}",
        out,
        nodes[..3]
            .iter()
            .map(|n| av(&n.metrics, "av_dial_superseded"))
            .collect::<Vec<_>>()
    );
    out
}

fn assert_join_bounds(order: JoinOrder, got: &[(Duration, Duration, f64)]) {
    for (i, (from_join, from_binding, rtt)) in got.iter().enumerate() {
        assert!(
            *from_join <= JOIN_FIRST_AUDIO_BOUND,
            "{order:?}: D's first audio from m{i} {from_join:?} after its join (bound {JOIN_FIRST_AUDIO_BOUND:?})"
        );
        // R4's bound, from the binding: one RTT plus one packet time. Not
        // when D joins in the middle of the existing members' roll (both
        // dial at once): the first binding D installs from a publisher is
        // then the epoch being left, which D cannot open, and the new
        // epoch's follows as the dial's leftover (printed, not asserted).
        if let JoinOrder::Simultaneous = order {
            continue;
        }
        let r4 = Duration::from_secs_f64((rtt + 20.0) / 1000.0);
        assert!(
            *from_binding <= r4,
            "{order:?}: D's first audio from m{i} {from_binding:?} after the binding (R4 bound {r4:?})"
        );
    }
}

/// **R15: a joiner hears every publisher at once when the publishers dial
/// first.** Each existing member's link request to D goes out before D's
/// call (and its address) exists, and meets nobody. D's own dial is the
/// news that its address is live: the waiting dial is ended and made
/// again, not waited out for 5 s and a backoff. Red on v45.0.0's path
/// (~6.2 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_joiner_hears_every_publisher_at_join_when_they_dial_first() {
    let _call = one_call().await;
    let got = join_in_order("r15-pub-first", JoinOrder::PublishersFirst).await;
    assert_join_bounds(JoinOrder::PublishersFirst, &got);
}

/// **R15, the joiner dials first.** The existing members sit in a dial
/// backoff when D joins: D's leg to each of them dials D back at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_joiner_hears_every_publisher_at_join_when_it_dials_first() {
    let _call = one_call().await;
    let got = join_in_order("r15-joiner-first", JoinOrder::JoinerFirst).await;
    assert_join_bounds(JoinOrder::JoinerFirst, &got);
}

/// **R15, both dial at once.**
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_joiner_hears_every_publisher_at_join_when_both_dial_at_once() {
    let _call = one_call().await;
    let got = join_in_order("r15-simultaneous", JoinOrder::Simultaneous).await;
    assert_join_bounds(JoinOrder::Simultaneous, &got);
}
