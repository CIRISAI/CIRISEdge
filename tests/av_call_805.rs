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
use ciris_edge::mls::cohort_group::{mint_cohort_key_material, CohortGroups};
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
    let rooting = Arc::clone(&dir) as Arc<dyn RootingDirectory>;
    node_rooted(key, dir, base, peers, forwards, rooting).await
}

/// [`node_on`], its transport rooting through `rooting`.
async fn node_rooted(
    key: Ident,
    dir: Arc<SqliteBackend>,
    base: &std::path::Path,
    peers: &[u16],
    forwards: bool,
    rooting: Arc<dyn RootingDirectory>,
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
            rooting: Some(Arc::clone(&rooting)),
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
    let (nodes, groups, leaf_ids, owners, _slows, tmp) =
        mesh_inner_with(tag, n, late, leaves, false).await;
    (nodes, groups, leaf_ids, owners, tmp)
}

/// [`mesh`], every node's transport rooting through a [`SlowBindings`]
/// (inert until armed), returned in node order.
async fn mesh_slow(
    tag: &str,
    n: usize,
) -> (
    Vec<Node>,
    Vec<CohortGroup>,
    Vec<Arc<SlowBindings>>,
    tempfile::TempDir,
) {
    let (nodes, groups, _, _, slows, tmp) =
        mesh_inner_with(tag, n, false, Leaves::Nodes, true).await;
    (nodes, groups, slows, tmp)
}

type MeshParts = (
    Vec<Node>,
    Vec<CohortGroup>,
    Vec<String>,
    Vec<Ident>,
    Vec<Arc<SlowBindings>>,
    tempfile::TempDir,
);

#[allow(clippy::too_many_lines)] // the mesh, the routes, the room, in one sequence
async fn mesh_inner_with(tag: &str, n: usize, late: bool, leaves: Leaves, slow: bool) -> MeshParts {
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
    let mut slows: Vec<Arc<SlowBindings>> = Vec::new();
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
        let rooting: Arc<dyn RootingDirectory> = if slow {
            let s = Arc::new(SlowBindings::new(Arc::clone(&dir)));
            slows.push(Arc::clone(&s));
            s
        } else {
            Arc::clone(&dir) as Arc<dyn RootingDirectory>
        };
        nodes.push(
            node_rooted(
                key,
                dir,
                &tmp.path().join(format!("n{i}")),
                &peers,
                forwards,
                rooting,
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
    (nodes, groups, leaf_ids, owners, slows, tmp)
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
                // A chunk of an epoch this node can no longer (or not yet)
                // derive: dropped and counted, never handed out.
                "av_call_frame_no_key",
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
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let mut call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let mut call_c = join(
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
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A");
    let mut call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B");
    let mut call_c = join(c, &groups[2], tag, CallOptions::default(), none())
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
    // B hears the pre-roll stream BEFORE the room rolls. A stream's DEK is
    // derivable only at the room's current epoch (`KeyRing::dek`), and the
    // previous epoch's is kept only once a chunk has been opened under it. A
    // loaded B that applied the commit with A's five chunks still queued in
    // its pump could no longer derive their key and dropped all five
    // (`av_call_frame_no_key`), which CI saw as "15 wanted, 10 heard".
    if !collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 5).await {
        assert!(
            counted_loss(&nodes, &[&call_b, &call_c]) > 0,
            "B lost the pre-roll stream with nothing counting it"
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
    let mut call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let mut call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let mut call_c = join(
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
    // ALM stage 2: C relays A's stream to B once B took it as standby (C3).
    assert!(
        wait_until(Duration::from_mins(1), || async {
            call_b.alm_parents().iter().any(|p| {
                p.stream == call_a.stream() && p.standby.as_deref() == Some(c.key.key_id.as_str())
            })
        })
        .await,
        "B takes C as standby for A's stream: {:?}",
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
    let mut call_a = join(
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
    let mut call_b = join(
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
    // Paced as a call is (a burst into a fresh Channel window is refused
    // as Congested and dropped for that leg, #591).
    for s in 0..3u64 {
        let r = call_a
            .publish(Frame::opaque(body("a", s)))
            .await
            .expect("publish");
        assert_eq!(r.chunk_seq, ChunkSeq(s), "the roll restarted chunk_seq");
        tokio::time::sleep(Duration::from_millis(100)).await;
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
    let mut call_a = join_with(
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
    let mut call_b = join_with(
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
    let mut call_c = join_with(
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
    let mut call_a = join_recorded(
        a,
        &groups[0],
        tag,
        CallOptions::default(),
        none(),
        Some(Arc::new(RefusingRecord(a.key.key_id.clone())) as Arc<dyn CallRecord>),
    )
    .await
    .expect("A joins though its row is refused");
    let mut call_b = join(b, &groups[1], tag, CallOptions::default(), none())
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

/// 45.3 — the most a call may take to follow its room's group to a head
/// another handle on the same store wrote: one watch tick (250 ms) to see the
/// stored head move, plus the roll itself (a reload of the group from the
/// store, a hybrid-signed stream key, the bindings to every leg). The roll's
/// share is well under a second in a debug build; the margin is for a loaded
/// host.
const ROLL_BOUND: Duration = Duration::from_secs(3);

/// 45.3 — the most every pair's legs may take to come up once the roll ran:
/// the rolled node redials every member at the new epoch's addresses at once
/// (racing a dial still in flight to an old one), and each member it reaches
/// races a dial back on the inbound link (`RACE_ON_INBOUND`): two dials in a
/// row, each a link, a transit KEX and a hello on loopback, with the margin
/// of [`ROLL_BOUND`].
const LEGS_AFTER_ROLL_BOUND: Duration = Duration::from_secs(10);

/// Wait for `EpochRolled { to }` on `events`.
async fn rolled_to(events: &mut mpsc::Receiver<CallEvent>, to: u64, budget: Duration) -> bool {
    tokio::time::timeout(budget, async {
        while let Some(e) = events.recv().await {
            if let CallEvent::EpochRolled { to: t, .. } = e {
                if t >= to {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

/// **45.3** — a call follows a commit that a SECOND handle on the same store
/// applied. The call holds the group its registry loaded at join; the room's
/// chat holds its own (the host's chat driver does). Before 45.3 the call's
/// copy never saw the chat's commit: `epoch()` read the copy's own state, the
/// call never rolled, and only a restart cleared it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_follows_a_commit_that_another_handle_on_the_same_store_applied() {
    let _call = one_call().await;
    init_tracing();
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = Ident::new("node-x-call-e453a", 0x73).await;
    let dir = directory_with(vec![key.record().await]).await;
    let x = node(key, dir, tmp.path(), &[]).await;
    let tag = "e453a";
    let room = room_of(tag);
    let shared_store = store("e453a-shared");
    CohortGroup::create(shared_store.clone(), &room, &x.key.key_id, 16)
        .await
        .expect("found the room");
    // Two registries over ONE store: the call's (the Edge's) and the chat's.
    let call_side = CohortGroups::new(shared_store.clone(), &x.key.key_id)
        .open_existing(&room)
        .await
        .expect("the call's registry opens the room")
        .expect("the room is held");
    let chat_side = CohortGroups::new(shared_store.clone(), &x.key.key_id)
        .open_existing(&room)
        .await
        .expect("the chat's registry opens the room")
        .expect("the room is held");
    let none = Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut call = join(&x, &call_side, tag, CallOptions::default(), none)
        .await
        .expect("X joins");
    let mut events = call.events().expect("events");
    let at_join = call.epoch().await.0;
    // The chat commits; the call's handle is not the one that applied it.
    let commit = chat_side.rotate().await.expect("the chat commits");
    assert_eq!(commit.epoch(), at_join + 1, "the store's head moved by one");
    assert!(
        rolled_to(&mut events, at_join + 1, ROLL_BOUND).await,
        "the call rolled to the stored head within {ROLL_BOUND:?}"
    );
    assert_eq!(call.epoch().await.0, at_join + 1, "the call is at the head");
    assert_eq!(
        call_side.epoch().await,
        at_join + 1,
        "the call's handle followed the store"
    );
}

/// **45.3** — the field's join race, on three nodes: A adds C while B's chat
/// has not yet applied it; B joins the call (at the old epoch), then A and C
/// (at the new one); then B's chat applies the Add. B's call must roll to the
/// new epoch and every pair's legs must come up. Before 45.3 B's call held a
/// second copy of the room's group that never saw its chat's commit: it sat
/// at the old epoch, dialled addresses nobody registered, and nobody could
/// dial it.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_member_whose_chat_applies_an_add_after_it_joined_the_call_rolls_and_every_leg_comes_up()
{
    let _call = one_call().await;
    let tag = "e453b";
    // The mesh's own room is not used: this one is built so B's call and B's
    // chat hold two handles on one store.
    let (nodes, _unused, _tmp) = mesh(tag, 3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    let room = room_of(tag);
    let group_a = CohortGroup::create(store("e453b-a"), &room, &a.key.key_id, 16)
        .await
        .expect("A founds the room");
    let (material_b, kp_b) = mint_cohort_key_material(&b.key.key_id).expect("B's key material");
    let add_b = group_a
        .add_member(&b.key.key_id, kp_b)
        .await
        .expect("add B");
    let store_b = store("e453b-b");
    let chat_b = CohortGroup::join(
        store_b.clone(),
        &room,
        material_b,
        add_b.welcome().expect("B's Welcome"),
        16,
    )
    .await
    .expect("B's chat joins");
    let call_group_b = CohortGroups::new(store_b.clone(), &b.key.key_id)
        .open_existing(&room)
        .await
        .expect("B's call registry opens the room")
        .expect("B holds the room");
    let (material_c, kp_c) = mint_cohort_key_material(&c.key.key_id).expect("C's key material");
    let add_c = group_a
        .add_member(&c.key.key_id, kp_c)
        .await
        .expect("add C");
    let group_c = CohortGroup::join(
        store("e453b-c"),
        &room,
        material_c,
        add_c.welcome().expect("C's Welcome"),
        16,
    )
    .await
    .expect("C joins");
    let new_epoch = group_a.epoch().await;
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    // B joins first, its chat still one commit behind.
    let mut call_b = join(b, &call_group_b, tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    let mut events_b = call_b.events().expect("B's events");
    assert_eq!(
        call_b.epoch().await.0 + 1,
        new_epoch,
        "B joined one epoch behind"
    );
    let call_a = join(a, &group_a, tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let call_c = join(c, &group_c, tag, CallOptions::default(), none())
        .await
        .expect("C joins");
    // Now B's chat applies the Add (and persists the new head).
    let _ = chat_b
        .apply_remote_commit(add_c.commit())
        .await
        .expect("B's chat applies the Add");
    let applied = tokio::time::Instant::now();
    assert!(
        rolled_to(&mut events_b, new_epoch, ROLL_BOUND).await,
        "B's call rolled to epoch {new_epoch} within {ROLL_BOUND:?} (at {})",
        call_b.epoch().await.0
    );
    let rolled = applied.elapsed();
    let up = wait_until(LEGS_AFTER_ROLL_BOUND, || async {
        [&call_a, &call_b, &call_c]
            .iter()
            .all(|call| call.legs().len() >= 2)
    })
    .await;
    assert!(
        up,
        "every pair's legs up within {LEGS_AFTER_ROLL_BOUND:?} of the roll: A {:?} B {:?} C {:?}",
        call_a.legs(),
        call_b.legs(),
        call_c.legs()
    );
    eprintln!(
        "[e453b] rolled {rolled:?} after the commit; every leg up {:?} after it",
        applied.elapsed()
    );
}

// ── 45.4 receive side (the iOS QA break on v45.3.1) ─────────────────────────

/// A rooting directory that is the node's own, except that, once armed, its
/// `hybrid_transport_binding_exists` takes `delay` first: the slow persist
/// read the iOS receiver logged (single event-loop turns of 0.3–2 s). Every
/// other method passes straight through, so nothing else changes.
struct SlowBindings {
    dir: Arc<SqliteBackend>,
    delay_ms: AtomicU64,
    delayed_reads: AtomicU64,
}

impl SlowBindings {
    fn new(dir: Arc<SqliteBackend>) -> Self {
        Self {
            dir,
            delay_ms: AtomicU64::new(0),
            delayed_reads: AtomicU64::new(0),
        }
    }
    fn arm(&self, delay: Duration) {
        self.delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }
    fn delayed_reads(&self) -> u64 {
        self.delayed_reads.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl RootingDirectory for SlowBindings {
    async fn root_binding(
        &self,
        key_id: &str,
        claimed: &str,
    ) -> ciris_edge::verify::RootingVerdict {
        RootingDirectory::root_binding(&*self.dir, key_id, claimed).await
    }
    async fn provenance_chain(
        &self,
        key_id: &str,
    ) -> Result<ciris_edge::verify::ProvenanceChain, ciris_edge::verify::RootingRejection> {
        RootingDirectory::provenance_chain(&*self.dir, key_id).await
    }
    async fn registered_pubkey_ed25519_base64(&self, key_id: &str) -> Option<String> {
        RootingDirectory::registered_pubkey_ed25519_base64(&*self.dir, key_id).await
    }
    async fn registered_pubkey_ml_dsa_65_base64(&self, key_id: &str) -> Option<String> {
        RootingDirectory::registered_pubkey_ml_dsa_65_base64(&*self.dir, key_id).await
    }
    async fn registered_identity_type(&self, key_id: &str) -> Option<String> {
        RootingDirectory::registered_identity_type(&*self.dir, key_id).await
    }
    async fn persist_transport_binding(
        &self,
        key_id: &str,
        dest_hash: [u8; 16],
        transport_pubkey: [u8; 64],
        provenance: ciris_persist::federation::self_at_login::BindingProvenance,
        epoch: u64,
    ) {
        RootingDirectory::persist_transport_binding(
            &*self.dir,
            key_id,
            dest_hash,
            transport_pubkey,
            provenance,
            epoch,
        )
        .await;
    }
    async fn record_announced_peer(
        &self,
        key_id: &str,
        ed: &str,
        mldsa: Option<&str>,
        identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) {
        RootingDirectory::record_announced_peer(
            &*self.dir,
            key_id,
            ed,
            mldsa,
            identity_type,
            last_seen,
        )
        .await;
    }
    async fn hybrid_transport_binding_exists(&self, key_id: &str, dest_hash: [u8; 16]) -> bool {
        let ms = self.delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            self.delayed_reads.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        RootingDirectory::hybrid_transport_binding_exists(&*self.dir, key_id, dest_hash).await
    }
    async fn verify_peer_build_bundle(
        &self,
        reader: &str,
        presenter: &str,
        bundle: &[u8],
    ) -> ciris_edge::bundle_gate::BundleGateVerdict {
        RootingDirectory::verify_peer_build_bundle(&*self.dir, reader, presenter, bundle).await
    }
    async fn pipeline_standing(
        &self,
        reader: &str,
        pipeline: &str,
    ) -> Result<
        Option<ciris_verify_core::manifest_contribution::PipelineBlessing>,
        ciris_edge::bundle_gate::BundleGateRefusal,
    > {
        RootingDirectory::pipeline_standing(&*self.dir, reader, pipeline).await
    }
    async fn signed_reticulum_route(
        &self,
        key_id: &str,
    ) -> Result<Option<ciris_persist::federation::self_at_login::SignedTransportDestination>, String>
    {
        RootingDirectory::signed_reticulum_route(&*self.dir, key_id).await
    }
    async fn transit_kex_pair_for(
        &self,
        key_id: &str,
    ) -> Result<Option<ciris_persist::federation::self_at_login::TransitKexPair>, String> {
        RootingDirectory::transit_kex_pair_for(&*self.dir, key_id).await
    }
    async fn self_signed_transit_pair_for(
        &self,
        key_id: &str,
    ) -> Result<Option<ciris_persist::federation::self_at_login::TransitKexPair>, String> {
        RootingDirectory::self_signed_transit_pair_for(&*self.dir, key_id).await
    }
    async fn node_announced(&self, node: &str) -> Result<bool, String> {
        RootingDirectory::node_announced(&*self.dir, node).await
    }
    async fn own_key_record_row(&self, key_id: &str) -> Result<Option<Attestation>, String> {
        RootingDirectory::own_key_record_row(&*self.dir, key_id).await
    }
    async fn admit_key_record_row(&self, row: &Attestation) -> Result<(), String> {
        RootingDirectory::admit_key_record_row(&*self.dir, row).await
    }
    async fn put_signed_transport_destination(
        &self,
        signed: &ciris_persist::federation::self_at_login::SignedTransportDestination,
    ) -> Result<ciris_persist::federation::self_at_login::TransportDestinationApplyOutcome, String>
    {
        RootingDirectory::put_signed_transport_destination(&*self.dir, signed).await
    }
    async fn stored_reticulum_binding(
        &self,
        key_id: &str,
    ) -> Option<ciris_edge::verify::StoredTransportBinding> {
        RootingDirectory::stored_reticulum_binding(&*self.dir, key_id).await
    }
    async fn live_binding_rows(
        &self,
    ) -> Result<Vec<ciris_edge::verify::LiveTransportBinding>, String> {
        RootingDirectory::live_binding_rows(&*self.dir).await
    }
    async fn live_bindings_of(
        &self,
        key_id: &str,
    ) -> Result<Vec<ciris_edge::verify::LiveTransportBinding>, String> {
        RootingDirectory::live_bindings_of(&*self.dir, key_id).await
    }
    async fn binding_stands(&self, row: &ciris_edge::verify::LiveTransportBinding) -> bool {
        RootingDirectory::binding_stands(&*self.dir, row).await
    }
    async fn binding_changes(
        &self,
        cursors: &mut ciris_edge::verify::BindingCursors,
        page: u32,
    ) -> Result<ciris_edge::verify::BindingChanges, String> {
        RootingDirectory::binding_changes(&*self.dir, cursors, page).await
    }
}

/// A video frame of `len` bytes tagged `n` (the alm_mesh_stage2 shape): on a
/// framed stream, several fragments.
fn video_frame(n: u64, len: usize) -> Frame {
    let mut bytes = n.to_be_bytes().to_vec();
    bytes.extend((0..len.saturating_sub(8)).map(|i| u8::try_from(i % 251).unwrap()));
    Frame {
        codec_id: ciris_edge::transport::realtime_av::CODEC_TEMPORAL_LAYERED,
        layer: ChunkLayer::BASE,
        bytes,
    }
}

/// A phone's codecs: its video stream is framed (fragments).
fn phone_opts() -> CallOptions {
    use ciris_edge::transport::av_chunk_auth::{CodecMap, CodecToken};
    CallOptions {
        codecs: Some(CodecMap::new([CodecToken::Opus, CodecToken::H264]).expect("map")),
        ..CallOptions::default()
    }
}

/// Links either side closed `ChannelExhausted`.
fn channel_exhausted(m: &EdgeMetrics) -> u64 {
    m.inbound_link_closed_by_reason()
        .get("channel_exhausted")
        .copied()
        .unwrap_or(0)
        + m.outbound_link_closed_by_reason()
            .get("channel_exhausted")
            .copied()
            .unwrap_or(0)
}

/// The read the iOS receiver waited on, delayed past a frame interval.
const SLOW_BINDING_READ: Duration = Duration::from_millis(1500);

/// **45.4 FIX 1 — a slow directory read never holds the A/V receive path.**
/// A two-person call at video rate (30 frames/s, each frame several
/// fragments) for 10 s, with the RECEIVER's
/// `RootingDirectory::hybrid_transport_binding_exists` taking 1.5 s. The A/V
/// gate's verdict is served from its cache and refreshed off the event loop,
/// so: no link of the call closes `ChannelExhausted`, the receiver drops no
/// frame as stale, every frame arrives, and no two arrivals are a second
/// apart. On v45.3.1 the read ran on the loop once per cache window, the
/// loop stood still for 1.5 s, and the frames behind it arrived stale.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_video_rate_call_survives_a_slow_binding_read_on_the_receiver() {
    let _call = one_call().await;
    let tag = "rx-slow-binding";
    let (nodes, groups, slows, _tmp) = mesh_slow(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let mut call_b = join(b, &groups[1], tag, phone_opts(), none())
        .await
        .expect("B joins");
    wait_legs(&call_a, 1).await;
    wait_legs(&call_b, 1).await;
    // B's v1 and v2 bindings (v2 carries the framing).
    wait_bound(&call_a, 2).await;
    wait_bound(&call_b, 1).await;
    let mut frames = call_a.frames().expect("A's frames");
    let exhausted_before = channel_exhausted(&a.metrics) + channel_exhausted(&b.metrics);
    let stale_before = av(&a.metrics, "av_frame_stale_dropped");
    // A is the receiver; its binding read is slow from here on.
    slows[0].arm(SLOW_BINDING_READ);
    let from = b.key.key_id.clone();
    let collector = tokio::spawn(async move {
        let mut at: Vec<(u64, tokio::time::Instant)> = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(16), async {
            while let Some(f) = frames.recv().await {
                if f.publisher == from {
                    let mut tag = [0u8; 8];
                    tag.copy_from_slice(&f.bytes[..8]);
                    at.push((u64::from_be_bytes(tag), tokio::time::Instant::now()));
                    if at.len() >= 300 {
                        break;
                    }
                }
            }
        })
        .await;
        at
    });
    let began = tokio::time::Instant::now();
    let mut fragments = 0u16;
    for n in 0..300u64 {
        // A little audio from A too, so both directions of the leg are live.
        if n % 3 == 0 {
            let _ = call_a.publish(Frame::opaque(body("a", n))).await;
        }
        let report = call_b
            .publish(video_frame(n, 3_000))
            .await
            .expect("B publishes");
        fragments = fragments.max(report.fragments);
        tokio::time::sleep_until(began + Duration::from_millis(33 * (n + 1))).await;
    }
    let arrivals = collector.await.expect("the collector");
    slows[0].arm(Duration::ZERO);
    let delayed = slows[0].delayed_reads();
    let exhausted =
        channel_exhausted(&a.metrics) + channel_exhausted(&b.metrics) - exhausted_before;
    let stale = av(&a.metrics, "av_frame_stale_dropped") - stale_before;
    let longest_gap = arrivals
        .windows(2)
        .map(|w| w[1].1.duration_since(w[0].1))
        .max()
        .unwrap_or(Duration::MAX);
    let first_late = arrivals
        .first()
        .map_or(Duration::MAX, |(_, t)| t.duration_since(began));
    let mut plane: Vec<(String, u64)> = a.metrics.av_plane().into_iter().collect();
    plane.sort();
    let diag = format!(
        "fragments/frame {fragments}; delayed reads {delayed}; ChannelExhausted {exhausted}; \
         stale {stale}; arrived {} of 300; first after {first_late:?}; longest gap \
         {longest_gap:?}; A's legs {:?}; B's legs {:?}; A's plane {plane:?}",
        arrivals.len(),
        call_a.legs(),
        call_b.legs(),
    );
    assert!(fragments > 1, "a video frame is several fragments: {diag}");
    assert!(
        delayed > 0,
        "the receiver's binding read was slow while the media ran: {diag}"
    );
    assert_eq!(
        exhausted, 0,
        "no link of the call ran out of Channel: {diag}"
    );
    assert_eq!(stale, 0, "the receiver dropped nothing as stale: {diag}");
    assert_eq!(arrivals.len(), 300, "every frame arrived: {diag}");
    assert!(
        longest_gap < Duration::from_secs(1) && first_late < Duration::from_secs(1),
        "media arrived throughout the 10 s: {diag}"
    );
    assert_eq!(call_a.state(), CallState::Live, "{diag}");
    assert_eq!(call_b.state(), CallState::Live, "{diag}");
}

/// **45.4 FIX 2 — an A/V responder link that carries frames ends its
/// link-up `ok`.** Each of the two members dials the other, so each holds
/// one A/V link the other opened; once frames ride it its link-up is over.
/// On v45.3.1 the A/V delivery path never ended it, and every A/V responder
/// link read as "carried no application frame" until the 30 s window
/// counted it `timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn an_av_responder_link_carrying_frames_ends_its_link_up_ok() {
    let _call = one_call().await;
    let tag = "rx-link-up";
    let (nodes, groups, _tmp) = mesh(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let mut call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let mut call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    wait_legs(&call_a, 1).await;
    wait_legs(&call_b, 1).await;
    wait_bound(&call_a, 1).await;
    wait_bound(&call_b, 1).await;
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
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    assert!(collect_from(&mut frames_a, &mut seen_a, &b.key.key_id, 10).await);
    assert!(collect_from(&mut frames_b, &mut seen_b, &a.key.key_id, 10).await);
    for nd in [a, b] {
        let inbound: Vec<[u8; 16]> = nd
            .transport
            .av_links_for_test()
            .into_iter()
            .filter(|l| !l.dialled)
            .map(|l| l.link)
            .collect();
        assert!(!inbound.is_empty(), "a member dialled this node");
        for link in inbound {
            assert!(
                !nd.metrics.responder_link_up_pending_for_test(link),
                "the A/V link a member opened here carried frames, so its link-up ended: \
                 {}; outcomes {:?}",
                hex::encode(link),
                nd.metrics.responder_link_up_total()
            );
        }
        assert_eq!(
            nd.metrics.responder_link_up_total().get("timeout").copied(),
            Some(0),
            "no link-up timed out"
        );
    }
}

/// **45.4 FIX 3 — two members joining at once dial one leg each.** Each
/// member's own dial is in flight when the other's dial lands; a second dial
/// raced to it lost (its link closed with no hello, a wasted link setup and
/// transit KEX), and the far end logged "the link named no stream". Counted,
/// not scraped: no race loser and no stream-less link on either side.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_members_joining_at_once_dial_one_leg_each() {
    let _call = one_call().await;
    let tag = "rx-join-race";
    let (nodes, groups, _tmp) = mesh(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let (call_a, call_b) = tokio::join!(
        join(a, &groups[0], tag, CallOptions::default(), none()),
        join(b, &groups[1], tag, CallOptions::default(), none()),
    );
    let (call_a, call_b) = (call_a.expect("A joins"), call_b.expect("B joins"));
    wait_legs(&call_a, 1).await;
    wait_legs(&call_b, 1).await;
    wait_bound(&call_a, 1).await;
    wait_bound(&call_b, 1).await;
    // Past any dial still in flight at the legs' coming up.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (who, nd) in [("A", a), ("B", b)] {
        assert_eq!(
            av(&nd.metrics, "av_leg_race_loser"),
            0,
            "{who}: no leg dial lost a race: {:?}",
            nd.metrics.av_plane()
        );
        assert_eq!(
            av(&nd.metrics, "av_call_link_named_no_stream"),
            0,
            "{who}: every link a member opened here named its stream: {:?}",
            nd.metrics.av_plane()
        );
        assert_eq!(
            av(&nd.metrics, "av_link_opened"),
            1,
            "{who}: one A/V link dialled: {:?}",
            nd.metrics.av_plane()
        );
    }
    assert_eq!(call_a.state(), CallState::Live);
    assert_eq!(call_b.state(), CallState::Live);
}

/// **45.4 FIX 4 — a hello that arrives before its link is attributed waits
/// for it.** The responder's binding for the dialler lands a second after
/// the dialler keyed the link. The dialler's stream hello (and its binding
/// parts) arrive on a link whose identity is proven but which no binding
/// names yet; they are held, as the envelope path holds such frames, and
/// served in order once the link attributes. The leg comes up the first
/// time. On v45.3.1 they were dropped, the responder read "the link named
/// no stream" and closed it, and the dialler redialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_hello_before_attribution_waits_and_the_leg_comes_up_first_time() {
    let _call = one_call().await;
    let tag = "rx-hello-held";
    let (nodes, groups, _tmp) = mesh(tag, 2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    // A is the responder whose attribution lags.
    a.transport
        .lag_av_attribution_for_test(Duration::from_secs(1));
    let none = || Arc::new(CountingRegistrar::default()) as Arc<dyn StreamDekRegistrar>;
    let call_a = join(a, &groups[0], tag, CallOptions::default(), none())
        .await
        .expect("A joins");
    let call_b = join(b, &groups[1], tag, CallOptions::default(), none())
        .await
        .expect("B joins");
    wait_legs(&call_a, 1).await;
    wait_legs(&call_b, 1).await;
    wait_bound(&call_a, 1).await;
    wait_bound(&call_b, 1).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    a.transport.lag_av_attribution_for_test(Duration::ZERO);
    let diag = format!("A {:?}; B {:?}", a.metrics.av_plane(), b.metrics.av_plane());
    assert!(
        av(&a.metrics, "av_inbound_held_for_attribution") > 0,
        "B's first frames reached A before A could attribute the link, and waited: {diag}"
    );
    assert_eq!(
        av(&a.metrics, "av_call_link_named_no_stream"),
        0,
        "A served B's hello: {diag}"
    );
    assert_eq!(
        av(&b.metrics, "av_link_opened"),
        1,
        "B's leg to A came up the first time: {diag}"
    );
    assert_eq!(call_a.state(), CallState::Live);
    assert_eq!(call_b.state(), CallState::Live);
}
